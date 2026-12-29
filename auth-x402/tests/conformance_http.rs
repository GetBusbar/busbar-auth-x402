// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! End-to-end HTTP x402 v2 conformance and fault-injection test suite exercising the resource
//! server state machine against the checks specified by `atsp-protocol/x402-conformance`
//! (P1-P7, P11, P15, R0-R12, R16, R16a, R17, R18, R19, R22, R24, R36, R40, R41, R43) plus CORS
//! and outbound spend governance.

#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use busbar_auth_x402::resource::{
    FacilitatorClient, FacilitatorError, HttpRequest, HttpResponse, MemoryReplayStore,
    OutboundDecision, ResourceServer, evaluate_outbound_challenge,
};
use busbar_auth_x402::settings::{CorsSettings, OutboundSettings, RoutePolicy, Settings};
use busbar_auth_x402::wire::{
    self, ERR_SETTLEMENT_PENDING, FacilitatorRequest, HEADER_PAYMENT_REQUIRED,
    HEADER_PAYMENT_RESPONSE, HEADER_PAYMENT_SIGNATURE, PaymentPayload, PaymentRequired,
    PaymentRequirements, ResourceInfo, SettleResponse, VerifyResponse, X402_VERSION,
};
use busbar_plugin_sdk::codec;
use busbar_plugin_sdk::json::{self, Value};

const BASE_SEPOLIA: &str = "eip155:84532";
const BASE_SEPOLIA_USDC: &str = "0x036CbD53842c5426634e7929541eC2318f3dCF7e";
const PAY_TO: &str = "0x209693Bc6afc0C5328bA36FaF03C514EF312287C";
const PAYER_A: &str = "0x857b06519E91e3A54538791bDbb0E22373e36b66";
const PAYER_B: &str = "0x9999999999999999999999999999999999999999";
const TX_HASH: &str = "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";

#[derive(Clone, Copy)]
enum FaultMode {
    Normal,
    VerifyReject,
    VerifyUnavailable,
    SettleReject,
    SettlePending,
    SettleTimeout,
    SettleEmptyTx,
    SettleWrongNetwork,
}

struct MockFacilitator {
    mode: FaultMode,
    events: Arc<Mutex<Vec<&'static str>>>,
    verify_calls: Arc<AtomicUsize>,
    settle_calls: Arc<AtomicUsize>,
}

impl MockFacilitator {
    fn new(mode: FaultMode) -> Self {
        Self {
            mode,
            events: Arc::new(Mutex::new(Vec::new())),
            verify_calls: Arc::new(AtomicUsize::new(0)),
            settle_calls: Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl FacilitatorClient for MockFacilitator {
    async fn verify(&self, req: FacilitatorRequest) -> Result<VerifyResponse, FacilitatorError> {
        self.verify_calls.fetch_add(1, Ordering::SeqCst);
        self.events.lock().expect("lock").push("verify");
        let payer = req
            .payment_payload
            .payload
            .get("authorization")
            .and_then(Value::as_object)
            .and_then(|a| a.get("from"))
            .and_then(Value::as_str)
            .unwrap_or(PAYER_A)
            .to_owned();
        match self.mode {
            FaultMode::VerifyReject => Ok(VerifyResponse {
                is_valid: false,
                invalid_reason: Some("invalid_signature".to_owned()),
                invalid_message: None,
                payer: Some(payer),
                extensions: None,
                extra: None,
            }),
            FaultMode::VerifyUnavailable => Err(FacilitatorError::Unavailable("timeout")),
            _ => Ok(VerifyResponse {
                is_valid: true,
                invalid_reason: None,
                invalid_message: None,
                payer: Some(payer),
                extensions: None,
                extra: None,
            }),
        }
    }

    async fn settle(&self, req: FacilitatorRequest) -> Result<SettleResponse, FacilitatorError> {
        self.settle_calls.fetch_add(1, Ordering::SeqCst);
        self.events.lock().expect("lock").push("settle");
        let payer = req
            .payment_payload
            .payload
            .get("authorization")
            .and_then(Value::as_object)
            .and_then(|a| a.get("from"))
            .and_then(Value::as_str)
            .unwrap_or(PAYER_A)
            .to_owned();
        match self.mode {
            FaultMode::SettleReject => Ok(SettleResponse {
                success: false,
                error_reason: Some("insufficient_funds".to_owned()),
                error_message: None,
                payer: Some(payer),
                transaction: String::new(),
                network: req.payment_requirements.network,
                amount: None,
                extensions: None,
            }),
            FaultMode::SettlePending => Ok(SettleResponse {
                success: false,
                error_reason: Some(ERR_SETTLEMENT_PENDING.to_owned()),
                error_message: Some("transaction broadcast, awaiting finality".to_owned()),
                payer: Some(payer),
                transaction: TX_HASH.to_owned(),
                network: req.payment_requirements.network,
                amount: None,
                extensions: None,
            }),
            FaultMode::SettleTimeout => Err(FacilitatorError::Unavailable("settle timeout")),
            FaultMode::SettleEmptyTx => Ok(SettleResponse {
                success: true,
                error_reason: None,
                error_message: None,
                payer: Some(payer),
                transaction: String::new(),
                network: req.payment_requirements.network,
                amount: None,
                extensions: None,
            }),
            FaultMode::SettleWrongNetwork => Ok(SettleResponse {
                success: true,
                error_reason: None,
                error_message: None,
                payer: Some(payer),
                transaction: TX_HASH.to_owned(),
                network: "eip155:1".to_owned(),
                amount: Some(req.payment_requirements.amount),
                extensions: None,
            }),
            _ => Ok(SettleResponse {
                success: true,
                error_reason: None,
                error_message: None,
                payer: Some(payer),
                transaction: TX_HASH.to_owned(),
                network: req.payment_requirements.network,
                amount: Some(req.payment_requirements.amount),
                extensions: None,
            }),
        }
    }
}

fn evm_offer(amount: &str, flow: Option<&str>) -> PaymentRequirements {
    let mut extra = json::Map::new();
    extra.insert("name".to_owned(), Value::String("USDC".to_owned()));
    extra.insert("version".to_owned(), Value::String("2".to_owned()));
    if let Some(f) = flow {
        extra.insert("paymentFlow".to_owned(), Value::String(f.to_owned()));
    }
    PaymentRequirements {
        scheme: "exact".to_owned(),
        network: BASE_SEPOLIA.to_owned(),
        amount: amount.to_owned(),
        asset: BASE_SEPOLIA_USDC.to_owned(),
        pay_to: PAY_TO.to_owned(),
        max_timeout_seconds: 60,
        extra: Some(extra),
    }
}

fn settings_with_routes(routes: Vec<RoutePolicy>) -> Settings {
    let s = Settings {
        scheme: "x402".to_owned(),
        facilitator_url: "http://127.0.0.1:4021".to_owned(),
        facilitator_api_prefix: "/v2/x402".to_owned(),
        facilitator_auth_secret: None,
        replay_ttl_s: 300,
        routes,
        cors: CorsSettings {
            allowed_origins: vec!["https://app.example".to_owned()],
            max_age_s: 600,
        },
        outbound: None,
    };
    s.validate().expect("valid settings");
    s
}

fn default_routes() -> Vec<RoutePolicy> {
    vec![
        RoutePolicy {
            path_prefix: "/paid".to_owned(),
            methods: vec!["GET".to_owned(), "POST".to_owned()],
            resource: ResourceInfo {
                url: "http://127.0.0.1:4020/paid".to_owned(),
                description: Some("Paid resource".to_owned()),
                mime_type: Some("application/json".to_owned()),
                service_name: Some("busbar-x402".to_owned()),
                tags: Some(vec!["paid".to_owned()]),
                icon_url: None,
            },
            accepts: vec![evm_offer("10000", None)],
        },
        RoutePolicy {
            path_prefix: "/upfront".to_owned(),
            methods: vec!["GET".to_owned(), "POST".to_owned()],
            resource: ResourceInfo {
                url: "http://127.0.0.1:4020/upfront".to_owned(),
                description: Some("Upfront settled resource".to_owned()),
                mime_type: Some("application/json".to_owned()),
                service_name: None,
                tags: None,
                icon_url: None,
            },
            accepts: vec![evm_offer("10000", Some("upfront"))],
        },
    ]
}

fn signed_header(
    payer: &str,
    nonce: &str,
    sig: &str,
    amount: &str,
    resource_url: Option<&str>,
    payment_id: Option<&str>,
) -> String {
    let mut payload_map = json::Map::new();
    payload_map.insert("signature".to_owned(), Value::String(sig.to_owned()));
    payload_map.insert(
        "authorization".to_owned(),
        json::json!({
            "from": payer,
            "to": PAY_TO,
            "value": amount,
            "validAfter": "1700000000",
            "validBefore": "1900000000",
            "nonce": nonce,
        }),
    );
    let extensions = payment_id.map(|id| {
        let mut map = json::Map::new();
        map.insert(
            "payment-identifier".to_owned(),
            json::json!({ "info": { "id": id } }),
        );
        map
    });
    let payload = PaymentPayload {
        x402_version: X402_VERSION,
        resource: resource_url.map(|u| ResourceInfo {
            url: u.to_owned(),
            description: None,
            mime_type: None,
            service_name: None,
            tags: None,
            icon_url: None,
        }),
        accepted: evm_offer(amount, None),
        payload: payload_map,
        extensions,
    };
    wire::encode_base64_json(&payload).expect("encode payload")
}

#[tokio::test]
async fn p1_through_p7_p15_unpaid_402_challenge_and_cors() {
    let fac = MockFacilitator::new(FaultMode::Normal);
    let server = ResourceServer::new_x402(
        settings_with_routes(default_routes()),
        fac,
        MemoryReplayStore::new(),
    );

    let req = HttpRequest {
        method: "GET".to_owned(),
        path: "/paid".to_owned(),
        authority: "127.0.0.1:4020".to_owned(),
        headers: vec![("Origin".to_owned(), "https://app.example".to_owned())],
    };
    let handler_ran = Arc::new(AtomicUsize::new(0));
    let flag = Arc::clone(&handler_ran);
    let resp = server
        .handle(&req, |_| async move {
            flag.fetch_add(1, Ordering::SeqCst);
            HttpResponse {
                status: 200,
                headers: vec![],
                body: b"secret".to_vec(),
            }
        })
        .await;

    assert_eq!(resp.status, 402, "P1: unpaid GET must return 402");
    assert_eq!(
        handler_ran.load(Ordering::SeqCst),
        0,
        "handler must not execute unpaid"
    );
    let hdr = resp
        .header(HEADER_PAYMENT_REQUIRED)
        .expect("P2: PAYMENT-REQUIRED header must be present");
    assert!(
        hdr.len() <= wire::MAX_PAYMENT_REQUIRED_HEADER_BYTES,
        "P6: header <= 8190 bytes"
    );
    let raw = codec::base64_decode(hdr.as_bytes()).expect("valid base64");
    let decoded: PaymentRequired = json::parse(&raw).expect("valid PaymentRequired JSON");
    assert_eq!(decoded.x402_version, 2, "P3: x402Version == 2");
    assert_eq!(decoded.accepts.len(), 1, "P3: non-empty accepts[]");
    assert_eq!(
        decoded.accepts[0].network, BASE_SEPOLIA,
        "P4: CAIP-2 network"
    );
    assert_eq!(decoded.accepts[0].amount, "10000", "P4: atomic amount");
    let extra = decoded.accepts[0].extra.as_ref().expect("P5/P15: extra");
    assert_eq!(extra.get("name").and_then(Value::as_str), Some("USDC"));
    assert_eq!(extra.get("version").and_then(Value::as_str), Some("2"));

    // CORS headers exposed on 402 and preflight answered 204 without payment.
    assert_eq!(
        resp.header("access-control-allow-origin"),
        Some("https://app.example")
    );
    let expose = resp
        .header("access-control-expose-headers")
        .expect("expose headers");
    assert!(expose.contains(HEADER_PAYMENT_REQUIRED));
    assert!(expose.contains(HEADER_PAYMENT_RESPONSE));

    let preflight = server
        .handle(
            &HttpRequest {
                method: "OPTIONS".to_owned(),
                path: "/paid".to_owned(),
                authority: "127.0.0.1:4020".to_owned(),
                headers: vec![("Origin".to_owned(), "https://app.example".to_owned())],
            },
            |_| async { unreachable!("preflight must not call handler") },
        )
        .await;
    assert_eq!(preflight.status, 204);
    assert!(
        preflight
            .header("access-control-allow-headers")
            .expect("allow headers")
            .contains(HEADER_PAYMENT_SIGNATURE)
    );
}

#[tokio::test]
async fn r24_and_r43_malformed_headers_return_400_with_zero_facilitator_calls_and_redaction() {
    let fac = MockFacilitator::new(FaultMode::Normal);
    let verify_calls = Arc::clone(&fac.verify_calls);
    let settle_calls = Arc::clone(&fac.settle_calls);
    let server = ResourceServer::new_x402(
        settings_with_routes(default_routes()),
        fac,
        MemoryReplayStore::new(),
    );

    let malformed_vectors = [
        "",
        "   ",
        "!!!not-base64!!!",
        &codec::base64_encode(b"not json at all"),
        &codec::base64_encode(b"null"),
        &codec::base64_encode(b"true"),
        &codec::base64_encode(b"false"),
        &codec::base64_encode(b"12345"),
        &codec::base64_encode(b"[]"),
        &codec::base64_encode(b"{}"),
        &codec::base64_encode(b"{\"x402Version\":null,\"accepted\":null,\"payload\":null}"),
        &codec::base64_encode(b"{\"x402Version\":1,\"accepted\":{},\"payload\":{}}"),
    ];

    for raw in malformed_vectors {
        let secret_auth = "Bearer super-secret-token-xyz";
        let req = HttpRequest {
            method: "GET".to_owned(),
            path: "/paid".to_owned(),
            authority: "127.0.0.1:4020".to_owned(),
            headers: vec![
                (HEADER_PAYMENT_SIGNATURE.to_owned(), raw.to_owned()),
                ("Authorization".to_owned(), secret_auth.to_owned()),
            ],
        };
        let resp = server
            .handle(&req, |_| async {
                unreachable!("malformed header must not reach handler")
            })
            .await;
        assert_eq!(resp.status, 400, "R24: malformed vector must answer 400");
        let body_str = String::from_utf8_lossy(&resp.body);
        assert!(
            !body_str.contains(secret_auth),
            "R43: must never echo Authorization header"
        );
        if !raw.trim().is_empty() {
            assert!(
                !body_str.contains(raw),
                "R43: must never echo PAYMENT-SIGNATURE value"
            );
        }
    }
    assert_eq!(
        verify_calls.load(Ordering::SeqCst),
        0,
        "R24: zero /verify calls"
    );
    assert_eq!(
        settle_calls.load(Ordering::SeqCst),
        0,
        "R24: zero /settle calls"
    );
}

#[tokio::test]
async fn r16_and_r16a_head_never_executes_handler_or_settles() {
    let fac = MockFacilitator::new(FaultMode::Normal);
    let verify_calls = Arc::clone(&fac.verify_calls);
    let settle_calls = Arc::clone(&fac.settle_calls);
    let server = ResourceServer::new_x402(
        settings_with_routes(default_routes()),
        fac,
        MemoryReplayStore::new(),
    );

    // R16a: unpaid HEAD returns 402 + PAYMENT-REQUIRED with empty body.
    let unpaid_head = server
        .handle(
            &HttpRequest {
                method: "HEAD".to_owned(),
                path: "/paid".to_owned(),
                authority: "127.0.0.1:4020".to_owned(),
                headers: vec![],
            },
            |_| async { unreachable!("unpaid HEAD must not invoke handler") },
        )
        .await;
    assert_eq!(unpaid_head.status, 402);
    assert!(unpaid_head.header(HEADER_PAYMENT_REQUIRED).is_some());
    assert!(unpaid_head.body.is_empty());

    // R16: paid HEAD never settles, returns 405, and emits no PAYMENT-RESPONSE.
    let sig = signed_header(PAYER_A, "0x01", "0xsig1", "10000", None, None);
    let paid_head = server
        .handle(
            &HttpRequest {
                method: "HEAD".to_owned(),
                path: "/paid".to_owned(),
                authority: "127.0.0.1:4020".to_owned(),
                headers: vec![(HEADER_PAYMENT_SIGNATURE.to_owned(), sig)],
            },
            |_| async { unreachable!("paid HEAD must not invoke handler") },
        )
        .await;
    assert_eq!(paid_head.status, 405);
    assert!(paid_head.header(HEADER_PAYMENT_RESPONSE).is_none());
    assert_eq!(verify_calls.load(Ordering::SeqCst), 0);
    assert_eq!(settle_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn authorization_flow_verify_handler_settle_order_r17_r22_r40_r41() {
    let fac = MockFacilitator::new(FaultMode::Normal);
    let events = Arc::clone(&fac.events);
    let server = ResourceServer::new_x402(
        settings_with_routes(default_routes()),
        fac,
        MemoryReplayStore::new(),
    );

    let sig = signed_header(
        PAYER_A,
        "0xnonce1",
        "0xsig1",
        "10000",
        Some("http://127.0.0.1:4020/paid"),
        Some("idem-1"),
    );
    let req = HttpRequest {
        method: "POST".to_owned(),
        path: "/paid".to_owned(),
        authority: "127.0.0.1:4020".to_owned(),
        headers: vec![(HEADER_PAYMENT_SIGNATURE.to_owned(), sig.clone())],
    };

    let events_in_handler = Arc::clone(&events);
    let resp = server
        .handle(&req, |_| async move {
            events_in_handler.lock().expect("lock").push("handler");
            // R22: non-200 2xx status (201 Created) and Location header must be preserved.
            HttpResponse {
                status: 201,
                headers: vec![
                    ("content-type".to_owned(), "application/json".to_owned()),
                    ("location".to_owned(), "/items/42".to_owned()),
                ],
                body: br#"{"created":42}"#.to_vec(),
            }
        })
        .await;

    assert_eq!(resp.status, 201, "R22: preserve 201 status");
    assert_eq!(
        resp.header("location"),
        Some("/items/42"),
        "R22: preserve Location"
    );
    assert_eq!(
        *events.lock().expect("lock"),
        vec!["verify", "handler", "settle"],
        "V2 6.1: authorization ordering must be verify -> handler -> settle"
    );
    assert_eq!(
        resp.header("cache-control"),
        Some("private, no-store"),
        "R17: anti-cache-leak header"
    );
    assert!(
        resp.header("vary")
            .expect("R17: Vary header")
            .contains(HEADER_PAYMENT_SIGNATURE)
    );
    let receipt_hdr = resp
        .header(HEADER_PAYMENT_RESPONSE)
        .expect("PAYMENT-RESPONSE header");
    let receipt: SettleResponse =
        json::parse(&codec::base64_decode(receipt_hdr.as_bytes()).expect("b64"))
            .expect("SettleResponse");
    assert!(receipt.success);
    assert_eq!(receipt.transaction, TX_HASH);

    // R40 & R41: replay of same payment at alternate path spellings must fail closed with 402.
    for alt_path in ["/paid", "/paid/", "//paid", "/PAID", "/%70aid"] {
        let replay = server
            .handle(
                &HttpRequest {
                    method: "GET".to_owned(),
                    path: alt_path.to_owned(),
                    authority: "127.0.0.1:4020".to_owned(),
                    headers: vec![(HEADER_PAYMENT_SIGNATURE.to_owned(), sig.clone())],
                },
                |_| async { unreachable!("replayed payment must not execute handler") },
            )
            .await;
        assert_eq!(
            replay.status, 402,
            "R40/R41: replay at {alt_path} must be refused"
        );
    }

    // R40: unpaid request at alternate spellings never bypasses paywall.
    for alt_path in ["/paid/", "//paid", "/PAID", "/%70aid"] {
        let unpaid = server
            .handle(
                &HttpRequest {
                    method: "GET".to_owned(),
                    path: alt_path.to_owned(),
                    authority: "127.0.0.1:4020".to_owned(),
                    headers: vec![],
                },
                |_| async { unreachable!("unpaid alternate spelling must not reach handler") },
            )
            .await;
        assert_eq!(unpaid.status, 402, "R40: unpaid {alt_path} must return 402");
    }
    let front_file = server
        .handle(
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/index.php/paid".to_owned(),
                authority: "127.0.0.1:4020".to_owned(),
                headers: vec![],
            },
            |_| async { unreachable!("front-file path must not reach handler") },
        )
        .await;
    assert_eq!(front_file.status, 404);
}

#[tokio::test]
async fn r36_authorization_5xx_skips_settle_while_upfront_5xx_emits_receipt() {
    // Authorization flow: handler 500 -> NO /settle call and NO PAYMENT-RESPONSE.
    let fac_auth = MockFacilitator::new(FaultMode::Normal);
    let settle_auth = Arc::clone(&fac_auth.settle_calls);
    let srv_auth = ResourceServer::new_x402(
        settings_with_routes(default_routes()),
        fac_auth,
        MemoryReplayStore::new(),
    );
    let sig_auth = signed_header(PAYER_A, "0x500a", "0xsig500a", "10000", None, None);
    let resp_auth = srv_auth
        .handle(
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/paid".to_owned(),
                authority: "127.0.0.1:4020".to_owned(),
                headers: vec![(HEADER_PAYMENT_SIGNATURE.to_owned(), sig_auth)],
            },
            |_| async {
                HttpResponse {
                    status: 500,
                    headers: vec![],
                    body: b"backend failed".to_vec(),
                }
            },
        )
        .await;
    assert_eq!(resp_auth.status, 500);
    assert_eq!(
        settle_auth.load(Ordering::SeqCst),
        0,
        "R36: must not settle on 5xx"
    );
    assert!(resp_auth.header(HEADER_PAYMENT_RESPONSE).is_none());

    // Upfront flow: settle runs BEFORE handler, and even on handler 500 emits PAYMENT-RESPONSE.
    let fac_up = MockFacilitator::new(FaultMode::Normal);
    let events_up = Arc::clone(&fac_up.events);
    let srv_up = ResourceServer::new_x402(
        settings_with_routes(default_routes()),
        fac_up,
        MemoryReplayStore::new(),
    );
    let sig_up = signed_header(
        PAYER_B,
        "0x500b",
        "0xsig500b",
        "10000",
        Some("http://127.0.0.1:4020/upfront"),
        None,
    );
    let events_h = Arc::clone(&events_up);
    let resp_up = srv_up
        .handle(
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/upfront".to_owned(),
                authority: "127.0.0.1:4020".to_owned(),
                headers: vec![(HEADER_PAYMENT_SIGNATURE.to_owned(), sig_up)],
            },
            |_| async move {
                events_h.lock().expect("lock").push("handler");
                HttpResponse {
                    status: 502,
                    headers: vec![],
                    body: b"upstream boom".to_vec(),
                }
            },
        )
        .await;
    assert_eq!(resp_up.status, 502);
    assert_eq!(
        *events_up.lock().expect("lock"),
        vec!["settle", "handler"],
        "R19: upfront settles before handler without /verify"
    );
    let receipt_hdr = resp_up
        .header(HEADER_PAYMENT_RESPONSE)
        .expect("R36: upfront 5xx must still include PAYMENT-RESPONSE for buyer reconciliation");
    let receipt: SettleResponse =
        json::parse(&codec::base64_decode(receipt_hdr.as_bytes()).expect("b64")).expect("json");
    assert_eq!(receipt.transaction, TX_HASH);
}

#[tokio::test]
async fn fault_injection_verify_and_settle_failures_and_pending_never_credit() {
    for mode in [
        FaultMode::VerifyReject,
        FaultMode::VerifyUnavailable,
        FaultMode::SettleReject,
        FaultMode::SettlePending,
        FaultMode::SettleTimeout,
        FaultMode::SettleEmptyTx,
    ] {
        let fac = MockFacilitator::new(mode);
        let server = ResourceServer::new_x402(
            settings_with_routes(default_routes()),
            fac,
            MemoryReplayStore::new(),
        );
        let sig = signed_header(PAYER_A, "0xfault", "0xsigfault", "10000", None, None);
        let resp = server
            .handle(
                &HttpRequest {
                    method: "GET".to_owned(),
                    path: "/paid".to_owned(),
                    authority: "127.0.0.1:4020".to_owned(),
                    headers: vec![(HEADER_PAYMENT_SIGNATURE.to_owned(), sig)],
                },
                |_| async {
                    HttpResponse {
                        status: 200,
                        headers: vec![],
                        body: b"paid goods".to_vec(),
                    }
                },
            )
            .await;
        assert_eq!(resp.status, 402, "fault mode must never deliver 2xx");
        assert!(
            !String::from_utf8_lossy(&resp.body).contains("paid goods"),
            "fault mode must never leak paid goods"
        );
        if matches!(mode, FaultMode::SettlePending) {
            let hdr = resp
                .header(HEADER_PAYMENT_RESPONSE)
                .expect("R18: settlement_pending must include PAYMENT-RESPONSE with tx");
            let settle: SettleResponse =
                json::parse(&codec::base64_decode(hdr.as_bytes()).expect("b64")).expect("json");
            assert_eq!(settle.transaction, TX_HASH);
            assert_eq!(settle.error_reason.as_deref(), Some(ERR_SETTLEMENT_PENDING));
        }
    }
}

#[test]
fn outbound_spend_governance_enforces_caps_allowlists_and_flow_preference() {
    let policy = OutboundSettings {
        max_amount_per_request: Some("50000".to_owned()),
        max_session_spend: Some("80000".to_owned()),
        allowed_networks: vec![BASE_SEPOLIA.to_owned()],
        allowed_assets: vec![BASE_SEPOLIA_USDC.to_owned()],
        allowed_schemes: vec!["exact".to_owned()],
    };

    // Prefers authorization flow over upfront when both are offered (V2 section 6.1).
    let challenge = PaymentRequired {
        x402_version: 2,
        error: None,
        resource: ResourceInfo {
            url: "https://paid-mcp.example/tool".to_owned(),
            description: None,
            mime_type: None,
            service_name: None,
            tags: None,
            icon_url: None,
        },
        accepts: vec![
            evm_offer("20000", Some("upfront")),
            evm_offer("25000", None),
        ],
        extensions: None,
    };
    let decision = evaluate_outbound_challenge(&policy, &challenge, 10_000);
    match decision {
        OutboundDecision::Approve(chosen) => {
            assert_eq!(chosen.amount, "25000");
        }
        other => panic!("expected Approve of authorization offer, got {other:?}"),
    }

    // Rejects when per-request cap is exceeded.
    let over_req = PaymentRequired {
        accepts: vec![evm_offer("60000", None)],
        ..challenge.clone()
    };
    assert!(matches!(
        evaluate_outbound_challenge(&policy, &over_req, 0),
        OutboundDecision::Deny(_)
    ));

    // Rejects when cumulative session spend would exceed cap.
    let over_session = PaymentRequired {
        accepts: vec![evm_offer("40000", None)],
        ..challenge
    };
    assert!(matches!(
        evaluate_outbound_challenge(&policy, &over_session, 50_000),
        OutboundDecision::Deny(_)
    ));
}

#[tokio::test]
async fn round1_regression_replay_idempotency_routes_urls_non2xx_and_permit2() {
    // 1. Distinct credentials sharing same payment-identifier are rejected; cross-route replay rejected.
    let mut routes = default_routes();
    routes.push(RoutePolicy {
        path_prefix: "/paid-other".to_owned(),
        methods: vec!["GET".to_owned(), "POST".to_owned()],
        resource: ResourceInfo {
            url: "http://127.0.0.1:4020/paid-other".to_owned(),
            description: None,
            mime_type: None,
            service_name: None,
            tags: None,
            icon_url: None,
        },
        accepts: vec![evm_offer("10000", None)],
    });
    let fac = MockFacilitator::new(FaultMode::Normal);
    let server =
        ResourceServer::new_x402(settings_with_routes(routes), fac, MemoryReplayStore::new());

    let sig1 = signed_header(
        PAYER_A,
        "0xidem_a",
        "0xsig_a",
        "10000",
        None,
        Some("shared-id"),
    );
    let ok1 = server
        .handle(
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/paid".to_owned(),
                authority: "127.0.0.1:4020".to_owned(),
                headers: vec![(HEADER_PAYMENT_SIGNATURE.to_owned(), sig1.clone())],
            },
            |_| async {
                HttpResponse {
                    status: 200,
                    headers: vec![],
                    body: b"ok".to_vec(),
                }
            },
        )
        .await;
    assert_eq!(ok1.status, 200);

    // Different nonce/payer, same payment-identifier -> rejected 402.
    let sig_same_id = signed_header(
        PAYER_B,
        "0xidem_b",
        "0xsig_b",
        "10000",
        None,
        Some("shared-id"),
    );
    let dup_id_resp = server
        .handle(
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/paid".to_owned(),
                authority: "127.0.0.1:4020".to_owned(),
                headers: vec![(HEADER_PAYMENT_SIGNATURE.to_owned(), sig_same_id)],
            },
            |_| async { unreachable!("duplicate payment-identifier must not run handler") },
        )
        .await;
    assert_eq!(dup_id_resp.status, 402);

    // Cross-route replay of sig1 on /paid-other -> rejected 402.
    let cross_route = server
        .handle(
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/paid-other".to_owned(),
                authority: "127.0.0.1:4020".to_owned(),
                headers: vec![(HEADER_PAYMENT_SIGNATURE.to_owned(), sig1)],
            },
            |_| async { unreachable!("cross-route replay must not run handler") },
        )
        .await;
    assert_eq!(cross_route.status, 402);

    // 2. Uppercase path_prefix "/PAID" canonical matching and duplicate canonical prefix rejection.
    let upper_route = RoutePolicy {
        path_prefix: "/PAID".to_owned(),
        methods: vec!["GET".to_owned()],
        resource: ResourceInfo {
            url: "http://127.0.0.1:4020/paid".to_owned(),
            description: None,
            mime_type: None,
            service_name: None,
            tags: None,
            icon_url: None,
        },
        accepts: vec![evm_offer("10000", None)],
    };
    let upper_settings = settings_with_routes(vec![upper_route.clone()]);
    assert!(upper_settings.match_route("/paid").is_some());

    let dup_settings = Settings {
        routes: vec![
            upper_route,
            RoutePolicy {
                path_prefix: "/paid/".to_owned(),
                methods: vec!["GET".to_owned()],
                resource: ResourceInfo {
                    url: "http://127.0.0.1:4020/paid".to_owned(),
                    description: None,
                    mime_type: None,
                    service_name: None,
                    tags: None,
                    icon_url: None,
                },
                accepts: vec![evm_offer("10000", None)],
            },
        ],
        ..upper_settings
    };
    assert!(dup_settings.validate().is_err());

    // 3. Mismatched resource.url host/subpath rejected with 402.
    let bad_host_sig = signed_header(
        PAYER_A,
        "0xhost1",
        "0xsighost",
        "10000",
        Some("http://evil.example/paid"),
        None,
    );
    let bad_host_resp = server
        .handle(
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/paid".to_owned(),
                authority: "127.0.0.1:4020".to_owned(),
                headers: vec![(HEADER_PAYMENT_SIGNATURE.to_owned(), bad_host_sig)],
            },
            |_| async { unreachable!("mismatched resource host must not run handler") },
        )
        .await;
    assert_eq!(bad_host_resp.status, 402);

    let subpath_sig = signed_header(
        PAYER_A,
        "0xsub1",
        "0xsigsub",
        "10000",
        Some("http://127.0.0.1:4020/paid"),
        None,
    );
    let subpath_resp = server
        .handle(
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/paid/subpath".to_owned(),
                authority: "127.0.0.1:4020".to_owned(),
                headers: vec![(HEADER_PAYMENT_SIGNATURE.to_owned(), subpath_sig)],
            },
            |_| async { unreachable!("mismatched resource subpath must not run handler") },
        )
        .await;
    assert_eq!(subpath_resp.status, 402);

    // 4. Non-2xx (400 / 404) handler response does NOT settle in Authorization flow.
    for status in [400u16, 404u16] {
        let fac_4xx = MockFacilitator::new(FaultMode::Normal);
        let settle_4xx = Arc::clone(&fac_4xx.settle_calls);
        let srv_4xx = ResourceServer::new_x402(
            settings_with_routes(default_routes()),
            fac_4xx,
            MemoryReplayStore::new(),
        );
        let sig_4xx = signed_header(PAYER_A, "0x4xx", "0xsig4xx", "10000", None, None);
        let resp_4xx = srv_4xx
            .handle(
                &HttpRequest {
                    method: "GET".to_owned(),
                    path: "/paid".to_owned(),
                    authority: "127.0.0.1:4020".to_owned(),
                    headers: vec![(HEADER_PAYMENT_SIGNATURE.to_owned(), sig_4xx)],
                },
                |_| async move {
                    HttpResponse {
                        status,
                        headers: vec![],
                        body: b"client error".to_vec(),
                    }
                },
            )
            .await;
        assert_eq!(resp_4xx.status, status);
        assert_eq!(
            settle_4xx.load(Ordering::SeqCst),
            0,
            "must not settle on {status} handler response"
        );
        assert!(resp_4xx.header(HEADER_PAYMENT_RESPONSE).is_none());
    }

    // 5. permit2Authorization with decoy authorization is rejected with 400 (zero facilitator calls).
    let fac_p2 = MockFacilitator::new(FaultMode::Normal);
    let verify_p2 = Arc::clone(&fac_p2.verify_calls);
    let srv_p2 = ResourceServer::new_x402(
        settings_with_routes(default_routes()),
        fac_p2,
        MemoryReplayStore::new(),
    );
    let mut p2_map = json::Map::new();
    p2_map.insert(
        "authorization".to_owned(),
        json::json!({
            "from": PAYER_A,
            "to": PAY_TO,
            "value": "10000",
            "nonce": "0xdecoy"
        }),
    );
    p2_map.insert(
        "permit2Authorization".to_owned(),
        json::json!({
            "from": PAYER_A,
            "nonce": "1",
            "permitted": {
                "token": BASE_SEPOLIA_USDC,
                "amount": "10000"
            },
            "spender": PAY_TO
        }),
    );
    let p2_payload = PaymentPayload {
        x402_version: X402_VERSION,
        resource: None,
        accepted: evm_offer("10000", None),
        payload: p2_map,
        extensions: None,
    };
    let p2_hdr = wire::encode_base64_json(&p2_payload).expect("encode");
    let p2_resp = srv_p2
        .handle(
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/paid".to_owned(),
                authority: "127.0.0.1:4020".to_owned(),
                headers: vec![(HEADER_PAYMENT_SIGNATURE.to_owned(), p2_hdr)],
            },
            |_| async { unreachable!("dual authorization + permit2Authorization must fail 400") },
        )
        .await;
    assert_eq!(p2_resp.status, 400);
    assert_eq!(verify_p2.load(Ordering::SeqCst), 0);

    // 6. settle.network mismatch is rejected with 402 and emits no bogus PAYMENT-RESPONSE.
    let fac_net = MockFacilitator::new(FaultMode::SettleWrongNetwork);
    let srv_net = ResourceServer::new_x402(
        settings_with_routes(default_routes()),
        fac_net,
        MemoryReplayStore::new(),
    );
    let sig_net = signed_header(PAYER_A, "0xnet1", "0xsignet", "10000", None, None);
    let resp_net = srv_net
        .handle(
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/paid".to_owned(),
                authority: "127.0.0.1:4020".to_owned(),
                headers: vec![(HEADER_PAYMENT_SIGNATURE.to_owned(), sig_net)],
            },
            |_| async {
                HttpResponse {
                    status: 200,
                    headers: vec![],
                    body: b"ok".to_vec(),
                }
            },
        )
        .await;
    assert_eq!(resp_net.status, 402);
    assert!(resp_net.header(HEADER_PAYMENT_RESPONSE).is_none());
}
