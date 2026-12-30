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
const SOLANA_PAYER_A: &str = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin";
const TX_HASH: &str = "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";

#[derive(Clone, Copy)]
enum FaultMode {
    Normal,
    VerifyReject,
    VerifyUnavailable,
    FacilitatorProtocol,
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
        let default_payer = if req.payment_requirements.network.starts_with("solana:") {
            SOLANA_PAYER_A
        } else {
            PAYER_A
        };
        let payer = req
            .payment_payload
            .payload
            .get("authorization")
            .and_then(Value::as_object)
            .and_then(|a| a.get("from"))
            .and_then(Value::as_str)
            .unwrap_or(default_payer)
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
            FaultMode::FacilitatorProtocol => Err(FacilitatorError::Protocol("bad status")),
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
        let default_payer = if req.payment_requirements.network.starts_with("solana:") {
            SOLANA_PAYER_A
        } else {
            PAYER_A
        };
        let payer = req
            .payment_payload
            .payload
            .get("authorization")
            .and_then(Value::as_object)
            .and_then(|a| a.get("from"))
            .and_then(Value::as_str)
            .unwrap_or(default_payer)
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

fn signed_header_with_flow(
    payer: &str,
    nonce: &str,
    sig: &str,
    amount: &str,
    flow: Option<&str>,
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
        accepted: evm_offer(amount, flow),
        payload: payload_map,
        extensions,
    };
    wire::encode_base64_json(&payload).expect("encode payload")
}

fn signed_header(
    payer: &str,
    nonce: &str,
    sig: &str,
    amount: &str,
    resource_url: Option<&str>,
    payment_id: Option<&str>,
) -> String {
    signed_header_with_flow(payer, nonce, sig, amount, None, resource_url, payment_id)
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
    let sig_up_omit = signed_header(
        PAYER_B,
        "0x500b00",
        "0xsig500b00",
        "10000",
        Some("http://127.0.0.1:4020/upfront"),
        None,
    );
    let resp_up_omit = srv_up
        .handle(
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/upfront".to_owned(),
                authority: "127.0.0.1:4020".to_owned(),
                headers: vec![(HEADER_PAYMENT_SIGNATURE.to_owned(), sig_up_omit)],
            },
            |_| async {
                HttpResponse {
                    status: 502,
                    headers: vec![],
                    body: b"upstream boom".to_vec(),
                }
            },
        )
        .await;
    assert_eq!(
        resp_up_omit.status, 402,
        "omitted paymentFlow in credential must be rejected against upfront-only route"
    );
    let sig_up = signed_header_with_flow(
        PAYER_B,
        "0x500b",
        "0xsig500b",
        "10000",
        Some("upfront"),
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
        FaultMode::FacilitatorProtocol,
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
        let expected_status = match mode {
            FaultMode::VerifyUnavailable | FaultMode::SettleTimeout => 503,
            FaultMode::FacilitatorProtocol => 502,
            _ => 402,
        };
        assert_eq!(
            resp.status, expected_status,
            "fault mode must return expected status and never deliver 2xx"
        );
        if expected_status != 402 {
            assert!(
                resp.header(HEADER_PAYMENT_REQUIRED).is_none(),
                "502/503 facilitator errors must not emit PAYMENT-REQUIRED"
            );
        }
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
        "signature".to_owned(),
        Value::String("0xdeadbeef".to_owned()),
    );
    p2_map.insert(
        "authorization".to_owned(),
        json::json!({
            "from": PAYER_A,
            "to": PAY_TO,
            "value": "10000",
            "validAfter": "1700000000",
            "validBefore": "1900000000",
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
            "spender": PAY_TO,
            "deadline": "1900000000",
            "witness": { "to": PAY_TO }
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
    assert!(
        String::from_utf8_lossy(&p2_resp.body)
            .contains("must not include both authorization and permit2Authorization"),
        "400 body must report dual-auth conflict, got {}",
        String::from_utf8_lossy(&p2_resp.body)
    );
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

struct SharedReplay(Arc<MemoryReplayStore>);

impl busbar_auth_x402::resource::ReplayStore for SharedReplay {
    fn claim(&self, key: &str) -> bool {
        self.0.claim(key)
    }

    fn release(&self, key: &str) {
        self.0.release(key);
    }

    fn commit(&self, key: &str, response: SettleResponse) {
        self.0.commit(key, response);
    }

    fn mark_pending(&self, key: &str) {
        self.0.mark_pending(key);
    }

    fn get_committed(&self, key: &str) -> Option<SettleResponse> {
        self.0.get_committed(key)
    }
}

fn decode_required_header(resp: &HttpResponse) -> PaymentRequired {
    let hdr = resp
        .header(HEADER_PAYMENT_REQUIRED)
        .expect("PAYMENT-REQUIRED header must be present");
    let raw = codec::base64_decode(hdr.as_bytes()).expect("valid base64");
    json::parse(&raw).expect("valid PaymentRequired JSON")
}

#[tokio::test]
async fn r2_f01_spoofed_host_cannot_override_resource_url() {
    let fac = MockFacilitator::new(FaultMode::Normal);
    let server = ResourceServer::new_x402(
        settings_with_routes(default_routes()),
        fac,
        MemoryReplayStore::new(),
    );
    let unpaid = server
        .handle(
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/paid".to_owned(),
                authority: "evil.example/other?x=".to_owned(),
                headers: vec![],
            },
            |_| async { unreachable!("unpaid request must not reach handler") },
        )
        .await;
    assert_eq!(unpaid.status, 402);
    let decoded = decode_required_header(&unpaid);
    assert_eq!(decoded.resource.url, "http://127.0.0.1:4020/paid");

    let evil_sig = signed_header(
        PAYER_A,
        "0xspoof01",
        "0xsigspoof",
        "10000",
        Some("http://evil.example/paid"),
        None,
    );
    let paid = server
        .handle(
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/paid".to_owned(),
                authority: "evil.example".to_owned(),
                headers: vec![(HEADER_PAYMENT_SIGNATURE.to_owned(), evil_sig)],
            },
            |_| async { unreachable!("spoofed Host must not match trusted resource URL") },
        )
        .await;
    assert_eq!(paid.status, 402);
}

#[tokio::test]
async fn r2_f02_percent_encoding_preserves_space_and_blocks_delimiter_smuggling() {
    let fac = MockFacilitator::new(FaultMode::Normal);
    let server = ResourceServer::new_x402(
        settings_with_routes(default_routes()),
        fac,
        MemoryReplayStore::new(),
    );

    let unpaid_space = server
        .handle(
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/paid/my%20file".to_owned(),
                authority: "127.0.0.1:4020".to_owned(),
                headers: vec![],
            },
            |_| async { unreachable!("unpaid request must not reach handler") },
        )
        .await;
    assert_eq!(unpaid_space.status, 402);
    assert_eq!(
        decode_required_header(&unpaid_space).resource.url,
        "http://127.0.0.1:4020/paid/my%20file"
    );

    let paid_space_sig = signed_header(
        PAYER_A,
        "0xspace01",
        "0xsigspace",
        "10000",
        Some("http://127.0.0.1:4020/paid/my%20file"),
        None,
    );
    let paid_space = server
        .handle(
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/paid/my%20file".to_owned(),
                authority: "127.0.0.1:4020".to_owned(),
                headers: vec![(HEADER_PAYMENT_SIGNATURE.to_owned(), paid_space_sig)],
            },
            |_| async {
                HttpResponse {
                    status: 200,
                    headers: vec![],
                    body: b"space-ok".to_vec(),
                }
            },
        )
        .await;
    assert_eq!(paid_space.status, 200);

    let hash_sig = signed_header(
        PAYER_A,
        "0xhash01",
        "0xsighash",
        "10000",
        Some("http://127.0.0.1:4020/paid"),
        None,
    );
    let hash_resp = server
        .handle(
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/paid/%23secret".to_owned(),
                authority: "127.0.0.1:4020".to_owned(),
                headers: vec![(HEADER_PAYMENT_SIGNATURE.to_owned(), hash_sig)],
            },
            |_| async { unreachable!("%23 must not truncate path to /paid") },
        )
        .await;
    assert_eq!(hash_resp.status, 402);

    let query_sig = signed_header(
        PAYER_A,
        "0xqry01",
        "0xsigqry",
        "10000",
        Some("http://127.0.0.1:4020/paid/item"),
        None,
    );
    let query_resp = server
        .handle(
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/paid/item%3Fsecret".to_owned(),
                authority: "127.0.0.1:4020".to_owned(),
                headers: vec![(HEADER_PAYMENT_SIGNATURE.to_owned(), query_sig)],
            },
            |_| async { unreachable!("%3F must not truncate path to /paid/item") },
        )
        .await;
    assert_eq!(query_resp.status, 402);
}

#[tokio::test]
async fn r2_f03_settle_pending_with_empty_payer_emits_receipt_and_blocks_retry() {
    struct EmptyPayerPendingFacilitator {
        verify_calls: Arc<AtomicUsize>,
    }

    impl FacilitatorClient for EmptyPayerPendingFacilitator {
        async fn verify(
            &self,
            _req: FacilitatorRequest,
        ) -> Result<VerifyResponse, FacilitatorError> {
            self.verify_calls.fetch_add(1, Ordering::SeqCst);
            Ok(VerifyResponse {
                is_valid: true,
                invalid_reason: None,
                invalid_message: None,
                payer: Some(PAYER_A.to_owned()),
                extensions: None,
                extra: None,
            })
        }

        async fn settle(
            &self,
            req: FacilitatorRequest,
        ) -> Result<SettleResponse, FacilitatorError> {
            Ok(SettleResponse {
                success: false,
                error_reason: Some(ERR_SETTLEMENT_PENDING.to_owned()),
                error_message: Some("pending".to_owned()),
                payer: Some(String::new()),
                transaction: TX_HASH.to_owned(),
                network: req.payment_requirements.network,
                amount: None,
                extensions: None,
            })
        }
    }

    let verify_calls = Arc::new(AtomicUsize::new(0));
    let replay = Arc::new(MemoryReplayStore::new());
    let server = ResourceServer::new_x402(
        settings_with_routes(default_routes()),
        EmptyPayerPendingFacilitator {
            verify_calls: Arc::clone(&verify_calls),
        },
        SharedReplay(Arc::clone(&replay)),
    );
    let sig = signed_header(PAYER_A, "0xpendempty1", "0xsigpend", "10000", None, None);
    let req = HttpRequest {
        method: "GET".to_owned(),
        path: "/paid".to_owned(),
        authority: "127.0.0.1:4020".to_owned(),
        headers: vec![(HEADER_PAYMENT_SIGNATURE.to_owned(), sig)],
    };
    let resp = server
        .handle(&req, |_| async {
            HttpResponse {
                status: 200,
                headers: vec![],
                body: b"ok".to_vec(),
            }
        })
        .await;
    assert_eq!(resp.status, 402);
    let receipt_hdr = resp
        .header(HEADER_PAYMENT_RESPONSE)
        .expect("settlement_pending with empty payer must still emit PAYMENT-RESPONSE");
    let settle: SettleResponse =
        json::parse(&codec::base64_decode(receipt_hdr.as_bytes()).expect("b64")).expect("json");
    assert_eq!(settle.error_reason.as_deref(), Some(ERR_SETTLEMENT_PENDING));

    let retry = server
        .handle(&req, |_| async {
            unreachable!("pending key must block retry")
        })
        .await;
    assert_eq!(retry.status, 402);
    assert_eq!(verify_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn r2_f04_settle_timeout_and_dropped_future_mark_pending() {
    let replay = Arc::new(MemoryReplayStore::new());
    let fac_timeout = MockFacilitator::new(FaultMode::SettleTimeout);
    let verify_timeout = Arc::clone(&fac_timeout.verify_calls);
    let srv_timeout = ResourceServer::new_x402(
        settings_with_routes(default_routes()),
        fac_timeout,
        SharedReplay(Arc::clone(&replay)),
    );
    let sig = signed_header(PAYER_A, "0xtimeout01", "0xsigto", "10000", None, None);
    let req = HttpRequest {
        method: "GET".to_owned(),
        path: "/paid".to_owned(),
        authority: "127.0.0.1:4020".to_owned(),
        headers: vec![(HEADER_PAYMENT_SIGNATURE.to_owned(), sig)],
    };
    let first = srv_timeout
        .handle(&req, |_| async {
            HttpResponse {
                status: 200,
                headers: vec![],
                body: b"ok".to_vec(),
            }
        })
        .await;
    assert_eq!(first.status, 503);
    let second = srv_timeout
        .handle(&req, |_| async {
            unreachable!("retry after settle timeout must be blocked")
        })
        .await;
    assert_eq!(second.status, 402);
    assert_eq!(verify_timeout.load(Ordering::SeqCst), 1);

    struct PauseOnSettleFacilitator {
        verify_calls: Arc<AtomicUsize>,
        settle_started: Arc<tokio::sync::Notify>,
    }

    impl FacilitatorClient for PauseOnSettleFacilitator {
        async fn verify(
            &self,
            _req: FacilitatorRequest,
        ) -> Result<VerifyResponse, FacilitatorError> {
            self.verify_calls.fetch_add(1, Ordering::SeqCst);
            Ok(VerifyResponse {
                is_valid: true,
                invalid_reason: None,
                invalid_message: None,
                payer: Some(PAYER_A.to_owned()),
                extensions: None,
                extra: None,
            })
        }

        async fn settle(
            &self,
            _req: FacilitatorRequest,
        ) -> Result<SettleResponse, FacilitatorError> {
            self.settle_started.notify_one();
            std::future::pending::<()>().await;
            unreachable!("pending never resolves")
        }
    }

    let drop_verify = Arc::new(AtomicUsize::new(0));
    let started = Arc::new(tokio::sync::Notify::new());
    let drop_replay = Arc::new(MemoryReplayStore::new());
    let srv_drop = ResourceServer::new_x402(
        settings_with_routes(default_routes()),
        PauseOnSettleFacilitator {
            verify_calls: Arc::clone(&drop_verify),
            settle_started: Arc::clone(&started),
        },
        SharedReplay(Arc::clone(&drop_replay)),
    );
    let sig_drop = signed_header(PAYER_A, "0xdrop01", "0xsigdrop", "10000", None, None);
    let req_drop = HttpRequest {
        method: "GET".to_owned(),
        path: "/paid".to_owned(),
        authority: "127.0.0.1:4020".to_owned(),
        headers: vec![(HEADER_PAYMENT_SIGNATURE.to_owned(), sig_drop)],
    };
    tokio::select! {
        _ = srv_drop.handle(&req_drop, |_| async {
            HttpResponse {
                status: 200,
                headers: vec![],
                body: b"ok".to_vec(),
            }
        }) => panic!("settle future should stay pending"),
        _ = started.notified() => {}
    }
    let after_drop = srv_drop
        .handle(&req_drop, |_| async {
            unreachable!("dropped mid-settle request must stay pending")
        })
        .await;
    assert_eq!(after_drop.status, 402);
    assert_eq!(drop_verify.load(Ordering::SeqCst), 1);
}

#[test]
fn r2_f07_validate_requirements_accepts_evm_exact_permit2_without_eip712_domain() {
    let mut extra = json::Map::new();
    extra.insert(
        "assetTransferMethod".to_owned(),
        Value::String("permit2".to_owned()),
    );
    let offer = PaymentRequirements {
        scheme: "exact".to_owned(),
        network: BASE_SEPOLIA.to_owned(),
        amount: "10000".to_owned(),
        asset: BASE_SEPOLIA_USDC.to_owned(),
        pay_to: PAY_TO.to_owned(),
        max_timeout_seconds: 60,
        extra: Some(extra),
    };
    assert!(wire::validate_requirements(&offer).is_ok());
}

fn valid_solana_tx(sig0_byte: u8, message_tail: &[u8]) -> Vec<u8> {
    assert!(
        message_tail.len() < 0x80,
        "test helper expects short instruction data"
    );
    let mut tx = Vec::with_capacity(1 + 64 + 3 + 1 + 64 + 32 + 1 + 1 + 2 + 1 + message_tail.len());
    tx.push(1);
    tx.extend_from_slice(&[sig0_byte; 64]);
    // Legacy header: 1 required signature, 0 readonly signed, 1 readonly unsigned.
    tx.extend_from_slice(&[1, 0, 1]);
    // account_keys: 2 keys (writable signer 0, readonly unsigned program 1).
    tx.push(2);
    tx.extend_from_slice(&[0x11; 32]);
    tx.extend_from_slice(&[0x22; 32]);
    // recent_blockhash (32 bytes).
    tx.extend_from_slice(&[0x33; 32]);
    // instructions: 1 instruction invoking program index 1 with account index 0 and data tail.
    tx.extend_from_slice(&[1, 1, 1, 0, message_tail.len() as u8]);
    tx.extend_from_slice(message_tail);
    tx
}

#[test]
fn r2_f08_requirement_matches_enforces_flow_transfer_method_feepayer_and_eip712() {
    use busbar_auth_x402::scheme::PaymentScheme;
    use busbar_auth_x402::x402::X402V2Scheme;

    let scheme = X402V2Scheme::new();
    let base_url = "http://127.0.0.1:4020/paid";

    let upfront_route = RoutePolicy {
        path_prefix: "/upfront".to_owned(),
        methods: vec!["GET".to_owned()],
        resource: ResourceInfo {
            url: "http://127.0.0.1:4020/upfront".to_owned(),
            description: None,
            mime_type: None,
            service_name: None,
            tags: None,
            icon_url: None,
        },
        accepts: vec![evm_offer("10000", Some("upfront"))],
    };
    let omitted_flow_hdr = signed_header(PAYER_A, "0xflow01", "0xsig", "10000", None, None);
    let omitted_flow_cred = scheme.parse_credential(&omitted_flow_hdr).expect("parse");
    assert!(
        scheme
            .match_requirement(
                &omitted_flow_cred,
                &upfront_route,
                "http://127.0.0.1:4020/upfront"
            )
            .is_err(),
        "omitted paymentFlow must not match upfront offer"
    );

    let eip3009_route = default_routes().remove(0);
    let mut p2_extra = json::Map::new();
    p2_extra.insert(
        "assetTransferMethod".to_owned(),
        Value::String("permit2".to_owned()),
    );
    p2_extra.insert("name".to_owned(), Value::String("USDC".to_owned()));
    p2_extra.insert("version".to_owned(), Value::String("2".to_owned()));
    let mut p2_payload = json::Map::new();
    p2_payload.insert(
        "signature".to_owned(),
        Value::String("0xdeadbeef".to_owned()),
    );
    p2_payload.insert(
        "permit2Authorization".to_owned(),
        json::json!({
            "from": PAYER_A,
            "nonce": "1",
            "permitted": { "token": BASE_SEPOLIA_USDC, "amount": "10000" },
            "spender": PAY_TO,
            "deadline": "1900000000",
            "witness": { "to": PAY_TO }
        }),
    );
    let p2_hdr = wire::encode_base64_json(&PaymentPayload {
        x402_version: X402_VERSION,
        resource: None,
        accepted: PaymentRequirements {
            extra: Some(p2_extra),
            ..evm_offer("10000", None)
        },
        payload: p2_payload,
        extensions: None,
    })
    .expect("encode");
    let p2_cred = scheme.parse_credential(&p2_hdr).expect("parse permit2");
    assert!(
        scheme
            .match_requirement(&p2_cred, &eip3009_route, base_url)
            .is_err(),
        "permit2 must not match EIP-3009 offer"
    );

    let svm_network = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp";
    let svm_fp = "11111111111111111111111111111111";
    let mut svm_extra = json::Map::new();
    svm_extra.insert("feePayer".to_owned(), Value::String(svm_fp.to_owned()));
    svm_extra.insert(
        "paymentFlow".to_owned(),
        Value::String("upfront".to_owned()),
    );
    let svm_route = RoutePolicy {
        path_prefix: "/paid".to_owned(),
        methods: vec!["GET".to_owned()],
        resource: eip3009_route.resource.clone(),
        accepts: vec![PaymentRequirements {
            scheme: "upto".to_owned(),
            network: svm_network.to_owned(),
            amount: "10000".to_owned(),
            asset: svm_fp.to_owned(),
            pay_to: svm_fp.to_owned(),
            max_timeout_seconds: 60,
            extra: Some(svm_extra),
        }],
    };
    let mut svm_payload = json::Map::new();
    svm_payload.insert(
        "transaction".to_owned(),
        Value::String(codec::base64_encode(&valid_solana_tx(0x00, b"svm-msg-1"))),
    );
    let mut svm_client_extra = json::Map::new();
    svm_client_extra.insert(
        "paymentFlow".to_owned(),
        Value::String("upfront".to_owned()),
    );
    let svm_hdr = wire::encode_base64_json(&PaymentPayload {
        x402_version: X402_VERSION,
        resource: None,
        accepted: PaymentRequirements {
            scheme: "upto".to_owned(),
            network: svm_network.to_owned(),
            amount: "10000".to_owned(),
            asset: svm_fp.to_owned(),
            pay_to: svm_fp.to_owned(),
            max_timeout_seconds: 60,
            extra: Some(svm_client_extra.clone()),
        },
        payload: svm_payload,
        extensions: None,
    })
    .expect("encode");
    let svm_cred = scheme.parse_credential(&svm_hdr).expect("parse svm");
    assert!(
        scheme
            .match_requirement(&svm_cred, &svm_route, base_url)
            .is_err(),
        "omitted feePayer must not match offer declaring feePayer"
    );

    let mut bad_svm_payload = json::Map::new();
    bad_svm_payload.insert(
        "transaction".to_owned(),
        Value::String(codec::base64_encode(b"svm-tx-bytes")),
    );
    let bad_svm_hdr = wire::encode_base64_json(&PaymentPayload {
        x402_version: X402_VERSION,
        resource: None,
        accepted: PaymentRequirements {
            scheme: "upto".to_owned(),
            network: svm_network.to_owned(),
            amount: "10000".to_owned(),
            asset: svm_fp.to_owned(),
            pay_to: svm_fp.to_owned(),
            max_timeout_seconds: 60,
            extra: Some(svm_client_extra),
        },
        payload: bad_svm_payload,
        extensions: None,
    })
    .expect("encode");
    assert!(
        scheme.parse_credential(&bad_svm_hdr).is_err(),
        "malformed SVM transaction bytes must be rejected by parse_credential"
    );

    let mut wrong_domain_extra = json::Map::new();
    wrong_domain_extra.insert("name".to_owned(), Value::String("WRONG".to_owned()));
    wrong_domain_extra.insert("version".to_owned(), Value::String("2".to_owned()));
    let mut wd_payload = json::Map::new();
    wd_payload.insert(
        "signature".to_owned(),
        Value::String("0xdeadbeef".to_owned()),
    );
    wd_payload.insert(
        "authorization".to_owned(),
        json::json!({
            "from": PAYER_A,
            "to": PAY_TO,
            "value": "10000",
            "validAfter": "1700000000",
            "validBefore": "1900000000",
            "nonce": "0x01020304"
        }),
    );
    let wd_hdr = wire::encode_base64_json(&PaymentPayload {
        x402_version: X402_VERSION,
        resource: None,
        accepted: PaymentRequirements {
            extra: Some(wrong_domain_extra),
            ..evm_offer("10000", None)
        },
        payload: wd_payload,
        extensions: None,
    })
    .expect("encode");
    let wd_cred = scheme
        .parse_credential(&wd_hdr)
        .expect("parse wrong domain");
    assert!(
        scheme
            .match_requirement(&wd_cred, &eip3009_route, base_url)
            .is_err(),
        "mismatched EIP-712 extra.name must be rejected"
    );
}

#[test]
fn r2_f09_parse_credential_rejects_incomplete_and_signature_only_evm_payloads() {
    use busbar_auth_x402::scheme::PaymentScheme;
    use busbar_auth_x402::x402::X402V2Scheme;

    let scheme = X402V2Scheme::new();
    let encode_raw = |payload_map: json::Map| {
        wire::encode_base64_json(&PaymentPayload {
            x402_version: X402_VERSION,
            resource: None,
            accepted: evm_offer("10000", None),
            payload: payload_map,
            extensions: None,
        })
        .expect("encode")
    };

    let mut no_sig = json::Map::new();
    no_sig.insert(
        "authorization".to_owned(),
        json::json!({
            "from": PAYER_A,
            "to": PAY_TO,
            "value": "10000",
            "validAfter": "1700000000",
            "validBefore": "1900000000",
            "nonce": "0x01"
        }),
    );
    assert!(scheme.parse_credential(&encode_raw(no_sig)).is_err());

    for missing in ["to", "value", "validAfter", "validBefore"] {
        let mut auth = json::Map::new();
        auth.insert("from".to_owned(), Value::String(PAYER_A.to_owned()));
        auth.insert("to".to_owned(), Value::String(PAY_TO.to_owned()));
        auth.insert("value".to_owned(), Value::String("10000".to_owned()));
        auth.insert(
            "validAfter".to_owned(),
            Value::String("1700000000".to_owned()),
        );
        auth.insert(
            "validBefore".to_owned(),
            Value::String("1900000000".to_owned()),
        );
        auth.insert("nonce".to_owned(), Value::String("0x01".to_owned()));
        auth.remove(missing);
        let mut map = json::Map::new();
        map.insert(
            "signature".to_owned(),
            Value::String("0xdeadbeef".to_owned()),
        );
        map.insert("authorization".to_owned(), Value::Object(auth));
        assert!(
            scheme.parse_credential(&encode_raw(map)).is_err(),
            "missing authorization.{missing} must be rejected"
        );
    }

    let overpaid = signed_header(PAYER_A, "0x02", "0xdeadbeef", "20000", None, None);
    let mut overpaid_payload: PaymentPayload =
        json::parse(&codec::base64_decode(overpaid.as_bytes()).expect("b64")).expect("json");
    "10000".clone_into(&mut overpaid_payload.accepted.amount);
    let overpaid_hdr = wire::encode_base64_json(&overpaid_payload).expect("encode");
    assert!(scheme.parse_credential(&overpaid_hdr).is_err());

    let mut sig_only = json::Map::new();
    sig_only.insert(
        "signature".to_owned(),
        Value::String("0xdeadbeef".to_owned()),
    );
    assert!(scheme.parse_credential(&encode_raw(sig_only)).is_err());

    let mut malformed_val = json::Map::new();
    malformed_val.insert(
        "signature".to_owned(),
        Value::String("0xdeadbeef".to_owned()),
    );
    malformed_val.insert(
        "authorization".to_owned(),
        json::json!({
            "from": PAYER_A,
            "to": PAY_TO,
            "value": "not-a-number",
            "validAfter": "1700000000",
            "validBefore": "1900000000",
            "nonce": "0x03"
        }),
    );
    let mut underpaid_val = json::Map::new();
    underpaid_val.insert(
        "signature".to_owned(),
        Value::String("0xdeadbeef".to_owned()),
    );
    underpaid_val.insert(
        "authorization".to_owned(),
        json::json!({
            "from": PAYER_A,
            "to": PAY_TO,
            "value": "5000",
            "validAfter": "1700000000",
            "validBefore": "1900000000",
            "nonce": "0x04"
        }),
    );
    let err_fmt = scheme
        .parse_credential(&encode_raw(malformed_val))
        .expect_err("format error");
    let err_range = scheme
        .parse_credential(&encode_raw(underpaid_val))
        .expect_err("range error");
    assert_ne!(err_fmt.message(), err_range.message());
}

#[test]
fn r2_f10_replay_keys_canonicalize_permit2_nonce_and_solana_base64() {
    use busbar_auth_x402::scheme::PaymentScheme;
    use busbar_auth_x402::x402::X402V2Scheme;

    let scheme = X402V2Scheme::new();
    let mut p2_extra = json::Map::new();
    p2_extra.insert(
        "assetTransferMethod".to_owned(),
        Value::String("permit2".to_owned()),
    );
    p2_extra.insert("name".to_owned(), Value::String("USDC".to_owned()));
    p2_extra.insert("version".to_owned(), Value::String("2".to_owned()));
    let mut p2_payload = json::Map::new();
    p2_payload.insert(
        "signature".to_owned(),
        Value::String("0xdeadbeef".to_owned()),
    );
    p2_payload.insert(
        "permit2Authorization".to_owned(),
        json::json!({
            "from": PAYER_A,
            "nonce": "0001",
            "permitted": { "token": BASE_SEPOLIA_USDC, "amount": "10000" },
            "spender": PAY_TO,
            "deadline": "1900000000",
            "witness": { "to": PAY_TO }
        }),
    );
    let p2_hdr = wire::encode_base64_json(&PaymentPayload {
        x402_version: X402_VERSION,
        resource: None,
        accepted: PaymentRequirements {
            extra: Some(p2_extra),
            ..evm_offer("10000", None)
        },
        payload: p2_payload,
        extensions: None,
    })
    .expect("encode");
    assert!(
        scheme.parse_credential(&p2_hdr).is_err(),
        "leading-zero Permit2 nonce must be rejected"
    );

    let svm_bytes = valid_solana_tx(0x00, b"\xfb\xff\xfe\x01\x02\x03\x04\x05\x06\x07");
    let svm_mutated_feepayer_sig =
        valid_solana_tx(0xaa, b"\xfb\xff\xfe\x01\x02\x03\x04\x05\x06\x07");
    let svm_network = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp";
    let svm_fp = "11111111111111111111111111111111";
    let make_svm = |tx: String| {
        let mut extra = json::Map::new();
        extra.insert("feePayer".to_owned(), Value::String(svm_fp.to_owned()));
        let mut payload = json::Map::new();
        payload.insert("transaction".to_owned(), Value::String(tx));
        wire::encode_base64_json(&PaymentPayload {
            x402_version: X402_VERSION,
            resource: None,
            accepted: PaymentRequirements {
                scheme: "exact".to_owned(),
                network: svm_network.to_owned(),
                amount: "10000".to_owned(),
                asset: svm_fp.to_owned(),
                pay_to: svm_fp.to_owned(),
                max_timeout_seconds: 60,
                extra: Some(extra),
            },
            payload,
            extensions: None,
        })
        .expect("encode")
    };
    let cred_std = scheme
        .parse_credential(&make_svm(codec::base64_encode(&svm_bytes)))
        .expect("std b64");
    let cred_url = scheme
        .parse_credential(&make_svm(codec::base64url_encode(&svm_bytes)))
        .expect("url b64");
    let cred_mutated = scheme
        .parse_credential(&make_svm(codec::base64_encode(&svm_mutated_feepayer_sig)))
        .expect("mutated feePayer sig b64");
    assert_eq!(cred_std.replay_material, cred_url.replay_material);
    assert_eq!(
        cred_std.replay_material, cred_mutated.replay_material,
        "mutating unsigned feePayer signature slot must not change SVM replay key"
    );
}

#[test]
fn r2_f14_f15_f16_f17_f18_settings_url_and_supported_validation() {
    let base_valid = |fac_url: &str, api_prefix: &str| {
        json::json!({
            "scheme": "x402",
            "facilitator_url": fac_url,
            "facilitator_api_prefix": api_prefix,
            "routes": [{
                "path_prefix": "/paid",
                "resource": { "url": "https://api.example/paid" },
                "accepts": [{
                    "scheme": "exact",
                    "network": BASE_SEPOLIA,
                    "amount": "10000",
                    "asset": BASE_SEPOLIA_USDC,
                    "payTo": PAY_TO,
                    "maxTimeoutSeconds": 60,
                    "extra": { "name": "USDC", "version": "2" }
                }]
            }]
        })
    };

    let mut bad_res = base_valid("https://fac.example", "/v2/x402");
    bad_res["routes"][0]["resource"]["unknownField"] = Value::Bool(true);
    assert!(Settings::parse(&json::to_vec(&bad_res).expect("json")).is_err());

    let mut bad_acc = base_valid("https://fac.example", "/v2/x402");
    bad_acc["routes"][0]["accepts"][0]["unknownField"] = Value::Bool(true);
    assert!(Settings::parse(&json::to_vec(&bad_acc).expect("json")).is_err());

    let mut http_secret = base_valid("http://fac.example", "/v2/x402");
    http_secret["facilitator_auth_secret"] = json::json!({ "$secret": 1 });
    assert!(Settings::parse(&json::to_vec(&http_secret).expect("json")).is_err());

    for bad_url in [
        "https://fac.example\\evil",
        "https://fac.example:0",
        "https://fac.example:70000",
        "https://[not-ipv6]/x",
        "https://fac.example/a/../b",
    ] {
        let cfg = base_valid(bad_url, "/v2/x402");
        assert!(
            Settings::parse(&json::to_vec(&cfg).expect("json")).is_err(),
            "bad URL must fail: {bad_url}"
        );
    }

    let mut empty_scheme = base_valid("https://fac.example", "/v2/x402");
    empty_scheme["outbound"] = json::json!({ "allowed_schemes": [""] });
    assert!(Settings::parse(&json::to_vec(&empty_scheme).expect("json")).is_err());

    let mut empty_asset = base_valid("https://fac.example", "/v2/x402");
    empty_asset["outbound"] = json::json!({ "allowed_assets": [""] });
    assert!(Settings::parse(&json::to_vec(&empty_asset).expect("json")).is_err());

    let long_prefix = format!("/{}", "a".repeat(129));
    let long_cfg = base_valid("https://fac.example", &long_prefix);
    assert!(Settings::parse(&json::to_vec(&long_cfg).expect("json")).is_err());

    let ok_cfg = Settings::parse(
        &json::to_vec(&base_valid("https://fac.example", "/v2/x402")).expect("json"),
    )
    .expect("valid settings");
    assert_eq!(
        ok_cfg.supported_url(),
        "https://fac.example/v2/x402/supported"
    );

    let v2_kind = wire::SupportedKind {
        x402_version: 2,
        scheme: "exact".to_owned(),
        network: BASE_SEPOLIA.to_owned(),
        extra: None,
    };
    assert!(
        wire::validate_supported(&wire::SupportedResponse {
            kinds: vec![],
            extensions: vec![],
            signers: std::collections::BTreeMap::new(),
        })
        .is_err()
    );
    assert!(
        wire::validate_supported(&wire::SupportedResponse {
            kinds: vec![wire::SupportedKind {
                x402_version: 1,
                scheme: "exact".to_owned(),
                network: BASE_SEPOLIA.to_owned(),
                extra: None,
            }],
            extensions: vec![],
            signers: std::collections::BTreeMap::new(),
        })
        .is_err()
    );
    assert!(
        wire::validate_supported(&wire::SupportedResponse {
            kinds: vec![v2_kind.clone()],
            extensions: vec![String::new()],
            signers: std::collections::BTreeMap::new(),
        })
        .is_err()
    );
    let mut bad_key = std::collections::BTreeMap::new();
    bad_key.insert("bad_key".to_owned(), vec!["0x1111".to_owned()]);
    assert!(
        wire::validate_supported(&wire::SupportedResponse {
            kinds: vec![v2_kind.clone()],
            extensions: vec![],
            signers: bad_key,
        })
        .is_err()
    );
    let mut empty_list = std::collections::BTreeMap::new();
    empty_list.insert("eip155:*".to_owned(), vec![]);
    assert!(
        wire::validate_supported(&wire::SupportedResponse {
            kinds: vec![v2_kind],
            extensions: vec![],
            signers: empty_list,
        })
        .is_err()
    );
}

#[tokio::test]
async fn r2_f20_f21_f25_escrow_oversized_challenge_head_dup_and_multi_vary() {
    let escrow_route = RoutePolicy {
        path_prefix: "/escrow".to_owned(),
        methods: vec!["GET".to_owned()],
        resource: ResourceInfo {
            url: "http://127.0.0.1:4020/escrow".to_owned(),
            description: None,
            mime_type: None,
            service_name: None,
            tags: None,
            icon_url: None,
        },
        accepts: vec![evm_offer("10000", Some("escrow"))],
    };
    let fac_esc = MockFacilitator::new(FaultMode::Normal);
    let settle_esc = Arc::clone(&fac_esc.settle_calls);
    let srv_esc = ResourceServer::new_x402(
        Settings {
            routes: vec![escrow_route],
            ..settings_with_routes(vec![])
        },
        fac_esc,
        MemoryReplayStore::new(),
    );
    let esc_sig = signed_header_with_flow(
        PAYER_A,
        "0xesc01",
        "0xsigesc",
        "10000",
        Some("escrow"),
        Some("http://127.0.0.1:4020/escrow"),
        None,
    );
    let esc_resp = srv_esc
        .handle(
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/escrow".to_owned(),
                authority: "127.0.0.1:4020".to_owned(),
                headers: vec![(HEADER_PAYMENT_SIGNATURE.to_owned(), esc_sig)],
            },
            |_| async { unreachable!("escrow must fail closed before handler") },
        )
        .await;
    assert_eq!(esc_resp.status, 500);
    assert_eq!(settle_esc.load(Ordering::SeqCst), 0);

    let big_route = RoutePolicy {
        path_prefix: "/big".to_owned(),
        methods: vec!["GET".to_owned()],
        resource: ResourceInfo {
            url: "http://127.0.0.1:4020/big".to_owned(),
            description: Some("x".repeat(9000)),
            mime_type: None,
            service_name: None,
            tags: None,
            icon_url: None,
        },
        accepts: vec![evm_offer("10000", None)],
    };
    let srv_big = ResourceServer::new_x402(
        Settings {
            routes: vec![big_route],
            ..settings_with_routes(vec![])
        },
        MockFacilitator::new(FaultMode::Normal),
        MemoryReplayStore::new(),
    );
    let big_resp = srv_big
        .handle(
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/big".to_owned(),
                authority: "127.0.0.1:4020".to_owned(),
                headers: vec![],
            },
            |_| async { unreachable!("unpaid must not reach handler") },
        )
        .await;
    assert_eq!(big_resp.status, 500);

    let srv = ResourceServer::new_x402(
        settings_with_routes(default_routes()),
        MockFacilitator::new(FaultMode::Normal),
        MemoryReplayStore::new(),
    );
    let dup_head = srv
        .handle(
            &HttpRequest {
                method: "HEAD".to_owned(),
                path: "/paid".to_owned(),
                authority: "127.0.0.1:4020".to_owned(),
                headers: vec![
                    (HEADER_PAYMENT_SIGNATURE.to_owned(), "a".to_owned()),
                    (HEADER_PAYMENT_SIGNATURE.to_owned(), "b".to_owned()),
                ],
            },
            |_| async { unreachable!("dup HEAD must not reach handler") },
        )
        .await;
    assert_eq!(dup_head.status, 400);
    assert!(dup_head.body.is_empty());

    let vary_sig = signed_header(PAYER_A, "0xvary01", "0xsigvary", "10000", None, None);
    let vary_resp = srv
        .handle(
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/paid".to_owned(),
                authority: "127.0.0.1:4020".to_owned(),
                headers: vec![(HEADER_PAYMENT_SIGNATURE.to_owned(), vary_sig)],
            },
            |_| async {
                HttpResponse {
                    status: 200,
                    headers: vec![
                        ("vary".to_owned(), "Accept-Encoding".to_owned()),
                        ("vary".to_owned(), "Accept-Language".to_owned()),
                    ],
                    body: b"ok".to_vec(),
                }
            },
        )
        .await;
    assert_eq!(vary_resp.status, 200);
    let vary_joined = vary_resp
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("vary"))
        .map(|(_, v)| v.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    assert!(vary_joined.contains("Accept-Encoding"));
    assert!(vary_joined.contains("Accept-Language"));
    assert!(vary_joined.contains(HEADER_PAYMENT_SIGNATURE));
}

#[test]
fn r2_c3_requirement_matches_rejection_matrix_and_evm_auth_mismatches() {
    use busbar_auth_x402::scheme::PaymentScheme;
    use busbar_auth_x402::x402::X402V2Scheme;

    let scheme = X402V2Scheme::new();
    let route = default_routes().remove(0);
    let url = "http://127.0.0.1:4020/paid";

    let build_cred = |accepted: PaymentRequirements, to: &str, value: &str, nonce: &str| {
        let mut payload = json::Map::new();
        payload.insert(
            "signature".to_owned(),
            Value::String("0xdeadbeef".to_owned()),
        );
        payload.insert(
            "authorization".to_owned(),
            json::json!({
                "from": PAYER_A,
                "to": to,
                "value": value,
                "validAfter": "1700000000",
                "validBefore": "1900000000",
                "nonce": nonce
            }),
        );
        wire::encode_base64_json(&PaymentPayload {
            x402_version: X402_VERSION,
            resource: None,
            accepted,
            payload,
            extensions: None,
        })
        .expect("encode")
    };

    let base_offer = evm_offer("10000", None);
    let mismatches = [
        PaymentRequirements {
            scheme: "upto".to_owned(),
            ..base_offer.clone()
        },
        PaymentRequirements {
            network: "eip155:1".to_owned(),
            ..base_offer.clone()
        },
        PaymentRequirements {
            asset: "0x1111111111111111111111111111111111111111".to_owned(),
            ..base_offer.clone()
        },
        PaymentRequirements {
            pay_to: PAYER_B.to_owned(),
            ..base_offer.clone()
        },
        PaymentRequirements {
            amount: "9999".to_owned(),
            ..base_offer.clone()
        },
        PaymentRequirements {
            amount: "10001".to_owned(),
            ..base_offer.clone()
        },
        PaymentRequirements {
            max_timeout_seconds: 61,
            ..base_offer.clone()
        },
    ];
    for (idx, bad) in mismatches.into_iter().enumerate() {
        let amt = bad.amount.clone();
        let to = bad.pay_to.clone();
        let hdr = build_cred(bad, &to, &amt, &format!("0xm{idx}"));
        let cred = scheme.parse_credential(&hdr).expect("parse valid shape");
        assert!(
            scheme.match_requirement(&cred, &route, url).is_err(),
            "mismatch case {idx} must be rejected"
        );
    }

    let upto_route = RoutePolicy {
        path_prefix: "/paid".to_owned(),
        methods: vec!["GET".to_owned()],
        resource: route.resource.clone(),
        accepts: vec![PaymentRequirements {
            scheme: "upto".to_owned(),
            ..base_offer.clone()
        }],
    };
    let upto_low = build_cred(
        PaymentRequirements {
            scheme: "upto".to_owned(),
            amount: "9999".to_owned(),
            ..base_offer.clone()
        },
        PAY_TO,
        "9999",
        "0xuptolow",
    );
    let upto_low_cred = scheme.parse_credential(&upto_low).expect("parse");
    assert!(
        scheme
            .match_requirement(&upto_low_cred, &upto_route, url)
            .is_err()
    );

    let bad_to = build_cred(base_offer.clone(), PAYER_B, "10000", "0xbadto");
    assert!(scheme.parse_credential(&bad_to).is_err());

    let bad_val_low = build_cred(base_offer.clone(), PAY_TO, "9999", "0xbadvlow");
    assert!(scheme.parse_credential(&bad_val_low).is_err());

    let bad_val_high = build_cred(base_offer, PAY_TO, "10001", "0xbadvhigh");
    assert!(scheme.parse_credential(&bad_val_high).is_err());
}

#[tokio::test]
async fn r2_c3_settle_amount_and_payer_mismatch_and_replay_retry_semantics() {
    struct ConfigurableFacilitator {
        verify_mode: Result<VerifyResponse, FacilitatorError>,
        settle_mode: Result<SettleResponse, FacilitatorError>,
        verify_calls: Arc<AtomicUsize>,
    }

    impl FacilitatorClient for ConfigurableFacilitator {
        async fn verify(
            &self,
            _req: FacilitatorRequest,
        ) -> Result<VerifyResponse, FacilitatorError> {
            self.verify_calls.fetch_add(1, Ordering::SeqCst);
            self.verify_mode.clone()
        }

        async fn settle(
            &self,
            _req: FacilitatorRequest,
        ) -> Result<SettleResponse, FacilitatorError> {
            self.settle_mode.clone()
        }
    }

    let ok_verify = VerifyResponse {
        is_valid: true,
        invalid_reason: None,
        invalid_message: None,
        payer: Some(PAYER_A.to_owned()),
        extensions: None,
        extra: None,
    };

    for (idx, bad_amount) in ["0", "9999", "10001"].into_iter().enumerate() {
        let vc = Arc::new(AtomicUsize::new(0));
        let srv = ResourceServer::new_x402(
            settings_with_routes(default_routes()),
            ConfigurableFacilitator {
                verify_mode: Ok(ok_verify.clone()),
                settle_mode: Ok(SettleResponse {
                    success: true,
                    error_reason: None,
                    error_message: None,
                    payer: Some(PAYER_A.to_owned()),
                    transaction: TX_HASH.to_owned(),
                    network: BASE_SEPOLIA.to_owned(),
                    amount: Some(bad_amount.to_owned()),
                    extensions: None,
                }),
                verify_calls: Arc::clone(&vc),
            },
            MemoryReplayStore::new(),
        );
        let sig = signed_header(
            PAYER_A,
            &format!("0xamt{idx}"),
            "0xsig",
            "10000",
            None,
            None,
        );
        let req = HttpRequest {
            method: "GET".to_owned(),
            path: "/paid".to_owned(),
            authority: "127.0.0.1:4020".to_owned(),
            headers: vec![(HEADER_PAYMENT_SIGNATURE.to_owned(), sig)],
        };
        let resp = srv
            .handle(&req, |_| async {
                HttpResponse {
                    status: 200,
                    headers: vec![],
                    body: b"ok".to_vec(),
                }
            })
            .await;
        assert_eq!(
            resp.status, 402,
            "exact settle.amount={bad_amount} must fail"
        );
        let retry = srv
            .handle(&req, |_| async { unreachable!("must stay pending") })
            .await;
        assert_eq!(retry.status, 402);
        assert_eq!(vc.load(Ordering::SeqCst), 1);
    }

    let upto_route = RoutePolicy {
        path_prefix: "/paid".to_owned(),
        methods: vec!["GET".to_owned()],
        resource: default_routes().remove(0).resource,
        accepts: vec![PaymentRequirements {
            scheme: "upto".to_owned(),
            ..evm_offer("10000", None)
        }],
    };
    let mut upto_payload: PaymentPayload = json::parse(
        &codec::base64_decode(
            signed_header(PAYER_A, "0xuptoceil", "0xsig", "10000", None, None).as_bytes(),
        )
        .expect("b64"),
    )
    .expect("json");
    "upto".clone_into(&mut upto_payload.accepted.scheme);
    let upto_hdr = wire::encode_base64_json(&upto_payload).expect("encode");
    let srv_upto = ResourceServer::new_x402(
        settings_with_routes(vec![upto_route]),
        ConfigurableFacilitator {
            verify_mode: Ok(ok_verify.clone()),
            settle_mode: Ok(SettleResponse {
                success: true,
                error_reason: None,
                error_message: None,
                payer: Some(PAYER_A.to_owned()),
                transaction: TX_HASH.to_owned(),
                network: BASE_SEPOLIA.to_owned(),
                amount: Some("10001".to_owned()),
                extensions: None,
            }),
            verify_calls: Arc::new(AtomicUsize::new(0)),
        },
        MemoryReplayStore::new(),
    );
    let upto_resp = srv_upto
        .handle(
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/paid".to_owned(),
                authority: "127.0.0.1:4020".to_owned(),
                headers: vec![(HEADER_PAYMENT_SIGNATURE.to_owned(), upto_hdr)],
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
    assert_eq!(upto_resp.status, 402);

    let vc_mismatch = Arc::new(AtomicUsize::new(0));
    let srv_mismatch = ResourceServer::new_x402(
        settings_with_routes(default_routes()),
        ConfigurableFacilitator {
            verify_mode: Ok(ok_verify),
            settle_mode: Ok(SettleResponse {
                success: true,
                error_reason: None,
                error_message: None,
                payer: Some(PAYER_B.to_owned()),
                transaction: TX_HASH.to_owned(),
                network: BASE_SEPOLIA.to_owned(),
                amount: Some("10000".to_owned()),
                extensions: None,
            }),
            verify_calls: Arc::clone(&vc_mismatch),
        },
        MemoryReplayStore::new(),
    );
    let mismatch_req = HttpRequest {
        method: "GET".to_owned(),
        path: "/paid".to_owned(),
        authority: "127.0.0.1:4020".to_owned(),
        headers: vec![(
            HEADER_PAYMENT_SIGNATURE.to_owned(),
            signed_header(PAYER_A, "0xpmis", "0xsig", "10000", None, None),
        )],
    };
    let mm = srv_mismatch
        .handle(&mismatch_req, |_| async {
            HttpResponse {
                status: 200,
                headers: vec![],
                body: b"ok".to_vec(),
            }
        })
        .await;
    assert_eq!(mm.status, 402);
    let mm_retry = srv_mismatch
        .handle(&mismatch_req, |_| async {
            unreachable!("must stay pending")
        })
        .await;
    assert_eq!(mm_retry.status, 402);
    assert_eq!(vc_mismatch.load(Ordering::SeqCst), 1);

    for (nonce, mode, expected_first) in [
        ("0xretv1", FaultMode::VerifyReject, 402u16),
        ("0xretv2", FaultMode::VerifyUnavailable, 503u16),
        ("0xret500", FaultMode::Normal, 500u16),
    ] {
        let fac = MockFacilitator::new(mode);
        let vc = Arc::clone(&fac.verify_calls);
        let srv = ResourceServer::new_x402(
            settings_with_routes(default_routes()),
            fac,
            MemoryReplayStore::new(),
        );
        let req = HttpRequest {
            method: "GET".to_owned(),
            path: "/paid".to_owned(),
            authority: "127.0.0.1:4020".to_owned(),
            headers: vec![(
                HEADER_PAYMENT_SIGNATURE.to_owned(),
                signed_header(PAYER_A, nonce, "0xsig", "10000", None, None),
            )],
        };
        let first = srv
            .handle(&req, |_| async move {
                HttpResponse {
                    status: if matches!(mode, FaultMode::Normal) {
                        500
                    } else {
                        200
                    },
                    headers: vec![],
                    body: Vec::new(),
                }
            })
            .await;
        assert_eq!(first.status, expected_first);
        let _ = srv
            .handle(&req, |_| async {
                HttpResponse {
                    status: 500,
                    headers: vec![],
                    body: Vec::new(),
                }
            })
            .await;
        assert_eq!(
            vc.load(Ordering::SeqCst),
            2,
            "release() must allow retry after {nonce}"
        );
    }

    let fac_pend = MockFacilitator::new(FaultMode::SettlePending);
    let vc_pend = Arc::clone(&fac_pend.verify_calls);
    let srv_pend = ResourceServer::new_x402(
        settings_with_routes(default_routes()),
        fac_pend,
        MemoryReplayStore::new(),
    );
    let pend_req = HttpRequest {
        method: "GET".to_owned(),
        path: "/paid".to_owned(),
        authority: "127.0.0.1:4020".to_owned(),
        headers: vec![(
            HEADER_PAYMENT_SIGNATURE.to_owned(),
            signed_header(PAYER_A, "0xpendblk", "0xsig", "10000", None, None),
        )],
    };
    let p1 = srv_pend
        .handle(&pend_req, |_| async {
            HttpResponse {
                status: 200,
                headers: vec![],
                body: b"ok".to_vec(),
            }
        })
        .await;
    assert_eq!(p1.status, 402);
    let p2 = srv_pend
        .handle(&pend_req, |_| async { unreachable!("must block retry") })
        .await;
    assert_eq!(p2.status, 402);
    assert_eq!(vc_pend.load(Ordering::SeqCst), 1);

    // TEST-8: SettleReject (success: false, empty transaction) releases for retry;
    // success: false with non-empty transaction stays blocked as pending.
    let fac_rej = MockFacilitator::new(FaultMode::SettleReject);
    let vc_rej = Arc::clone(&fac_rej.verify_calls);
    let srv_rej = ResourceServer::new_x402(
        settings_with_routes(default_routes()),
        fac_rej,
        MemoryReplayStore::new(),
    );
    let rej_req = HttpRequest {
        method: "GET".to_owned(),
        path: "/paid".to_owned(),
        authority: "127.0.0.1:4020".to_owned(),
        headers: vec![(
            HEADER_PAYMENT_SIGNATURE.to_owned(),
            signed_header(PAYER_A, "0xsetrej1", "0xsig", "10000", None, None),
        )],
    };
    let r1 = srv_rej
        .handle(&rej_req, |_| async {
            HttpResponse {
                status: 200,
                headers: vec![],
                body: b"ok".to_vec(),
            }
        })
        .await;
    assert_eq!(r1.status, 402);
    let r2 = srv_rej
        .handle(&rej_req, |_| async {
            HttpResponse {
                status: 200,
                headers: vec![],
                body: b"ok".to_vec(),
            }
        })
        .await;
    assert_eq!(r2.status, 402);
    assert_eq!(
        vc_rej.load(Ordering::SeqCst),
        2,
        "SettleReject with empty transaction must release claim for retry"
    );

    let vc_bcast = Arc::new(AtomicUsize::new(0));
    let srv_bcast = ResourceServer::new_x402(
        settings_with_routes(default_routes()),
        ConfigurableFacilitator {
            verify_mode: Ok(VerifyResponse {
                is_valid: true,
                invalid_reason: None,
                invalid_message: None,
                payer: Some(PAYER_A.to_owned()),
                extensions: None,
                extra: None,
            }),
            settle_mode: Ok(SettleResponse {
                success: false,
                error_reason: Some("transaction_failed".to_owned()),
                error_message: None,
                payer: Some(PAYER_A.to_owned()),
                transaction: TX_HASH.to_owned(),
                network: BASE_SEPOLIA.to_owned(),
                amount: None,
                extensions: None,
            }),
            verify_calls: Arc::clone(&vc_bcast),
        },
        MemoryReplayStore::new(),
    );
    let bcast_req = HttpRequest {
        method: "GET".to_owned(),
        path: "/paid".to_owned(),
        authority: "127.0.0.1:4020".to_owned(),
        headers: vec![(
            HEADER_PAYMENT_SIGNATURE.to_owned(),
            signed_header(PAYER_A, "0xbcast1", "0xsig", "10000", None, None),
        )],
    };
    let b1 = srv_bcast
        .handle(&bcast_req, |_| async {
            HttpResponse {
                status: 200,
                headers: vec![],
                body: b"ok".to_vec(),
            }
        })
        .await;
    assert_eq!(b1.status, 402);
    let b2 = srv_bcast
        .handle(&bcast_req, |_| async {
            unreachable!("broadcast failure with non-empty transaction must stay pending")
        })
        .await;
    assert_eq!(b2.status, 402);
    assert_eq!(vc_bcast.load(Ordering::SeqCst), 1);
}

#[test]
fn r2_c3_outbound_allowlist_rejections() {
    let policy = OutboundSettings {
        max_amount_per_request: Some("50000".to_owned()),
        max_session_spend: None,
        allowed_networks: vec![BASE_SEPOLIA.to_owned()],
        allowed_assets: vec![BASE_SEPOLIA_USDC.to_owned()],
        allowed_schemes: vec!["exact".to_owned()],
    };
    let base = PaymentRequired {
        x402_version: 2,
        error: None,
        resource: ResourceInfo {
            url: "https://paid.example/tool".to_owned(),
            description: None,
            mime_type: None,
            service_name: None,
            tags: None,
            icon_url: None,
        },
        accepts: vec![],
        extensions: None,
    };

    let bad_net = PaymentRequired {
        accepts: vec![PaymentRequirements {
            network: "eip155:1".to_owned(),
            ..evm_offer("10000", None)
        }],
        ..base.clone()
    };
    assert!(matches!(
        evaluate_outbound_challenge(&policy, &bad_net, 0),
        OutboundDecision::Deny(_)
    ));

    let bad_asset = PaymentRequired {
        accepts: vec![PaymentRequirements {
            asset: "0x1111111111111111111111111111111111111111".to_owned(),
            ..evm_offer("10000", None)
        }],
        ..base.clone()
    };
    assert!(matches!(
        evaluate_outbound_challenge(&policy, &bad_asset, 0),
        OutboundDecision::Deny(_)
    ));

    let bad_scheme = PaymentRequired {
        accepts: vec![PaymentRequirements {
            scheme: "upto".to_owned(),
            ..evm_offer("10000", None)
        }],
        ..base
    };
    assert!(matches!(
        evaluate_outbound_challenge(&policy, &bad_scheme, 0),
        OutboundDecision::Deny(_)
    ));
}

#[tokio::test]
async fn r2_c3_permit2_end_to_end_and_field_rejections() {
    use busbar_auth_x402::scheme::PaymentScheme;
    use busbar_auth_x402::x402::X402V2Scheme;

    let mut p2_extra = json::Map::new();
    p2_extra.insert(
        "assetTransferMethod".to_owned(),
        Value::String("permit2".to_owned()),
    );
    let p2_offer = PaymentRequirements {
        scheme: "exact".to_owned(),
        network: BASE_SEPOLIA.to_owned(),
        amount: "10000".to_owned(),
        asset: BASE_SEPOLIA_USDC.to_owned(),
        pay_to: PAY_TO.to_owned(),
        max_timeout_seconds: 60,
        extra: Some(p2_extra),
    };
    let p2_route = RoutePolicy {
        path_prefix: "/p2".to_owned(),
        methods: vec!["GET".to_owned()],
        resource: ResourceInfo {
            url: "http://127.0.0.1:4020/p2".to_owned(),
            description: None,
            mime_type: None,
            service_name: None,
            tags: None,
            icon_url: None,
        },
        accepts: vec![p2_offer.clone()],
    };
    let make_p2 = |token: &str, amount: &str, spender: &str, deadline: &str, witness_to: &str| {
        let mut payload = json::Map::new();
        payload.insert(
            "signature".to_owned(),
            Value::String("0xdeadbeef".to_owned()),
        );
        payload.insert(
            "permit2Authorization".to_owned(),
            json::json!({
                "from": PAYER_A,
                "nonce": "42",
                "permitted": { "token": token, "amount": amount },
                "spender": spender,
                "deadline": deadline,
                "witness": { "to": witness_to }
            }),
        );
        wire::encode_base64_json(&PaymentPayload {
            x402_version: X402_VERSION,
            resource: None,
            accepted: p2_offer.clone(),
            payload,
            extensions: None,
        })
        .expect("encode")
    };

    let srv = ResourceServer::new_x402(
        settings_with_routes(vec![p2_route]),
        MockFacilitator::new(FaultMode::Normal),
        MemoryReplayStore::new(),
    );
    let ok_hdr = make_p2(BASE_SEPOLIA_USDC, "10000", PAY_TO, "1900000000", PAY_TO);
    let ok_resp = srv
        .handle(
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/p2".to_owned(),
                authority: "127.0.0.1:4020".to_owned(),
                headers: vec![(HEADER_PAYMENT_SIGNATURE.to_owned(), ok_hdr)],
            },
            |_| async {
                HttpResponse {
                    status: 200,
                    headers: vec![],
                    body: b"p2-ok".to_vec(),
                }
            },
        )
        .await;
    assert_eq!(ok_resp.status, 200);
    assert!(ok_resp.header(HEADER_PAYMENT_RESPONSE).is_some());

    let scheme = X402V2Scheme::new();
    for bad in [
        make_p2(PAYER_B, "10000", PAY_TO, "1900000000", PAY_TO),
        make_p2(BASE_SEPOLIA_USDC, "9999", PAY_TO, "1900000000", PAY_TO),
        make_p2(BASE_SEPOLIA_USDC, "abc", PAY_TO, "1900000000", PAY_TO),
        make_p2(BASE_SEPOLIA_USDC, "10000", PAY_TO, "1900000000", PAYER_B),
        make_p2(
            BASE_SEPOLIA_USDC,
            "10000",
            "not-an-addr",
            "1900000000",
            PAY_TO,
        ),
        make_p2(BASE_SEPOLIA_USDC, "10000", PAY_TO, "soon", PAY_TO),
    ] {
        assert!(scheme.parse_credential(&bad).is_err());
    }
}

#[tokio::test]
async fn r2_c3_solana_validation_upto_flow_and_replay_blocking() {
    let svm_net = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp";
    let system_prog = "11111111111111111111111111111111";
    let wsol_mint = "So11111111111111111111111111111111111111112";

    let svm_offer = |scheme: &str, fp: Option<&str>, flow: Option<&str>| {
        let mut extra = json::Map::new();
        if let Some(f) = fp {
            extra.insert("feePayer".to_owned(), Value::String(f.to_owned()));
        }
        if let Some(fl) = flow {
            extra.insert("paymentFlow".to_owned(), Value::String(fl.to_owned()));
        }
        PaymentRequirements {
            scheme: scheme.to_owned(),
            network: svm_net.to_owned(),
            amount: "10000".to_owned(),
            asset: wsol_mint.to_owned(),
            pay_to: system_prog.to_owned(),
            max_timeout_seconds: 60,
            extra: if extra.is_empty() { None } else { Some(extra) },
        }
    };

    assert!(wire::validate_requirements(&svm_offer("exact", Some(system_prog), None)).is_ok());
    assert!(wire::validate_requirements(&svm_offer("exact", Some(wsol_mint), None)).is_ok());
    assert!(wire::validate_requirements(&svm_offer("exact", None, None)).is_err());
    assert!(wire::validate_requirements(&svm_offer("exact", Some(&"1".repeat(31)), None)).is_err());
    assert!(wire::validate_requirements(&svm_offer("exact", Some(&"z".repeat(44)), None)).is_err());
    assert!(
        wire::validate_requirements(&svm_offer(
            "exact",
            Some("0OIl1111111111111111111111111111"),
            None
        ))
        .is_err()
    );
    assert!(wire::validate_requirements(&svm_offer("upto", None, None)).is_err());
    assert!(wire::validate_requirements(&svm_offer("upto", None, Some("authorization"))).is_err());
    assert!(wire::validate_requirements(&svm_offer("upto", None, Some("upfront"))).is_ok());

    let offer = svm_offer("exact", Some(system_prog), None);
    let route = RoutePolicy {
        path_prefix: "/svm".to_owned(),
        methods: vec!["GET".to_owned()],
        resource: ResourceInfo {
            url: "http://127.0.0.1:4020/svm".to_owned(),
            description: None,
            mime_type: None,
            service_name: None,
            tags: None,
            icon_url: None,
        },
        accepts: vec![offer.clone()],
    };
    let srv = ResourceServer::new_x402(
        settings_with_routes(vec![route]),
        MockFacilitator::new(FaultMode::Normal),
        MemoryReplayStore::new(),
    );
    let make_svm_hdr = |tx: String| {
        let mut payload = json::Map::new();
        payload.insert("transaction".to_owned(), Value::String(tx));
        wire::encode_base64_json(&PaymentPayload {
            x402_version: X402_VERSION,
            resource: None,
            accepted: offer.clone(),
            payload,
            extensions: None,
        })
        .expect("encode")
    };
    let raw_tx = valid_solana_tx(0x00, b"\xfb\xff\xfe\x10\x20\x30\x40\x50");
    let mutated_tx = valid_solana_tx(0xaa, b"\xfb\xff\xfe\x10\x20\x30\x40\x50");
    let first_req = HttpRequest {
        method: "GET".to_owned(),
        path: "/svm".to_owned(),
        authority: "127.0.0.1:4020".to_owned(),
        headers: vec![(
            HEADER_PAYMENT_SIGNATURE.to_owned(),
            make_svm_hdr(codec::base64_encode(&raw_tx)),
        )],
    };
    let first = srv
        .handle(&first_req, |_| async {
            HttpResponse {
                status: 200,
                headers: vec![],
                body: b"svm-ok".to_vec(),
            }
        })
        .await;
    assert_eq!(first.status, 200);

    let replay_req = HttpRequest {
        headers: vec![(
            HEADER_PAYMENT_SIGNATURE.to_owned(),
            make_svm_hdr(codec::base64url_encode(&raw_tx)),
        )],
        ..first_req.clone()
    };
    let replay = srv
        .handle(&replay_req, |_| async {
            unreachable!("replayed SVM tx must not invoke handler")
        })
        .await;
    assert_eq!(replay.status, 402);

    let mutated_req = HttpRequest {
        headers: vec![(
            HEADER_PAYMENT_SIGNATURE.to_owned(),
            make_svm_hdr(codec::base64_encode(&mutated_tx)),
        )],
        ..first_req
    };
    let mutated = srv
        .handle(&mutated_req, |_| async {
            unreachable!("mutated feePayer signature slot must not bypass replay guard")
        })
        .await;
    assert_eq!(mutated.status, 402);
}

#[tokio::test]
async fn r2_c3_paid_head_blocked_even_when_head_in_route_methods() {
    let fac = MockFacilitator::new(FaultMode::Normal);
    let vc = Arc::clone(&fac.verify_calls);
    let sc = Arc::clone(&fac.settle_calls);
    let mut routes = default_routes();
    routes[0].methods = vec!["GET".to_owned(), "HEAD".to_owned()];
    let srv = ResourceServer::new_x402(settings_with_routes(routes), fac, MemoryReplayStore::new());
    let sig = signed_header(PAYER_A, "0xheadallow", "0xsig", "10000", None, None);
    let resp = srv
        .handle(
            &HttpRequest {
                method: "HEAD".to_owned(),
                path: "/paid".to_owned(),
                authority: "127.0.0.1:4020".to_owned(),
                headers: vec![(HEADER_PAYMENT_SIGNATURE.to_owned(), sig)],
            },
            |_| async { unreachable!("paid HEAD must never invoke handler") },
        )
        .await;
    assert_eq!(resp.status, 405);
    assert_eq!(vc.load(Ordering::SeqCst), 0);
    assert_eq!(sc.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn r2_c3_concurrent_replay_mutex_and_pre_settle_drop_releases_claim() {
    struct GateVerifyFacilitator {
        verify_calls: Arc<AtomicUsize>,
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    }

    impl FacilitatorClient for GateVerifyFacilitator {
        async fn verify(
            &self,
            _req: FacilitatorRequest,
        ) -> Result<VerifyResponse, FacilitatorError> {
            self.verify_calls.fetch_add(1, Ordering::SeqCst);
            self.entered.notify_one();
            self.release.notified().await;
            Ok(VerifyResponse {
                is_valid: true,
                invalid_reason: None,
                invalid_message: None,
                payer: Some(PAYER_A.to_owned()),
                extensions: None,
                extra: None,
            })
        }

        async fn settle(
            &self,
            req: FacilitatorRequest,
        ) -> Result<SettleResponse, FacilitatorError> {
            Ok(SettleResponse {
                success: true,
                error_reason: None,
                error_message: None,
                payer: Some(PAYER_A.to_owned()),
                transaction: TX_HASH.to_owned(),
                network: req.payment_requirements.network,
                amount: Some(req.payment_requirements.amount),
                extensions: None,
            })
        }
    }

    let vc = Arc::new(AtomicUsize::new(0));
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let srv = ResourceServer::new_x402(
        settings_with_routes(default_routes()),
        GateVerifyFacilitator {
            verify_calls: Arc::clone(&vc),
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
        },
        MemoryReplayStore::new(),
    );
    let sig = signed_header(PAYER_A, "0xconc01", "0xsig", "10000", None, None);
    let req = HttpRequest {
        method: "GET".to_owned(),
        path: "/paid".to_owned(),
        authority: "127.0.0.1:4020".to_owned(),
        headers: vec![(HEADER_PAYMENT_SIGNATURE.to_owned(), sig)],
    };
    let handler_calls = Arc::new(AtomicUsize::new(0));
    let hc1 = Arc::clone(&handler_calls);
    let hc2 = Arc::clone(&handler_calls);
    let releaser = Arc::clone(&release);
    let enter_wait = Arc::clone(&entered);
    let (r1, r2) = tokio::join!(
        srv.handle(&req, |_| async move {
            hc1.fetch_add(1, Ordering::SeqCst);
            HttpResponse {
                status: 200,
                headers: vec![],
                body: b"ok".to_vec(),
            }
        }),
        async {
            enter_wait.notified().await;
            let resp = srv
                .handle(&req, |_| async move {
                    hc2.fetch_add(1, Ordering::SeqCst);
                    HttpResponse {
                        status: 200,
                        headers: vec![],
                        body: b"double".to_vec(),
                    }
                })
                .await;
            releaser.notify_one();
            resp
        }
    );
    assert_eq!(r1.status, 200);
    assert_eq!(r2.status, 402);
    assert_eq!(vc.load(Ordering::SeqCst), 1);
    assert_eq!(handler_calls.load(Ordering::SeqCst), 1);

    let drop_vc = Arc::new(AtomicUsize::new(0));
    let drop_entered = Arc::new(tokio::sync::Notify::new());
    let drop_release = Arc::new(tokio::sync::Notify::new());
    let srv_drop = ResourceServer::new_x402(
        settings_with_routes(default_routes()),
        GateVerifyFacilitator {
            verify_calls: Arc::clone(&drop_vc),
            entered: Arc::clone(&drop_entered),
            release: Arc::clone(&drop_release),
        },
        MemoryReplayStore::new(),
    );
    let drop_req = HttpRequest {
        method: "GET".to_owned(),
        path: "/paid".to_owned(),
        authority: "127.0.0.1:4020".to_owned(),
        headers: vec![(
            HEADER_PAYMENT_SIGNATURE.to_owned(),
            signed_header(PAYER_A, "0xpredrop", "0xsig", "10000", None, None),
        )],
    };
    tokio::select! {
        _ = srv_drop.handle(&drop_req, |_| async {
            HttpResponse {
                status: 200,
                headers: vec![],
                body: b"ok".to_vec(),
            }
        }) => panic!("verify should stay paused"),
        _ = drop_entered.notified() => {}
    }
    drop_release.notify_one();
    let after = srv_drop
        .handle(&drop_req, |_| async {
            HttpResponse {
                status: 200,
                headers: vec![],
                body: b"ok".to_vec(),
            }
        })
        .await;
    assert_eq!(after.status, 200);
    assert_eq!(drop_vc.load(Ordering::SeqCst), 2);
}

#[test]
fn r3_f02_unsupported_caip2_rail_fails_closed_at_settings_and_parse() {
    use busbar_auth_x402::scheme::PaymentScheme;
    use busbar_auth_x402::x402::X402V2Scheme;

    let cosmos_offer = PaymentRequirements {
        scheme: "exact".to_owned(),
        network: "cosmos:cosmoshub-4".to_owned(),
        amount: "10000".to_owned(),
        asset: "uatom".to_owned(),
        pay_to: "cosmos1example".to_owned(),
        max_timeout_seconds: 60,
        extra: None,
    };
    assert!(
        wire::validate_requirements(&cosmos_offer).is_ok(),
        "wire::validate_requirements stays CAIP-2 general per x402 v2 P3"
    );

    let settings = Settings {
        routes: vec![RoutePolicy {
            path_prefix: "/cosmos".to_owned(),
            methods: vec!["GET".to_owned()],
            resource: ResourceInfo {
                url: "http://127.0.0.1:4020/cosmos".to_owned(),
                description: None,
                mime_type: None,
                service_name: None,
                tags: None,
                icon_url: None,
            },
            accepts: vec![cosmos_offer.clone()],
        }],
        ..settings_with_routes(vec![])
    };
    assert!(
        settings.validate().is_err(),
        "inbound route offers must reject non-eip155/non-solana CAIP-2 networks"
    );

    let mut payload = json::Map::new();
    payload.insert("proof".to_owned(), Value::String("abc".to_owned()));
    let hdr = wire::encode_base64_json(&PaymentPayload {
        x402_version: X402_VERSION,
        resource: None,
        accepted: cosmos_offer,
        payload,
        extensions: None,
    })
    .expect("encode");
    assert!(
        X402V2Scheme::new().parse_credential(&hdr).is_err(),
        "parse_credential must reject unsupported CAIP-2 networks instead of hashing raw JSON"
    );
}

#[test]
fn r3_f03_eip3009_nonce_rejects_decimal_bare_hex_empty_prefix_and_underscores() {
    use busbar_auth_x402::scheme::PaymentScheme;
    use busbar_auth_x402::x402::X402V2Scheme;

    let scheme = X402V2Scheme::new();
    for bad_nonce in [
        "16909060",
        "016909060",
        "01020304",
        "deadbeef",
        "0x",
        "0X",
        "0x01_02",
    ] {
        let hdr = signed_header(PAYER_A, bad_nonce, "0xdeadbeef", "10000", None, None);
        assert!(
            scheme.parse_credential(&hdr).is_err(),
            "EIP-3009 nonce {bad_nonce:?} must be rejected"
        );
    }
}

#[test]
fn r3_f04_settings_rejects_max_timeout_exceeding_replay_ttl() {
    let too_short = Settings {
        replay_ttl_s: 30,
        routes: default_routes(),
        ..settings_with_routes(vec![])
    };
    assert!(
        too_short.validate().is_err(),
        "offer maxTimeoutSeconds=60 must not exceed replay_ttl_s=30"
    );

    let exact_match = Settings {
        replay_ttl_s: 60,
        routes: default_routes(),
        ..settings_with_routes(vec![])
    };
    assert!(
        exact_match.validate().is_ok(),
        "offer maxTimeoutSeconds == replay_ttl_s must be accepted"
    );
}

#[test]
fn r3_f05_canonicalize_path_strips_query_and_fragment_before_dotdot() {
    use busbar_auth_x402::resource::canonicalize_path;

    assert_eq!(canonicalize_path("/paid?a=/../secret"), "/paid");
    assert_eq!(canonicalize_path("/paid#a/../secret"), "/paid");
    assert_eq!(canonicalize_path("/public/../paid?x=1"), "/paid");
    assert_eq!(
        canonicalize_path("/paid/item%3Fsecret"),
        "/paid/item%3fsecret"
    );
    assert_eq!(canonicalize_path("/paid/%23secret"), "/paid/%23secret");
}

#[test]
fn r3_f06_evm_accepts_eip1271_and_eip6492_smart_wallet_signatures() {
    use busbar_auth_x402::scheme::PaymentScheme;
    use busbar_auth_x402::x402::X402V2Scheme;

    let scheme = X402V2Scheme::new();
    let safe_sig = format!("0x{}", "ab".repeat(300));
    let eip6492_sig = format!("0x{}", "ab".repeat(2000));
    let oversized_sig = format!("0x{}", "ab".repeat(8192));

    assert!(
        scheme
            .parse_credential(&signed_header(
                PAYER_A, "0xsw1", &safe_sig, "10000", None, None
            ))
            .is_ok(),
        "Safe EIP-1271 multisig (602 bytes) must be accepted"
    );
    assert!(
        scheme
            .parse_credential(&signed_header(
                PAYER_A,
                "0xsw2",
                &eip6492_sig,
                "10000",
                None,
                None
            ))
            .is_ok(),
        "EIP-6492 counterfactual signature (4002 bytes) must be accepted"
    );
    assert!(
        scheme
            .parse_credential(&signed_header(
                PAYER_A,
                "0xsw3",
                &oversized_sig,
                "10000",
                None,
                None
            ))
            .is_err(),
        "signature exceeding 16384 bytes must be rejected"
    );
}

#[tokio::test]
async fn r3_f07_options_and_head_only_routes_rejected_and_paid_head_405_omits_head_allow() {
    for bad_methods in [
        vec!["GET".to_owned(), "OPTIONS".to_owned()],
        vec!["options".to_owned()],
        vec!["HEAD".to_owned()],
    ] {
        let mut routes = default_routes();
        routes[0].methods.clone_from(&bad_methods);
        let settings = Settings {
            routes,
            ..settings_with_routes(vec![])
        };
        assert!(
            settings.validate().is_err(),
            "route methods {bad_methods:?} must be rejected"
        );
    }

    let mut routes = default_routes();
    routes[0].methods = vec!["GET".to_owned(), "HEAD".to_owned(), "POST".to_owned()];
    let srv = ResourceServer::new_x402(
        settings_with_routes(routes),
        MockFacilitator::new(FaultMode::Normal),
        MemoryReplayStore::new(),
    );
    let sig = signed_header(PAYER_A, "0xheadallow3", "0xsig", "10000", None, None);
    let resp = srv
        .handle(
            &HttpRequest {
                method: "HEAD".to_owned(),
                path: "/paid".to_owned(),
                authority: "127.0.0.1:4020".to_owned(),
                headers: vec![(HEADER_PAYMENT_SIGNATURE.to_owned(), sig)],
            },
            |_| async { unreachable!("paid HEAD must never execute handler") },
        )
        .await;
    assert_eq!(resp.status, 405);
    assert_eq!(resp.header("allow"), Some("GET, POST"));
}

#[tokio::test]
async fn r3_f08_replay_store_capacity_exhaustion_returns_503() {
    use busbar_auth_x402::resource::ReplayStore;

    let store = MemoryReplayStore::new();
    for i in 0..100_000 {
        assert!(store.claim(&format!("fill:{i}")));
    }
    let fac = MockFacilitator::new(FaultMode::Normal);
    let vc = Arc::clone(&fac.verify_calls);
    let sc = Arc::clone(&fac.settle_calls);
    let srv = ResourceServer::new_x402(settings_with_routes(default_routes()), fac, store);

    let sig = signed_header(PAYER_A, "0xcap01", "0xsig", "10000", None, None);
    let resp = srv
        .handle(
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/paid".to_owned(),
                authority: "127.0.0.1:4020".to_owned(),
                headers: vec![
                    (HEADER_PAYMENT_SIGNATURE.to_owned(), sig),
                    ("Origin".to_owned(), "https://app.example".to_owned()),
                ],
            },
            |_| async { unreachable!("full replay store must fail closed before handler") },
        )
        .await;
    assert_eq!(resp.status, 503);
    assert_eq!(resp.header("cache-control"), Some("private, no-store"));
    assert_eq!(
        resp.header("access-control-allow-origin"),
        Some("https://app.example")
    );
    assert!(resp.header(HEADER_PAYMENT_REQUIRED).is_none());
    assert_eq!(vc.load(Ordering::SeqCst), 0);
    assert_eq!(sc.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn r3_f10_settle_rejects_contradictory_error_reason_and_whitespace_or_control_tx() {
    struct FixedSettleFacilitator {
        settle: SettleResponse,
        verify_calls: Arc<AtomicUsize>,
    }

    impl FacilitatorClient for FixedSettleFacilitator {
        async fn verify(
            &self,
            _req: FacilitatorRequest,
        ) -> Result<VerifyResponse, FacilitatorError> {
            self.verify_calls.fetch_add(1, Ordering::SeqCst);
            Ok(VerifyResponse {
                is_valid: true,
                invalid_reason: None,
                invalid_message: None,
                payer: Some(PAYER_A.to_owned()),
                extensions: None,
                extra: None,
            })
        }

        async fn settle(
            &self,
            _req: FacilitatorRequest,
        ) -> Result<SettleResponse, FacilitatorError> {
            Ok(self.settle.clone())
        }
    }

    let long_tx = format!("0x{}", "a".repeat(255));
    let cases = [
        (
            "contradictory errorReason",
            Some("unexpected_error".to_owned()),
            TX_HASH.to_owned(),
        ),
        ("whitespace tx", None, "0xabc def".to_owned()),
        ("control char tx", None, "0xabc\ndef".to_owned()),
        ("oversized tx", None, long_tx),
    ];
    for (idx, (label, error_reason, transaction)) in cases.into_iter().enumerate() {
        let vc = Arc::new(AtomicUsize::new(0));
        let srv = ResourceServer::new_x402(
            settings_with_routes(default_routes()),
            FixedSettleFacilitator {
                settle: SettleResponse {
                    success: true,
                    error_reason,
                    error_message: None,
                    payer: Some(PAYER_A.to_owned()),
                    transaction,
                    network: BASE_SEPOLIA.to_owned(),
                    amount: Some("10000".to_owned()),
                    extensions: None,
                },
                verify_calls: Arc::clone(&vc),
            },
            MemoryReplayStore::new(),
        );
        let req = HttpRequest {
            method: "GET".to_owned(),
            path: "/paid".to_owned(),
            authority: "127.0.0.1:4020".to_owned(),
            headers: vec![(
                HEADER_PAYMENT_SIGNATURE.to_owned(),
                signed_header(
                    PAYER_A,
                    &format!("0xf10n{idx}"),
                    "0xsig",
                    "10000",
                    None,
                    None,
                ),
            )],
        };
        let resp = srv
            .handle(&req, |_| async {
                HttpResponse {
                    status: 200,
                    headers: vec![],
                    body: b"ok".to_vec(),
                }
            })
            .await;
        assert_eq!(resp.status, 402, "{label} must fail closed with 402");
        assert!(resp.header(HEADER_PAYMENT_RESPONSE).is_none());
        let retry = srv
            .handle(&req, |_| async {
                unreachable!("{label} must remain pending on retry")
            })
            .await;
        assert_eq!(retry.status, 402);
        assert_eq!(vc.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn r3_f12_replay_store_bounds_oversized_receipt_retention() {
    use busbar_auth_x402::resource::ReplayStore;

    let store = MemoryReplayStore::new();
    let big_settle = SettleResponse {
        success: true,
        error_reason: None,
        error_message: Some("x".repeat(16 * 1024)),
        payer: Some(PAYER_A.to_owned()),
        transaction: TX_HASH.to_owned(),
        network: BASE_SEPOLIA.to_owned(),
        amount: Some("10000".to_owned()),
        extensions: None,
    };
    assert!(store.claim("big-receipt"));
    store.commit("big-receipt", big_settle);
    assert!(
        !store.claim("big-receipt"),
        "replay key must remain blocked even when receipt exceeds per-entry cache limit"
    );
    assert!(
        store.get_committed("big-receipt").is_none(),
        "oversized receipt must not be retained in MemoryReplayStore"
    );

    let small_settle = SettleResponse {
        success: true,
        error_reason: None,
        error_message: None,
        payer: Some(PAYER_A.to_owned()),
        transaction: TX_HASH.to_owned(),
        network: BASE_SEPOLIA.to_owned(),
        amount: Some("10000".to_owned()),
        extensions: None,
    };
    assert!(store.claim("small-receipt"));
    store.commit("small-receipt", small_settle);
    assert!(store.get_committed("small-receipt").is_some());
}

#[test]
fn r3_f16_direct_serde_deserialize_settings_enforces_strict_validation() {
    let base = json::json!({
        "scheme": "x402",
        "facilitator_url": "https://fac.example",
        "facilitator_api_prefix": "/v2/x402",
        "routes": [{
            "path_prefix": "/paid",
            "resource": { "url": "https://api.example/paid" },
            "accepts": [{
                "scheme": "exact",
                "network": BASE_SEPOLIA,
                "amount": "10000",
                "asset": BASE_SEPOLIA_USDC,
                "payTo": PAY_TO,
                "maxTimeoutSeconds": 60,
                "extra": { "name": "USDC", "version": "2" }
            }]
        }]
    });

    let mut bad_resource = base.clone();
    bad_resource["routes"][0]["resource"]["unknownField"] = Value::Bool(true);
    assert!(
        json::parse::<Settings>(&json::to_vec(&bad_resource).expect("json")).is_err(),
        "direct serde deserialize of Settings must reject unknown resource fields"
    );

    let mut bad_accepts = base.clone();
    bad_accepts["routes"][0]["accepts"][0]["unknownField"] = Value::Bool(true);
    assert!(
        json::parse::<Settings>(&json::to_vec(&bad_accepts).expect("json")).is_err(),
        "direct serde deserialize of Settings must reject unknown accepts fields"
    );

    let mut v1_network = base;
    v1_network["routes"][0]["accepts"][0]["network"] = Value::String("base-sepolia".to_owned());
    assert!(
        json::parse::<Settings>(&json::to_vec(&v1_network).expect("json")).is_err(),
        "direct serde deserialize of Settings must run Settings::validate()"
    );
}

#[tokio::test]
async fn r3_cov_eip3009_hex_nonce_and_payer_case_canonicalization() {
    use busbar_auth_x402::scheme::PaymentScheme;
    use busbar_auth_x402::x402::X402V2Scheme;

    let scheme = X402V2Scheme::new();
    let n1 = scheme
        .parse_credential(&signed_header(
            PAYER_A,
            "0x0001",
            "0xdeadbeef",
            "10000",
            None,
            None,
        ))
        .expect("0x0001");
    let n2 = scheme
        .parse_credential(&signed_header(
            PAYER_A,
            "0x1",
            "0xdeadbeef",
            "10000",
            None,
            None,
        ))
        .expect("0x1");
    let n3 = scheme
        .parse_credential(&signed_header(
            PAYER_A,
            "0X0001",
            "0xdeadbeef",
            "10000",
            None,
            None,
        ))
        .expect("0X0001");
    assert_eq!(n1.replay_material, n2.replay_material);
    assert_eq!(n2.replay_material, n3.replay_material);

    let z1 = scheme
        .parse_credential(&signed_header(
            PAYER_A,
            "0x00",
            "0xdeadbeef",
            "10000",
            None,
            None,
        ))
        .expect("0x00");
    let z2 = scheme
        .parse_credential(&signed_header(
            PAYER_A,
            "0x0",
            "0xdeadbeef",
            "10000",
            None,
            None,
        ))
        .expect("0x0");
    assert_eq!(z1.replay_material, z2.replay_material);

    let too_long_hex = format!("0x{}", "a".repeat(65));
    assert!(
        scheme
            .parse_credential(&signed_header(
                PAYER_A,
                &too_long_hex,
                "0xdeadbeef",
                "10000",
                None,
                None
            ))
            .is_err(),
        "EIP-3009 hex nonce > 64 digits must be rejected"
    );

    let srv = ResourceServer::new_x402(
        settings_with_routes(default_routes()),
        MockFacilitator::new(FaultMode::Normal),
        MemoryReplayStore::new(),
    );
    let upper_payer = format!("0x{}", PAYER_A[2..].to_ascii_uppercase());
    let lower_payer = PAYER_A.to_ascii_lowercase();
    let first = srv
        .handle(
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/paid".to_owned(),
                authority: "127.0.0.1:4020".to_owned(),
                headers: vec![(
                    HEADER_PAYMENT_SIGNATURE.to_owned(),
                    signed_header(&upper_payer, "0x00Ab", "0xsig", "10000", None, None),
                )],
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
    assert_eq!(first.status, 200);

    let replay = srv
        .handle(
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/paid".to_owned(),
                authority: "127.0.0.1:4020".to_owned(),
                headers: vec![(
                    HEADER_PAYMENT_SIGNATURE.to_owned(),
                    signed_header(&lower_payer, "0Xab", "0xsig", "10000", None, None),
                )],
            },
            |_| async {
                unreachable!("mixed-case payer and canonicalized hex nonce replay must be blocked")
            },
        )
        .await;
    assert_eq!(replay.status, 402);
}

#[test]
fn r3_cov_memory_replay_store_limits_ttl_expiry_and_overwrite_bounds() {
    use busbar_auth_x402::resource::{
        DEFAULT_MAX_REPLAY_ENTRIES, DEFAULT_REPLAY_TTL_S, ReplayClaimError, ReplayStore,
    };

    assert_eq!(DEFAULT_REPLAY_TTL_S, 300);
    assert_eq!(DEFAULT_MAX_REPLAY_ENTRIES, 100_000);

    let receipt = SettleResponse {
        success: true,
        error_reason: None,
        error_message: None,
        payer: Some(PAYER_A.to_owned()),
        transaction: TX_HASH.to_owned(),
        network: BASE_SEPOLIA.to_owned(),
        amount: Some("10000".to_owned()),
        extensions: None,
    };

    let zero_ttl = MemoryReplayStore::with_limits(0, 2);
    assert!(zero_ttl.claim_pair_checked("exp1", None).is_ok());
    zero_ttl.commit("exp1", receipt.clone());
    assert!(
        zero_ttl.claim_pair_checked("exp1", None).is_ok(),
        "ttl_s=0 entries must expire immediately on subsequent claim"
    );

    let bounded = MemoryReplayStore::with_limits(60, 2);
    assert!(bounded.claim_pair_checked("k1", None).is_ok());
    assert!(matches!(
        bounded.claim_pair_checked("k1", None),
        Err(ReplayClaimError::Conflict(_))
    ));
    for _ in 0..10 {
        bounded.mark_pending("k1");
    }
    bounded.commit("k1", receipt.clone());
    assert_eq!(bounded.get_committed("k1"), Some(receipt.clone()));
    for _ in 0..5 {
        bounded.commit("k1", receipt.clone());
    }

    assert!(
        matches!(
            bounded.claim_pair_checked("k2", Some("k3")),
            Err(ReplayClaimError::Unavailable(_))
        ),
        "pair claim exceeding remaining capacity must return Unavailable without partial claim"
    );
    assert!(
        matches!(
            bounded.claim_pair_checked("k2", Some("k1")),
            Err(ReplayClaimError::Conflict(_))
        ),
        "pair claim conflicting on secondary must return Conflict and leave primary free"
    );
    assert!(
        bounded.claim_pair_checked("k2", None).is_ok(),
        "primary key from failed pair claim must remain available"
    );
    bounded.commit("k2", receipt.clone());
    assert!(matches!(
        bounded.claim_pair_checked("k3", None),
        Err(ReplayClaimError::Unavailable(_))
    ));

    // Direct commit of a new key on a full store must not evict existing committed keys.
    bounded.commit("k3", receipt);
    assert!(bounded.get_committed("k1").is_some());
    assert!(bounded.get_committed("k2").is_some());
    assert!(bounded.get_committed("k3").is_none());
}

#[test]
fn r3_cov_evm_asset_transfer_method_cross_conflicts() {
    use busbar_auth_x402::scheme::PaymentScheme;
    use busbar_auth_x402::x402::X402V2Scheme;

    let scheme = X402V2Scheme::new();
    let make_offer = |method: Option<&str>| {
        let mut extra = json::Map::new();
        extra.insert("name".to_owned(), Value::String("USDC".to_owned()));
        extra.insert("version".to_owned(), Value::String("2".to_owned()));
        if let Some(m) = method {
            extra.insert(
                "assetTransferMethod".to_owned(),
                Value::String(m.to_owned()),
            );
        }
        PaymentRequirements {
            extra: Some(extra),
            ..evm_offer("10000", None)
        }
    };

    let mut auth_payload = json::Map::new();
    auth_payload.insert(
        "signature".to_owned(),
        Value::String("0xdeadbeef".to_owned()),
    );
    auth_payload.insert(
        "authorization".to_owned(),
        json::json!({
            "from": PAYER_A,
            "to": PAY_TO,
            "value": "10000",
            "validAfter": "1700000000",
            "validBefore": "1900000000",
            "nonce": "0xatm1"
        }),
    );
    let auth_on_permit2 = wire::encode_base64_json(&PaymentPayload {
        x402_version: X402_VERSION,
        resource: None,
        accepted: make_offer(Some("permit2")),
        payload: auth_payload,
        extensions: None,
    })
    .expect("encode");
    assert!(scheme.parse_credential(&auth_on_permit2).is_err());

    let mut p2_payload = json::Map::new();
    p2_payload.insert(
        "signature".to_owned(),
        Value::String("0xdeadbeef".to_owned()),
    );
    p2_payload.insert(
        "permit2Authorization".to_owned(),
        json::json!({
            "from": PAYER_A,
            "nonce": "9",
            "permitted": { "token": BASE_SEPOLIA_USDC, "amount": "10000" },
            "spender": PAY_TO,
            "deadline": "1900000000",
            "witness": { "to": PAY_TO }
        }),
    );
    for bad_method in [None, Some("eip3009")] {
        let hdr = wire::encode_base64_json(&PaymentPayload {
            x402_version: X402_VERSION,
            resource: None,
            accepted: make_offer(bad_method),
            payload: p2_payload.clone(),
            extensions: None,
        })
        .expect("encode");
        assert!(
            scheme.parse_credential(&hdr).is_err(),
            "permit2Authorization with assetTransferMethod={bad_method:?} must fail"
        );
    }
    let ok_p2 = wire::encode_base64_json(&PaymentPayload {
        x402_version: X402_VERSION,
        resource: None,
        accepted: make_offer(Some("permit2")),
        payload: p2_payload,
        extensions: None,
    })
    .expect("encode");
    assert!(scheme.parse_credential(&ok_p2).is_ok());
}

#[test]
fn r3_cov_payment_identifier_malformed_and_conflicting_variants() {
    use busbar_auth_x402::scheme::PaymentScheme;
    use busbar_auth_x402::x402::X402V2Scheme;

    let scheme = X402V2Scheme::new();
    let with_ext = |ext_val: Value| {
        let mut payload_map = json::Map::new();
        payload_map.insert(
            "signature".to_owned(),
            Value::String("0xdeadbeef".to_owned()),
        );
        payload_map.insert(
            "authorization".to_owned(),
            json::json!({
                "from": PAYER_A,
                "to": PAY_TO,
                "value": "10000",
                "validAfter": "1700000000",
                "validBefore": "1900000000",
                "nonce": "0xpid1"
            }),
        );
        let mut extensions = json::Map::new();
        extensions.insert("payment-identifier".to_owned(), ext_val);
        wire::encode_base64_json(&PaymentPayload {
            x402_version: X402_VERSION,
            resource: None,
            accepted: evm_offer("10000", None),
            payload: payload_map,
            extensions: Some(extensions),
        })
        .expect("encode")
    };

    for bad_ext in [
        Value::String("not-an-object".to_owned()),
        json::json!({ "info": 123 }),
        json::json!({}),
        json::json!({ "id": 42 }),
        json::json!({ "info": { "id": "id-a" }, "id": "id-b" }),
        json::json!({ "id": "" }),
        json::json!({ "id": "has space" }),
        json::json!({ "id": "has\nnewline" }),
        json::json!({ "id": "a".repeat(257) }),
    ] {
        assert!(
            scheme.parse_credential(&with_ext(bad_ext.clone())).is_err(),
            "malformed payment-identifier {bad_ext:?} must be rejected"
        );
    }

    let matching = scheme
        .parse_credential(&with_ext(
            json::json!({ "info": { "id": "same-id" }, "id": "same-id" }),
        ))
        .expect("matching info.id and top-level id must pass");
    assert_eq!(matching.idempotency_id.as_deref(), Some("same-id"));
}

#[test]
fn r3_cov_inbound_escrow_rejected_at_settings() {
    let settings = Settings {
        routes: vec![RoutePolicy {
            path_prefix: "/escrow".to_owned(),
            methods: vec!["GET".to_owned()],
            resource: ResourceInfo {
                url: "http://127.0.0.1:4020/escrow".to_owned(),
                description: None,
                mime_type: None,
                service_name: None,
                tags: None,
                icon_url: None,
            },
            accepts: vec![evm_offer("10000", Some("escrow"))],
        }],
        ..settings_with_routes(vec![])
    };
    assert!(
        settings.validate().is_err(),
        "inbound escrow route must be rejected by Settings::validate"
    );
}

#[test]
fn r4_red_sec1_solana_rejects_trailing_bytes_and_noncanonical_compact_u16() {
    use busbar_auth_x402::scheme::PaymentScheme;
    use busbar_auth_x402::x402::X402V2Scheme;

    let scheme = X402V2Scheme::new();
    let svm_network = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp";
    let svm_fp = "11111111111111111111111111111111";
    let make_svm_hdr = |tx: &[u8]| {
        let mut extra = json::Map::new();
        extra.insert("feePayer".to_owned(), Value::String(svm_fp.to_owned()));
        let mut payload = json::Map::new();
        payload.insert(
            "transaction".to_owned(),
            Value::String(codec::base64_encode(tx)),
        );
        wire::encode_base64_json(&PaymentPayload {
            x402_version: X402_VERSION,
            resource: None,
            accepted: PaymentRequirements {
                scheme: "exact".to_owned(),
                network: svm_network.to_owned(),
                amount: "10000".to_owned(),
                asset: svm_fp.to_owned(),
                pay_to: svm_fp.to_owned(),
                max_timeout_seconds: 60,
                extra: Some(extra),
            },
            payload,
            extensions: None,
        })
        .expect("encode")
    };

    // Valid legacy tx with appended trailing byte must be rejected.
    let mut legacy_trailing = valid_solana_tx(0x00, b"svm-tail");
    legacy_trailing.push(0xde);
    assert!(
        scheme
            .parse_credential(&make_svm_hdr(&legacy_trailing))
            .is_err(),
        "legacy Solana transaction with trailing bytes must be rejected"
    );

    // Valid legacy tx using non-canonical compact-u16 [0x82, 0x00] for account_keys count (2).
    let mut noncanon_keys = vec![1u8];
    noncanon_keys.extend_from_slice(&[0x00; 64]);
    noncanon_keys.extend_from_slice(&[1, 0, 1]);
    noncanon_keys.extend_from_slice(&[0x82, 0x00]);
    noncanon_keys.extend_from_slice(&[0x11; 32]);
    noncanon_keys.extend_from_slice(&[0x22; 32]);
    noncanon_keys.extend_from_slice(&[0x33; 32]);
    noncanon_keys.extend_from_slice(&[1, 1, 1, 0, 4, 1, 2, 3, 4]);
    assert!(
        scheme
            .parse_credential(&make_svm_hdr(&noncanon_keys))
            .is_err(),
        "Solana transaction with non-canonical internal compact-u16 must be rejected"
    );

    // Valid v0 tx with appended trailing byte must be rejected.
    let mut v0_trailing = vec![1u8];
    v0_trailing.extend_from_slice(&[0x00; 64]);
    v0_trailing.extend_from_slice(&[0x80, 1, 0, 1, 2]);
    v0_trailing.extend_from_slice(&[0x11; 32]);
    v0_trailing.extend_from_slice(&[0x22; 32]);
    v0_trailing.extend_from_slice(&[0x33; 32]);
    v0_trailing.extend_from_slice(&[1, 1, 1, 0, 4, 1, 2, 3, 4, 0, 0x01]);
    assert!(
        scheme
            .parse_credential(&make_svm_hdr(&v0_trailing))
            .is_err(),
        "v0 Solana transaction with trailing bytes must be rejected"
    );
}

#[test]
fn r4_red_res1_commit_on_inflight_purges_expired_receipt_bytes() {
    use busbar_auth_x402::resource::ReplayStore;

    let store = MemoryReplayStore::with_limits(2, 5_000);
    let resp = SettleResponse {
        success: true,
        error_reason: None,
        error_message: Some("x".repeat(7_800)),
        payer: Some(PAYER_A.to_owned()),
        transaction: TX_HASH.to_owned(),
        network: BASE_SEPOLIA.to_owned(),
        amount: Some("10000".to_owned()),
        extensions: None,
    };
    let size = json::to_vec(&resp).expect("json").len();
    assert!(size <= 8 * 1024, "test receipt must fit per-entry limit");

    let mut filled = 0usize;
    for i in 0..3_000 {
        let key = format!("exp:{i}");
        assert!(store.claim(&key));
        store.commit(&key, resp.clone());
        if store.get_committed(&key).is_none() {
            break;
        }
        filled += 1;
    }
    assert!(
        filled > 0 && filled < 3_000,
        "expected receipt cache to fill (filled={filled})"
    );

    assert!(store.claim("inflight-after-expiry"));
    std::thread::sleep(std::time::Duration::from_millis(2_100));
    store.commit("inflight-after-expiry", resp);
    assert!(
        store.get_committed("inflight-after-expiry").is_some(),
        "expired receipt bytes must be purged before checking budget on InFlight -> Committed"
    );
}

#[test]
fn r4_red_res2_commit_pair_bills_shared_receipt_arc_once() {
    use busbar_auth_x402::resource::ReplayStore;

    let store = MemoryReplayStore::with_limits(60, 5_000);
    let resp = SettleResponse {
        success: true,
        error_reason: None,
        error_message: Some("y".repeat(7_800)),
        payer: Some(PAYER_A.to_owned()),
        transaction: TX_HASH.to_owned(),
        network: BASE_SEPOLIA.to_owned(),
        amount: Some("10000".to_owned()),
        extensions: None,
    };
    let size = json::to_vec(&resp).expect("json").len();
    assert!(
        size <= 8 * 1024 && size * 1_500 <= 16 * 1024 * 1024 && size * 3_000 > 16 * 1024 * 1024,
        "test receipt size {size} must fit 1500x but exceed 3000x"
    );

    for i in 0..1_500 {
        let p = format!("p:{i}");
        let s = format!("s:{i}");
        assert!(store.claim_pair_checked(&p, Some(&s)).is_ok());
        store.commit_pair(&p, Some(&s), resp.clone());
    }
    assert!(
        store.get_committed("p:1499").is_some(),
        "primary receipt must remain cached when shared Arc fits once"
    );
    assert!(
        store.get_committed("s:1499").is_some(),
        "secondary receipt must remain cached when shared Arc fits once"
    );
}

#[tokio::test]
async fn r4_test2_verify_payer_mismatch_and_invalid_chars_abort_before_handler() {
    struct FixedVerifyFacilitator {
        payer: &'static str,
        verify_calls: Arc<AtomicUsize>,
        settle_calls: Arc<AtomicUsize>,
    }

    impl FacilitatorClient for FixedVerifyFacilitator {
        async fn verify(
            &self,
            _req: FacilitatorRequest,
        ) -> Result<VerifyResponse, FacilitatorError> {
            self.verify_calls.fetch_add(1, Ordering::SeqCst);
            Ok(VerifyResponse {
                is_valid: true,
                invalid_reason: None,
                invalid_message: None,
                payer: Some(self.payer.to_owned()),
                extensions: None,
                extra: None,
            })
        }

        async fn settle(
            &self,
            req: FacilitatorRequest,
        ) -> Result<SettleResponse, FacilitatorError> {
            self.settle_calls.fetch_add(1, Ordering::SeqCst);
            Ok(SettleResponse {
                success: true,
                error_reason: None,
                error_message: None,
                payer: Some(PAYER_A.to_owned()),
                transaction: TX_HASH.to_owned(),
                network: req.payment_requirements.network,
                amount: Some(req.payment_requirements.amount),
                extensions: None,
            })
        }
    }

    for (nonce, bad_payer, label) in [
        ("0xvpmis", PAYER_B, "mismatched verify.payer"),
        ("0xvpbad", "bad:payer", "colon in verify.payer"),
    ] {
        let vc = Arc::new(AtomicUsize::new(0));
        let sc = Arc::new(AtomicUsize::new(0));
        let handler_ran = Arc::new(AtomicUsize::new(0));
        let srv = ResourceServer::new_x402(
            settings_with_routes(default_routes()),
            FixedVerifyFacilitator {
                payer: bad_payer,
                verify_calls: Arc::clone(&vc),
                settle_calls: Arc::clone(&sc),
            },
            MemoryReplayStore::new(),
        );
        let req = HttpRequest {
            method: "GET".to_owned(),
            path: "/paid".to_owned(),
            authority: "127.0.0.1:4020".to_owned(),
            headers: vec![(
                HEADER_PAYMENT_SIGNATURE.to_owned(),
                signed_header(PAYER_A, nonce, "0xsig", "10000", None, None),
            )],
        };
        for attempt in 1..=2 {
            let hr = Arc::clone(&handler_ran);
            let resp = srv
                .handle(&req, |_| async move {
                    hr.fetch_add(1, Ordering::SeqCst);
                    HttpResponse {
                        status: 200,
                        headers: vec![],
                        body: b"ok".to_vec(),
                    }
                })
                .await;
            assert_eq!(
                resp.status, 402,
                "{label} attempt {attempt} must return 402"
            );
        }
        assert_eq!(
            handler_ran.load(Ordering::SeqCst),
            0,
            "{label} must never invoke handler"
        );
        assert_eq!(
            sc.load(Ordering::SeqCst),
            0,
            "{label} must never invoke settle"
        );
        assert_eq!(
            vc.load(Ordering::SeqCst),
            2,
            "{label} must release replay claim for retry"
        );
    }
}

#[tokio::test]
async fn r4_test3_route_prefix_longest_match_and_segment_boundary_isolation() {
    let make_route = |prefix: &str, amount: &str| RoutePolicy {
        path_prefix: prefix.to_owned(),
        methods: vec!["GET".to_owned()],
        resource: ResourceInfo {
            url: format!("http://127.0.0.1:4020{prefix}"),
            description: None,
            mime_type: None,
            service_name: None,
            tags: None,
            icon_url: None,
        },
        accepts: vec![evm_offer(amount, None)],
    };

    let single_srv = ResourceServer::new_x402(
        settings_with_routes(vec![make_route("/paid", "10000")]),
        MockFacilitator::new(FaultMode::Normal),
        MemoryReplayStore::new(),
    );
    for sibling in ["/paid2", "/paid-public"] {
        let resp = single_srv
            .handle(
                &HttpRequest {
                    method: "GET".to_owned(),
                    path: sibling.to_owned(),
                    authority: "127.0.0.1:4020".to_owned(),
                    headers: vec![],
                },
                |_| async { unreachable!("sibling path must not invoke handler") },
            )
            .await;
        assert_eq!(resp.status, 404, "{sibling} must not match /paid");
    }

    let overlap_srv = ResourceServer::new_x402(
        settings_with_routes(vec![
            make_route("/paid", "10000"),
            make_route("/paid/premium", "50000"),
        ]),
        MockFacilitator::new(FaultMode::Normal),
        MemoryReplayStore::new(),
    );
    for (path, expected_amount) in [
        ("/paid", "10000"),
        ("/paid/other", "10000"),
        ("/paid/premium", "50000"),
        ("/paid/premium/item", "50000"),
    ] {
        let resp = overlap_srv
            .handle(
                &HttpRequest {
                    method: "GET".to_owned(),
                    path: path.to_owned(),
                    authority: "127.0.0.1:4020".to_owned(),
                    headers: vec![],
                },
                |_| async { unreachable!("unpaid path must not invoke handler") },
            )
            .await;
        assert_eq!(resp.status, 402);
        let challenge = decode_required_header(&resp);
        assert_eq!(
            challenge.accepts[0].amount, expected_amount,
            "{path} must enforce {expected_amount}"
        );
    }

    let root_srv = ResourceServer::new_x402(
        settings_with_routes(vec![make_route("/", "10000")]),
        MockFacilitator::new(FaultMode::Normal),
        MemoryReplayStore::new(),
    );
    let root_resp = root_srv
        .handle(
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/anything/nested".to_owned(),
                authority: "127.0.0.1:4020".to_owned(),
                headers: vec![],
            },
            |_| async { unreachable!("unpaid path under / must not invoke handler") },
        )
        .await;
    assert_eq!(root_resp.status, 402);
    assert_eq!(
        decode_required_header(&root_resp).accepts[0].amount,
        "10000"
    );
}

#[tokio::test]
async fn r4_test4_cors_disallowed_origin_and_settings_validation() {
    let srv = ResourceServer::new_x402(
        settings_with_routes(default_routes()),
        MockFacilitator::new(FaultMode::Normal),
        MemoryReplayStore::new(),
    );

    let preflight = srv
        .handle(
            &HttpRequest {
                method: "OPTIONS".to_owned(),
                path: "/paid".to_owned(),
                authority: "127.0.0.1:4020".to_owned(),
                headers: vec![("Origin".to_owned(), "https://evil.example".to_owned())],
            },
            |_| async { unreachable!("preflight must not call handler") },
        )
        .await;
    assert_eq!(preflight.status, 204);
    assert!(preflight.header("access-control-allow-origin").is_none());

    let unpaid = srv
        .handle(
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/paid".to_owned(),
                authority: "127.0.0.1:4020".to_owned(),
                headers: vec![("Origin".to_owned(), "https://evil.example".to_owned())],
            },
            |_| async { unreachable!("unpaid request must not call handler") },
        )
        .await;
    assert_eq!(unpaid.status, 402);
    assert!(unpaid.header("access-control-allow-origin").is_none());

    let paid = srv
        .handle(
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/paid".to_owned(),
                authority: "127.0.0.1:4020".to_owned(),
                headers: vec![
                    ("Origin".to_owned(), "https://evil.example".to_owned()),
                    (
                        HEADER_PAYMENT_SIGNATURE.to_owned(),
                        signed_header(PAYER_A, "0xcorsbad1", "0xsig", "10000", None, None),
                    ),
                ],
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
    assert_eq!(paid.status, 200);
    assert!(paid.header("access-control-allow-origin").is_none());

    for bad_origin in ["*", "null", "https://app.example/path"] {
        let mut s = settings_with_routes(default_routes());
        s.cors.allowed_origins = vec![bad_origin.to_owned()];
        assert!(
            s.validate().is_err(),
            "cors origin {bad_origin:?} must be rejected"
        );
    }

    let mut bad_age = settings_with_routes(default_routes());
    bad_age.cors.max_age_s = 86_401;
    assert!(bad_age.validate().is_err());

    let mut ok_age = settings_with_routes(default_routes());
    ok_age.cors.max_age_s = 86_400;
    assert!(ok_age.validate().is_ok());
}

#[tokio::test]
async fn r4_test7_claim_guard_secondary_payment_id_release_pending_and_drop() {
    // 1. VerifyReject releases secondary payment-identifier.
    let replay_vr = Arc::new(MemoryReplayStore::new());
    let srv_vr = ResourceServer::new_x402(
        settings_with_routes(default_routes()),
        MockFacilitator::new(FaultMode::VerifyReject),
        SharedReplay(Arc::clone(&replay_vr)),
    );
    let vr_req = HttpRequest {
        method: "GET".to_owned(),
        path: "/paid".to_owned(),
        authority: "127.0.0.1:4020".to_owned(),
        headers: vec![(
            HEADER_PAYMENT_SIGNATURE.to_owned(),
            signed_header(
                PAYER_A,
                "0xpidvr1",
                "0xsig",
                "10000",
                None,
                Some("pid-rel-1"),
            ),
        )],
    };
    let vr_resp = srv_vr
        .handle(&vr_req, |_| async { unreachable!("verify failed") })
        .await;
    assert_eq!(vr_resp.status, 402);

    let srv_vr_ok = ResourceServer::new_x402(
        settings_with_routes(default_routes()),
        MockFacilitator::new(FaultMode::Normal),
        SharedReplay(Arc::clone(&replay_vr)),
    );
    let vr_retry = HttpRequest {
        headers: vec![(
            HEADER_PAYMENT_SIGNATURE.to_owned(),
            signed_header(
                PAYER_A,
                "0xpidvr2",
                "0xsig",
                "10000",
                None,
                Some("pid-rel-1"),
            ),
        )],
        ..vr_req
    };
    let vr_ok = srv_vr_ok
        .handle(&vr_retry, |_| async {
            HttpResponse {
                status: 200,
                headers: vec![],
                body: b"ok".to_vec(),
            }
        })
        .await;
    assert_eq!(vr_ok.status, 200);

    // 2. Handler 500 releases secondary payment-identifier.
    let replay_500 = Arc::new(MemoryReplayStore::new());
    let srv_500 = ResourceServer::new_x402(
        settings_with_routes(default_routes()),
        MockFacilitator::new(FaultMode::Normal),
        SharedReplay(Arc::clone(&replay_500)),
    );
    let h500_req = HttpRequest {
        method: "GET".to_owned(),
        path: "/paid".to_owned(),
        authority: "127.0.0.1:4020".to_owned(),
        headers: vec![(
            HEADER_PAYMENT_SIGNATURE.to_owned(),
            signed_header(
                PAYER_A,
                "0xpid500a",
                "0xsig",
                "10000",
                None,
                Some("pid-rel-500"),
            ),
        )],
    };
    let h500_resp = srv_500
        .handle(&h500_req, |_| async {
            HttpResponse {
                status: 500,
                headers: vec![],
                body: b"err".to_vec(),
            }
        })
        .await;
    assert_eq!(h500_resp.status, 500);
    let h500_retry = HttpRequest {
        headers: vec![(
            HEADER_PAYMENT_SIGNATURE.to_owned(),
            signed_header(
                PAYER_A,
                "0xpid500b",
                "0xsig",
                "10000",
                None,
                Some("pid-rel-500"),
            ),
        )],
        ..h500_req
    };
    let h500_ok = srv_500
        .handle(&h500_retry, |_| async {
            HttpResponse {
                status: 200,
                headers: vec![],
                body: b"ok".to_vec(),
            }
        })
        .await;
    assert_eq!(h500_ok.status, 200);

    // 3. SettleTimeout marks secondary payment-identifier as TTL-bounded Pending (not InFlight).
    let replay_to = Arc::new(MemoryReplayStore::with_limits(1, 100));
    let srv_to = ResourceServer::new_x402(
        settings_with_routes(default_routes()),
        MockFacilitator::new(FaultMode::SettleTimeout),
        SharedReplay(Arc::clone(&replay_to)),
    );
    let to_req = HttpRequest {
        method: "GET".to_owned(),
        path: "/paid".to_owned(),
        authority: "127.0.0.1:4020".to_owned(),
        headers: vec![(
            HEADER_PAYMENT_SIGNATURE.to_owned(),
            signed_header(
                PAYER_A,
                "0xpidto1",
                "0xsig",
                "10000",
                None,
                Some("pid-to-1"),
            ),
        )],
    };
    let to_resp = srv_to
        .handle(&to_req, |_| async {
            HttpResponse {
                status: 200,
                headers: vec![],
                body: b"ok".to_vec(),
            }
        })
        .await;
    assert_eq!(to_resp.status, 503);

    let fac_to_ok = MockFacilitator::new(FaultMode::Normal);
    let vc_to_ok = Arc::clone(&fac_to_ok.verify_calls);
    let srv_to_ok = ResourceServer::new_x402(
        settings_with_routes(default_routes()),
        fac_to_ok,
        SharedReplay(Arc::clone(&replay_to)),
    );
    let to_retry = HttpRequest {
        headers: vec![(
            HEADER_PAYMENT_SIGNATURE.to_owned(),
            signed_header(
                PAYER_A,
                "0xpidto2",
                "0xsig",
                "10000",
                None,
                Some("pid-to-1"),
            ),
        )],
        ..to_req
    };
    let to_blocked = srv_to_ok
        .handle(&to_retry, |_| async {
            unreachable!("pending payment-identifier must block different nonce")
        })
        .await;
    assert_eq!(to_blocked.status, 402);
    assert_eq!(vc_to_ok.load(Ordering::SeqCst), 0);

    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
    let to_after_ttl = srv_to_ok
        .handle(&to_retry, |_| async {
            HttpResponse {
                status: 200,
                headers: vec![],
                body: b"ok".to_vec(),
            }
        })
        .await;
    assert_eq!(
        to_after_ttl.status, 200,
        "secondary payment-identifier must expire with TTL instead of leaking InFlight"
    );

    // 4. Dropped settle future marks secondary payment-identifier as TTL-bounded Pending.
    struct PauseSettleFacilitator {
        started: Arc<tokio::sync::Notify>,
    }

    impl FacilitatorClient for PauseSettleFacilitator {
        async fn verify(
            &self,
            _req: FacilitatorRequest,
        ) -> Result<VerifyResponse, FacilitatorError> {
            Ok(VerifyResponse {
                is_valid: true,
                invalid_reason: None,
                invalid_message: None,
                payer: Some(PAYER_A.to_owned()),
                extensions: None,
                extra: None,
            })
        }

        async fn settle(
            &self,
            _req: FacilitatorRequest,
        ) -> Result<SettleResponse, FacilitatorError> {
            self.started.notify_one();
            std::future::pending::<()>().await;
            unreachable!("pending never resolves")
        }
    }

    let started = Arc::new(tokio::sync::Notify::new());
    let replay_drop = Arc::new(MemoryReplayStore::with_limits(1, 100));
    let srv_drop = ResourceServer::new_x402(
        settings_with_routes(default_routes()),
        PauseSettleFacilitator {
            started: Arc::clone(&started),
        },
        SharedReplay(Arc::clone(&replay_drop)),
    );
    let drop_req = HttpRequest {
        method: "GET".to_owned(),
        path: "/paid".to_owned(),
        authority: "127.0.0.1:4020".to_owned(),
        headers: vec![(
            HEADER_PAYMENT_SIGNATURE.to_owned(),
            signed_header(
                PAYER_A,
                "0xpiddrop1",
                "0xsig",
                "10000",
                None,
                Some("pid-drop-1"),
            ),
        )],
    };
    tokio::select! {
        _ = srv_drop.handle(&drop_req, |_| async {
            HttpResponse {
                status: 200,
                headers: vec![],
                body: b"ok".to_vec(),
            }
        }) => panic!("settle future should stay pending"),
        _ = started.notified() => {}
    }

    let fac_drop_ok = MockFacilitator::new(FaultMode::Normal);
    let vc_drop_ok = Arc::clone(&fac_drop_ok.verify_calls);
    let srv_drop_ok = ResourceServer::new_x402(
        settings_with_routes(default_routes()),
        fac_drop_ok,
        SharedReplay(Arc::clone(&replay_drop)),
    );
    let drop_retry = HttpRequest {
        headers: vec![(
            HEADER_PAYMENT_SIGNATURE.to_owned(),
            signed_header(
                PAYER_A,
                "0xpiddrop2",
                "0xsig",
                "10000",
                None,
                Some("pid-drop-1"),
            ),
        )],
        ..drop_req
    };
    let drop_blocked = srv_drop_ok
        .handle(&drop_retry, |_| async {
            unreachable!("dropped settle payment-identifier must block different nonce")
        })
        .await;
    assert_eq!(drop_blocked.status, 402);
    assert_eq!(vc_drop_ok.load(Ordering::SeqCst), 0);

    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
    let drop_after_ttl = srv_drop_ok
        .handle(&drop_retry, |_| async {
            HttpResponse {
                status: 200,
                headers: vec![],
                body: b"ok".to_vec(),
            }
        })
        .await;
    assert_eq!(
        drop_after_ttl.status, 200,
        "dropped settle payment-identifier must expire with TTL instead of leaking InFlight"
    );
}

#[test]
fn r4_test9_solana_v0_and_malformed_header_and_compact_u16_vectors() {
    use busbar_auth_x402::scheme::PaymentScheme;
    use busbar_auth_x402::x402::X402V2Scheme;

    let scheme = X402V2Scheme::new();
    let svm_network = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp";
    let svm_fp = "11111111111111111111111111111111";
    let make_svm_hdr = |tx: &[u8]| {
        let mut extra = json::Map::new();
        extra.insert("feePayer".to_owned(), Value::String(svm_fp.to_owned()));
        let mut payload = json::Map::new();
        payload.insert(
            "transaction".to_owned(),
            Value::String(codec::base64_encode(tx)),
        );
        wire::encode_base64_json(&PaymentPayload {
            x402_version: X402_VERSION,
            resource: None,
            accepted: PaymentRequirements {
                scheme: "exact".to_owned(),
                network: svm_network.to_owned(),
                amount: "10000".to_owned(),
                asset: svm_fp.to_owned(),
                pay_to: svm_fp.to_owned(),
                max_timeout_seconds: 60,
                extra: Some(extra),
            },
            payload,
            extensions: None,
        })
        .expect("encode")
    };

    let make_v0_tx = |sig0_byte: u8, with_lut: bool| {
        let mut tx = vec![1u8];
        tx.extend_from_slice(&[sig0_byte; 64]);
        tx.extend_from_slice(&[0x80, 1, 0, 1, 2]);
        tx.extend_from_slice(&[0x11; 32]);
        tx.extend_from_slice(&[0x22; 32]);
        tx.extend_from_slice(&[0x33; 32]);
        tx.extend_from_slice(&[1, 1, 1, 0, 4, 1, 2, 3, 4]);
        if with_lut {
            tx.push(1);
            tx.extend_from_slice(&[0x44; 32]);
            tx.extend_from_slice(&[1, 0, 1, 1]);
        } else {
            tx.push(0);
        }
        tx
    };

    let v0_a = scheme
        .parse_credential(&make_svm_hdr(&make_v0_tx(0x00, true)))
        .expect("valid v0 tx with lookup table");
    let v0_b = scheme
        .parse_credential(&make_svm_hdr(&make_v0_tx(0xaa, true)))
        .expect("valid v0 tx with mutated signature");
    assert_eq!(v0_a.replay_material, v0_b.replay_material);
    assert!(
        scheme
            .parse_credential(&make_svm_hdr(&make_v0_tx(0x00, false)))
            .is_ok(),
        "valid v0 tx without lookup tables must be accepted"
    );

    // Non-canonical signature count [0x81, 0x00].
    let mut noncanon_sig = vec![0x81u8, 0x00];
    noncanon_sig.extend_from_slice(&[0x00; 64]);
    noncanon_sig.extend_from_slice(&[1, 0, 1, 2]);
    noncanon_sig.extend_from_slice(&[0x11; 32]);
    noncanon_sig.extend_from_slice(&[0x22; 32]);
    noncanon_sig.extend_from_slice(&[0x33; 32]);
    noncanon_sig.extend_from_slice(&[1, 1, 1, 0, 1, 0]);

    // sig_count = 0.
    let zero_sig = vec![0u8, 0, 0, 0];

    // sig_count = 32 (kept under 2048B decoded limit so the sig-count check itself rejects it).
    let mut too_many_sigs = vec![32u8];
    too_many_sigs.extend_from_slice(&[0x00; 64]);
    too_many_sigs.extend_from_slice(&[32, 0, 0]);

    // Truncated legacy message (< 3 bytes).
    let mut trunc_legacy = vec![1u8];
    trunc_legacy.extend_from_slice(&[0x00; 64]);
    trunc_legacy.extend_from_slice(&[1, 0]);

    // Legacy header-only without account_keys / blockhash / instructions.
    let mut header_only_legacy = vec![1u8];
    header_only_legacy.extend_from_slice(&[0x00; 64]);
    header_only_legacy.extend_from_slice(&[1, 0, 1]);

    // Truncated v0 message (< 4 bytes).
    let mut trunc_v0 = vec![1u8];
    trunc_v0.extend_from_slice(&[0x00; 64]);
    trunc_v0.extend_from_slice(&[0x80, 1, 0]);

    // v0 missing address_table_lookups count.
    let mut v0_no_lut_count = vec![1u8];
    v0_no_lut_count.extend_from_slice(&[0x00; 64]);
    v0_no_lut_count.extend_from_slice(&[0x80, 1, 0, 1, 2]);
    v0_no_lut_count.extend_from_slice(&[0x11; 32]);
    v0_no_lut_count.extend_from_slice(&[0x22; 32]);
    v0_no_lut_count.extend_from_slice(&[0x33; 32]);
    v0_no_lut_count.extend_from_slice(&[1, 1, 1, 0, 1, 0]);

    // Mismatched header num_required_signatures (legacy & v0).
    let mut mismatch_legacy = valid_solana_tx(0x00, b"test");
    mismatch_legacy[65] = 2;
    let mut mismatch_v0 = make_v0_tx(0x00, false);
    mismatch_v0[66] = 2;

    // Unsupported version prefix 0x81.
    let mut bad_version = make_v0_tx(0x00, false);
    bad_version[65] = 0x81;

    // num_readonly_signed > num_required_signatures.
    let mut bad_ro_signed = valid_solana_tx(0x00, b"test");
    bad_ro_signed[66] = 2;

    // num_keys < num_required_signatures.
    let mut too_few_keys = vec![1u8];
    too_few_keys.extend_from_slice(&[0x00; 64]);
    too_few_keys.extend_from_slice(&[1, 0, 0, 0]);
    too_few_keys.extend_from_slice(&[0x33; 32]);
    too_few_keys.push(0);

    // num_readonly_unsigned > num_keys - num_required_signatures.
    let mut bad_ro_unsigned = valid_solana_tx(0x00, b"test");
    bad_ro_unsigned[67] = 2;

    for (label, bad_tx) in [
        ("non-canonical sig count", noncanon_sig),
        ("zero sig count", zero_sig),
        ("32 sig count", too_many_sigs),
        ("truncated legacy header", trunc_legacy),
        ("legacy header only", header_only_legacy),
        ("truncated v0 header", trunc_v0),
        ("v0 missing lut count", v0_no_lut_count),
        ("legacy header sig mismatch", mismatch_legacy),
        ("v0 header sig mismatch", mismatch_v0),
        ("unsupported version 0x81", bad_version),
        ("readonly_signed > required", bad_ro_signed),
        ("num_keys < required", too_few_keys),
        ("readonly_unsigned > unsigned keys", bad_ro_unsigned),
    ] {
        assert!(
            scheme.parse_credential(&make_svm_hdr(&bad_tx)).is_err(),
            "{label} must be rejected"
        );
    }
}

#[test]
fn r5_red_mark_pending_overwrites_expired_committed_entry() {
    use busbar_auth_x402::resource::ReplayStore;

    let store = MemoryReplayStore::with_limits(1, 100);
    assert!(store.claim("k-exp"));
    store.commit(
        "k-exp",
        SettleResponse {
            success: true,
            error_reason: None,
            error_message: None,
            payer: Some(PAYER_A.to_owned()),
            transaction: TX_HASH.to_owned(),
            network: BASE_SEPOLIA.to_owned(),
            amount: Some("10000".to_owned()),
            extensions: None,
        },
    );
    std::thread::sleep(std::time::Duration::from_millis(1_100));
    store.mark_pending("k-exp");
    assert!(
        !store.claim("k-exp"),
        "mark_pending on an expired Committed entry must overwrite it with a fresh Pending window"
    );
}

#[test]
fn r5_red_outbound_policy_rejects_malformed_max_amount_per_request() {
    let policy = OutboundSettings {
        max_amount_per_request: Some("not-a-number".to_owned()),
        max_session_spend: None,
        allowed_networks: vec![BASE_SEPOLIA.to_owned()],
        allowed_assets: vec![BASE_SEPOLIA_USDC.to_owned()],
        allowed_schemes: vec!["exact".to_owned()],
    };
    let challenge = PaymentRequired {
        x402_version: 2,
        error: None,
        resource: ResourceInfo {
            url: "https://paid.example/tool".to_owned(),
            description: None,
            mime_type: None,
            service_name: None,
            tags: None,
            icon_url: None,
        },
        accepts: vec![evm_offer("10000", None)],
        extensions: None,
    };
    assert!(
        matches!(
            evaluate_outbound_challenge(&policy, &challenge, 0),
            OutboundDecision::Deny(_)
        ),
        "malformed outbound max_amount_per_request must fail closed"
    );
}

#[test]
fn r5_red_canonicalize_non_ascii_eip3009_nonce_preserves_utf8() {
    use busbar_auth_x402::scheme::PaymentScheme;
    use busbar_auth_x402::x402::X402V2Scheme;

    let scheme = X402V2Scheme::new();
    let cred = scheme
        .parse_credential(&signed_header(
            PAYER_A,
            "0xAé",
            "0xdeadbeef",
            "10000",
            None,
            None,
        ))
        .expect("valid non-hex UTF-8 nonce");
    assert!(
        cred.replay_material.ends_with(":0xaé"),
        "non-ASCII UTF-8 nonce must preserve UTF-8 rather than mojibake: {}",
        cred.replay_material
    );
}

#[test]
fn r6_red_cors_default_and_omitted_json_use_schema_max_age_600() {
    assert_eq!(CorsSettings::default().max_age_s, 600);
    let parsed = Settings::parse(br#"{"facilitator_url":"https://fac.example"}"#).expect("parse");
    assert_eq!(parsed.cors.max_age_s, 600);
}

#[test]
fn r6_red_build_receipt_bounds_payment_response_size() {
    use busbar_auth_x402::scheme::PaymentScheme;
    use busbar_auth_x402::x402::X402V2Scheme;

    let mut ext = json::Map::new();
    ext.insert("blob".to_owned(), Value::String("A".repeat(12_000)));
    let settle = SettleResponse {
        success: true,
        error_reason: None,
        error_message: None,
        payer: Some(PAYER_A.to_owned()),
        transaction: TX_HASH.to_owned(),
        network: BASE_SEPOLIA.to_owned(),
        amount: Some("10000".to_owned()),
        extensions: Some(ext),
    };
    let scheme = X402V2Scheme::new();
    assert!(
        scheme.build_receipt(&settle).is_err(),
        "oversized SettleResponse must not produce an unbounded PAYMENT-RESPONSE header"
    );
}

#[tokio::test]
async fn r6_red_facilitator_reasons_sanitized_and_empty_falls_back() {
    struct CustomReasonFac {
        verify_reason: Option<String>,
        settle_reason: Option<String>,
        settle_ext_blob: Option<String>,
    }

    impl FacilitatorClient for CustomReasonFac {
        async fn verify(
            &self,
            _req: FacilitatorRequest,
        ) -> Result<VerifyResponse, FacilitatorError> {
            if let Some(ref reason) = self.verify_reason {
                return Ok(VerifyResponse {
                    is_valid: false,
                    invalid_reason: Some(reason.clone()),
                    invalid_message: None,
                    payer: None,
                    extensions: None,
                    extra: None,
                });
            }
            Ok(VerifyResponse {
                is_valid: true,
                invalid_reason: None,
                invalid_message: None,
                payer: Some(PAYER_A.to_owned()),
                extensions: None,
                extra: None,
            })
        }

        async fn settle(
            &self,
            req: FacilitatorRequest,
        ) -> Result<SettleResponse, FacilitatorError> {
            let extensions = self.settle_ext_blob.as_ref().map(|b| {
                let mut m = json::Map::new();
                m.insert("leak".to_owned(), Value::String(b.clone()));
                m
            });
            Ok(SettleResponse {
                success: false,
                error_reason: self.settle_reason.clone(),
                error_message: Some("SECRET_FACILITATOR_DIAGNOSTIC".to_owned()),
                payer: Some("secret-payer".to_owned()),
                transaction: String::new(),
                network: req.payment_requirements.network,
                amount: None,
                extensions,
            })
        }
    }

    // 1. Empty verify invalid_reason falls back to default message.
    let srv_empty_v = ResourceServer::new_x402(
        settings_with_routes(default_routes()),
        CustomReasonFac {
            verify_reason: Some(String::new()),
            settle_reason: None,
            settle_ext_blob: None,
        },
        MemoryReplayStore::new(),
    );
    let sig1 = signed_header(PAYER_A, "0x01", "0xsig1", "10000", None, None);
    let resp1 = srv_empty_v
        .handle(
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/paid".to_owned(),
                authority: "127.0.0.1:4020".to_owned(),
                headers: vec![(HEADER_PAYMENT_SIGNATURE.to_owned(), sig1)],
            },
            |_| async { unreachable!("verify failed") },
        )
        .await;
    assert_eq!(resp1.status, 402);
    let body1 = String::from_utf8_lossy(&resp1.body);
    assert!(
        body1.contains("payment verification failed"),
        "empty invalidReason must fall back to default message, got {body1}"
    );

    // 2. Oversized/credential-echoing verify invalid_reason is sanitized and bounded.
    let leaky = format!("Bearer secret-token-{}", "x".repeat(500));
    let srv_leaky_v = ResourceServer::new_x402(
        settings_with_routes(default_routes()),
        CustomReasonFac {
            verify_reason: Some(leaky),
            settle_reason: None,
            settle_ext_blob: None,
        },
        MemoryReplayStore::new(),
    );
    let sig2 = signed_header(PAYER_A, "0x02", "0xsig2", "10000", None, None);
    let resp2 = srv_leaky_v
        .handle(
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/paid".to_owned(),
                authority: "127.0.0.1:4020".to_owned(),
                headers: vec![(HEADER_PAYMENT_SIGNATURE.to_owned(), sig2)],
            },
            |_| async { unreachable!("verify failed") },
        )
        .await;
    assert_eq!(resp2.status, 402);
    let body2 = String::from_utf8_lossy(&resp2.body);
    assert!(
        !body2.contains("secret-token"),
        "untrusted oversized facilitator invalidReason must not be reflected in 402 body: {body2}"
    );

    // 3. Failed settle with empty error_reason + secret diagnostics/oversized extensions
    // falls back to default message and emits sanitized bounded PAYMENT-RESPONSE.
    let srv_fail_s = ResourceServer::new_x402(
        settings_with_routes(default_routes()),
        CustomReasonFac {
            verify_reason: None,
            settle_reason: Some(String::new()),
            settle_ext_blob: Some("Z".repeat(12_000)),
        },
        MemoryReplayStore::new(),
    );
    let sig3 = signed_header(PAYER_A, "0x03", "0xsig3", "10000", None, None);
    let resp3 = srv_fail_s
        .handle(
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/paid".to_owned(),
                authority: "127.0.0.1:4020".to_owned(),
                headers: vec![(HEADER_PAYMENT_SIGNATURE.to_owned(), sig3)],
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
    assert_eq!(resp3.status, 402);
    let body3 = String::from_utf8_lossy(&resp3.body);
    assert!(
        body3.contains("payment settlement failed"),
        "empty settle errorReason must fall back, got {body3}"
    );
    let receipt_hdr = resp3
        .header(HEADER_PAYMENT_RESPONSE)
        .expect("sanitized failed PAYMENT-RESPONSE");
    assert!(
        receipt_hdr.len() <= wire::MAX_PAYMENT_REQUIRED_HEADER_BYTES,
        "PAYMENT-RESPONSE must be bounded, got {} bytes",
        receipt_hdr.len()
    );
    let decoded = codec::base64_decode(receipt_hdr.as_bytes()).expect("decode failed receipt");
    let parsed: SettleResponse = json::parse(&decoded).expect("parse failed receipt");
    assert!(!parsed.success);
    assert!(parsed.error_message.is_none());
    assert!(parsed.extensions.is_none());
    assert!(parsed.payer.is_none());
}

#[tokio::test]
async fn r6_red_unpaid_head_on_post_only_route_returns_405() {
    let mut routes = default_routes();
    routes[0].methods = vec!["POST".to_owned()];
    let server = ResourceServer::new_x402(
        settings_with_routes(routes),
        MockFacilitator::new(FaultMode::Normal),
        MemoryReplayStore::new(),
    );
    let resp = server
        .handle(
            &HttpRequest {
                method: "HEAD".to_owned(),
                path: "/paid".to_owned(),
                authority: "127.0.0.1:4020".to_owned(),
                headers: vec![],
            },
            |_| async { unreachable!("unpaid HEAD on POST-only route must not run handler") },
        )
        .await;
    assert_eq!(resp.status, 405);
    assert!(resp.body.is_empty());
    assert_eq!(resp.header("allow"), Some("POST"));
}

#[test]
fn r6_red_eip3009_replay_key_scopes_per_erc20_asset() {
    use busbar_auth_x402::scheme::PaymentScheme;
    use busbar_auth_x402::x402::X402V2Scheme;

    let eurc_asset = "0x1111111111111111111111111111111111111111";
    let mut payload_map = json::Map::new();
    payload_map.insert(
        "signature".to_owned(),
        Value::String("0xdeadbeef".to_owned()),
    );
    payload_map.insert(
        "authorization".to_owned(),
        json::json!({
            "from": PAYER_A,
            "to": PAY_TO,
            "value": "10000",
            "validAfter": "1700000000",
            "validBefore": "1900000000",
            "nonce": "0x01",
        }),
    );
    let usdc_hdr = wire::encode_base64_json(&PaymentPayload {
        x402_version: X402_VERSION,
        resource: None,
        accepted: evm_offer("10000", None),
        payload: payload_map.clone(),
        extensions: None,
    })
    .expect("encode usdc");
    let mut eurc_offer = evm_offer("10000", None);
    eurc_offer.asset = eurc_asset.to_owned();
    let eurc_hdr = wire::encode_base64_json(&PaymentPayload {
        x402_version: X402_VERSION,
        resource: None,
        accepted: eurc_offer,
        payload: payload_map,
        extensions: None,
    })
    .expect("encode eurc");

    let scheme = X402V2Scheme::new();
    let c1 = scheme.parse_credential(&usdc_hdr).expect("usdc");
    let c2 = scheme.parse_credential(&eurc_hdr).expect("eurc");
    assert_ne!(
        c1.replay_material, c2.replay_material,
        "EIP-3009 replay key must include asset so distinct ERC-20 tokens do not collide"
    );
}

#[test]
fn r6_red_evaluate_outbound_rejects_non_canonical_max_session_spend() {
    for bad in ["+100000", "00100000", "0"] {
        let policy = OutboundSettings {
            max_amount_per_request: None,
            max_session_spend: Some(bad.to_owned()),
            allowed_networks: vec![BASE_SEPOLIA.to_owned()],
            allowed_assets: vec![BASE_SEPOLIA_USDC.to_owned()],
            allowed_schemes: vec!["exact".to_owned()],
        };
        let challenge = PaymentRequired {
            x402_version: 2,
            error: None,
            resource: ResourceInfo {
                url: "https://paid.example/tool".to_owned(),
                description: None,
                mime_type: None,
                service_name: None,
                tags: None,
                icon_url: None,
            },
            accepts: vec![evm_offer("10000", None)],
            extensions: None,
        };
        assert!(
            matches!(
                evaluate_outbound_challenge(&policy, &challenge, 0),
                OutboundDecision::Deny(_)
            ),
            "non-canonical max_session_spend={bad:?} must fail closed"
        );
    }
}

#[tokio::test]
async fn r6_red_malformed_payload_resource_returns_400_with_zero_facilitator_calls() {
    let fac = MockFacilitator::new(FaultMode::Normal);
    let verify_calls = Arc::clone(&fac.verify_calls);
    let server = ResourceServer::new_x402(
        settings_with_routes(default_routes()),
        fac,
        MemoryReplayStore::new(),
    );
    let sig = signed_header(
        PAYER_A,
        "0x09",
        "0xsig9",
        "10000",
        Some("not-a-valid-http-url"),
        None,
    );
    let resp = server
        .handle(
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/paid".to_owned(),
                authority: "127.0.0.1:4020".to_owned(),
                headers: vec![(HEADER_PAYMENT_SIGNATURE.to_owned(), sig)],
            },
            |_| async { unreachable!("malformed resource must fail 400") },
        )
        .await;
    assert_eq!(resp.status, 400);
    assert_eq!(verify_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn r6_red_validate_requirements_rejects_control_chars_and_unknown_transfer_method() {
    let mut bad_asset = evm_offer("10000", None);
    bad_asset.asset = "0x036CbD53842c5426634e7929541eC2318f3dCF7e\r\nX-Inject: 1".to_owned();
    assert!(wire::validate_requirements(&bad_asset).is_err());

    let mut bad_payto = evm_offer("10000", None);
    bad_payto.pay_to = "0x209693Bc6afc0C5328bA36FaF03C514EF312287C bad".to_owned();
    assert!(wire::validate_requirements(&bad_payto).is_err());

    let mut bad_method = evm_offer("10000", None);
    bad_method.extra.as_mut().expect("extra").insert(
        "assetTransferMethod".to_owned(),
        Value::String("unknown-method".to_owned()),
    );
    assert!(wire::validate_requirements(&bad_method).is_err());
}

#[test]
fn r6_red_canonicalize_path_normalizes_backslashes() {
    use busbar_auth_x402::resource::canonicalize_path;

    assert_eq!(canonicalize_path("/\\paid"), "/paid");
    assert_eq!(canonicalize_path("/public\\..\\paid"), "/paid");
    assert_eq!(canonicalize_path("/%5cpaid"), "/paid");
}

#[tokio::test]
async fn r6_red_challenge_url_fallback_matches_verification_on_long_subpath() {
    let server = ResourceServer::new_x402(
        settings_with_routes(default_routes()),
        MockFacilitator::new(FaultMode::Normal),
        MemoryReplayStore::new(),
    );
    let long_path = format!("/paid/{}", "a".repeat(2_060));
    let unpaid = server
        .handle(
            &HttpRequest {
                method: "GET".to_owned(),
                path: long_path.clone(),
                authority: "127.0.0.1:4020".to_owned(),
                headers: vec![],
            },
            |_| async { unreachable!("unpaid") },
        )
        .await;
    assert_eq!(unpaid.status, 402);
    let ch_hdr = unpaid
        .header(HEADER_PAYMENT_REQUIRED)
        .expect("PAYMENT-REQUIRED");
    let ch_bytes = codec::base64_decode(ch_hdr.as_bytes()).expect("decode challenge");
    let ch: PaymentRequired = json::parse(&ch_bytes).expect("parse challenge");

    // Compliant client echoes PAYMENT-REQUIRED.resource.url verbatim.
    let sig = signed_header(
        PAYER_A,
        "0x0a",
        "0xsig0a",
        "10000",
        Some(&ch.resource.url),
        None,
    );
    let paid = server
        .handle(
            &HttpRequest {
                method: "GET".to_owned(),
                path: long_path,
                authority: "127.0.0.1:4020".to_owned(),
                headers: vec![(HEADER_PAYMENT_SIGNATURE.to_owned(), sig)],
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
    assert_eq!(
        paid.status, 200,
        "echoing PAYMENT-REQUIRED.resource.url must succeed rather than loop in 402"
    );
}

#[tokio::test]
async fn r6_red_payer_validation_rejects_oversized_and_anonymous_and_invalid_solana_payer() {
    struct BadPayerFac {
        payer: String,
    }

    impl FacilitatorClient for BadPayerFac {
        async fn verify(
            &self,
            _req: FacilitatorRequest,
        ) -> Result<VerifyResponse, FacilitatorError> {
            Ok(VerifyResponse {
                is_valid: true,
                invalid_reason: None,
                invalid_message: None,
                payer: Some(self.payer.clone()),
                extensions: None,
                extra: None,
            })
        }

        async fn settle(
            &self,
            req: FacilitatorRequest,
        ) -> Result<SettleResponse, FacilitatorError> {
            Ok(SettleResponse {
                success: true,
                error_reason: None,
                error_message: None,
                payer: Some(self.payer.clone()),
                transaction: TX_HASH.to_owned(),
                network: req.payment_requirements.network,
                amount: Some("10000".to_owned()),
                extensions: None,
            })
        }
    }

    let svm_network = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp";
    let svm_fp = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin";
    let wsol_mint = "So11111111111111111111111111111111111111112";
    let mut svm_extra = json::Map::new();
    svm_extra.insert("feePayer".to_owned(), Value::String(svm_fp.to_owned()));
    let svm_offer = PaymentRequirements {
        scheme: "exact".to_owned(),
        network: svm_network.to_owned(),
        amount: "10000".to_owned(),
        asset: wsol_mint.to_owned(),
        pay_to: svm_fp.to_owned(),
        max_timeout_seconds: 60,
        extra: Some(svm_extra),
    };
    let svm_route = RoutePolicy {
        path_prefix: "/svm".to_owned(),
        methods: vec!["GET".to_owned()],
        resource: ResourceInfo {
            url: "http://127.0.0.1:4020/svm".to_owned(),
            description: None,
            mime_type: None,
            service_name: None,
            tags: None,
            icon_url: None,
        },
        accepts: vec![svm_offer.clone()],
    };
    let mut raw_tx = vec![1u8];
    raw_tx.extend_from_slice(&[0x00; 64]);
    raw_tx.extend_from_slice(&[1, 0, 1, 2]);
    raw_tx.extend_from_slice(&[0x11; 32]);
    raw_tx.extend_from_slice(&[0x22; 32]);
    raw_tx.extend_from_slice(&[0x33; 32]);
    raw_tx.extend_from_slice(&[1, 1, 1, 0, 4, 1, 2, 3, 4]);
    let mut payload_map = json::Map::new();
    payload_map.insert(
        "transaction".to_owned(),
        Value::String(codec::base64_encode(&raw_tx)),
    );
    let svm_sig = wire::encode_base64_json(&PaymentPayload {
        x402_version: X402_VERSION,
        resource: None,
        accepted: svm_offer,
        payload: payload_map,
        extensions: None,
    })
    .expect("encode svm");

    for bad_payer in [
        "anonymous-payer".to_owned(),
        "not-a-solana-pubkey".to_owned(),
        "A".repeat(200),
    ] {
        let srv = ResourceServer::new_x402(
            settings_with_routes(vec![svm_route.clone()]),
            BadPayerFac { payer: bad_payer },
            MemoryReplayStore::new(),
        );
        let resp = srv
            .handle(
                &HttpRequest {
                    method: "GET".to_owned(),
                    path: "/svm".to_owned(),
                    authority: "127.0.0.1:4020".to_owned(),
                    headers: vec![(HEADER_PAYMENT_SIGNATURE.to_owned(), svm_sig.clone())],
                },
                |_| async { unreachable!("invalid solana payer must be rejected before handler") },
            )
            .await;
        assert_eq!(resp.status, 402);
    }
}

#[test]
fn r6_red_memory_replay_store_caps_total_key_bytes() {
    use busbar_auth_x402::resource::{ReplayClaimError, ReplayStore};

    let store = MemoryReplayStore::with_limits(300, 100_000);
    // Insert 4 KiB keys until the 16 MiB key-byte budget is exhausted (< 100_000 entries).
    let mut hit_unavailable = false;
    for i in 0..5_000usize {
        let key = format!("k:{i:06}:{}", "x".repeat(4_096));
        match store.claim_pair_checked(&key, None) {
            Ok(()) => {}
            Err(ReplayClaimError::Unavailable(_)) => {
                hit_unavailable = true;
                break;
            }
            Err(ReplayClaimError::Conflict(_)) => panic!("unique key must not conflict"),
        }
    }
    assert!(
        hit_unavailable,
        "MemoryReplayStore must fail closed with Unavailable when key-byte budget is exceeded"
    );
}

#[tokio::test]
async fn r6_cov_upfront_failures_replay_and_non_head_405() {
    // 1. Non-HEAD disallowed method (DELETE) returns 405 with Allow header.
    let srv_m = ResourceServer::new_x402(
        settings_with_routes(default_routes()),
        MockFacilitator::new(FaultMode::Normal),
        MemoryReplayStore::new(),
    );
    let del_resp = srv_m
        .handle(
            &HttpRequest {
                method: "DELETE".to_owned(),
                path: "/paid".to_owned(),
                authority: "127.0.0.1:4020".to_owned(),
                headers: vec![],
            },
            |_| async { unreachable!("DELETE must be rejected with 405") },
        )
        .await;
    assert_eq!(del_resp.status, 405);
    assert_eq!(del_resp.header("allow"), Some("GET, POST"));

    // 2. Upfront flow aborts before handler on settlement failure (SettleReject / SettlePending).
    for mode in [FaultMode::SettleReject, FaultMode::SettlePending] {
        let srv_u = ResourceServer::new_x402(
            settings_with_routes(default_routes()),
            MockFacilitator::new(mode),
            MemoryReplayStore::new(),
        );
        let sig = signed_header_with_flow(
            PAYER_A,
            "0xupf1",
            "0xsigupf1",
            "10000",
            Some("upfront"),
            None,
            None,
        );
        let resp = srv_u
            .handle(
                &HttpRequest {
                    method: "GET".to_owned(),
                    path: "/upfront".to_owned(),
                    authority: "127.0.0.1:4020".to_owned(),
                    headers: vec![(HEADER_PAYMENT_SIGNATURE.to_owned(), sig)],
                },
                |_| async { unreachable!("failed upfront settle must not execute handler") },
            )
            .await;
        assert_eq!(resp.status, 402);
        assert!(resp.header(HEADER_PAYMENT_RESPONSE).is_some());
    }

    // 3. Upfront flow blocks replay of a settled 200 OK credential.
    let srv_rep = ResourceServer::new_x402(
        settings_with_routes(default_routes()),
        MockFacilitator::new(FaultMode::Normal),
        MemoryReplayStore::new(),
    );
    let sig_ok = signed_header_with_flow(
        PAYER_A,
        "0xupf2",
        "0xsigupf2",
        "10000",
        Some("upfront"),
        None,
        None,
    );
    let req_ok = HttpRequest {
        method: "GET".to_owned(),
        path: "/upfront".to_owned(),
        authority: "127.0.0.1:4020".to_owned(),
        headers: vec![(HEADER_PAYMENT_SIGNATURE.to_owned(), sig_ok)],
    };
    let first = srv_rep
        .handle(&req_ok, |_| async {
            HttpResponse {
                status: 200,
                headers: vec![],
                body: b"upfront-ok".to_vec(),
            }
        })
        .await;
    assert_eq!(first.status, 200);
    assert!(first.header(HEADER_PAYMENT_RESPONSE).is_some());

    let replay = srv_rep
        .handle(&req_ok, |_| async {
            unreachable!("replayed upfront payment must not run handler")
        })
        .await;
    assert_eq!(replay.status, 402);
}

#[test]
fn r6_cov_receipt_budget_purge_scans_past_64_receiptless_expired_entries() {
    use busbar_auth_x402::resource::ReplayStore;

    let store = MemoryReplayStore::with_limits(2, 5_000);
    // Reserve the InFlight key up front so claim() never pre-evicts expired entries later.
    assert!(store.claim("after-80-pending"));
    // Insert 80 receiptless Pending entries (> PURGE_BUDGET = 64) at the head of expiry.
    for i in 0..80usize {
        let key = format!("pending-head:{i}");
        assert!(store.claim(&key));
        store.mark_pending(&key);
    }
    let resp = SettleResponse {
        success: true,
        error_reason: None,
        error_message: Some("r".repeat(7_800)),
        payer: Some(PAYER_A.to_owned()),
        transaction: TX_HASH.to_owned(),
        network: BASE_SEPOLIA.to_owned(),
        amount: Some("10000".to_owned()),
        extensions: None,
    };
    let mut filled = 0usize;
    for i in 0..3_000usize {
        let key = format!("rcpt:{i}");
        assert!(store.claim(&key));
        store.commit(&key, resp.clone());
        if store.get_committed(&key).is_none() {
            break;
        }
        filled += 1;
    }
    assert!(filled > 0 && filled < 3_000);
    std::thread::sleep(std::time::Duration::from_millis(2_200));
    store.commit("after-80-pending", resp);
    assert!(
        store.get_committed("after-80-pending").is_some(),
        "receipt-budget purge must scan past >64 expired receiptless entries to reclaim receipt room"
    );
}
