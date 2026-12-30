// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Verifies the pluggable HTTP 402 [`PaymentScheme`] seam across x402 v2 and a reference
//! RFC 7235 Machine Payments Protocol (MPP) adapter without changing gateway orchestration.

#![forbid(unsafe_code)]

use std::sync::Arc;

use busbar_auth_x402::resource::{
    FacilitatorClient, FacilitatorError, HttpRequest, HttpResponse, MemoryReplayStore,
    ResourceServer,
};
use busbar_auth_x402::scheme::{
    ChallengeHeader, MatchedRequirement, ParsedCredential, PaymentFlow, PaymentScheme,
    ReceiptHeader, SchemeError, SchemeRegistry,
};
use busbar_auth_x402::settings::{CorsSettings, RoutePolicy, Settings};
use busbar_auth_x402::wire::{
    FacilitatorRequest, PaymentRequirements, ResourceInfo, SettleResponse, VerifyResponse,
};
use busbar_auth_x402::x402::{X402_SCHEME_ID, X402V2Scheme};
use busbar_plugin_sdk::codec;
use busbar_plugin_sdk::json::{self, Value};

/// Minimal reference RFC 7235 Machine Payments Protocol (MPP) adapter proving the scheme seam
/// accommodates non-x402 HTTP 402 protocols (`WWW-Authenticate: Payment ...`,
/// `Authorization: Payment ...`, `Payment-Receipt`) with zero changes to `ResourceServer`.
struct MockMppScheme;

impl PaymentScheme for MockMppScheme {
    fn id(&self) -> &'static str {
        "mpp"
    }

    fn credential_header(&self) -> &'static str {
        "authorization"
    }

    fn challenge_header(&self) -> &'static str {
        "WWW-Authenticate"
    }

    fn receipt_header(&self) -> &'static str {
        "Payment-Receipt"
    }

    fn build_challenge(
        &self,
        resource_url: &str,
        route: &RoutePolicy,
        _reason: Option<&str>,
    ) -> Result<ChallengeHeader, SchemeError> {
        let offer = route
            .accepts
            .first()
            .ok_or(SchemeError::Internal("no payment offer"))?;
        Ok(ChallengeHeader {
            name: "WWW-Authenticate",
            value: format!(
                "Payment realm=\"{resource_url}\", method=\"{}\", amount=\"{}\", currency=\"{}\"",
                offer.scheme, offer.amount, offer.asset
            ),
        })
    }

    fn parse_credential(&self, raw_header: &str) -> Result<ParsedCredential, SchemeError> {
        let token = raw_header
            .strip_prefix("Payment ")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or(SchemeError::MalformedCredential(
                "Authorization header must use Payment scheme",
            ))?;
        let raw = codec::base64_decode(token.as_bytes()).ok_or(
            SchemeError::MalformedCredential("MPP credential not base64"),
        )?;
        let val = json::parse_value(&raw)
            .map_err(|_| SchemeError::MalformedCredential("MPP credential not JSON"))?;
        let obj = val.as_object().ok_or(SchemeError::MalformedCredential(
            "MPP credential not object",
        ))?;
        let amount = obj
            .get("amount")
            .and_then(Value::as_str)
            .ok_or(SchemeError::MalformedCredential("missing amount"))?
            .to_owned();
        let receipt_id = obj
            .get("id")
            .and_then(Value::as_str)
            .ok_or(SchemeError::MalformedCredential("missing id"))?
            .to_owned();
        let payer = obj.get("payer").and_then(Value::as_str).map(str::to_owned);
        Ok(ParsedCredential {
            adapter: "mpp",
            payment_scheme: "exact".to_owned(),
            network: "eip155:84532".to_owned(),
            asset: "0x036CbD53842c5426634e7929541eC2318f3dCF7e".to_owned(),
            pay_to: "0x209693Bc6afc0C5328bA36FaF03C514EF312287C".to_owned(),
            amount,
            payer_hint: payer,
            resource_url: None,
            replay_material: format!("mpp:{receipt_id}"),
            idempotency_id: Some(receipt_id),
            raw_json: json::to_vec(&json::json!({
                "x402Version": 2,
                "accepted": {
                    "scheme": "exact",
                    "network": "eip155:84532",
                    "amount": "10000",
                    "asset": "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
                    "payTo": "0x209693Bc6afc0C5328bA36FaF03C514EF312287C",
                    "maxTimeoutSeconds": 60,
                    "extra": {"name": "USDC", "version": "2"}
                },
                "payload": {"signature": "0xdeadbeef"}
            }))
            .map_err(|_| SchemeError::Internal("encode failed"))?,
        })
    }

    fn match_requirement(
        &self,
        cred: &ParsedCredential,
        route: &RoutePolicy,
        _canonical_resource_url: &str,
    ) -> Result<MatchedRequirement, SchemeError> {
        let offer = route
            .accepts
            .iter()
            .find(|o| o.amount == cred.amount && o.network == cred.network)
            .ok_or(SchemeError::RequirementMismatch(
                "MPP credential does not match route offer",
            ))?;
        Ok(MatchedRequirement {
            requirement: offer.clone(),
            flow: PaymentFlow::Authorization,
        })
    }

    fn build_receipt(&self, settlement: &SettleResponse) -> Result<ReceiptHeader, SchemeError> {
        Ok(ReceiptHeader {
            name: "Payment-Receipt",
            value: format!(
                "tx={}, network={}, success={}",
                settlement.transaction, settlement.network, settlement.success
            ),
        })
    }
}

struct OkFacilitator;

impl FacilitatorClient for OkFacilitator {
    async fn verify(&self, req: FacilitatorRequest) -> Result<VerifyResponse, FacilitatorError> {
        if req.payment_payload.payload.is_empty() {
            return Err(FacilitatorError::Protocol(
                "facilitator received empty payment payload",
            ));
        }
        Ok(VerifyResponse {
            is_valid: true,
            invalid_reason: None,
            invalid_message: None,
            payer: Some("payer-mpp-1".to_owned()),
            extensions: None,
            extra: None,
        })
    }

    async fn settle(&self, req: FacilitatorRequest) -> Result<SettleResponse, FacilitatorError> {
        Ok(SettleResponse {
            success: true,
            error_reason: None,
            error_message: None,
            payer: Some("payer-mpp-1".to_owned()),
            transaction: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                .to_owned(),
            network: req.payment_requirements.network,
            amount: Some(req.payment_requirements.amount),
            extensions: None,
        })
    }
}

fn sample_settings() -> Settings {
    let mut extra = json::Map::new();
    extra.insert("name".to_owned(), Value::String("USDC".to_owned()));
    extra.insert("version".to_owned(), Value::String("2".to_owned()));
    Settings {
        scheme: "x402".to_owned(),
        facilitator_url: "http://127.0.0.1:4021".to_owned(),
        facilitator_api_prefix: "/v2/x402".to_owned(),
        facilitator_auth_secret: None,
        replay_ttl_s: 300,
        routes: vec![RoutePolicy {
            path_prefix: "/paid".to_owned(),
            methods: vec!["GET".to_owned()],
            resource: ResourceInfo {
                url: "https://api.example/paid".to_owned(),
                description: Some("Paid resource".to_owned()),
                mime_type: Some("application/json".to_owned()),
                service_name: None,
                tags: None,
                icon_url: None,
            },
            accepts: vec![PaymentRequirements {
                scheme: "exact".to_owned(),
                network: "eip155:84532".to_owned(),
                amount: "10000".to_owned(),
                asset: "0x036CbD53842c5426634e7929541eC2318f3dCF7e".to_owned(),
                pay_to: "0x209693Bc6afc0C5328bA36FaF03C514EF312287C".to_owned(),
                max_timeout_seconds: 60,
                extra: Some(extra),
            }],
        }],
        cors: CorsSettings::default(),
        outbound: None,
    }
}

#[tokio::test]
async fn registry_supports_both_x402_and_mpp_adapters() {
    let mut reg = SchemeRegistry::new();
    reg.register(Arc::new(X402V2Scheme::new()));
    reg.register(Arc::new(MockMppScheme));

    assert_eq!(reg.ids(), vec!["mpp", X402_SCHEME_ID]);
    assert!(reg.get("x402").is_some());
    assert!(reg.get("mpp").is_some());
    assert!(reg.get("unknown").is_none());

    let mpp = reg.get("mpp").expect("mpp registered");
    let server = ResourceServer::with_scheme(
        sample_settings(),
        mpp,
        OkFacilitator,
        MemoryReplayStore::new(),
    );

    // Unpaid request receives RFC 7235 WWW-Authenticate: Payment challenge on HTTP 402.
    let unpaid = HttpRequest {
        method: "GET".to_owned(),
        path: "/paid".to_owned(),
        authority: "api.example".to_owned(),
        headers: vec![],
    };
    let challenge = server
        .handle(&unpaid, |_| async {
            HttpResponse {
                status: 200,
                headers: vec![],
                body: b"secret".to_vec(),
            }
        })
        .await;
    assert_eq!(challenge.status, 402);
    let www_auth = challenge
        .header("WWW-Authenticate")
        .expect("WWW-Authenticate header");
    assert!(www_auth.starts_with("Payment "));
    assert!(www_auth.contains("amount=\"10000\""));

    // Paid retry with Authorization: Payment succeeds and receives Payment-Receipt.
    let cred =
        codec::base64_encode(br#"{"amount":"10000","id":"mpp-order-1","payer":"payer-mpp-1"}"#);
    let paid = HttpRequest {
        method: "GET".to_owned(),
        path: "/paid".to_owned(),
        authority: "api.example".to_owned(),
        headers: vec![("Authorization".to_owned(), format!("Payment {cred}"))],
    };
    let ok = server
        .handle(&paid, |_| async {
            HttpResponse {
                status: 200,
                headers: vec![("content-type".to_owned(), "application/json".to_owned())],
                body: br#"{"delivered":true}"#.to_vec(),
            }
        })
        .await;
    assert_eq!(ok.status, 200);
    assert_eq!(ok.body, br#"{"delivered":true}"#);
    let receipt = ok.header("Payment-Receipt").expect("Payment-Receipt");
    assert!(receipt.contains("success=true"));
    assert_eq!(ok.header("cache-control"), Some("private, no-store"));

    // Replay of the same MPP credential is rejected with 402.
    let replay = server
        .handle(&paid, |_| async {
            HttpResponse {
                status: 200,
                headers: vec![],
                body: b"double-delivery".to_vec(),
            }
        })
        .await;
    assert_eq!(replay.status, 402);
}

struct NativeMppScheme;

impl PaymentScheme for NativeMppScheme {
    fn id(&self) -> &'static str {
        "mpp"
    }

    fn credential_header(&self) -> &'static str {
        "authorization"
    }

    fn challenge_header(&self) -> &'static str {
        "WWW-Authenticate"
    }

    fn receipt_header(&self) -> &'static str {
        "Payment-Receipt"
    }

    fn build_challenge(
        &self,
        resource_url: &str,
        route: &RoutePolicy,
        _reason: Option<&str>,
    ) -> Result<ChallengeHeader, SchemeError> {
        let offer = route
            .accepts
            .first()
            .ok_or(SchemeError::Internal("no payment offer"))?;
        Ok(ChallengeHeader {
            name: "WWW-Authenticate",
            value: format!(
                "Payment realm=\"{resource_url}\", method=\"{}\", amount=\"{}\"",
                offer.scheme, offer.amount
            ),
        })
    }

    fn parse_credential(&self, raw_header: &str) -> Result<ParsedCredential, SchemeError> {
        let token = raw_header
            .strip_prefix("Payment ")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or(SchemeError::MalformedCredential(
                "Authorization header must use Payment scheme",
            ))?;
        let raw = codec::base64_decode(token.as_bytes()).ok_or(
            SchemeError::MalformedCredential("MPP credential not base64"),
        )?;
        let val = json::parse_value(&raw)
            .map_err(|_| SchemeError::MalformedCredential("MPP credential not JSON"))?;
        let obj = val.as_object().ok_or(SchemeError::MalformedCredential(
            "MPP credential not object",
        ))?;
        let amount = obj
            .get("amount")
            .and_then(Value::as_str)
            .ok_or(SchemeError::MalformedCredential("missing amount"))?
            .to_owned();
        let receipt_id = obj
            .get("id")
            .and_then(Value::as_str)
            .ok_or(SchemeError::MalformedCredential("missing id"))?
            .to_owned();
        Ok(ParsedCredential {
            adapter: "mpp",
            payment_scheme: "exact".to_owned(),
            network: "eip155:84532".to_owned(),
            asset: "0x036CbD53842c5426634e7929541eC2318f3dCF7e".to_owned(),
            pay_to: "0x209693Bc6afc0C5328bA36FaF03C514EF312287C".to_owned(),
            amount,
            payer_hint: Some("payer-mpp-1".to_owned()),
            resource_url: None,
            replay_material: format!("mpp:{receipt_id}"),
            idempotency_id: Some(receipt_id),
            raw_json: raw.as_slice().to_vec(),
        })
    }

    fn match_requirement(
        &self,
        cred: &ParsedCredential,
        route: &RoutePolicy,
        _canonical_resource_url: &str,
    ) -> Result<MatchedRequirement, SchemeError> {
        let offer = route
            .accepts
            .iter()
            .find(|o| o.amount == cred.amount && o.network == cred.network)
            .ok_or(SchemeError::RequirementMismatch(
                "MPP credential does not match route offer",
            ))?;
        Ok(MatchedRequirement {
            requirement: offer.clone(),
            flow: PaymentFlow::Authorization,
        })
    }

    fn build_receipt(&self, settlement: &SettleResponse) -> Result<ReceiptHeader, SchemeError> {
        Ok(ReceiptHeader {
            name: "Payment-Receipt",
            value: format!(
                "tx={}, success={}",
                settlement.transaction, settlement.success
            ),
        })
    }
}

#[tokio::test]
async fn mpp_adapter_with_native_non_x402_raw_json_succeeds() {
    let server = ResourceServer::with_scheme(
        sample_settings(),
        Arc::new(NativeMppScheme),
        OkFacilitator,
        MemoryReplayStore::new(),
    );

    let unpaid = server
        .handle(
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/paid".to_owned(),
                authority: "api.example".to_owned(),
                headers: vec![],
            },
            |_| async { unreachable!("unpaid must not run handler") },
        )
        .await;
    assert_eq!(unpaid.status, 402);
    let unpaid_body = String::from_utf8_lossy(&unpaid.body);
    assert!(
        unpaid_body.contains("AUTHORIZATION"),
        "402 body must reference AUTHORIZATION, got {unpaid_body}"
    );
    assert!(!unpaid_body.contains("PAYMENT-SIGNATURE"));

    let cred = codec::base64_encode(br#"{"mpp":"v1","id":"native-1","amount":"10000"}"#);
    let paid = server
        .handle(
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/paid".to_owned(),
                authority: "api.example".to_owned(),
                headers: vec![("Authorization".to_owned(), format!("Payment {cred}"))],
            },
            |_| async {
                HttpResponse {
                    status: 200,
                    headers: vec![("content-type".to_owned(), "application/json".to_owned())],
                    body: br#"{"native":true}"#.to_vec(),
                }
            },
        )
        .await;
    assert_eq!(paid.status, 200);
    assert_eq!(paid.body, br#"{"native":true}"#);
    assert!(
        paid.header("Payment-Receipt")
            .expect("Payment-Receipt")
            .contains("success=true")
    );
}

#[test]
fn r6_red_default_build_facilitator_request_rejects_spoofed_payment_payload_envelope() {
    let settings = sample_settings();
    let route = &settings.routes[0];
    let matched = MatchedRequirement {
        requirement: route.accepts[0].clone(),
        flow: PaymentFlow::Authorization,
    };
    let mut spoofed_req = route.accepts[0].clone();
    spoofed_req.amount = "1".to_owned();
    let raw_spoof = json::to_vec(&json::json!({
        "x402Version": 99,
        "accepted": spoofed_req,
        "payload": { "token": "attacker" }
    }))
    .expect("serialize spoof");
    let cred = ParsedCredential {
        adapter: "mpp",
        payment_scheme: "exact".to_owned(),
        network: route.accepts[0].network.clone(),
        asset: route.accepts[0].asset.clone(),
        pay_to: route.accepts[0].pay_to.clone(),
        amount: route.accepts[0].amount.clone(),
        payer_hint: None,
        resource_url: None,
        replay_material: "mpp:spoof".to_owned(),
        idempotency_id: None,
        raw_json: raw_spoof,
    };

    let fac_req = NativeMppScheme
        .build_facilitator_request(&cred, &matched)
        .expect("build facilitator request");
    assert_eq!(fac_req.payment_payload.x402_version, 2);
    assert_eq!(
        fac_req.payment_payload.accepted, matched.requirement,
        "default build_facilitator_request must not forward unvalidated spoofed accepted/version"
    );
}

#[test]
fn r6_cov_default_build_facilitator_request_checks_version_and_accepted_independently() {
    let settings = sample_settings();
    let route = &settings.routes[0];
    let matched = MatchedRequirement {
        requirement: route.accepts[0].clone(),
        flow: PaymentFlow::Authorization,
    };
    let mut spoofed_req = route.accepts[0].clone();
    spoofed_req.amount = "1".to_owned();
    let base_cred = ParsedCredential {
        adapter: "mpp",
        payment_scheme: "exact".to_owned(),
        network: route.accepts[0].network.clone(),
        asset: route.accepts[0].asset.clone(),
        pay_to: route.accepts[0].pay_to.clone(),
        amount: route.accepts[0].amount.clone(),
        payer_hint: None,
        resource_url: None,
        replay_material: "mpp:spoof-conjunct".to_owned(),
        idempotency_id: None,
        raw_json: Vec::new(),
    };

    for raw_case in [
        json::to_vec(&json::json!({
            "x402Version": 99,
            "accepted": route.accepts[0],
            "payload": { "token": "bad-ver" }
        }))
        .expect("serialize bad version"),
        json::to_vec(&json::json!({
            "x402Version": 2,
            "accepted": spoofed_req,
            "payload": { "token": "bad-accepted" }
        }))
        .expect("serialize bad accepted"),
    ] {
        let case_cred = ParsedCredential {
            raw_json: raw_case,
            ..base_cred.clone()
        };
        let req = NativeMppScheme
            .build_facilitator_request(&case_cred, &matched)
            .expect("build facilitator request");
        assert_eq!(req.payment_payload.x402_version, 2);
        assert_eq!(req.payment_payload.accepted, matched.requirement);
    }
}

#[tokio::test]
async fn r6_cov_non_solana_scheme_rejects_anonymous_and_oversized_payer() {
    struct CustomPayerFac(String);

    impl FacilitatorClient for CustomPayerFac {
        async fn verify(
            &self,
            _req: FacilitatorRequest,
        ) -> Result<VerifyResponse, FacilitatorError> {
            Ok(VerifyResponse {
                is_valid: true,
                invalid_reason: None,
                invalid_message: None,
                payer: Some(self.0.clone()),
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
                payer: Some(self.0.clone()),
                transaction: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .to_owned(),
                network: req.payment_requirements.network,
                amount: Some(req.payment_requirements.amount),
                extensions: None,
            })
        }
    }

    let cred = codec::base64_encode(br#"{"mpp":"v1","id":"payer-guard","amount":"10000"}"#);
    for bad_payer in ["anonymous-payer".to_owned(), "p".repeat(129)] {
        let server = ResourceServer::with_scheme(
            sample_settings(),
            Arc::new(NativeMppScheme),
            CustomPayerFac(bad_payer),
            MemoryReplayStore::new(),
        );
        let resp = server
            .handle(
                &HttpRequest {
                    method: "GET".to_owned(),
                    path: "/paid".to_owned(),
                    authority: "api.example".to_owned(),
                    headers: vec![("Authorization".to_owned(), format!("Payment {cred}"))],
                },
                |_| async { unreachable!("invalid payer must be rejected before handler") },
            )
            .await;
        assert_eq!(resp.status, 402);
    }
}
