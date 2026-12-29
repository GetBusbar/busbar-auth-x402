// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! x402 v2 implementation of the pluggable [`crate::scheme::PaymentScheme`] seam.

use std::cmp::Ordering;

use busbar_plugin_sdk::json::{self, Map, Value};

use crate::scheme::{
    ChallengeHeader, MatchedRequirement, ParsedCredential, PaymentFlow, PaymentScheme,
    ReceiptHeader, SchemeError,
};
use crate::settings::RoutePolicy;
use crate::wire::{
    self, HEADER_PAYMENT_REQUIRED, HEADER_PAYMENT_RESPONSE, HEADER_PAYMENT_SIGNATURE_LOWER,
    MAX_PAYMENT_REQUIRED_HEADER_BYTES, MAX_PAYMENT_SIGNATURE_HEADER_BYTES, PaymentPayload,
    PaymentRequired, PaymentRequirements, ResourceInfo, SettleResponse, X402_VERSION,
};

/// Canonical adapter identifier for x402 v2.
pub const X402_SCHEME_ID: &str = "x402";

/// x402 v2 HTTP transport scheme (`PAYMENT-REQUIRED`, `PAYMENT-SIGNATURE`, `PAYMENT-RESPONSE`).
#[derive(Clone, Copy, Debug, Default)]
pub struct X402V2Scheme;

impl X402V2Scheme {
    /// Creates a new x402 v2 scheme adapter.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Parses a [`ParsedCredential`]'s preserved JSON bytes back into a typed [`PaymentPayload`].
    pub fn decode_payload(cred: &ParsedCredential) -> Result<PaymentPayload, SchemeError> {
        json::parse(&cred.raw_json)
            .map_err(|_| SchemeError::MalformedCredential("invalid x402 PaymentPayload JSON"))
    }
}

impl PaymentScheme for X402V2Scheme {
    fn id(&self) -> &'static str {
        X402_SCHEME_ID
    }

    fn credential_header(&self) -> &'static str {
        HEADER_PAYMENT_SIGNATURE_LOWER
    }

    fn challenge_header(&self) -> &'static str {
        HEADER_PAYMENT_REQUIRED
    }

    fn receipt_header(&self) -> &'static str {
        HEADER_PAYMENT_RESPONSE
    }

    fn build_challenge(
        &self,
        resource_url: &str,
        route: &RoutePolicy,
        reason: Option<&str>,
    ) -> Result<ChallengeHeader, SchemeError> {
        let mut resource = route.resource.clone();
        if !resource_url.is_empty()
            && (resource_url.starts_with("http://") || resource_url.starts_with("https://"))
        {
            resource_url.clone_into(&mut resource.url);
        }
        let challenge = PaymentRequired {
            x402_version: X402_VERSION,
            error: Some(
                reason
                    .unwrap_or("PAYMENT-SIGNATURE header is required")
                    .to_owned(),
            ),
            resource,
            accepts: route.accepts.clone(),
            extensions: None,
        };
        let encoded = wire::encode_base64_json(&challenge).map_err(SchemeError::Internal)?;
        if encoded.len() > MAX_PAYMENT_REQUIRED_HEADER_BYTES {
            return Err(SchemeError::Internal(
                "PAYMENT-REQUIRED header exceeds 8,190 bytes",
            ));
        }
        Ok(ChallengeHeader {
            name: HEADER_PAYMENT_REQUIRED,
            value: encoded,
        })
    }

    fn parse_credential(&self, raw_header: &str) -> Result<ParsedCredential, SchemeError> {
        let obj = wire::decode_base64_json_object(raw_header, MAX_PAYMENT_SIGNATURE_HEADER_BYTES)
            .map_err(SchemeError::MalformedCredential)?;

        validate_payload_object(&obj)?;

        let payload: PaymentPayload = json::from_value(&obj).map_err(|_| {
            SchemeError::MalformedCredential("PAYMENT-SIGNATURE does not match PaymentPayload")
        })?;

        if payload.x402_version != X402_VERSION {
            return Err(SchemeError::MalformedCredential(
                "unsupported x402Version (expected 2)",
            ));
        }
        if payload.payload.is_empty() {
            return Err(SchemeError::MalformedCredential(
                "PaymentPayload.payload must be a non-empty object",
            ));
        }
        wire::validate_requirements(&payload.accepted).map_err(SchemeError::MalformedCredential)?;

        let (payer_hint, replay_material) = extract_replay_and_payer(&payload)?;
        let idempotency_id = extract_payment_identifier(payload.extensions.as_ref());
        let raw_json = json::to_vec(&payload)
            .map_err(|_| SchemeError::Internal("failed to serialize PaymentPayload"))?;

        Ok(ParsedCredential {
            adapter: X402_SCHEME_ID,
            payment_scheme: payload.accepted.scheme,
            network: payload.accepted.network,
            asset: payload.accepted.asset,
            pay_to: payload.accepted.pay_to,
            amount: payload.accepted.amount,
            payer_hint,
            resource_url: payload.resource.map(|r| r.url),
            replay_material,
            idempotency_id,
            raw_json,
        })
    }

    fn match_requirement(
        &self,
        cred: &ParsedCredential,
        route: &RoutePolicy,
        canonical_resource_url: &str,
    ) -> Result<MatchedRequirement, SchemeError> {
        if let Some(ref claimed_url) = cred.resource_url
            && !resource_urls_match(claimed_url, canonical_resource_url, &route.resource)
        {
            return Err(SchemeError::RequirementMismatch(
                "payment resource URL does not match requested resource",
            ));
        }
        for offer in &route.accepts {
            if requirement_matches(cred, offer) {
                let flow_word = offer
                    .extra
                    .as_ref()
                    .and_then(|e| e.get("paymentFlow"))
                    .and_then(Value::as_str);
                let flow = PaymentFlow::from_wire(flow_word).ok_or(
                    SchemeError::RequirementMismatch("unsupported paymentFlow in offer"),
                )?;
                return Ok(MatchedRequirement {
                    requirement: offer.clone(),
                    flow,
                });
            }
        }
        Err(SchemeError::RequirementMismatch(
            "payment accepted terms do not match route requirements",
        ))
    }

    fn build_receipt(&self, settlement: &SettleResponse) -> Result<ReceiptHeader, SchemeError> {
        let encoded = wire::encode_base64_json(settlement).map_err(SchemeError::Internal)?;
        Ok(ReceiptHeader {
            name: HEADER_PAYMENT_RESPONSE,
            value: encoded,
        })
    }
}

fn validate_payload_object(val: &Value) -> Result<(), SchemeError> {
    let Some(map) = val.as_object() else {
        return Err(SchemeError::MalformedCredential(
            "PAYMENT-SIGNATURE must decode to a JSON object",
        ));
    };
    let Some(ver) = map.get("x402Version") else {
        return Err(SchemeError::MalformedCredential("missing x402Version"));
    };
    if ver.is_null() || !ver.is_u64() {
        return Err(SchemeError::MalformedCredential(
            "x402Version must be a positive integer",
        ));
    }
    let Some(accepted) = map.get("accepted").and_then(Value::as_object) else {
        return Err(SchemeError::MalformedCredential(
            "accepted must be a non-null JSON object",
        ));
    };
    for req_key in ["scheme", "network", "amount", "asset", "payTo"] {
        let ok = accepted
            .get(req_key)
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty());
        if !ok {
            return Err(SchemeError::MalformedCredential(
                "accepted is missing a required string field",
            ));
        }
    }
    let Some(inner) = map.get("payload").and_then(Value::as_object) else {
        return Err(SchemeError::MalformedCredential(
            "payload must be a non-null JSON object",
        ));
    };
    if inner.is_empty() {
        return Err(SchemeError::MalformedCredential(
            "payload object must not be empty",
        ));
    }
    Ok(())
}

fn extract_replay_and_payer(
    payload: &PaymentPayload,
) -> Result<(Option<String>, String), SchemeError> {
    if payload.accepted.network.starts_with("eip155:") {
        let sig = payload
            .payload
            .get("signature")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        let auth = payload
            .payload
            .get("authorization")
            .and_then(Value::as_object);
        let permit = payload
            .payload
            .get("permit2Authorization")
            .and_then(Value::as_object);
        let from = auth
            .and_then(|a| a.get("from"))
            .or_else(|| permit.and_then(|p| p.get("from")))
            .and_then(Value::as_str)
            .map(str::to_ascii_lowercase);
        let nonce = auth
            .and_then(|a| a.get("nonce"))
            .or_else(|| permit.and_then(|p| p.get("nonce")))
            .and_then(Value::as_str);

        if let Some(auth_obj) = auth {
            if let Some(to) = auth_obj.get("to").and_then(Value::as_str)
                && !addresses_equal(&payload.accepted.network, to, &payload.accepted.pay_to)
            {
                return Err(SchemeError::MalformedCredential(
                    "EVM authorization.to does not match accepted.payTo",
                ));
            }
            if let Some(val) = auth_obj.get("value").and_then(Value::as_str)
                && (!wire::is_positive_atomic_amount(val)
                    || wire::cmp_atomic_amount(val, &payload.accepted.amount) == Ordering::Less)
            {
                return Err(SchemeError::MalformedCredential(
                    "EVM authorization.value is below accepted.amount",
                ));
            }
        }

        let material = match (sig, nonce) {
            (Some(s), Some(n)) => format!("evm:{}:{s}:{n}", from.as_deref().unwrap_or("")),
            (Some(s), None) => format!("evm:{}:{s}", from.as_deref().unwrap_or("")),
            (None, Some(n)) => format!("evm:{}:{n}", from.as_deref().unwrap_or("")),
            (None, None) => {
                return Err(SchemeError::MalformedCredential(
                    "EVM payload must include signature or authorization.nonce",
                ));
            }
        };
        return Ok((from, material));
    }

    if payload.accepted.network.starts_with("solana:") {
        let tx = payload
            .payload
            .get("transaction")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or(SchemeError::MalformedCredential(
                "SVM payload must include non-empty transaction",
            ))?;
        let payer = payload
            .payload
            .get("payer")
            .and_then(Value::as_str)
            .map(str::to_owned);
        return Ok((payer, format!("svm:{tx}")));
    }

    let serialized = json::to_string(&payload.payload)
        .map_err(|_| SchemeError::MalformedCredential("cannot encode payload"))?;
    Ok((None, format!("other:{serialized}")))
}

fn extract_payment_identifier(extensions: Option<&Map>) -> Option<String> {
    let ext = extensions?.get("payment-identifier")?.as_object()?;
    let id = ext
        .get("info")
        .and_then(Value::as_object)
        .and_then(|i| i.get("id"))
        .or_else(|| ext.get("id"))
        .and_then(Value::as_str)?;
    if id.is_empty() || id.len() > 256 {
        None
    } else {
        Some(id.to_owned())
    }
}

fn requirement_matches(cred: &ParsedCredential, offer: &PaymentRequirements) -> bool {
    if cred.payment_scheme != offer.scheme || cred.network != offer.network {
        return false;
    }
    if !addresses_equal(&offer.network, &cred.asset, &offer.asset) {
        return false;
    }
    if !addresses_equal(&offer.network, &cred.pay_to, &offer.pay_to) {
        return false;
    }
    let ord = wire::cmp_atomic_amount(&cred.amount, &offer.amount);
    match offer.scheme.as_str() {
        "exact" => ord == Ordering::Equal,
        "upto" => ord != Ordering::Less,
        _ => ord != Ordering::Less,
    }
}

fn addresses_equal(network: &str, a: &str, b: &str) -> bool {
    if network.starts_with("eip155:") {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

fn resource_urls_match(
    claimed: &str,
    canonical_request_url: &str,
    configured: &ResourceInfo,
) -> bool {
    let norm_claimed = normalize_url_path(claimed);
    let norm_req = normalize_url_path(canonical_request_url);
    let norm_cfg = normalize_url_path(&configured.url);
    norm_claimed == norm_req || norm_claimed == norm_cfg
}

fn normalize_url_path(url: &str) -> String {
    let without_query = url.split('?').next().unwrap_or(url);
    let path = if let Some(rest) = without_query
        .strip_prefix("https://")
        .or_else(|| without_query.strip_prefix("http://"))
    {
        match rest.find('/') {
            Some(idx) => &rest[idx..],
            None => "/",
        }
    } else {
        without_query
    };
    crate::resource::canonicalize_path(path)
}
