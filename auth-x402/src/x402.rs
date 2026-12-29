// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! x402 v2 implementation of the pluggable [`crate::scheme::PaymentScheme`] seam.

use std::cmp::Ordering;

use busbar_plugin_sdk::json::{self, Map, Value};
use serde::Serialize;

use crate::scheme::{
    ChallengeHeader, MatchedRequirement, ParsedCredential, PaymentFlow, PaymentScheme,
    ReceiptHeader, SchemeError,
};
use crate::settings::RoutePolicy;
use crate::wire::{
    self, HEADER_PAYMENT_REQUIRED, HEADER_PAYMENT_RESPONSE, HEADER_PAYMENT_SIGNATURE_LOWER,
    MAX_PAYMENT_REQUIRED_HEADER_BYTES, MAX_PAYMENT_SIGNATURE_HEADER_BYTES, PaymentPayload,
    PaymentRequirements, SettleResponse, X402_VERSION,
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
        let url = if !resource_url.is_empty()
            && resource_url.len() <= 2048
            && wire::validate_http_url(resource_url, true, true).is_ok()
        {
            resource_url
        } else {
            route.resource.url.as_str()
        };
        let challenge = BorrowedPaymentRequired {
            x402_version: X402_VERSION,
            error: Some(reason.unwrap_or("PAYMENT-SIGNATURE header is required")),
            resource: BorrowedResourceInfo {
                url,
                description: route.resource.description.as_deref(),
                mime_type: route.resource.mime_type.as_deref(),
                service_name: route.resource.service_name.as_deref(),
                tags: route.resource.tags.as_deref(),
                icon_url: route.resource.icon_url.as_deref(),
            },
            accepts: &route.accepts,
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
        let raw_bytes = wire::decode_base64_bytes(raw_header, MAX_PAYMENT_SIGNATURE_HEADER_BYTES)
            .map_err(SchemeError::MalformedCredential)?;

        let payload: PaymentPayload = json::parse(&raw_bytes).map_err(|_| {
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
        let idempotency_id = extract_payment_identifier(payload.extensions.as_ref())?;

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
            raw_json: raw_bytes,
        })
    }

    fn match_requirement(
        &self,
        cred: &ParsedCredential,
        route: &RoutePolicy,
        canonical_resource_url: &str,
    ) -> Result<MatchedRequirement, SchemeError> {
        if let Some(ref claimed_url) = cred.resource_url
            && !resource_urls_match(claimed_url, canonical_resource_url)
        {
            return Err(SchemeError::RequirementMismatch(
                "payment resource URL does not match requested resource",
            ));
        }
        let payload = Self::decode_payload(cred)?;
        let mut first_non_auth: Option<MatchedRequirement> = None;
        for offer in &route.accepts {
            if !requirement_matches(cred, &payload.accepted, offer) {
                continue;
            }
            let flow_word = offer
                .extra
                .as_ref()
                .and_then(|e| e.get("paymentFlow"))
                .and_then(Value::as_str);
            let flow = PaymentFlow::from_wire(flow_word).ok_or(
                SchemeError::RequirementMismatch("unsupported paymentFlow in offer"),
            )?;
            if flow == PaymentFlow::Authorization {
                return Ok(MatchedRequirement {
                    requirement: offer.clone(),
                    flow,
                });
            }
            if first_non_auth.is_none() {
                first_non_auth = Some(MatchedRequirement {
                    requirement: offer.clone(),
                    flow,
                });
            }
        }
        if let Some(matched) = first_non_auth {
            return Ok(matched);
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

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BorrowedResourceInfo<'a> {
    url: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mime_type: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    service_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tags: Option<&'a [String]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    icon_url: Option<&'a str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BorrowedPaymentRequired<'a> {
    x402_version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<&'a str>,
    resource: BorrowedResourceInfo<'a>,
    accepts: &'a [PaymentRequirements],
}

struct EvmPayloadDetails {
    from_lower: Option<String>,
    nonce_lower: Option<String>,
    sig_lower: Option<String>,
    signed_amount: Option<String>,
}

/// Validates EVM `payload.payload` structure and extracts any signed atomic amount.
pub(crate) fn validate_evm_payload_and_extract_amount(
    payload: &PaymentPayload,
) -> Result<Option<String>, SchemeError> {
    let parsed = parse_evm_payload(payload)?;
    Ok(parsed.signed_amount)
}

fn parse_evm_payload(payload: &PaymentPayload) -> Result<EvmPayloadDetails, SchemeError> {
    let auth = match payload.payload.get("authorization") {
        Some(v) => Some(v.as_object().ok_or(SchemeError::MalformedCredential(
            "EVM authorization must be a JSON object",
        ))?),
        None => None,
    };
    let permit = match payload.payload.get("permit2Authorization") {
        Some(v) => Some(v.as_object().ok_or(SchemeError::MalformedCredential(
            "EVM permit2Authorization must be a JSON object",
        ))?),
        None => None,
    };
    if auth.is_some() && permit.is_some() {
        return Err(SchemeError::MalformedCredential(
            "EVM payload must not include both authorization and permit2Authorization",
        ));
    }

    let sig_lower = match payload.payload.get("signature") {
        Some(v) => {
            let s = v.as_str().ok_or(SchemeError::MalformedCredential(
                "EVM signature must be a non-empty string",
            ))?;
            if s.is_empty() {
                return Err(SchemeError::MalformedCredential(
                    "EVM signature must be a non-empty string",
                ));
            }
            Some(s.to_ascii_lowercase())
        }
        None => None,
    };

    if let Some(auth_obj) = auth {
        let from = auth_obj
            .get("from")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or(SchemeError::MalformedCredential(
                "EVM authorization.from must be a non-empty string",
            ))?;
        let nonce = auth_obj
            .get("nonce")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or(SchemeError::MalformedCredential(
                "EVM authorization.nonce must be a non-empty string",
            ))?;
        if let Some(to_val) = auth_obj.get("to") {
            let to = to_val.as_str().filter(|s| !s.is_empty()).ok_or(
                SchemeError::MalformedCredential("EVM authorization.to must be a non-empty string"),
            )?;
            if !addresses_equal(&payload.accepted.network, to, &payload.accepted.pay_to) {
                return Err(SchemeError::MalformedCredential(
                    "EVM authorization.to does not match accepted.payTo",
                ));
            }
        }
        let mut signed_amount = None;
        if let Some(val_raw) = auth_obj.get("value") {
            let val = val_raw.as_str().ok_or(SchemeError::MalformedCredential(
                "EVM authorization.value must be a string",
            ))?;
            if !wire::is_positive_atomic_amount(val)
                || wire::cmp_atomic_amount(val, &payload.accepted.amount) == Ordering::Less
            {
                return Err(SchemeError::MalformedCredential(
                    "EVM authorization.value is below accepted.amount",
                ));
            }
            signed_amount = Some(val.to_owned());
        }
        return Ok(EvmPayloadDetails {
            from_lower: Some(from.to_ascii_lowercase()),
            nonce_lower: Some(nonce.to_ascii_lowercase()),
            sig_lower,
            signed_amount,
        });
    }

    if let Some(permit_obj) = permit {
        let from = permit_obj
            .get("from")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or(SchemeError::MalformedCredential(
                "EVM permit2Authorization.from must be a non-empty string",
            ))?;
        let nonce = permit_obj
            .get("nonce")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or(SchemeError::MalformedCredential(
                "EVM permit2Authorization.nonce must be a non-empty string",
            ))?;
        let permitted = permit_obj
            .get("permitted")
            .and_then(Value::as_object)
            .ok_or(SchemeError::MalformedCredential(
                "EVM permit2Authorization.permitted must be a JSON object",
            ))?;
        let token = permitted
            .get("token")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or(SchemeError::MalformedCredential(
                "EVM permit2Authorization.permitted.token must be a non-empty string",
            ))?;
        if !addresses_equal(&payload.accepted.network, token, &payload.accepted.asset) {
            return Err(SchemeError::MalformedCredential(
                "EVM permit2Authorization.permitted.token does not match accepted.asset",
            ));
        }
        let amount = permitted.get("amount").and_then(Value::as_str).ok_or(
            SchemeError::MalformedCredential(
                "EVM permit2Authorization.permitted.amount must be a string",
            ),
        )?;
        if !wire::is_positive_atomic_amount(amount)
            || wire::cmp_atomic_amount(amount, &payload.accepted.amount) == Ordering::Less
        {
            return Err(SchemeError::MalformedCredential(
                "EVM permit2Authorization.permitted.amount is below accepted.amount",
            ));
        }
        if let Some(witness_val) = permit_obj.get("witness") {
            let witness = witness_val
                .as_object()
                .ok_or(SchemeError::MalformedCredential(
                    "EVM permit2Authorization.witness must be a JSON object",
                ))?;
            if let Some(to_val) = witness.get("to") {
                let to = to_val.as_str().filter(|s| !s.is_empty()).ok_or(
                    SchemeError::MalformedCredential(
                        "EVM permit2Authorization.witness.to must be a non-empty string",
                    ),
                )?;
                if !addresses_equal(&payload.accepted.network, to, &payload.accepted.pay_to) {
                    return Err(SchemeError::MalformedCredential(
                        "EVM permit2Authorization.witness.to does not match accepted.payTo",
                    ));
                }
            }
        }
        if let Some(spender_val) = permit_obj.get("spender") {
            let spender = spender_val
                .as_str()
                .ok_or(SchemeError::MalformedCredential(
                    "EVM permit2Authorization.spender must be a non-empty string",
                ))?;
            if spender.is_empty() {
                return Err(SchemeError::MalformedCredential(
                    "EVM permit2Authorization.spender must be a non-empty string",
                ));
            }
        }
        return Ok(EvmPayloadDetails {
            from_lower: Some(from.to_ascii_lowercase()),
            nonce_lower: Some(nonce.to_ascii_lowercase()),
            sig_lower,
            signed_amount: Some(amount.to_owned()),
        });
    }

    if sig_lower.is_none() {
        return Err(SchemeError::MalformedCredential(
            "EVM payload must include signature or authorization",
        ));
    }
    Ok(EvmPayloadDetails {
        from_lower: None,
        nonce_lower: None,
        sig_lower,
        signed_amount: None,
    })
}

fn extract_replay_and_payer(
    payload: &PaymentPayload,
) -> Result<(Option<String>, String), SchemeError> {
    if payload.accepted.network.starts_with("eip155:") {
        let evm = parse_evm_payload(payload)?;
        let material = match (evm.from_lower.as_deref(), evm.nonce_lower.as_deref()) {
            (Some(from), Some(nonce)) => {
                format!("evm:n:{}:{from}:{}:{nonce}", from.len(), nonce.len())
            }
            _ => {
                let sig = evm
                    .sig_lower
                    .as_deref()
                    .ok_or(SchemeError::MalformedCredential(
                        "EVM payload must include signature or authorization",
                    ))?;
                format!("evm:s:{}:{sig}", sig.len())
            }
        };
        return Ok((evm.from_lower, material));
    }

    if payload.accepted.network.starts_with("solana:") {
        let tx = payload
            .payload
            .get("transaction")
            .and_then(Value::as_str)
            .filter(|s| {
                !s.is_empty()
                    && !s
                        .bytes()
                        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
            })
            .ok_or(SchemeError::MalformedCredential(
                "SVM payload must include non-empty transaction",
            ))?;
        return Ok((None, format!("svm:{}:{tx}", tx.len())));
    }

    let serialized = json::to_string(&payload.payload)
        .map_err(|_| SchemeError::MalformedCredential("cannot encode payload"))?;
    Ok((None, format!("other:{}:{serialized}", serialized.len())))
}

fn validate_payment_id(val: &Value) -> Result<String, SchemeError> {
    let id = val.as_str().ok_or(SchemeError::MalformedCredential(
        "payment-identifier id must be a string",
    ))?;
    if id.is_empty()
        || id.len() > 256
        || id
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(SchemeError::MalformedCredential(
            "payment-identifier id must be 1..=256 bytes without whitespace or control chars",
        ));
    }
    Ok(id.to_owned())
}

fn extract_payment_identifier(extensions: Option<&Map>) -> Result<Option<String>, SchemeError> {
    let Some(ext_val) = extensions.and_then(|e| e.get("payment-identifier")) else {
        return Ok(None);
    };
    let ext = ext_val.as_object().ok_or(SchemeError::MalformedCredential(
        "payment-identifier extension must be a JSON object",
    ))?;
    let info_id = match ext.get("info") {
        Some(info_val) => {
            let info = info_val
                .as_object()
                .ok_or(SchemeError::MalformedCredential(
                    "payment-identifier.info must be a JSON object",
                ))?;
            match info.get("id") {
                Some(id_val) => Some(validate_payment_id(id_val)?),
                None => None,
            }
        }
        None => None,
    };
    let top_id = match ext.get("id") {
        Some(id_val) => Some(validate_payment_id(id_val)?),
        None => None,
    };
    match (info_id, top_id) {
        (Some(a), Some(b)) if a != b => Err(SchemeError::MalformedCredential(
            "conflicting payment-identifier id fields",
        )),
        (Some(a), _) | (None, Some(a)) => Ok(Some(a)),
        (None, None) => Err(SchemeError::MalformedCredential(
            "payment-identifier extension is missing id",
        )),
    }
}

fn requirement_matches(
    cred: &ParsedCredential,
    accepted: &PaymentRequirements,
    offer: &PaymentRequirements,
) -> bool {
    if cred.payment_scheme != offer.scheme || cred.network != offer.network {
        return false;
    }
    if !addresses_equal(&offer.network, &cred.asset, &offer.asset) {
        return false;
    }
    if !addresses_equal(&offer.network, &cred.pay_to, &offer.pay_to) {
        return false;
    }
    if accepted.max_timeout_seconds > offer.max_timeout_seconds {
        return false;
    }
    let offer_flow = offer
        .extra
        .as_ref()
        .and_then(|e| e.get("paymentFlow"))
        .and_then(Value::as_str)
        .and_then(|w| PaymentFlow::from_wire(Some(w)))
        .unwrap_or(PaymentFlow::Authorization);
    if let Some(client_flow_word) = accepted
        .extra
        .as_ref()
        .and_then(|e| e.get("paymentFlow"))
        .and_then(Value::as_str)
    {
        let Some(client_flow) = PaymentFlow::from_wire(Some(client_flow_word)) else {
            return false;
        };
        if client_flow != offer_flow {
            return false;
        }
    }
    for key in ["assetTransferMethod", "feePayer"] {
        if let Some(client_val) = accepted
            .extra
            .as_ref()
            .and_then(|e| e.get(key))
            .and_then(Value::as_str)
            && let Some(offer_val) = offer
                .extra
                .as_ref()
                .and_then(|e| e.get(key))
                .and_then(Value::as_str)
            && client_val != offer_val
        {
            return false;
        }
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

fn resource_urls_match(claimed: &str, canonical_request_url: &str) -> bool {
    let Some(c) = parse_http_url_parts(claimed) else {
        return false;
    };
    let Some(r) = parse_http_url_parts(canonical_request_url) else {
        return false;
    };
    c == r
}

fn parse_http_url_parts(url: &str) -> Option<(&'static str, String, String)> {
    let no_query_frag = url.split(['?', '#']).next().unwrap_or(url);
    let (scheme, rest) = if let Some(r) = no_query_frag.strip_prefix("https://") {
        ("https", r)
    } else {
        let r = no_query_frag.strip_prefix("http://")?;
        ("http", r)
    };
    let (raw_auth, raw_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if raw_auth.is_empty() || raw_auth.contains('@') {
        return None;
    }
    let norm_auth = normalize_authority(scheme, raw_auth);
    let norm_path = crate::resource::canonicalize_path(raw_path);
    Some((scheme, norm_auth, norm_path))
}

fn normalize_authority(scheme: &str, auth: &str) -> String {
    let lower = auth.to_ascii_lowercase();
    if scheme == "http"
        && let Some(stripped) = lower.strip_suffix(":80")
    {
        return stripped.to_owned();
    }
    if scheme == "https"
        && let Some(stripped) = lower.strip_suffix(":443")
    {
        return stripped.to_owned();
    }
    lower
}
