// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! x402 v2 implementation of the pluggable [`crate::scheme::PaymentScheme`] seam.

use std::cmp::Ordering;

use busbar_plugin_sdk::codec;
use busbar_plugin_sdk::json::{self, Map, Value};

use crate::scheme::{
    ChallengeHeader, MatchedRequirement, ParsedCredential, PaymentFlow, PaymentScheme,
    ReceiptHeader, SchemeError,
};
use crate::settings::RoutePolicy;
use crate::wire::{
    self, FacilitatorRequest, HEADER_PAYMENT_REQUIRED, HEADER_PAYMENT_RESPONSE,
    HEADER_PAYMENT_SIGNATURE_LOWER, MAX_PAYMENT_REQUIRED_HEADER_BYTES,
    MAX_PAYMENT_SIGNATURE_HEADER_BYTES, PaymentPayload, PaymentRequired, PaymentRequirements,
    ResourceInfo, SettleResponse, X402_VERSION,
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
    fn decode_payload(cred: &ParsedCredential) -> Result<PaymentPayload, SchemeError> {
        json::parse(&cred.raw_json)
            .map_err(|_| SchemeError::MalformedCredential("invalid x402 PaymentPayload JSON"))
    }

    /// Parses a raw x402 `PAYMENT-SIGNATURE` header once, returning both the scheme-neutral
    /// credential and typed [`PaymentPayload`] without retaining duplicate raw JSON bytes.
    pub(crate) fn parse_x402_header(
        &self,
        raw_header: &str,
    ) -> Result<(ParsedCredential, PaymentPayload), SchemeError> {
        let raw_bytes = wire::decode_base64_bytes(raw_header, MAX_PAYMENT_SIGNATURE_HEADER_BYTES)
            .map_err(SchemeError::MalformedCredential)?;
        let payload: PaymentPayload = json::parse(&raw_bytes).map_err(|_| {
            SchemeError::MalformedCredential("PAYMENT-SIGNATURE does not match PaymentPayload")
        })?;
        validate_payload_envelope(&payload)?;
        let (payer_hint, replay_material) = extract_replay_and_payer(&payload)?;
        let idempotency_id = extract_payment_identifier(payload.extensions.as_ref())?;
        let cred = ParsedCredential {
            adapter: X402_SCHEME_ID,
            payment_scheme: payload.accepted.scheme.clone(),
            network: payload.accepted.network.clone(),
            asset: payload.accepted.asset.clone(),
            pay_to: payload.accepted.pay_to.clone(),
            amount: payload.accepted.amount.clone(),
            payer_hint,
            resource_url: payload.resource.as_ref().map(|r| r.url.clone()),
            replay_material,
            idempotency_id,
            raw_json: Vec::new(),
        };
        Ok((cred, payload))
    }

    /// Matches a parsed credential against `route` using an already-parsed `accepted` requirement.
    pub(crate) fn match_requirement_with_payload(
        cred: &ParsedCredential,
        accepted: &PaymentRequirements,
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
        let mut first_non_auth: Option<MatchedRequirement> = None;
        for offer in &route.accepts {
            if !requirement_matches(cred, accepted, offer) {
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
}

fn validate_payload_envelope(payload: &PaymentPayload) -> Result<(), SchemeError> {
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
    Ok(())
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
        let challenge = PaymentRequired {
            x402_version: X402_VERSION,
            error: Some(
                reason
                    .unwrap_or("PAYMENT-SIGNATURE header is required")
                    .to_owned(),
            ),
            resource: ResourceInfo {
                url: url.to_owned(),
                description: route.resource.description.clone(),
                mime_type: route.resource.mime_type.clone(),
                service_name: route.resource.service_name.clone(),
                tags: route.resource.tags.clone(),
                icon_url: route.resource.icon_url.clone(),
            },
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
        let raw_bytes = wire::decode_base64_bytes(raw_header, MAX_PAYMENT_SIGNATURE_HEADER_BYTES)
            .map_err(SchemeError::MalformedCredential)?;

        let payload: PaymentPayload = json::parse(&raw_bytes).map_err(|_| {
            SchemeError::MalformedCredential("PAYMENT-SIGNATURE does not match PaymentPayload")
        })?;
        validate_payload_envelope(&payload)?;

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
        let payload = Self::decode_payload(cred)?;
        Self::match_requirement_with_payload(cred, &payload.accepted, route, canonical_resource_url)
    }

    fn build_facilitator_request(
        &self,
        cred: &ParsedCredential,
        matched: &MatchedRequirement,
    ) -> Result<FacilitatorRequest, SchemeError> {
        let payment_payload = Self::decode_payload(cred)?;
        Ok(FacilitatorRequest {
            x402_version: X402_VERSION,
            payment_payload,
            payment_requirements: matched.requirement.clone(),
        })
    }

    fn build_receipt(&self, settlement: &SettleResponse) -> Result<ReceiptHeader, SchemeError> {
        let encoded = wire::encode_base64_json(settlement).map_err(SchemeError::Internal)?;
        Ok(ReceiptHeader {
            name: HEADER_PAYMENT_RESPONSE,
            value: encoded,
        })
    }
}

struct EvmPayloadDetails {
    from_lower: String,
    nonce_lower: String,
    signed_amount: String,
}

/// Validates EVM `payload.payload` structure and extracts its signed atomic amount.
pub(crate) fn validate_evm_payload_and_extract_amount(
    payload: &PaymentPayload,
) -> Result<String, SchemeError> {
    let parsed = parse_evm_payload(payload)?;
    Ok(parsed.signed_amount)
}

fn is_ascii_digits_nonempty(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn canonicalize_eip3009_nonce(nonce: &str) -> Result<String, SchemeError> {
    if nonce.is_empty()
        || nonce.len() > 128
        || nonce
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(SchemeError::MalformedCredential(
            "EVM authorization.nonce must be 1..=128 bytes without whitespace or control chars",
        ));
    }
    if let Some(hex) = nonce
        .strip_prefix("0x")
        .or_else(|| nonce.strip_prefix("0X"))
        && !hex.is_empty()
        && hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        if hex.len() > 64 {
            return Err(SchemeError::MalformedCredential(
                "EVM authorization.nonce hex must be at most 64 digits",
            ));
        }
        let stripped = hex.trim_start_matches('0');
        let norm = if stripped.is_empty() { "0" } else { stripped };
        return Ok(format!("0x{}", norm.to_ascii_lowercase()));
    }
    Ok(nonce.to_ascii_lowercase())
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

    let sig = payload
        .payload
        .get("signature")
        .and_then(Value::as_str)
        .ok_or(SchemeError::MalformedCredential(
            "EVM payload must include a non-empty signature string",
        ))?;
    if sig.is_empty()
        || sig.len() > 512
        || sig
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(SchemeError::MalformedCredential(
            "EVM signature must be 1..=512 bytes without whitespace or control chars",
        ));
    }

    let transfer_method = payload
        .accepted
        .extra
        .as_ref()
        .and_then(|e| e.get("assetTransferMethod"))
        .and_then(Value::as_str)
        .unwrap_or("eip3009");

    if let Some(auth_obj) = auth {
        if transfer_method == "permit2" {
            return Err(SchemeError::MalformedCredential(
                "EVM authorization conflicts with assetTransferMethod permit2",
            ));
        }
        let from = auth_obj
            .get("from")
            .and_then(Value::as_str)
            .filter(|s| wire::is_valid_evm_address(s))
            .ok_or(SchemeError::MalformedCredential(
                "EVM authorization.from must be a valid 20-byte hex address",
            ))?;
        let to = auth_obj
            .get("to")
            .and_then(Value::as_str)
            .filter(|s| wire::is_valid_evm_address(s))
            .ok_or(SchemeError::MalformedCredential(
                "EVM authorization.to must be a valid 20-byte hex address",
            ))?;
        if !wire::addresses_equal(&payload.accepted.network, to, &payload.accepted.pay_to) {
            return Err(SchemeError::MalformedCredential(
                "EVM authorization.to does not match accepted.payTo",
            ));
        }
        let val = auth_obj.get("value").and_then(Value::as_str).ok_or(
            SchemeError::MalformedCredential("EVM authorization.value must be a string"),
        )?;
        if !wire::is_positive_atomic_amount(val) {
            return Err(SchemeError::MalformedCredential(
                "EVM authorization.value must be a canonical positive atomic integer string",
            ));
        }
        let ord = wire::cmp_atomic_amount(val, &payload.accepted.amount);
        if payload.accepted.scheme == "exact" && ord != Ordering::Equal {
            return Err(SchemeError::MalformedCredential(
                "EVM authorization.value must equal accepted.amount for exact scheme",
            ));
        }
        if ord == Ordering::Less {
            return Err(SchemeError::MalformedCredential(
                "EVM authorization.value is below accepted.amount",
            ));
        }
        let valid_after = auth_obj
            .get("validAfter")
            .and_then(Value::as_str)
            .filter(|s| is_ascii_digits_nonempty(s))
            .ok_or(SchemeError::MalformedCredential(
                "EVM authorization.validAfter must be ASCII digits",
            ))?;
        let valid_before = auth_obj
            .get("validBefore")
            .and_then(Value::as_str)
            .filter(|s| is_ascii_digits_nonempty(s))
            .ok_or(SchemeError::MalformedCredential(
                "EVM authorization.validBefore must be ASCII digits",
            ))?;
        let _ = (valid_after, valid_before);
        let nonce = auth_obj.get("nonce").and_then(Value::as_str).ok_or(
            SchemeError::MalformedCredential("EVM authorization.nonce must be a non-empty string"),
        )?;
        let nonce_lower = canonicalize_eip3009_nonce(nonce)?;
        return Ok(EvmPayloadDetails {
            from_lower: from.to_ascii_lowercase(),
            nonce_lower,
            signed_amount: val.to_owned(),
        });
    }

    if let Some(permit_obj) = permit {
        if transfer_method != "permit2" {
            return Err(SchemeError::MalformedCredential(
                "EVM permit2Authorization requires assetTransferMethod permit2",
            ));
        }
        let from = permit_obj
            .get("from")
            .and_then(Value::as_str)
            .filter(|s| wire::is_valid_evm_address(s))
            .ok_or(SchemeError::MalformedCredential(
                "EVM permit2Authorization.from must be a valid 20-byte hex address",
            ))?;
        let nonce = permit_obj
            .get("nonce")
            .and_then(Value::as_str)
            .filter(|s| wire::is_non_negative_atomic_int(s))
            .ok_or(SchemeError::MalformedCredential(
                "EVM permit2Authorization.nonce must be a canonical non-negative base-10 integer",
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
            .filter(|s| wire::is_valid_evm_address(s))
            .ok_or(SchemeError::MalformedCredential(
                "EVM permit2Authorization.permitted.token must be a valid 20-byte hex address",
            ))?;
        if !wire::addresses_equal(&payload.accepted.network, token, &payload.accepted.asset) {
            return Err(SchemeError::MalformedCredential(
                "EVM permit2Authorization.permitted.token does not match accepted.asset",
            ));
        }
        let amount = permitted.get("amount").and_then(Value::as_str).ok_or(
            SchemeError::MalformedCredential(
                "EVM permit2Authorization.permitted.amount must be a string",
            ),
        )?;
        if !wire::is_positive_atomic_amount(amount) {
            return Err(SchemeError::MalformedCredential(
                "EVM permit2Authorization.permitted.amount must be a canonical positive atomic integer string",
            ));
        }
        if wire::cmp_atomic_amount(amount, &payload.accepted.amount) == Ordering::Less {
            return Err(SchemeError::MalformedCredential(
                "EVM permit2Authorization.permitted.amount is below accepted.amount",
            ));
        }
        let spender = permit_obj
            .get("spender")
            .and_then(Value::as_str)
            .filter(|s| wire::is_valid_evm_address(s))
            .ok_or(SchemeError::MalformedCredential(
                "EVM permit2Authorization.spender must be a valid 20-byte hex address",
            ))?;
        let deadline = permit_obj
            .get("deadline")
            .and_then(Value::as_str)
            .filter(|s| is_ascii_digits_nonempty(s))
            .ok_or(SchemeError::MalformedCredential(
                "EVM permit2Authorization.deadline must be ASCII digits",
            ))?;
        let _ = (spender, deadline);
        let witness = permit_obj.get("witness").and_then(Value::as_object).ok_or(
            SchemeError::MalformedCredential(
                "EVM permit2Authorization.witness must be a JSON object",
            ),
        )?;
        let to = witness
            .get("to")
            .and_then(Value::as_str)
            .filter(|s| wire::is_valid_evm_address(s))
            .ok_or(SchemeError::MalformedCredential(
                "EVM permit2Authorization.witness.to must be a valid 20-byte hex address",
            ))?;
        if !wire::addresses_equal(&payload.accepted.network, to, &payload.accepted.pay_to) {
            return Err(SchemeError::MalformedCredential(
                "EVM permit2Authorization.witness.to does not match accepted.payTo",
            ));
        }
        return Ok(EvmPayloadDetails {
            from_lower: from.to_ascii_lowercase(),
            nonce_lower: nonce.to_owned(),
            signed_amount: amount.to_owned(),
        });
    }

    Err(SchemeError::MalformedCredential(
        "EVM payload must include authorization or permit2Authorization",
    ))
}

fn extract_replay_and_payer(
    payload: &PaymentPayload,
) -> Result<(Option<String>, String), SchemeError> {
    if payload.accepted.network.starts_with("eip155:") {
        let evm = parse_evm_payload(payload)?;
        let material = format!(
            "evm:n:{}:{}:{}:{}",
            evm.from_lower.len(),
            evm.from_lower,
            evm.nonce_lower.len(),
            evm.nonce_lower
        );
        return Ok((Some(evm.from_lower), material));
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
        let decoded = wire::decode_base64_bytes(tx, 4096).map_err(|_| {
            SchemeError::MalformedCredential("SVM transaction must be valid base64")
        })?;
        if decoded.is_empty() || decoded.len() > 2048 {
            return Err(SchemeError::MalformedCredential(
                "SVM transaction decoded size must be 1..=2048 bytes",
            ));
        }
        let canonical_tx = codec::base64_encode(&decoded);
        return Ok((None, format!("svm:{}:{canonical_tx}", canonical_tx.len())));
    }

    let serialized = json::to_string(&payload.payload)
        .map_err(|_| SchemeError::MalformedCredential("cannot encode payload"))?;
    if serialized.len() > 4096 {
        return Err(SchemeError::MalformedCredential(
            "payment payload exceeds maximum size",
        ));
    }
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
    if !wire::addresses_equal(&offer.network, &cred.asset, &offer.asset) {
        return false;
    }
    if !wire::addresses_equal(&offer.network, &cred.pay_to, &offer.pay_to) {
        return false;
    }
    if accepted.max_timeout_seconds > offer.max_timeout_seconds {
        return false;
    }
    let offer_flow_word = offer
        .extra
        .as_ref()
        .and_then(|e| e.get("paymentFlow"))
        .and_then(Value::as_str);
    let Some(offer_flow) = PaymentFlow::from_wire(offer_flow_word) else {
        return false;
    };
    let client_flow_word = accepted
        .extra
        .as_ref()
        .and_then(|e| e.get("paymentFlow"))
        .and_then(Value::as_str);
    let Some(client_flow) = PaymentFlow::from_wire(client_flow_word) else {
        return false;
    };
    if client_flow != offer_flow {
        return false;
    }
    let offer_fee_payer = offer
        .extra
        .as_ref()
        .and_then(|e| e.get("feePayer"))
        .and_then(Value::as_str);
    let client_fee_payer = accepted
        .extra
        .as_ref()
        .and_then(|e| e.get("feePayer"))
        .and_then(Value::as_str);
    if client_fee_payer != offer_fee_payer {
        return false;
    }
    let offer_method = offer
        .extra
        .as_ref()
        .and_then(|e| e.get("assetTransferMethod"))
        .and_then(Value::as_str);
    let client_method = accepted
        .extra
        .as_ref()
        .and_then(|e| e.get("assetTransferMethod"))
        .and_then(Value::as_str);
    if offer.network.starts_with("eip155:") {
        let om = offer_method.unwrap_or("eip3009");
        let cm = client_method.unwrap_or("eip3009");
        if cm != om {
            return false;
        }
        if offer.scheme == "exact" && om == "eip3009" {
            let offer_name = offer
                .extra
                .as_ref()
                .and_then(|e| e.get("name"))
                .and_then(Value::as_str);
            let client_name = accepted
                .extra
                .as_ref()
                .and_then(|e| e.get("name"))
                .and_then(Value::as_str);
            let offer_ver = offer
                .extra
                .as_ref()
                .and_then(|e| e.get("version"))
                .and_then(Value::as_str);
            let client_ver = accepted
                .extra
                .as_ref()
                .and_then(|e| e.get("version"))
                .and_then(Value::as_str);
            if client_name != offer_name || client_ver != offer_ver {
                return false;
            }
        }
    } else if client_method != offer_method {
        return false;
    }
    let ord = wire::cmp_atomic_amount(&cred.amount, &offer.amount);
    match offer.scheme.as_str() {
        "exact" => ord == Ordering::Equal,
        _ => ord != Ordering::Less,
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
