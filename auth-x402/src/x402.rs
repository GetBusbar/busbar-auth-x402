// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! x402 v2 implementation of the pluggable [`crate::scheme::PaymentScheme`] seam.

use std::borrow::Cow;
use std::cmp::Ordering;

use busbar_plugin_sdk::codec;
use busbar_plugin_sdk::json::{self, Map, Value};
use busbar_plugin_sdk::secure::SecureVec;

use crate::scheme::{
    ChallengeHeader, MatchedRequirement, ParsedCredential, PaymentFlow, PaymentScheme,
    ReceiptHeader, SchemeError,
};
use crate::settings::RoutePolicy;
use crate::wire::{
    self, FacilitatorRequest, HEADER_PAYMENT_REQUIRED, HEADER_PAYMENT_RESPONSE,
    HEADER_PAYMENT_SIGNATURE_LOWER, MAX_PAYMENT_REQUIRED_HEADER_BYTES,
    MAX_PAYMENT_RESPONSE_HEADER_BYTES, MAX_PAYMENT_SIGNATURE_HEADER_BYTES, PaymentPayload,
    PaymentRequiredRef, PaymentRequirements, ResourceInfoRef, SettleResponse, X402_VERSION,
};

/// Canonical adapter identifier for x402 v2.
pub const X402_SCHEME_ID: &str = "x402";

const MAX_EVM_SIGNATURE_BYTES: usize = 16_384;

/// Parsed x402 `PAYMENT-SIGNATURE` envelope without redundant credential field copies or raw JSON.
pub(crate) struct ParsedX402Header {
    pub(crate) payload: PaymentPayload,
    pub(crate) payer_hint: Option<String>,
    pub(crate) replay_material: String,
    pub(crate) idempotency_id: Option<String>,
}

/// Parsed outbound x402 `PAYMENT-SIGNATURE` payload with its verified EVM signed atomic amount.
pub(crate) struct ParsedX402Outbound {
    pub(crate) payload: PaymentPayload,
    pub(crate) signed_amount: String,
}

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

    /// Parses a raw x402 `PAYMENT-SIGNATURE` header once without retaining duplicate raw JSON bytes
    /// or cloning requirement strings into a [`ParsedCredential`].
    pub(crate) fn parse_x402_header(
        &self,
        raw_header: &str,
    ) -> Result<ParsedX402Header, SchemeError> {
        let (raw_bytes, payload) = decode_and_validate_payload(raw_header)?;
        drop(raw_bytes);
        let (payer_hint, replay_material) = extract_replay_and_payer(&payload)?;
        let idempotency_id = extract_payment_identifier(payload.extensions.as_ref())?;
        Ok(ParsedX402Header {
            payload,
            payer_hint,
            replay_material,
            idempotency_id,
        })
    }

    /// Parses and validates an outbound x402 `PAYMENT-SIGNATURE` header once for EVM governance
    /// without constructing a [`ParsedCredential`] or replay fingerprint.
    pub(crate) fn parse_x402_outbound_header(
        &self,
        raw_header: &str,
    ) -> Result<ParsedX402Outbound, SchemeError> {
        let (raw_bytes, payload) = decode_and_validate_payload(raw_header)?;
        drop(raw_bytes);
        let _ = extract_payment_identifier(payload.extensions.as_ref())?;
        if !payload.accepted.network.starts_with("eip155:") {
            return Err(SchemeError::MalformedCredential(
                "outbound payment verification is only supported on eip155:* networks",
            ));
        }
        let evm = parse_evm_payload(&payload)?;
        Ok(ParsedX402Outbound {
            payload,
            signed_amount: evm.signed_amount,
        })
    }

    /// Matches an already-parsed `accepted` requirement and optional resource URL against `route`.
    pub(crate) fn match_requirement_ref(
        accepted: &PaymentRequirements,
        resource_url: Option<&str>,
        route: &RoutePolicy,
        canonical_resource_url: &str,
    ) -> Result<MatchedRequirement, SchemeError> {
        if let Some(claimed_url) = resource_url
            && !resource_urls_match(claimed_url, canonical_resource_url)
        {
            return Err(SchemeError::RequirementMismatch(
                "payment resource URL does not match requested resource",
            ));
        }
        let mut first_non_auth: Option<MatchedRequirement> = None;
        for offer in &route.accepts {
            if !requirement_matches(accepted, offer) {
                continue;
            }
            let flow = PaymentFlow::from_extra(offer.extra.as_ref())
                .map_err(SchemeError::RequirementMismatch)?;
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

fn decode_and_validate_payload(
    raw_header: &str,
) -> Result<(SecureVec, PaymentPayload), SchemeError> {
    let raw_bytes = wire::decode_base64_bytes(raw_header, MAX_PAYMENT_SIGNATURE_HEADER_BYTES)
        .map_err(SchemeError::MalformedCredential)?;
    let payload: PaymentPayload = json::parse(raw_bytes.as_slice()).map_err(|_| {
        SchemeError::MalformedCredential("PAYMENT-SIGNATURE does not match PaymentPayload")
    })?;
    validate_payload_envelope(&payload)?;
    Ok((raw_bytes, payload))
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
    if let Some(ref res) = payload.resource {
        wire::validate_resource_info(res).map_err(SchemeError::MalformedCredential)?;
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
        let challenge = PaymentRequiredRef {
            x402_version: X402_VERSION,
            error: Some(reason.unwrap_or("PAYMENT-SIGNATURE header is required")),
            resource: ResourceInfoRef::from_info(url, &route.resource),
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
        let (raw_bytes, payload) = decode_and_validate_payload(raw_header)?;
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
            raw_json: raw_bytes.as_slice().to_vec(),
        })
    }

    fn match_requirement(
        &self,
        cred: &ParsedCredential,
        route: &RoutePolicy,
        canonical_resource_url: &str,
    ) -> Result<MatchedRequirement, SchemeError> {
        let payload = Self::decode_payload(cred)?;
        Self::match_requirement_ref(
            &payload.accepted,
            cred.resource_url.as_deref(),
            route,
            canonical_resource_url,
        )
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

    fn prepare_payment(
        &self,
        raw_header: &str,
        route: &RoutePolicy,
        canonical_resource_url: &str,
    ) -> Result<(ParsedCredential, MatchedRequirement, FacilitatorRequest), SchemeError> {
        let parsed = self.parse_x402_header(raw_header)?;
        let matched = Self::match_requirement_ref(
            &parsed.payload.accepted,
            parsed.payload.resource.as_ref().map(|r| r.url.as_str()),
            route,
            canonical_resource_url,
        )?;
        let cred = ParsedCredential {
            adapter: X402_SCHEME_ID,
            payment_scheme: parsed.payload.accepted.scheme.clone(),
            network: parsed.payload.accepted.network.clone(),
            asset: parsed.payload.accepted.asset.clone(),
            pay_to: parsed.payload.accepted.pay_to.clone(),
            amount: parsed.payload.accepted.amount.clone(),
            payer_hint: parsed.payer_hint,
            resource_url: parsed.payload.resource.as_ref().map(|r| r.url.clone()),
            replay_material: parsed.replay_material,
            idempotency_id: parsed.idempotency_id,
            // FacilitatorRequest is already built; raw_json is intentionally omitted.
            raw_json: Vec::new(),
        };
        let fac_req = FacilitatorRequest {
            x402_version: X402_VERSION,
            payment_payload: parsed.payload,
            payment_requirements: matched.requirement.clone(),
        };
        Ok((cred, matched, fac_req))
    }

    fn build_receipt(&self, settlement: &SettleResponse) -> Result<ReceiptHeader, SchemeError> {
        let encoded = wire::encode_base64_json(settlement).map_err(SchemeError::Internal)?;
        if encoded.len() > MAX_PAYMENT_RESPONSE_HEADER_BYTES {
            return Err(SchemeError::Internal(
                "PAYMENT-RESPONSE header exceeds 8,190 bytes",
            ));
        }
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
    is_permit2: bool,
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
    let Some(rest) = nonce
        .strip_prefix("0x")
        .or_else(|| nonce.strip_prefix("0X"))
    else {
        return Err(SchemeError::MalformedCredential(
            "EVM authorization.nonce must use a 0x prefix",
        ));
    };
    if rest.is_empty() {
        return Err(SchemeError::MalformedCredential(
            "EVM authorization.nonce must not be empty after 0x prefix",
        ));
    }
    if rest.bytes().all(|b| b.is_ascii_hexdigit()) {
        if rest.len() > 64 {
            return Err(SchemeError::MalformedCredential(
                "EVM authorization.nonce hex must be at most 64 digits",
            ));
        }
        let stripped = rest.trim_start_matches('0');
        let norm = if stripped.is_empty() { "0" } else { stripped };
        let mut out = String::with_capacity(2 + norm.len());
        out.push_str("0x");
        for b in norm.bytes() {
            out.push(b.to_ascii_lowercase() as char);
        }
        return Ok(out);
    }
    if rest.bytes().all(|b| b.is_ascii_hexdigit() || b == b'_') {
        return Err(SchemeError::MalformedCredential(
            "EVM authorization.nonce must not contain underscores",
        ));
    }
    let mut out = String::with_capacity(2 + rest.len());
    out.push_str("0x");
    out.push_str(&rest.to_ascii_lowercase());
    Ok(out)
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
        || sig.len() > MAX_EVM_SIGNATURE_BYTES
        || sig
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(SchemeError::MalformedCredential(
            "EVM signature must be 1..=16384 bytes without whitespace or control chars",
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
            is_permit2: false,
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
            is_permit2: true,
        });
    }

    Err(SchemeError::MalformedCredential(
        "EVM payload must include authorization or permit2Authorization",
    ))
}

fn read_compact_u16(bytes: &[u8], cursor: &mut usize) -> Result<usize, SchemeError> {
    // Solana compact-u16 (short_vec) encodes lengths in 1..=3 little-endian 7-bit bytes.
    let mut value = 0usize;
    let mut len = 0usize;
    for i in 0..3 {
        let idx = cursor
            .checked_add(i)
            .ok_or(SchemeError::MalformedCredential(
                "SVM transaction offset overflows",
            ))?;
        let &byte = bytes.get(idx).ok_or(SchemeError::MalformedCredential(
            "SVM transaction is truncated",
        ))?;
        if i == 2 && byte > 3 {
            return Err(SchemeError::MalformedCredential(
                "SVM compact-u16 exceeds range",
            ));
        }
        if i > 0 && byte == 0 {
            return Err(SchemeError::MalformedCredential(
                "SVM uses non-canonical compact-u16 encoding",
            ));
        }
        value |= usize::from(byte & 0x7f) << (i * 7);
        len = i + 1;
        if byte & 0x80 == 0 {
            break;
        }
    }
    *cursor = cursor
        .checked_add(len)
        .ok_or(SchemeError::MalformedCredential(
            "SVM transaction offset overflows",
        ))?;
    Ok(value)
}

fn skip_bytes(bytes: &[u8], cursor: &mut usize, count: usize) -> Result<(), SchemeError> {
    let next = cursor
        .checked_add(count)
        .filter(|&n| n <= bytes.len())
        .ok_or(SchemeError::MalformedCredential(
            "SVM transaction is truncated",
        ))?;
    *cursor = next;
    Ok(())
}

fn extract_solana_message_bytes(decoded: &[u8]) -> Result<&[u8], SchemeError> {
    let mut sig_cursor = 0usize;
    let sig_count = read_compact_u16(decoded, &mut sig_cursor)?;
    if !(1..=31).contains(&sig_count) {
        return Err(SchemeError::MalformedCredential(
            "SVM signature count must be in 1..=31",
        ));
    }
    let sig_bytes = sig_count
        .checked_mul(64)
        .ok_or(SchemeError::MalformedCredential(
            "SVM signature section overflows",
        ))?;
    let msg_start = sig_cursor
        .checked_add(sig_bytes)
        .ok_or(SchemeError::MalformedCredential(
            "SVM signature section overflows",
        ))?;
    if msg_start >= decoded.len() {
        return Err(SchemeError::MalformedCredential(
            "SVM transaction is missing message bytes",
        ));
    }
    let msg = &decoded[msg_start..];
    let (version, mut cursor) = match msg[0] {
        0..=0x7f => (None, 0usize),
        0x80 => (Some(0u8), 1usize),
        _ => {
            return Err(SchemeError::MalformedCredential(
                "unsupported SVM message version",
            ));
        }
    };
    let header_end = cursor.checked_add(3).filter(|&n| n <= msg.len()).ok_or(
        SchemeError::MalformedCredential("SVM message header is truncated"),
    )?;
    let num_required_signatures = msg[cursor];
    let num_readonly_signed = msg[cursor + 1];
    let num_readonly_unsigned = msg[cursor + 2];
    cursor = header_end;
    let req_sigs = usize::from(num_required_signatures);
    if req_sigs != sig_count {
        return Err(SchemeError::MalformedCredential(
            "SVM message header does not match signature count",
        ));
    }
    if num_readonly_signed > num_required_signatures {
        return Err(SchemeError::MalformedCredential(
            "SVM message header readonly signed count exceeds required signatures",
        ));
    }

    let num_keys = read_compact_u16(msg, &mut cursor)?;
    if num_keys < req_sigs {
        return Err(SchemeError::MalformedCredential(
            "SVM account_keys count is smaller than required signatures",
        ));
    }
    if usize::from(num_readonly_unsigned) > num_keys - req_sigs {
        return Err(SchemeError::MalformedCredential(
            "SVM message header readonly unsigned count exceeds unsigned keys",
        ));
    }
    let keys_bytes = num_keys
        .checked_mul(32)
        .ok_or(SchemeError::MalformedCredential(
            "SVM account_keys section overflows",
        ))?;
    skip_bytes(msg, &mut cursor, keys_bytes)?;

    // recent_blockhash
    skip_bytes(msg, &mut cursor, 32)?;

    // instructions
    let num_ix = read_compact_u16(msg, &mut cursor)?;
    for _ in 0..num_ix {
        skip_bytes(msg, &mut cursor, 1)?;
        let acct_len = read_compact_u16(msg, &mut cursor)?;
        skip_bytes(msg, &mut cursor, acct_len)?;
        let data_len = read_compact_u16(msg, &mut cursor)?;
        skip_bytes(msg, &mut cursor, data_len)?;
    }

    // address_table_lookups (v0 only)
    if version == Some(0) {
        let num_lut = read_compact_u16(msg, &mut cursor)?;
        for _ in 0..num_lut {
            skip_bytes(msg, &mut cursor, 32)?;
            let writable_len = read_compact_u16(msg, &mut cursor)?;
            skip_bytes(msg, &mut cursor, writable_len)?;
            let readonly_len = read_compact_u16(msg, &mut cursor)?;
            skip_bytes(msg, &mut cursor, readonly_len)?;
        }
    }

    if cursor != msg.len() {
        return Err(SchemeError::MalformedCredential(
            "SVM transaction has trailing bytes",
        ));
    }
    Ok(msg)
}

fn extract_replay_and_payer(
    payload: &PaymentPayload,
) -> Result<(Option<String>, String), SchemeError> {
    if payload.accepted.network.starts_with("eip155:") {
        let evm = parse_evm_payload(payload)?;
        let material = if evm.is_permit2 {
            format!(
                "evm:p2:{}:{}:{}:{}",
                evm.from_lower.len(),
                evm.from_lower,
                evm.nonce_lower.len(),
                evm.nonce_lower
            )
        } else {
            let asset_lower = payload.accepted.asset.to_ascii_lowercase();
            format!(
                "evm:3009:{}:{}:{}:{}:{}:{}",
                asset_lower.len(),
                asset_lower,
                evm.from_lower.len(),
                evm.from_lower,
                evm.nonce_lower.len(),
                evm.nonce_lower
            )
        };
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
        let decoded_slice = decoded.as_slice();
        if decoded_slice.is_empty() || decoded_slice.len() > 2048 {
            return Err(SchemeError::MalformedCredential(
                "SVM transaction decoded size must be 1..=2048 bytes",
            ));
        }
        let msg = extract_solana_message_bytes(decoded_slice)?;
        let canonical_msg = codec::base64_encode(msg);
        return Ok((None, format!("svm:{}:{canonical_msg}", canonical_msg.len())));
    }

    Err(SchemeError::MalformedCredential(
        "unsupported network for x402 replay extraction (supported: eip155:*, solana:*)",
    ))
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

fn requirement_matches(accepted: &PaymentRequirements, offer: &PaymentRequirements) -> bool {
    if accepted.scheme != offer.scheme || accepted.network != offer.network {
        return false;
    }
    if !wire::addresses_equal(&offer.network, &accepted.asset, &offer.asset) {
        return false;
    }
    if !wire::addresses_equal(&offer.network, &accepted.pay_to, &offer.pay_to) {
        return false;
    }
    if accepted.max_timeout_seconds > offer.max_timeout_seconds {
        return false;
    }
    let Ok(offer_flow) = PaymentFlow::from_extra(offer.extra.as_ref()) else {
        return false;
    };
    let Ok(client_flow) = PaymentFlow::from_extra(accepted.extra.as_ref()) else {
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
    let ord = wire::cmp_atomic_amount(&accepted.amount, &offer.amount);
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

fn parse_http_url_parts(url: &str) -> Option<(&'static str, String, Cow<'_, str>)> {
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
    let norm_path = crate::resource::canonicalize_path_cow(raw_path);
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
