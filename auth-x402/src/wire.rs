// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! x402 v2 wire types, strict validators, and canonical Base64 JSON codecs.
//!
//! Targets `specs/x402-specification-v2.md` and `specs/transports-v2/http.md` from
//! `x402-foundation/x402`.

use std::collections::BTreeMap;

use busbar_plugin_sdk::codec;
use busbar_plugin_sdk::json::{self, Map, Value};
use busbar_plugin_sdk::secure::SecureVec;
use serde::{Deserialize, Serialize};

use crate::scheme::PaymentFlow;

/// Normative x402 protocol version implemented by this crate.
pub const X402_VERSION: u32 = 2;

/// Canonical HTTP response header carrying Base64-encoded `PaymentRequired`.
pub const HEADER_PAYMENT_REQUIRED: &str = "PAYMENT-REQUIRED";
/// Canonical HTTP request header carrying Base64-encoded `PaymentPayload`.
pub const HEADER_PAYMENT_SIGNATURE: &str = "PAYMENT-SIGNATURE";
/// Canonical HTTP response header carrying Base64-encoded `SettleResponse`.
pub const HEADER_PAYMENT_RESPONSE: &str = "PAYMENT-RESPONSE";

/// Lowercase header name of `PAYMENT-SIGNATURE` for Busbar `D_CARRIER` / head lookups.
pub const HEADER_PAYMENT_SIGNATURE_LOWER: &str = "payment-signature";

/// Maximum encoded byte length for `PAYMENT-REQUIRED` per x402 v2 HTTP transport spec (8,190 B).
pub const MAX_PAYMENT_REQUIRED_HEADER_BYTES: usize = 8_190;

/// Maximum encoded byte length for `PAYMENT-RESPONSE` receipt headers (8,190 B).
pub const MAX_PAYMENT_RESPONSE_HEADER_BYTES: usize = MAX_PAYMENT_REQUIRED_HEADER_BYTES;

/// Maximum accepted raw `PAYMENT-SIGNATURE` header byte length (64 KiB).
pub const MAX_PAYMENT_SIGNATURE_HEADER_BYTES: usize = 65_536;

/// Non-terminal settlement error reason indicating on-chain finality is not yet confirmed.
pub const ERR_SETTLEMENT_PENDING: &str = "settlement_pending";

/// Resource metadata included in `PaymentRequired` and echoed in `PaymentPayload`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceInfo {
    /// Absolute URL of the protected resource.
    pub url: String,
    /// Human-readable description of the protected resource.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Expected response MIME type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    /// Printable ASCII service name (max 32 chars).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_name: Option<String>,
    /// Topical discovery tags (max 5 entries, each printable ASCII max 32 chars).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    /// Absolute HTTP(S) URL for service icon (max 2048 chars).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon_url: Option<String>,
}

/// One acceptable payment option inside `PaymentRequired.accepts[]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PaymentRequirements {
    /// Payment scheme identifier (`exact`, `upto`, `batch-settlement`, etc.).
    pub scheme: String,
    /// CAIP-2 blockchain network identifier (e.g. `eip155:84532`).
    pub network: String,
    /// Required atomic token amount as canonical base-10 unsigned integer string.
    pub amount: String,
    /// Token contract address or ISO 4217 code.
    pub asset: String,
    /// Recipient wallet address or role identifier.
    pub pay_to: String,
    /// Maximum time in seconds allowed for payment completion.
    pub max_timeout_seconds: u64,
    /// Protocol-reserved (`assetTransferMethod`, `paymentFlow`) and scheme-specific metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra: Option<Map>,
}

/// Server-issued `PaymentRequired` challenge object (V2 section 5.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PaymentRequired {
    /// Protocol version (MUST be 2).
    pub x402_version: u32,
    /// Optional human-readable error message explaining why payment is required.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Protected resource metadata.
    pub resource: ResourceInfo,
    /// Non-empty list of acceptable payment options.
    pub accepts: Vec<PaymentRequirements>,
    /// Optional protocol extensions map.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extensions: Option<Map>,
}

/// Client-submitted `PaymentPayload` authorization object (V2 section 5.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PaymentPayload {
    /// Protocol version (MUST be 2).
    pub x402_version: u32,
    /// Optional echoed resource metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<ResourceInfo>,
    /// The chosen payment requirement from `PaymentRequired.accepts[]`.
    pub accepted: PaymentRequirements,
    /// Scheme-specific payment authorization payload (must be a JSON object).
    pub payload: Map,
    /// Optional echoed or appended protocol extensions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extensions: Option<Map>,
}

/// Request body sent to facilitator `POST /verify` and `POST /settle` (V2 section 7.1/7.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FacilitatorRequest {
    /// Protocol version (2).
    pub x402_version: u32,
    /// Client payment payload.
    pub payment_payload: PaymentPayload,
    /// Server-enforced payment requirements for the matched route.
    pub payment_requirements: PaymentRequirements,
}

/// Response from facilitator `POST /verify` (V2 section 5.4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyResponse {
    /// Whether the payment authorization is valid.
    pub is_valid: bool,
    /// Machine-readable invalidity code when `is_valid == false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invalid_reason: Option<String>,
    /// Human-readable invalidity explanation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invalid_message: Option<String>,
    /// Payer wallet address extracted by the facilitator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payer: Option<String>,
    /// Optional protocol extensions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extensions: Option<Map>,
    /// Optional scheme-specific extra fields.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra: Option<Map>,
}

/// Response from facilitator `POST /settle` and value of `PAYMENT-RESPONSE` (V2 section 5.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SettleResponse {
    /// Whether payment settlement succeeded and is final.
    pub success: bool,
    /// Machine-readable error reason when `success == false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_reason: Option<String>,
    /// Optional human-readable error message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    /// Payer wallet address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payer: Option<String>,
    /// Transaction hash or signature (empty string when no transaction was broadcast).
    pub transaction: String,
    /// CAIP-2 network identifier.
    pub network: String,
    /// Optional settled atomic amount (used for `upto` settlements).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount: Option<String>,
    /// Optional protocol extensions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extensions: Option<Map>,
}

/// One entry in `SupportedResponse.kinds[]` (V2 section 7.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SupportedKind {
    /// Supported x402 protocol version (2).
    pub x402_version: u32,
    /// Supported payment scheme.
    pub scheme: String,
    /// Supported CAIP-2 network identifier.
    pub network: String,
    /// Optional extra metadata (e.g. `feePayer` for SVM exact).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra: Option<Map>,
}

/// Response from facilitator `GET /supported` (V2 section 7.3.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SupportedResponse {
    /// Supported `(x402Version, scheme, network)` tuples.
    pub kinds: Vec<SupportedKind>,
    /// Supported protocol extension identifiers.
    pub extensions: Vec<String>,
    /// Map of CAIP-2 network patterns to public signer addresses.
    pub signers: BTreeMap<String, Vec<String>>,
}

/// Borrowing view of [`ResourceInfo`] for zero-clone serialization.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ResourceInfoRef<'a> {
    pub(crate) url: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) description: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) mime_type: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) service_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) tags: Option<&'a [String]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) icon_url: Option<&'a str>,
}

impl<'a> ResourceInfoRef<'a> {
    pub(crate) fn from_info(url: &'a str, info: &'a ResourceInfo) -> Self {
        Self {
            url,
            description: info.description.as_deref(),
            mime_type: info.mime_type.as_deref(),
            service_name: info.service_name.as_deref(),
            tags: info.tags.as_deref(),
            icon_url: info.icon_url.as_deref(),
        }
    }
}

/// Borrowing view of [`PaymentRequired`] for zero-clone serialization.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PaymentRequiredRef<'a> {
    pub(crate) x402_version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) error: Option<&'a str>,
    pub(crate) resource: ResourceInfoRef<'a>,
    pub(crate) accepts: &'a [PaymentRequirements],
}

/// Borrowing view of [`FacilitatorRequest`] for zero-clone serialization.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FacilitatorRequestRef<'a> {
    pub(crate) x402_version: u32,
    pub(crate) payment_payload: &'a PaymentPayload,
    pub(crate) payment_requirements: &'a PaymentRequirements,
}

/// Encodes any x402 wire object as standard Base64 UTF-8 JSON.
pub fn encode_base64_json<T: Serialize>(value: &T) -> Result<String, &'static str> {
    let raw = json::to_vec(value).map_err(|_| "failed to serialize x402 JSON")?;
    Ok(codec::base64_encode(&raw))
}

/// Compares two addresses case-insensitively on EVM (`eip155:*`) networks and strictly elsewhere.
#[must_use]
pub(crate) fn addresses_equal(network: &str, a: &str, b: &str) -> bool {
    if network.starts_with("eip155:") {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

/// Validates a strict `0x`-prefixed 20-byte (40 ASCII hex digit) EVM address.
#[must_use]
pub(crate) fn is_valid_evm_address(s: &str) -> bool {
    let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) else {
        return false;
    };
    hex.len() == 40 && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Validates a canonical non-negative base-10 integer string (`"0"` or positive without leading zeros).
#[must_use]
pub(crate) fn is_non_negative_atomic_int(s: &str) -> bool {
    s == "0" || is_positive_atomic_amount(s)
}

/// Decodes a Base64 or Base64URL x402 HTTP header into raw decoded bytes without copying.
pub(crate) fn decode_base64_bytes(header: &str, max_len: usize) -> Result<SecureVec, &'static str> {
    let trimmed = header.trim_matches([' ', '\t']);
    if trimmed.is_empty() || trimmed.len() > max_len {
        return Err("empty or oversized payment header");
    }
    if trimmed
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err("payment header contains whitespace or control characters");
    }
    codec::base64_decode(trimmed.as_bytes())
        .or_else(|| codec::base64url_decode(trimmed.as_bytes()))
        .ok_or("payment header is not valid base64")
}

/// Validates an HTTP(S) URL with configurable allowance for paths and query/fragment parts.
pub(crate) fn validate_http_url(
    url: &str,
    allow_path: bool,
    allow_query_fragment: bool,
) -> Result<(), &'static str> {
    if url.is_empty() || url.len() > 2048 {
        return Err("URL must be 1..=2048 bytes");
    }
    if url
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || b == b'\\')
    {
        return Err("URL must not contain control, whitespace, or backslash characters");
    }
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .ok_or("URL must use http:// or https://")?;
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        return Err("URL must have a non-empty host and no userinfo");
    }
    let port_ok = |p: &str| {
        !p.is_empty()
            && p.bytes().all(|b| b.is_ascii_digit())
            && p.parse::<u16>().is_ok_and(|port| port >= 1)
    };
    let host_ok = if let Some(after_bracket) = authority.strip_prefix('[') {
        after_bracket
            .split_once(']')
            .is_some_and(|(inner, port_part)| {
                inner.parse::<std::net::Ipv6Addr>().is_ok()
                    && (port_part.is_empty() || port_part.strip_prefix(':').is_some_and(port_ok))
            })
    } else {
        let (host, port_opt) = match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        let reg_name_ok = !host.is_empty()
            && !host.starts_with('.')
            && !host.ends_with('.')
            && !host.starts_with('-')
            && !host.ends_with('-')
            && !host.contains("..")
            && !host.contains(':')
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
        reg_name_ok && port_opt.is_none_or(port_ok)
    };
    if !host_ok {
        return Err("URL must have a valid host and optional numeric port");
    }
    let tail = &rest[authority_end..];
    if !allow_path && !tail.is_empty() {
        return Err("origin URL must not contain a path, query, or fragment");
    }
    if !allow_query_fragment && (tail.contains('?') || tail.contains('#')) {
        return Err("URL must not contain query or fragment");
    }
    Ok(())
}

/// Validates a CAIP-2 network identifier: `^[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}$`.
#[must_use]
pub fn is_valid_caip2(network: &str) -> bool {
    let Some((ns, reference)) = network.split_once(':') else {
        return false;
    };
    if reference.contains(':') {
        return false;
    }
    let ns_ok = (3..=8).contains(&ns.len())
        && ns
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    let ref_ok = (1..=32).contains(&reference.len())
        && reference
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    ns_ok && ref_ok
}

/// Validates a canonical positive atomic-unit integer string (ASCII digits, no sign, no leading
/// zeros, strictly greater than zero).
#[must_use]
pub fn is_positive_atomic_amount(amount: &str) -> bool {
    if amount.is_empty() || amount.len() > 78 {
        return false;
    }
    if !amount.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if amount.starts_with('0') {
        return false;
    }
    true
}

/// Compares two canonical non-negative base-10 integer strings numerically without `u128` overflow.
#[must_use]
pub fn cmp_atomic_amount(lhs: &str, rhs: &str) -> core::cmp::Ordering {
    let l = lhs.trim_start_matches('0');
    let r = rhs.trim_start_matches('0');
    l.len().cmp(&r.len()).then_with(|| l.cmp(r))
}

/// Decodes a Base58 string and returns whether it represents a 32-byte Solana public key.
#[must_use]
pub(crate) fn is_valid_solana_pubkey(s: &str) -> bool {
    const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    if !(32..=44).contains(&s.len()) {
        return false;
    }
    let mut digits = [0u8; 64];
    let mut len = 0usize;
    for ch in s.bytes() {
        let Some(val) = ALPHABET.iter().position(|&b| b == ch) else {
            return false;
        };
        let mut carry = val;
        for d in &mut digits[..len] {
            carry += usize::from(*d) * 58;
            *d = (carry & 0xFF) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            if len >= digits.len() {
                return false;
            }
            digits[len] = (carry & 0xFF) as u8;
            len += 1;
            carry >>= 8;
        }
    }
    let leading_zeros = s.bytes().take_while(|&b| b == b'1').count();
    leading_zeros + len == 32
}

/// Validates a `ResourceInfo` object against x402 v2 section 5.1.2 constraints.
pub fn validate_resource_info(info: &ResourceInfo) -> Result<(), &'static str> {
    validate_http_url(&info.url, true, true)?;
    if let Some(ref desc) = info.description
        && desc.len() > 512
    {
        return Err("resource.description must be at most 512 bytes");
    }
    if let Some(ref mime) = info.mime_type
        && mime.len() > 128
    {
        return Err("resource.mimeType must be at most 128 bytes");
    }
    if let Some(ref name) = info.service_name
        && (name.len() > 32 || !name.bytes().all(|b| (0x20..=0x7E).contains(&b)))
    {
        return Err("resource.serviceName must be printable ASCII, max 32 chars");
    }
    if let Some(ref tags) = info.tags {
        if tags.len() > 5 {
            return Err("resource.tags may have at most 5 entries");
        }
        for tag in tags {
            if tag.is_empty() || tag.len() > 32 || !tag.bytes().all(|b| (0x20..=0x7E).contains(&b))
            {
                return Err("each resource.tags entry must be printable ASCII, max 32 chars");
            }
        }
    }
    if let Some(ref icon) = info.icon_url {
        validate_http_url(icon, true, true)?;
    }
    Ok(())
}

/// Validates one `PaymentRequirements` offer against x402 v2 section 5.1.2, 6.1, P4, P5, P7, P15.
pub fn validate_requirements(req: &PaymentRequirements) -> Result<(), &'static str> {
    if req.scheme.is_empty() || req.asset.is_empty() || req.pay_to.is_empty() {
        return Err("scheme, asset, and payTo must be non-empty");
    }
    if req.scheme.len() > 64
        || req
            .scheme
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err("scheme must be 1..=64 bytes without whitespace or control chars");
    }
    if req.asset.len() > 128
        || req.pay_to.len() > 128
        || req
            .asset
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        || req
            .pay_to
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err("asset and payTo must be 1..=128 bytes without whitespace or control chars");
    }
    if !is_valid_caip2(&req.network) {
        return Err("network must be a valid CAIP-2 identifier");
    }
    if !is_positive_atomic_amount(&req.amount) {
        return Err("amount must be a canonical positive atomic-unit integer string");
    }
    if req.max_timeout_seconds == 0 || req.max_timeout_seconds > 86_400 {
        return Err("maxTimeoutSeconds must be in 1..=86400");
    }
    let payment_flow = PaymentFlow::from_extra(req.extra.as_ref())?;
    let mut transfer_method: Option<&str> = None;
    if let Some(ref extra) = req.extra
        && let Some(method_val) = extra.get("assetTransferMethod")
    {
        let method = method_val
            .as_str()
            .ok_or("extra.assetTransferMethod must be a non-empty string")?;
        if method.is_empty() {
            return Err("extra.assetTransferMethod must be a non-empty string");
        }
        if req.network.starts_with("eip155:") && !matches!(method, "eip3009" | "permit2") {
            return Err("EVM extra.assetTransferMethod must be eip3009 or permit2");
        }
        transfer_method = Some(method);
    }
    if req.scheme == "exact"
        && req.network.starts_with("eip155:")
        && transfer_method != Some("permit2")
    {
        let extra = req
            .extra
            .as_ref()
            .ok_or("EVM exact offer requires extra.name and extra.version")?;
        let name_ok = extra
            .get("name")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty());
        let ver_ok = extra
            .get("version")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty());
        if !name_ok || !ver_ok {
            return Err("EVM exact offer requires non-empty extra.name and extra.version");
        }
    }
    if req.scheme == "exact" && req.network.starts_with("solana:") {
        let extra = req
            .extra
            .as_ref()
            .ok_or("SVM exact offer requires extra.feePayer")?;
        let fee_payer = extra
            .get("feePayer")
            .and_then(Value::as_str)
            .ok_or("SVM exact offer requires string extra.feePayer")?;
        if !is_valid_solana_pubkey(fee_payer) {
            return Err("SVM exact extra.feePayer must be a 32-byte base58 Solana public key");
        }
    }
    if req.scheme == "upto"
        && req.network.starts_with("solana:")
        && !matches!(payment_flow, PaymentFlow::Upfront | PaymentFlow::Escrow)
    {
        return Err(
            "non-authorization payment flow must declare upfront or escrow in extra.paymentFlow",
        );
    }
    Ok(())
}

fn is_valid_caip2_pattern(pattern: &str) -> bool {
    if let Some(ns) = pattern.strip_suffix(":*") {
        (3..=8).contains(&ns.len())
            && ns
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    } else {
        is_valid_caip2(pattern)
    }
}

/// Validates a `SupportedResponse` from facilitator `GET /supported` (S1-S4).
pub fn validate_supported(resp: &SupportedResponse) -> Result<(), &'static str> {
    let mut v2_count = 0usize;
    for kind in &resp.kinds {
        if kind.x402_version == X402_VERSION {
            if kind.scheme.is_empty()
                || kind.scheme.len() > 64
                || kind
                    .scheme
                    .bytes()
                    .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
            {
                return Err("supported kind has invalid scheme");
            }
            if !is_valid_caip2(&kind.network) {
                return Err("v2 supported kind network is not CAIP-2");
            }
            if kind.scheme == "exact" && kind.network.starts_with("solana:") {
                let fp = kind
                    .extra
                    .as_ref()
                    .and_then(|e| e.get("feePayer"))
                    .and_then(Value::as_str)
                    .ok_or("solana exact kind missing extra.feePayer")?;
                if !is_valid_solana_pubkey(fp) {
                    return Err("solana exact kind extra.feePayer is not a valid pubkey");
                }
            }
            v2_count += 1;
        }
    }
    if v2_count == 0 {
        return Err("supported response must declare at least one x402 v2 kind");
    }
    for ext in &resp.extensions {
        if ext.is_empty()
            || ext
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err("supported extension identifier must be non-empty without whitespace");
        }
    }
    for (pattern, signers) in &resp.signers {
        if !is_valid_caip2_pattern(pattern) {
            return Err("supported signers key must be a valid CAIP-2 network or namespace:*");
        }
        if signers.is_empty() {
            return Err("supported signers list must be non-empty");
        }
        for signer in signers {
            if signer.is_empty()
                || signer
                    .bytes()
                    .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
            {
                return Err("supported signer entry must be non-empty without whitespace");
            }
        }
    }
    Ok(())
}

#[derive(Serialize)]
struct ErrorEnvelope<'a> {
    error: ErrorDetail<'a>,
}

#[derive(Serialize)]
struct ErrorDetail<'a> {
    code: &'a str,
    message: &'a str,
}

/// Formats a structured JSON error body that never echoes raw payment credentials or auth tokens
/// (conformance check R43).
#[must_use]
pub fn redacted_error_body(code: &str, message: &str) -> String {
    let payload = ErrorEnvelope {
        error: ErrorDetail { code, message },
    };
    json::to_string(&payload).unwrap_or_else(|_| {
        r#"{"error":{"code":"payment_error","message":"payment error"}}"#.into()
    })
}
