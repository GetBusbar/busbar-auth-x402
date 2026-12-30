// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Pluggable HTTP 402 payment scheme seam.
//!
//! Decouples Busbar's HTTP 402 paywall orchestration, replay protection, and spend governance from
//! any single HTTP 402 wire protocol. `X402V2Scheme` implements this seam for x402 v2
//! (`PAYMENT-REQUIRED` / `PAYMENT-SIGNATURE` / `PAYMENT-RESPONSE`), while leaving a clean adapter
//! surface for adjacent HTTP 402 schemes such as RFC 7235 Machine Payments Protocol (MPP:
//! `WWW-Authenticate: Payment ...` / `Authorization: Payment ...` / `Payment-Receipt`) without
//! breaking plugin configuration or Busbar's plugin ABI.

use std::collections::BTreeMap;
use std::sync::Arc;

use busbar_plugin_sdk::json;

use crate::settings::RoutePolicy;
use crate::wire::{
    FacilitatorRequest, PaymentPayload, PaymentRequirements, SettleResponse, X402_VERSION,
};

/// Resolved settlement timing model (x402 v2 section 6.1 and general HTTP 402 schemes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaymentFlow {
    /// Verify before handler, settle only after handler succeeds (`2xx`).
    Authorization,
    /// Settle before handler executes; receipt is emitted even if handler later returns `5xx`.
    Upfront,
    /// Pre-settle deposit/ceiling before handler, finalize charge after handler completes.
    Escrow,
}

impl PaymentFlow {
    /// Parses a payment flow word from `extra.paymentFlow`.
    #[must_use]
    fn from_wire(word: Option<&str>) -> Option<Self> {
        match word {
            None | Some("authorization") => Some(Self::Authorization),
            Some("upfront") => Some(Self::Upfront),
            Some("escrow") => Some(Self::Escrow),
            Some(_) => None,
        }
    }

    /// Parses `extra.paymentFlow`, defaulting to [`Self::Authorization`] when omitted.
    pub(crate) fn from_extra(extra: Option<&json::Map>) -> Result<Self, &'static str> {
        let Some(val) = extra.and_then(|e| e.get("paymentFlow")) else {
            return Ok(Self::Authorization);
        };
        let word = val.as_str().ok_or("extra.paymentFlow must be a string")?;
        Self::from_wire(Some(word))
            .ok_or("extra.paymentFlow must be authorization, upfront, or escrow")
    }

    /// Canonical wire spelling of this payment flow.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Authorization => "authorization",
            Self::Upfront => "upfront",
            Self::Escrow => "escrow",
        }
    }
}

/// An HTTP header emitted on a 402 challenge response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChallengeHeader {
    /// Wire header name (e.g. `PAYMENT-REQUIRED` for x402 v2, `WWW-Authenticate` for MPP).
    pub name: &'static str,
    /// Encoded header value.
    pub value: String,
}

/// An HTTP header emitted on a settled or failed-settlement response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptHeader {
    /// Wire header name (e.g. `PAYMENT-RESPONSE` for x402 v2, `Payment-Receipt` for MPP).
    pub name: &'static str,
    /// Encoded header value.
    pub value: String,
}

/// Scheme-neutral representation of a parsed inbound payment credential.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedCredential {
    /// Adapter identifier (`x402`, `mpp`, etc.).
    pub adapter: &'static str,
    /// Payment scheme name (`exact`, `upto`, `charge`, etc.).
    pub payment_scheme: String,
    /// CAIP-2 network identifier (or scheme-defined rail identifier).
    pub network: String,
    /// Asset identifier (token contract address or currency code).
    pub asset: String,
    /// Recipient address or account identifier.
    pub pay_to: String,
    /// Offered or authorized atomic amount.
    pub amount: String,
    /// Optional payer address/subject extracted from the payload before verification.
    pub payer_hint: Option<String>,
    /// Optional resource URL echoed by the client.
    pub resource_url: Option<String>,
    /// Deterministic replay fingerprint material bound to the payment authorization.
    pub replay_material: String,
    /// Optional idempotency identifier (e.g. x402 `payment-identifier` extension).
    pub idempotency_id: Option<String>,
    /// Opaque serialized credential bytes preserved for scheme-specific verification/settlement.
    ///
    /// Implementations of [`PaymentScheme::prepare_payment`] may leave this empty because the
    /// [`FacilitatorRequest`] has already been built.
    pub raw_json: Vec<u8>,
}

/// A matched route payment requirement together with its resolved flow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MatchedRequirement {
    /// Server-enforced requirement selected from the route policy.
    pub requirement: PaymentRequirements,
    /// Resolved settlement flow for this requirement.
    pub flow: PaymentFlow,
}

/// Scheme error categories mapped to HTTP status codes by the gateway.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SchemeError {
    /// Malformed client credential header (HTTP 400, zero facilitator calls).
    MalformedCredential(&'static str),
    /// Credential did not match any requirement offered for this route (HTTP 402).
    RequirementMismatch(&'static str),
    /// Server configuration or encoding failure (HTTP 500).
    Internal(&'static str),
}

impl SchemeError {
    /// Safe static error reason without leaking caller credentials.
    #[must_use]
    pub const fn message(&self) -> &'static str {
        match self {
            Self::MalformedCredential(m) | Self::RequirementMismatch(m) | Self::Internal(m) => m,
        }
    }
}

/// Pluggable HTTP 402 payment scheme contract.
///
/// Implementing this trait allows a new HTTP 402 protocol (such as RFC 7235 MPP) to plug into the
/// exact same Busbar gateway enforcement, replay-protection, and spend-governance pipeline.
pub trait PaymentScheme: Send + Sync {
    /// Unique scheme adapter identifier (e.g. `"x402"` or `"mpp"`).
    fn id(&self) -> &'static str;

    /// Inbound HTTP request header carrying the payment credential (lowercase).
    fn credential_header(&self) -> &'static str;

    /// Outbound HTTP 402 challenge header name.
    fn challenge_header(&self) -> &'static str;

    /// Outbound HTTP settlement receipt header name.
    fn receipt_header(&self) -> &'static str;

    /// Builds the HTTP 402 challenge header for `route` at `resource_url`.
    fn build_challenge(
        &self,
        resource_url: &str,
        route: &RoutePolicy,
        reason: Option<&str>,
    ) -> Result<ChallengeHeader, SchemeError>;

    /// Parses and structurally validates a raw inbound payment credential header.
    fn parse_credential(&self, raw_header: &str) -> Result<ParsedCredential, SchemeError>;

    /// Matches a parsed credential against the route's accepted payment options and resolves flow.
    fn match_requirement(
        &self,
        cred: &ParsedCredential,
        route: &RoutePolicy,
        canonical_resource_url: &str,
    ) -> Result<MatchedRequirement, SchemeError>;

    /// Builds the facilitator [`FacilitatorRequest`] for a verified, matched credential.
    ///
    /// The default implementation parses `cred.raw_json` as an x402 [`PaymentPayload`] when
    /// compatible, and otherwise wraps the raw JSON object payload alongside `matched.requirement`
    /// so non-x402 scheme adapters (such as MPP) do not have to fabricate an x402 envelope.
    fn build_facilitator_request(
        &self,
        cred: &ParsedCredential,
        matched: &MatchedRequirement,
    ) -> Result<FacilitatorRequest, SchemeError> {
        if let Ok(payment_payload) = json::parse::<PaymentPayload>(&cred.raw_json)
            && payment_payload.x402_version == X402_VERSION
            && payment_payload.accepted == matched.requirement
        {
            return Ok(FacilitatorRequest {
                x402_version: X402_VERSION,
                payment_payload,
                payment_requirements: matched.requirement.clone(),
            });
        }
        let payload_map: json::Map = json::parse(&cred.raw_json).map_err(|_| {
            SchemeError::MalformedCredential("payment credential JSON must be an object")
        })?;
        Ok(FacilitatorRequest {
            x402_version: X402_VERSION,
            payment_payload: PaymentPayload {
                x402_version: X402_VERSION,
                resource: None,
                accepted: matched.requirement.clone(),
                payload: payload_map,
                extensions: None,
            },
            payment_requirements: matched.requirement.clone(),
        })
    }

    /// Parses, matches, and builds the facilitator request in a single step.
    ///
    /// Adapters whose wire format embeds the accepted requirement directly can override this to
    /// avoid decoding credential JSON multiple times and holding raw bytes across `.await`.
    /// The returned [`ParsedCredential::raw_json`] may be empty because the [`FacilitatorRequest`]
    /// has already been built; callers must not pass that stripped credential back into
    /// [`Self::match_requirement`] or [`Self::build_facilitator_request`].
    fn prepare_payment(
        &self,
        raw_header: &str,
        route: &RoutePolicy,
        canonical_resource_url: &str,
    ) -> Result<(ParsedCredential, MatchedRequirement, FacilitatorRequest), SchemeError> {
        let parsed = self.parse_credential(raw_header)?;
        let matched = self.match_requirement(&parsed, route, canonical_resource_url)?;
        let fac_req = self.build_facilitator_request(&parsed, &matched)?;
        Ok((parsed, matched, fac_req))
    }

    /// Encodes a settlement outcome into the scheme's response receipt header.
    fn build_receipt(&self, settlement: &SettleResponse) -> Result<ReceiptHeader, SchemeError>;
}

/// Registry of pluggable HTTP 402 payment schemes.
#[derive(Default)]
pub struct SchemeRegistry {
    schemes: BTreeMap<&'static str, Arc<dyn PaymentScheme>>,
}

impl SchemeRegistry {
    /// Creates an empty scheme registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a payment scheme adapter by its [`PaymentScheme::id`].
    pub fn register(&mut self, scheme: Arc<dyn PaymentScheme>) {
        self.schemes.insert(scheme.id(), scheme);
    }

    /// Resolves a registered scheme adapter by identifier.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<Arc<dyn PaymentScheme>> {
        self.schemes.get(id).cloned()
    }

    /// Lists all registered scheme adapter identifiers in deterministic order.
    #[must_use]
    pub fn ids(&self) -> Vec<&'static str> {
        self.schemes.keys().copied().collect()
    }
}
