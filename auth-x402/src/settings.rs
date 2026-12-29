// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Fail-closed settings parsing and boot-time validation for `busbar-auth-x402`.

use std::collections::BTreeSet;

use busbar_plugin_sdk::json;
use busbar_plugin_sdk::need::SecretHandle;
use serde::Deserialize;

use crate::wire::{
    self, MAX_PAYMENT_REQUIRED_HEADER_BYTES, PaymentRequired, PaymentRequirements, ResourceInfo,
    X402_VERSION,
};

fn default_scheme() -> String {
    "x402".to_owned()
}

fn default_api_prefix() -> String {
    "/v2/x402".to_owned()
}

fn default_replay_ttl_s() -> u64 {
    300
}

fn default_methods() -> Vec<String> {
    vec!["GET".to_owned(), "POST".to_owned()]
}

fn default_cors_max_age() -> u64 {
    600
}

fn default_allowed_schemes() -> Vec<String> {
    vec!["exact".to_owned()]
}

/// Host-bound secret handle (`{"$secret": n}`), never raw secret bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretRef {
    /// Host secret handle index.
    #[serde(rename = "$secret")]
    pub n: u32,
}

impl SecretRef {
    /// Converts this reference into an SDK [`SecretHandle`].
    #[must_use]
    pub const fn handle(self) -> SecretHandle {
        SecretHandle(self.n)
    }
}

/// Payment policy attached to one protected route prefix.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutePolicy {
    /// Canonical route path prefix (must begin with `/`).
    pub path_prefix: String,
    /// Allowed HTTP methods for this paid route (default: `GET`, `POST`).
    #[serde(default = "default_methods")]
    pub methods: Vec<String>,
    /// Resource metadata advertised in `PAYMENT-REQUIRED`.
    pub resource: ResourceInfo,
    /// Accepted payment options advertised in `PAYMENT-REQUIRED.accepts[]`.
    pub accepts: Vec<PaymentRequirements>,
}

/// Browser CORS policy for paid x402 routes per x402 v2 HTTP transport specification.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorsSettings {
    /// Exact allowed browser origins (never `*` or `null`).
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    /// Preflight cache duration in seconds (`Access-Control-Max-Age`).
    #[serde(default = "default_cors_max_age")]
    pub max_age_s: u64,
}

/// Outbound spend governance policy for upstream HTTP 402 challenges.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutboundSettings {
    /// Maximum atomic amount allowed for a single upstream payment.
    #[serde(default)]
    pub max_amount_per_request: Option<String>,
    /// Maximum cumulative atomic spend allowed across a session/window.
    #[serde(default)]
    pub max_session_spend: Option<String>,
    /// Allowed CAIP-2 networks for outbound payments (empty = deny all unless explicitly listed).
    #[serde(default)]
    pub allowed_networks: Vec<String>,
    /// Allowed asset addresses/codes for outbound payments (empty = allow any asset on allowed networks).
    #[serde(default)]
    pub allowed_assets: Vec<String>,
    /// Allowed payment schemes for outbound payments (default: `["exact"]`).
    #[serde(default = "default_allowed_schemes")]
    pub allowed_schemes: Vec<String>,
}

/// Top-level settings for a `busbar-auth-x402` instance.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// HTTP 402 payment scheme adapter identifier (default: `"x402"`).
    #[serde(default = "default_scheme")]
    pub scheme: String,
    /// Base HTTP/HTTPS URL of the x402 facilitator.
    pub facilitator_url: String,
    /// Path prefix for `/verify` and `/settle` (default: `"/v2/x402"`, may be `""`).
    #[serde(default = "default_api_prefix")]
    pub facilitator_api_prefix: String,
    /// Optional secret handle for facilitator `Authorization` header.
    #[serde(default)]
    pub facilitator_auth_secret: Option<SecretRef>,
    /// Replay-protection window in seconds (`1..=86400`, default: `300`).
    #[serde(default = "default_replay_ttl_s")]
    pub replay_ttl_s: u64,
    /// Paid route definitions enforced by this instance.
    #[serde(default)]
    pub routes: Vec<RoutePolicy>,
    /// Optional CORS configuration for browser x402 clients.
    #[serde(default)]
    pub cors: CorsSettings,
    /// Optional outbound spend governance policy.
    #[serde(default)]
    pub outbound: Option<OutboundSettings>,
}

impl Settings {
    /// Parses and validates raw JSON settings bytes, failing closed on any invalid value.
    pub fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        let settings: Self =
            json::parse(bytes).map_err(|_| "settings must be a valid busbar-auth-x402 object")?;
        settings.validate()?;
        Ok(settings)
    }

    /// Validates every field of `Settings` at `check` and `open` time.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.scheme != "x402" {
            return Err("settings.scheme must be \"x402\" for this build");
        }
        wire::validate_http_url(&self.facilitator_url, true, false)?;
        if !self.facilitator_api_prefix.is_empty() && !self.facilitator_api_prefix.starts_with('/')
        {
            return Err("facilitator_api_prefix must be empty or start with '/'");
        }
        if self.facilitator_api_prefix.contains('?')
            || self.facilitator_api_prefix.contains('#')
            || self.facilitator_api_prefix.contains("..")
            || self
                .facilitator_api_prefix
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err("facilitator_api_prefix contains invalid path characters");
        }
        if !(1..=86_400).contains(&self.replay_ttl_s) {
            return Err("replay_ttl_s must be in 1..=86400");
        }
        let mut seen_prefixes = BTreeSet::new();
        for route in &self.routes {
            validate_route(route)?;
            let canonical_prefix = crate::resource::canonicalize_path(&route.path_prefix);
            if !seen_prefixes.insert(canonical_prefix) {
                return Err("duplicate canonical route.path_prefix");
            }
        }
        if self.cors.max_age_s > 86_400 {
            return Err("cors.max_age_s must be in 0..=86400");
        }
        for origin in &self.cors.allowed_origins {
            if origin == "*" || origin.eq_ignore_ascii_case("null") {
                return Err("cors.allowed_origins must not contain '*' or 'null'");
            }
            wire::validate_http_url(origin, false, false)?;
        }
        if let Some(ref out) = self.outbound {
            validate_outbound(out)?;
        }
        Ok(())
    }

    /// Returns the facilitator `POST /verify` URL.
    #[must_use]
    pub fn verify_url(&self) -> String {
        let base = self.facilitator_url.trim_end_matches('/');
        let prefix = self.facilitator_api_prefix.trim_end_matches('/');
        format!("{base}{prefix}/verify")
    }

    /// Returns the facilitator `POST /settle` URL.
    #[must_use]
    pub fn settle_url(&self) -> String {
        let base = self.facilitator_url.trim_end_matches('/');
        let prefix = self.facilitator_api_prefix.trim_end_matches('/');
        format!("{base}{prefix}/settle")
    }

    /// Returns the facilitator `GET /supported` URL.
    #[must_use]
    pub fn supported_url(&self) -> String {
        let base = self.facilitator_url.trim_end_matches('/');
        format!("{base}/supported")
    }

    /// Finds the most specific matching [`RoutePolicy`] for a canonical path.
    #[must_use]
    pub fn match_route(&self, canonical_path: &str) -> Option<&RoutePolicy> {
        self.match_route_idx(canonical_path)
            .map(|idx| &self.routes[idx])
    }

    /// Finds the index of the most specific matching [`RoutePolicy`] for a canonical path.
    #[must_use]
    pub(crate) fn match_route_idx(&self, canonical_path: &str) -> Option<usize> {
        self.routes
            .iter()
            .enumerate()
            .filter_map(|(idx, r)| {
                if !r.path_prefix.starts_with('/') {
                    return None;
                }
                let norm = crate::resource::canonicalize_path(&r.path_prefix);
                if path_matches_canonical_prefix(canonical_path, &norm) {
                    Some((norm.len(), idx))
                } else {
                    None
                }
            })
            .max_by_key(|(len, _)| *len)
            .map(|(_, idx)| idx)
    }
}

/// Checks whether `canonical_path` equals `norm_prefix` or sits under `norm_prefix/`.
#[must_use]
fn path_matches_canonical_prefix(canonical_path: &str, norm_prefix: &str) -> bool {
    if norm_prefix == "/" {
        return canonical_path.starts_with('/');
    }
    if canonical_path == norm_prefix {
        return true;
    }
    canonical_path
        .strip_prefix(norm_prefix)
        .is_some_and(|rest| rest.starts_with('/'))
}

fn validate_route(route: &RoutePolicy) -> Result<(), &'static str> {
    if !route.path_prefix.starts_with('/') {
        return Err("route.path_prefix must start with '/'");
    }
    if route.path_prefix.contains('?')
        || route.path_prefix.contains('#')
        || route.path_prefix.contains("..")
        || route
            .path_prefix
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err("route.path_prefix contains invalid path characters");
    }
    if route.methods.is_empty()
        || route.methods.iter().any(|m| {
            m.is_empty()
                || m.bytes()
                    .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        })
    {
        return Err("route.methods must be non-empty valid HTTP methods");
    }
    wire::validate_resource_info(&route.resource)?;
    if route.accepts.is_empty() {
        return Err("route.accepts must contain at least one payment option");
    }
    for req in &route.accepts {
        wire::validate_requirements(req)?;
        if req
            .extra
            .as_ref()
            .and_then(|e| e.get("paymentFlow"))
            .and_then(json::Value::as_str)
            == Some("escrow")
        {
            return Err("escrow flow is not yet supported on inbound routes");
        }
    }
    let sample = PaymentRequired {
        x402_version: X402_VERSION,
        error: Some("PAYMENT-SIGNATURE header is required".to_owned()),
        resource: route.resource.clone(),
        accepts: route.accepts.clone(),
        extensions: None,
    };
    let encoded = wire::encode_base64_json(&sample)?;
    if encoded.len() > MAX_PAYMENT_REQUIRED_HEADER_BYTES {
        return Err("encoded PAYMENT-REQUIRED header exceeds 8,190-byte limit");
    }
    Ok(())
}

fn validate_outbound(out: &OutboundSettings) -> Result<(), &'static str> {
    if let Some(ref max) = out.max_amount_per_request
        && !wire::is_positive_atomic_amount(max)
    {
        return Err("outbound.max_amount_per_request must be a positive atomic integer string");
    }
    if let Some(ref max) = out.max_session_spend
        && (!wire::is_positive_atomic_amount(max) || max.parse::<u128>().is_err())
    {
        return Err(
            "outbound.max_session_spend must be a positive atomic integer string fitting in u128",
        );
    }
    for net in &out.allowed_networks {
        if !wire::is_valid_caip2(net) {
            return Err("outbound.allowed_networks entries must be valid CAIP-2 identifiers");
        }
    }
    if out.allowed_schemes.is_empty() {
        return Err("outbound.allowed_schemes must be non-empty");
    }
    Ok(())
}
