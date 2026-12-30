// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Fail-closed settings parsing and boot-time validation for `busbar-auth-x402`.

use std::collections::BTreeSet;

use busbar_plugin_sdk::json;
use busbar_plugin_sdk::need::SecretHandle;
use serde::Deserialize;

use crate::resource::DEFAULT_REPLAY_TTL_S;
use crate::scheme::PaymentFlow;
use crate::wire::{
    self, MAX_PAYMENT_REQUIRED_HEADER_BYTES, PaymentRequiredRef, PaymentRequirements, ResourceInfo,
    ResourceInfoRef, X402_VERSION,
};

fn default_scheme() -> String {
    "x402".to_owned()
}

fn default_api_prefix() -> String {
    "/v2/x402".to_owned()
}

fn default_replay_ttl_s() -> u64 {
    DEFAULT_REPLAY_TTL_S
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
#[serde(from = "RawRoutePolicy")]
pub struct RoutePolicy {
    /// Canonical route path prefix (must begin with `/`).
    pub path_prefix: String,
    /// Allowed HTTP methods for this paid route (default: `GET`, `POST`).
    pub methods: Vec<String>,
    /// Resource metadata advertised in `PAYMENT-REQUIRED`.
    pub resource: ResourceInfo,
    /// Accepted payment options advertised in `PAYMENT-REQUIRED.accepts[]`.
    pub accepts: Vec<PaymentRequirements>,
}

/// Browser CORS policy for paid x402 routes per x402 v2 HTTP transport specification.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorsSettings {
    /// Exact allowed browser origins (never `*` or `null`).
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    /// Preflight cache duration in seconds (`Access-Control-Max-Age`).
    #[serde(default = "default_cors_max_age")]
    pub max_age_s: u64,
}

impl Default for CorsSettings {
    fn default() -> Self {
        Self {
            allowed_origins: Vec::new(),
            max_age_s: default_cors_max_age(),
        }
    }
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
#[serde(try_from = "RawSettings")]
pub struct Settings {
    /// HTTP 402 payment scheme adapter identifier (default: `"x402"`).
    pub scheme: String,
    /// Base HTTP/HTTPS URL of the x402 facilitator.
    pub facilitator_url: String,
    /// Path prefix for `/verify`, `/settle`, and `/supported` (default: `"/v2/x402"`, may be `""`).
    pub facilitator_api_prefix: String,
    /// Optional secret handle for facilitator `Authorization` header.
    pub facilitator_auth_secret: Option<SecretRef>,
    /// Replay-protection window in seconds (`1..=86400`, default: `300`).
    pub replay_ttl_s: u64,
    /// Paid route definitions enforced by this instance.
    pub routes: Vec<RoutePolicy>,
    /// Optional CORS configuration for browser x402 clients.
    pub cors: CorsSettings,
    /// Optional outbound spend governance policy.
    pub outbound: Option<OutboundSettings>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RawResourceInfo {
    url: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    mime_type: Option<String>,
    #[serde(default)]
    service_name: Option<String>,
    #[serde(default)]
    tags: Option<Vec<String>>,
    #[serde(default)]
    icon_url: Option<String>,
}

impl From<RawResourceInfo> for ResourceInfo {
    fn from(r: RawResourceInfo) -> Self {
        Self {
            url: r.url,
            description: r.description,
            mime_type: r.mime_type,
            service_name: r.service_name,
            tags: r.tags,
            icon_url: r.icon_url,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RawPaymentRequirements {
    scheme: String,
    network: String,
    amount: String,
    asset: String,
    pay_to: String,
    max_timeout_seconds: u64,
    #[serde(default)]
    extra: Option<json::Map>,
}

impl From<RawPaymentRequirements> for PaymentRequirements {
    fn from(r: RawPaymentRequirements) -> Self {
        Self {
            scheme: r.scheme,
            network: r.network,
            amount: r.amount,
            asset: r.asset,
            pay_to: r.pay_to,
            max_timeout_seconds: r.max_timeout_seconds,
            extra: r.extra,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRoutePolicy {
    path_prefix: String,
    #[serde(default = "default_methods")]
    methods: Vec<String>,
    resource: RawResourceInfo,
    accepts: Vec<RawPaymentRequirements>,
}

impl From<RawRoutePolicy> for RoutePolicy {
    fn from(r: RawRoutePolicy) -> Self {
        Self {
            path_prefix: r.path_prefix,
            methods: r.methods,
            resource: r.resource.into(),
            accepts: r.accepts.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSettings {
    #[serde(default = "default_scheme")]
    scheme: String,
    facilitator_url: String,
    #[serde(default = "default_api_prefix")]
    facilitator_api_prefix: String,
    #[serde(default)]
    facilitator_auth_secret: Option<SecretRef>,
    #[serde(default = "default_replay_ttl_s")]
    replay_ttl_s: u64,
    #[serde(default)]
    routes: Vec<RawRoutePolicy>,
    #[serde(default)]
    cors: CorsSettings,
    #[serde(default)]
    outbound: Option<OutboundSettings>,
}

impl TryFrom<RawSettings> for Settings {
    type Error = &'static str;

    fn try_from(raw: RawSettings) -> Result<Self, Self::Error> {
        let settings = Self {
            scheme: raw.scheme,
            facilitator_url: raw.facilitator_url,
            facilitator_api_prefix: raw.facilitator_api_prefix,
            facilitator_auth_secret: raw.facilitator_auth_secret,
            replay_ttl_s: raw.replay_ttl_s,
            routes: raw.routes.into_iter().map(Into::into).collect(),
            cors: raw.cors,
            outbound: raw.outbound,
        };
        settings.validate()?;
        Ok(settings)
    }
}

fn has_dot_traversal_or_backslash(s: &str) -> bool {
    if s.contains("..") || s.contains('\\') {
        return true;
    }
    s.as_bytes()
        .windows(3)
        .any(|w| w[0] == b'%' && w[1] == b'2' && matches!(w[2], b'e' | b'E'))
}

pub(crate) fn is_already_canonical_path(s: &str) -> bool {
    if s == "/" {
        return true;
    }
    s.starts_with('/')
        && !s.ends_with('/')
        && !s.contains('\\')
        && !s.contains('%')
        && !s.contains('?')
        && !s.contains('#')
        && !s.contains("//")
        && !s.contains("/./")
        && !s.contains("/../")
        && !s.ends_with("/.")
        && !s.ends_with("/..")
        && !s.bytes().any(|b| b.is_ascii_uppercase())
}

impl Settings {
    /// Parses and validates raw JSON settings bytes, failing closed on any invalid value.
    pub fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        let raw: RawSettings =
            json::parse(bytes).map_err(|_| "settings must be a valid busbar-auth-x402 object")?;
        Self::try_from(raw)
    }

    /// Validates every field of `Settings` at `check` and `open` time.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.scheme != "x402" {
            return Err("settings.scheme must be \"x402\" for this build");
        }
        wire::validate_http_url(&self.facilitator_url, true, false)?;
        if has_dot_traversal_or_backslash(&self.facilitator_url) {
            return Err("facilitator_url must not contain dot traversal or backslashes");
        }
        if self.facilitator_auth_secret.is_some() && !self.facilitator_url.starts_with("https://") {
            return Err("facilitator_url must use https:// when facilitator_auth_secret is set");
        }
        if self.facilitator_api_prefix.len() > 128 {
            return Err("facilitator_api_prefix must be at most 128 bytes");
        }
        if !self.facilitator_api_prefix.is_empty() && !self.facilitator_api_prefix.starts_with('/')
        {
            return Err("facilitator_api_prefix must be empty or start with '/'");
        }
        if self.facilitator_api_prefix.contains('?')
            || self.facilitator_api_prefix.contains('#')
            || has_dot_traversal_or_backslash(&self.facilitator_api_prefix)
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
            validate_route(route, self.replay_ttl_s)?;
            let canonical_prefix = crate::resource::canonicalize_path_cow(&route.path_prefix);
            if !seen_prefixes.insert(canonical_prefix) {
                return Err("duplicate canonical route.path_prefix");
            }
        }
        if self.cors.max_age_s > 86_400 {
            return Err("cors.max_age_s must be in 0..=86400");
        }
        for origin in &self.cors.allowed_origins {
            if origin.len() > 512 {
                return Err("cors.allowed_origins entries must be at most 512 bytes");
            }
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
        let prefix = self.facilitator_api_prefix.trim_end_matches('/');
        format!("{base}{prefix}/supported")
    }

    /// Finds the most specific matching [`RoutePolicy`] for a canonical path.
    #[must_use]
    pub fn match_route(&self, canonical_path: &str) -> Option<&RoutePolicy> {
        self.match_route_idx(canonical_path)
            .map(|idx| &self.routes[idx])
    }

    /// Finds the index of the most specific matching [`RoutePolicy`] for a canonical path.
    #[must_use]
    fn match_route_idx(&self, canonical_path: &str) -> Option<usize> {
        self.routes
            .iter()
            .enumerate()
            .filter_map(|(idx, r)| {
                if !r.path_prefix.starts_with('/') {
                    return None;
                }
                if is_already_canonical_path(&r.path_prefix) {
                    if path_matches_canonical_prefix(canonical_path, &r.path_prefix) {
                        Some((r.path_prefix.len(), idx))
                    } else {
                        None
                    }
                } else {
                    let norm = crate::resource::canonicalize_path_cow(&r.path_prefix);
                    if path_matches_canonical_prefix(canonical_path, &norm) {
                        Some((norm.len(), idx))
                    } else {
                        None
                    }
                }
            })
            .max_by_key(|(len, _)| *len)
            .map(|(_, idx)| idx)
    }
}

/// Precomputes canonical route prefixes sorted by descending specificity for zero-alloc matching.
#[must_use]
pub(crate) fn build_route_prefixes(settings: &Settings) -> Vec<(String, usize)> {
    let mut prefixes: Vec<(String, usize)> = settings
        .routes
        .iter()
        .enumerate()
        .filter(|(_, r)| r.path_prefix.starts_with('/'))
        .map(|(idx, r)| (crate::resource::canonicalize_path(&r.path_prefix), idx))
        .collect();
    prefixes.sort_by_key(|(a, _)| std::cmp::Reverse(a.len()));
    prefixes
}

/// Matches a canonical path against precomputed descending-length route prefixes.
#[must_use]
pub(crate) fn match_precomputed_route(
    prefixes: &[(String, usize)],
    canonical_path: &str,
) -> Option<usize> {
    prefixes
        .iter()
        .find(|(prefix, _)| path_matches_canonical_prefix(canonical_path, prefix))
        .map(|(_, idx)| *idx)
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

fn validate_route(route: &RoutePolicy, replay_ttl_s: u64) -> Result<(), &'static str> {
    if route.path_prefix.len() > 512 {
        return Err("route.path_prefix must be at most 512 bytes");
    }
    if !route.path_prefix.starts_with('/') {
        return Err("route.path_prefix must start with '/'");
    }
    if route.path_prefix.contains('?')
        || route.path_prefix.contains('#')
        || route.path_prefix.contains('\\')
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
                || m.len() > 16
                || m.bytes()
                    .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        })
    {
        return Err("route.methods must be non-empty valid HTTP methods (max 16 bytes each)");
    }
    if route
        .methods
        .iter()
        .any(|m| m.eq_ignore_ascii_case("OPTIONS"))
    {
        return Err("route.methods must not include OPTIONS");
    }
    if route.methods.iter().all(|m| m.eq_ignore_ascii_case("HEAD")) {
        return Err("route.methods must include at least one payable method besides HEAD");
    }
    wire::validate_resource_info(&route.resource)?;
    if route.accepts.is_empty() {
        return Err("route.accepts must contain at least one payment option");
    }
    for req in &route.accepts {
        wire::validate_requirements(req)?;
        if !req.network.starts_with("eip155:") && !req.network.starts_with("solana:") {
            return Err(
                "inbound route offers currently support only eip155:* and solana:* networks",
            );
        }
        if req.max_timeout_seconds > replay_ttl_s {
            return Err("route offer maxTimeoutSeconds must not exceed replay_ttl_s");
        }
        if PaymentFlow::from_extra(req.extra.as_ref())? == PaymentFlow::Escrow {
            return Err("escrow flow is not yet supported on inbound routes");
        }
    }
    let sample = PaymentRequiredRef {
        x402_version: X402_VERSION,
        error: Some("PAYMENT-SIGNATURE header is required"),
        resource: ResourceInfoRef::from_info(&route.resource.url, &route.resource),
        accepts: &route.accepts,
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
    for asset in &out.allowed_assets {
        if asset.is_empty()
            || asset.len() > 128
            || asset
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(
                "outbound.allowed_assets entries must be 1..=128 bytes without whitespace or control chars",
            );
        }
    }
    if out.allowed_schemes.is_empty()
        || out.allowed_schemes.iter().any(|s| {
            s.is_empty()
                || s.len() > 64
                || s.bytes()
                    .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        })
    {
        return Err(
            "outbound.allowed_schemes must be non-empty entries of 1..=64 bytes without whitespace or control chars",
        );
    }
    Ok(())
}
