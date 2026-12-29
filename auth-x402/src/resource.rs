// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Transport-agnostic HTTP 402 resource-server state machine, replay guard, and outbound spend
//! governance evaluator.
//!
//! Enforces x402 v2 safety invariants verified by `atsp-protocol/x402-conformance`:
//! - P1-P7, P11, P15: strict `PAYMENT-REQUIRED` v2 header schema, CAIP-2, EIP-712 / SVM fields.
//! - R0-R11: verify-before-settle ordering, fail-closed on timeout/error/pending/mismatch/replay.
//! - R12, R40, R41: path canonicalization, cross-route binding, and buyer-scoped replay protection.
//! - R16, R16a: unpaid `HEAD` returns 402 without executing handler; paid `HEAD` never settles.
//! - R17: `Cache-Control: private, no-store` and `Vary` on paid responses.
//! - R18: `settlement_pending` never credits and echoes transaction in `PAYMENT-RESPONSE`.
//! - R19, R36: `authorization` never settles on 5xx; `upfront` settles first and emits receipt on 5xx.
//! - R22: preserves handler 2xx status (`200`, `201`, `202`) and headers (`Location`, `Content-Location`).
//! - R24: malformed payment headers return 400 with zero facilitator calls.
//! - R43: error responses never echo `PAYMENT-SIGNATURE` or `Authorization` values.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::scheme::{PaymentFlow, PaymentScheme, ReceiptHeader, SchemeError};
use crate::settings::{OutboundSettings, RoutePolicy, Settings};
use crate::wire::{
    self, ERR_SETTLEMENT_PENDING, FacilitatorRequest, PaymentPayload, PaymentRequired,
    PaymentRequirements, SettleResponse, VerifyResponse, X402_VERSION,
};
use crate::x402::X402V2Scheme;

const DEFAULT_REPLAY_TTL_S: u64 = 300;
const DEFAULT_MAX_REPLAY_ENTRIES: usize = 100_000;

/// Transport-neutral HTTP request fed into [`ResourceServer::handle`].
#[derive(Clone, Debug)]
pub struct HttpRequest {
    /// HTTP method (`GET`, `POST`, `HEAD`, `OPTIONS`, ...).
    pub method: String,
    /// Raw request path (without query string).
    pub path: String,
    /// Request authority (`Host` or `:authority`).
    pub authority: String,
    /// Request headers as `(name, value)` pairs.
    pub headers: Vec<(String, String)>,
}

impl HttpRequest {
    /// Returns the first header value matching `name` ASCII case-insensitively.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.header_values(name).next()
    }

    /// Returns all header values matching `name` ASCII case-insensitively.
    pub(crate) fn header_values(&self, name: &str) -> impl Iterator<Item = &str> {
        self.headers
            .iter()
            .filter(move |(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Transport-neutral HTTP response returned by a protected backend handler or [`ResourceServer`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpResponse {
    /// HTTP status code.
    pub status: u16,
    /// Response headers as `(name, value)` pairs.
    pub headers: Vec<(String, String)>,
    /// Response body bytes.
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// Returns the first header value matching `name` ASCII case-insensitively.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Replaces any existing header values matching `name` (case-insensitively) with `value`.
    fn set_header(&mut self, name: impl Into<String>, value: impl Into<String>) {
        let name = name.into();
        let value = value.into();
        self.headers.retain(|(k, _)| !k.eq_ignore_ascii_case(&name));
        self.headers.push((name, value));
    }

    /// Appends `token` to `Vary`, merging all existing `Vary` header lines without losing any.
    fn append_vary(&mut self, token: &str) {
        let already = self.headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("vary")
                && v.split(',')
                    .any(|part| part.trim().eq_ignore_ascii_case(token))
        });
        if already {
            return;
        }
        let mut combined = String::new();
        for (k, v) in &self.headers {
            if k.eq_ignore_ascii_case("vary") && !v.trim().is_empty() {
                if !combined.is_empty() {
                    combined.push_str(", ");
                }
                combined.push_str(v.trim());
            }
        }
        if combined.is_empty() {
            combined.push_str(token);
        } else {
            combined.push_str(", ");
            combined.push_str(token);
        }
        self.set_header("vary", combined);
    }
}

/// Errors returned by a [`FacilitatorClient`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FacilitatorError {
    /// Facilitator timed out or could not be reached.
    Unavailable(&'static str),
    /// Facilitator returned a malformed or non-200 response.
    Protocol(&'static str),
}

/// Abstract facilitator transport (`POST /verify` and `POST /settle`).
pub trait FacilitatorClient: Send + Sync {
    /// Calls read-only facilitator `POST /verify`.
    fn verify(
        &self,
        req: FacilitatorRequest,
    ) -> impl Future<Output = Result<VerifyResponse, FacilitatorError>> + Send;

    /// Calls state-committing facilitator `POST /settle`.
    fn settle(
        &self,
        req: FacilitatorRequest,
    ) -> impl Future<Output = Result<SettleResponse, FacilitatorError>> + Send;
}

/// Atomic replay-protection and idempotency store.
pub trait ReplayStore: Send + Sync {
    /// Atomically reserves `key`. Returns `true` if newly reserved, `false` if already claimed.
    fn claim(&self, key: &str) -> bool;
    /// Releases a tentative claim when verification succeeded but settlement was intentionally skipped
    /// (for example, handler returned 5xx in `authorization` flow).
    fn release(&self, key: &str);
    /// Marks `key` as durably settled with `response`.
    fn commit(&self, key: &str, response: SettleResponse);
    /// Marks `key` as settlement-pending until expiry so `ERR_SETTLEMENT_PENDING` or ambiguous
    /// post-dispatch settlement errors do not leak in-flight slots or allow double settlement.
    fn mark_pending(&self, key: &str);
    /// Atomically reserves `primary` and optional `secondary` replay/idempotency keys.
    ///
    /// Returns `Ok(())` when all requested keys are newly reserved, or `Err(reason)` naming the
    /// conflict without leaving partial reservations behind.
    fn claim_pair(&self, primary: &str, secondary: Option<&str>) -> Result<(), &'static str> {
        if !self.claim(primary) {
            return Err("payment already used or in flight");
        }
        if let Some(sec) = secondary
            && sec != primary
            && !self.claim(sec)
        {
            self.release(primary);
            return Err("duplicate payment-identifier already settled or in flight");
        }
        Ok(())
    }
    /// Releases tentative claims on `primary` and optional `secondary`.
    fn release_pair(&self, primary: &str, secondary: Option<&str>) {
        self.release(primary);
        if let Some(sec) = secondary
            && sec != primary
        {
            self.release(sec);
        }
    }
    /// Marks `primary` and optional `secondary` as durably settled with `response`.
    fn commit_pair(&self, primary: &str, secondary: Option<&str>, response: SettleResponse) {
        if let Some(sec) = secondary
            && sec != primary
        {
            self.commit(primary, response.clone());
            self.commit(sec, response);
        } else {
            self.commit(primary, response);
        }
    }
    /// Marks `primary` and optional `secondary` as settlement-pending until expiry.
    fn mark_pending_pair(&self, primary: &str, secondary: Option<&str>) {
        self.mark_pending(primary);
        if let Some(sec) = secondary
            && sec != primary
        {
            self.mark_pending(sec);
        }
    }
    /// Looks up a previously committed settlement for `key`.
    fn get_committed(&self, key: &str) -> Option<SettleResponse>;
}

/// Bounded, TTL-expiring in-memory [`ReplayStore`] for single-node gateways and conformance harnesses.
pub struct MemoryReplayStore {
    ttl: Duration,
    max_entries: usize,
    state: Mutex<MemoryReplayState>,
}

struct CommittedEntry {
    response: SettleResponse,
    expires_at: Instant,
}

#[derive(Default)]
struct MemoryReplayState {
    in_flight: BTreeSet<String>,
    pending: BTreeMap<String, Instant>,
    pending_expiry: VecDeque<(Instant, String)>,
    committed: BTreeMap<String, CommittedEntry>,
    committed_expiry: VecDeque<(Instant, String)>,
}

impl Default for MemoryReplayStore {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryReplayStore {
    /// Creates an in-memory replay store with default limits (`ttl_s = 300`, `max_entries = 100_000`).
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(DEFAULT_REPLAY_TTL_S, DEFAULT_MAX_REPLAY_ENTRIES)
    }

    /// Creates an in-memory replay store with explicit TTL (seconds) and maximum entry capacity.
    #[must_use]
    pub(crate) fn with_limits(ttl_s: u64, max_entries: usize) -> Self {
        let clamped_s = ttl_s.min(365 * 86_400);
        Self {
            ttl: Duration::from_secs(clamped_s),
            max_entries,
            state: Mutex::new(MemoryReplayState::default()),
        }
    }

    fn commit_locked(
        &self,
        state: &mut MemoryReplayState,
        key: &str,
        response: SettleResponse,
        now: Instant,
    ) {
        let was_in_flight = state.in_flight.remove(key);
        let was_pending = state.pending.remove(key).is_some();
        let was_committed = state.committed.contains_key(key);
        if !was_in_flight && !was_pending && !was_committed {
            purge_expired(state, now);
            let total = state.in_flight.len() + state.committed.len() + state.pending.len();
            if total >= self.max_entries {
                return;
            }
        }
        let expires_at = now + self.ttl;
        state.committed.insert(
            key.to_owned(),
            CommittedEntry {
                response,
                expires_at,
            },
        );
        state
            .committed_expiry
            .push_back((expires_at, key.to_owned()));
    }

    fn mark_pending_locked(&self, state: &mut MemoryReplayState, key: &str, now: Instant) {
        let was_in_flight = state.in_flight.remove(key);
        let was_pending = state.pending.contains_key(key);
        if state.committed.contains_key(key) {
            return;
        }
        if !was_in_flight && !was_pending {
            purge_expired(state, now);
            let total = state.in_flight.len() + state.committed.len() + state.pending.len();
            if total >= self.max_entries {
                return;
            }
        }
        let expires_at = now + self.ttl;
        state.pending.insert(key.to_owned(), expires_at);
        state.pending_expiry.push_back((expires_at, key.to_owned()));
    }
}

fn purge_expired(state: &mut MemoryReplayState, now: Instant) {
    while let Some((exp, _)) = state.committed_expiry.front() {
        if *exp > now {
            break;
        }
        if let Some((_, key)) = state.committed_expiry.pop_front()
            && state
                .committed
                .get(&key)
                .is_some_and(|entry| entry.expires_at <= now)
        {
            state.committed.remove(&key);
        }
    }
    while let Some((exp, _)) = state.pending_expiry.front() {
        if *exp > now {
            break;
        }
        if let Some((_, key)) = state.pending_expiry.pop_front()
            && state.pending.get(&key).is_some_and(|&e| e <= now)
        {
            state.pending.remove(&key);
        }
    }
}

impl ReplayStore for MemoryReplayStore {
    fn claim(&self, key: &str) -> bool {
        self.claim_pair(key, None).is_ok()
    }

    fn claim_pair(&self, primary: &str, secondary: Option<&str>) -> Result<(), &'static str> {
        let Ok(mut guard) = self.state.lock() else {
            return Err("payment already used or in flight");
        };
        let now = Instant::now();
        purge_expired(&mut guard, now);
        if guard.committed.contains_key(primary)
            || guard.pending.contains_key(primary)
            || guard.in_flight.contains(primary)
        {
            return Err("payment already used or in flight");
        }
        let mut needed = 1usize;
        if let Some(sec) = secondary
            && sec != primary
        {
            if guard.committed.contains_key(sec)
                || guard.pending.contains_key(sec)
                || guard.in_flight.contains(sec)
            {
                return Err("duplicate payment-identifier already settled or in flight");
            }
            needed = 2;
        }
        let total = guard.in_flight.len() + guard.committed.len() + guard.pending.len();
        if total.saturating_add(needed) > self.max_entries {
            return Err("replay store capacity exceeded");
        }
        guard.in_flight.insert(primary.to_owned());
        if needed == 2
            && let Some(sec) = secondary
        {
            guard.in_flight.insert(sec.to_owned());
        }
        Ok(())
    }

    fn release(&self, key: &str) {
        self.release_pair(key, None);
    }

    fn release_pair(&self, primary: &str, secondary: Option<&str>) {
        if let Ok(mut guard) = self.state.lock() {
            guard.in_flight.remove(primary);
            if let Some(sec) = secondary {
                guard.in_flight.remove(sec);
            }
        }
    }

    fn commit(&self, key: &str, response: SettleResponse) {
        self.commit_pair(key, None, response);
    }

    fn commit_pair(&self, primary: &str, secondary: Option<&str>, response: SettleResponse) {
        if let Ok(mut guard) = self.state.lock() {
            let now = Instant::now();
            if let Some(sec) = secondary
                && sec != primary
            {
                self.commit_locked(&mut guard, primary, response.clone(), now);
                self.commit_locked(&mut guard, sec, response, now);
            } else {
                self.commit_locked(&mut guard, primary, response, now);
            }
        }
    }

    fn mark_pending(&self, key: &str) {
        self.mark_pending_pair(key, None);
    }

    fn mark_pending_pair(&self, primary: &str, secondary: Option<&str>) {
        if let Ok(mut guard) = self.state.lock() {
            let now = Instant::now();
            self.mark_pending_locked(&mut guard, primary, now);
            if let Some(sec) = secondary
                && sec != primary
            {
                self.mark_pending_locked(&mut guard, sec, now);
            }
        }
    }

    fn get_committed(&self, key: &str) -> Option<SettleResponse> {
        let guard = self.state.lock().ok()?;
        let now = Instant::now();
        guard
            .committed
            .get(key)
            .filter(|entry| entry.expires_at > now)
            .map(|entry| entry.response.clone())
    }
}

/// RAII guard that releases tentative claims before settlement dispatch, or marks them pending
/// if an async flow is cancelled/dropped after `POST /settle` has been dispatched.
pub(crate) struct ClaimGuard<'a, R: ReplayStore> {
    replay: &'a R,
    replay_key: String,
    idemp_key: Option<String>,
    armed: bool,
    settling: bool,
}

impl<'a, R: ReplayStore> ClaimGuard<'a, R> {
    pub(crate) fn new(replay: &'a R, replay_key: String, idemp_key: Option<String>) -> Self {
        Self {
            replay,
            replay_key,
            idemp_key,
            armed: true,
            settling: false,
        }
    }

    pub(crate) fn begin_settle(&mut self) {
        self.settling = true;
    }

    pub(crate) fn release(mut self) {
        if self.armed {
            self.armed = false;
            self.replay
                .release_pair(&self.replay_key, self.idemp_key.as_deref());
        }
    }

    pub(crate) fn commit(mut self, settle: SettleResponse) {
        if self.armed {
            self.armed = false;
            self.replay
                .commit_pair(&self.replay_key, self.idemp_key.as_deref(), settle);
        }
    }

    pub(crate) fn mark_pending(mut self) {
        if self.armed {
            self.armed = false;
            self.replay
                .mark_pending_pair(&self.replay_key, self.idemp_key.as_deref());
        }
    }
}

impl<R: ReplayStore> Drop for ClaimGuard<'_, R> {
    fn drop(&mut self) {
        if self.armed {
            self.armed = false;
            if self.settling {
                self.replay
                    .mark_pending_pair(&self.replay_key, self.idemp_key.as_deref());
            } else {
                self.replay
                    .release_pair(&self.replay_key, self.idemp_key.as_deref());
            }
        }
    }
}

#[must_use]
pub(crate) fn build_replay_key(scheme_id: &str, network: &str, replay_material: &str) -> String {
    format!(
        "r:{}:{scheme_id}:{}:{network}:{}:{replay_material}",
        scheme_id.len(),
        network.len(),
        replay_material.len()
    )
}

#[must_use]
pub(crate) fn build_idempotency_key(network: &str, id: &str) -> String {
    format!("i:{}:{network}:{}:{id}", network.len(), id.len())
}

#[must_use]
pub(crate) fn non_empty_payer(payer: Option<&str>) -> Option<&str> {
    payer.filter(|s| !s.is_empty())
}

#[must_use]
pub(crate) fn is_valid_payer(payer: &str) -> bool {
    !payer.is_empty()
        && !payer
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || b == b':')
}

pub(crate) fn validate_settle_response(
    settle: &SettleResponse,
    matched_req: &PaymentRequirements,
    cred_amount: &str,
) -> Result<(), &'static str> {
    if settle.error_reason.as_deref() == Some(ERR_SETTLEMENT_PENDING) {
        return Err(ERR_SETTLEMENT_PENDING);
    }
    if !settle.success || settle.transaction.is_empty() {
        return Err("payment settlement failed");
    }
    if settle.network != matched_req.network {
        return Err("settlement network mismatch");
    }
    if let Some(ref amt) = settle.amount {
        if !wire::is_positive_atomic_amount(amt) {
            return Err("settlement amount is invalid");
        }
        match matched_req.scheme.as_str() {
            "exact" => {
                if wire::cmp_atomic_amount(amt, &matched_req.amount) != Ordering::Equal {
                    return Err("settlement amount does not match exact requirement");
                }
            }
            _ => {
                if wire::cmp_atomic_amount(amt, cred_amount) == Ordering::Greater {
                    return Err("settlement amount exceeds authorized ceiling");
                }
            }
        }
    }
    Ok(())
}

/// Canonicalizes an HTTP request path to defeat alternate-spelling paywall bypasses (R40/R41).
///
/// Decodes percent-encoded ASCII bytes, collapses repeated slashes, resolves `.` segments, removes
/// trailing slashes (except `/`), and lowercases ASCII characters for route matching.
#[must_use]
pub fn canonicalize_path(raw: &str) -> String {
    let decoded = percent_decode_ascii(raw);
    let mut parts: Vec<&str> = Vec::new();
    for seg in decoded.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            parts.pop();
            continue;
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return "/".to_owned();
    }
    let mut out = String::with_capacity(decoded.len() + 1);
    for seg in parts {
        out.push('/');
        for ch in seg.chars() {
            out.push(ch.to_ascii_lowercase());
        }
    }
    out
}

fn percent_decode_ascii(input: &str) -> Cow<'_, str> {
    let bytes = input.as_bytes();
    let Some(first_pct) = bytes.iter().position(|&b| b == b'%') else {
        return Cow::Borrowed(input);
    };
    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(&bytes[..first_pct]);
    let mut i = first_pct;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            let decoded = (hi << 4) | lo;
            if is_unreserved_or_slash(decoded) {
                out.push(decoded);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    match String::from_utf8(out) {
        Ok(s) => Cow::Owned(s),
        Err(_) => Cow::Borrowed(input),
    }
}

fn is_unreserved_or_slash(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/')
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Complete HTTP 402 resource-server paywall orchestrator parameterized by [`PaymentScheme`].
pub struct ResourceServer<F, R> {
    settings: Settings,
    route_prefixes: Vec<(String, usize)>,
    scheme: Arc<dyn PaymentScheme>,
    facilitator: F,
    replay: R,
}

impl<F, R> ResourceServer<F, R>
where
    F: FacilitatorClient,
    R: ReplayStore,
{
    /// Creates a resource server with the default [`X402V2Scheme`].
    #[must_use]
    pub fn new_x402(settings: Settings, facilitator: F, replay: R) -> Self {
        Self::with_scheme(settings, Arc::new(X402V2Scheme::new()), facilitator, replay)
    }

    /// Creates a resource server using a custom [`PaymentScheme`] adapter (e.g. x402 v2 or MPP).
    #[must_use]
    pub fn with_scheme(
        settings: Settings,
        scheme: Arc<dyn PaymentScheme>,
        facilitator: F,
        replay: R,
    ) -> Self {
        let route_prefixes = crate::settings::build_route_prefixes(&settings);
        Self {
            settings,
            route_prefixes,
            scheme,
            facilitator,
            replay,
        }
    }

    /// Processes one inbound HTTP request against the configured paywall policies and `handler`.
    pub async fn handle<H, Fut>(&self, req: &HttpRequest, handler: H) -> HttpResponse
    where
        H: FnOnce(&HttpRequest) -> Fut,
        Fut: Future<Output = HttpResponse>,
    {
        let is_head = req.method.eq_ignore_ascii_case("HEAD");
        let canonical = canonicalize_path(&req.path);
        let Some(route_idx) =
            crate::settings::match_precomputed_route(&self.route_prefixes, &canonical)
        else {
            let body = if is_head {
                Vec::new()
            } else {
                wire::redacted_error_body("not_found", "route not found").into_bytes()
            };
            return HttpResponse {
                status: 404,
                headers: vec![("content-type".to_owned(), "application/json".to_owned())],
                body,
            };
        };
        let route = &self.settings.routes[route_idx];

        if req.method.eq_ignore_ascii_case("OPTIONS") {
            return self.handle_cors_preflight(req, route);
        }

        let cred_header_name = self.scheme.credential_header();
        let mut cred_iter = req.header_values(cred_header_name);
        let raw_cred = cred_iter.next();
        if cred_iter.next().is_some() {
            let mut resp = self.error_400("duplicate payment header");
            if is_head {
                resp.body.clear();
            }
            self.apply_cors(req, &mut resp);
            return resp;
        }

        let missing_cred_msg = format!(
            "{} header is required",
            cred_header_name.to_ascii_uppercase()
        );

        // R16 / R16a: unpaid HEAD returns 402 + challenge header with empty body; paid HEAD never settles.
        if is_head {
            let mut resp = if raw_cred.is_some() {
                HttpResponse {
                    status: 405,
                    headers: vec![
                        ("allow".to_owned(), route.methods.join(", ")),
                        ("cache-control".to_owned(), "private, no-store".to_owned()),
                    ],
                    body: Vec::new(),
                }
            } else {
                let mut challenge_resp =
                    self.challenge_402(&canonical, route, Some(&missing_cred_msg));
                challenge_resp.body.clear();
                challenge_resp
            };
            self.apply_cors(req, &mut resp);
            return resp;
        }

        if !route
            .methods
            .iter()
            .any(|m| m.eq_ignore_ascii_case(&req.method))
        {
            let mut resp = HttpResponse {
                status: 405,
                headers: vec![
                    ("allow".to_owned(), route.methods.join(", ")),
                    ("content-type".to_owned(), "application/json".to_owned()),
                ],
                body: wire::redacted_error_body("method_not_allowed", "method not allowed")
                    .into_bytes(),
            };
            self.apply_cors(req, &mut resp);
            return resp;
        }

        let Some(raw_header) = raw_cred else {
            let mut resp = self.challenge_402(&canonical, route, Some(&missing_cred_msg));
            self.apply_cors(req, &mut resp);
            return resp;
        };

        // Parse & structurally validate before any facilitator call (R24).
        let parsed = match self.scheme.parse_credential(raw_header) {
            Ok(p) => p,
            Err(err) => {
                let mut resp = self.scheme_error_response(&canonical, route, err);
                self.apply_cors(req, &mut resp);
                return resp;
            }
        };

        let resource_url = build_resource_url(&canonical, route);
        let matched = match self.scheme.match_requirement(&parsed, route, &resource_url) {
            Ok(m) => m,
            Err(err) => {
                let mut resp = self.scheme_error_response(&canonical, route, err);
                self.apply_cors(req, &mut resp);
                return resp;
            }
        };

        let replay_key = build_replay_key(
            self.scheme.id(),
            &matched.requirement.network,
            &parsed.replay_material,
        );
        let idemp_key = parsed
            .idempotency_id
            .as_deref()
            .map(|id| build_idempotency_key(&matched.requirement.network, id));

        // Reserve replay and idempotency keys atomically BEFORE verification/settlement.
        if let Err(reason) = self.replay.claim_pair(&replay_key, idemp_key.as_deref()) {
            let mut resp = self.challenge_402(&canonical, route, Some(reason));
            self.apply_cors(req, &mut resp);
            return resp;
        }

        let guard = ClaimGuard::new(&self.replay, replay_key, idemp_key);

        let fac_req = match self.scheme.build_facilitator_request(&parsed, &matched) {
            Ok(r) => r,
            Err(err) => {
                guard.release();
                let mut resp = self.scheme_error_response(&canonical, route, err);
                self.apply_cors(req, &mut resp);
                return resp;
            }
        };

        let cred_amount = parsed.amount;
        let payer_hint = parsed.payer_hint;
        let ctx = FlowContext {
            req,
            canonical: &canonical,
            route,
            cred_amount: &cred_amount,
            payer_hint: payer_hint.as_deref(),
        };

        let mut resp = match matched.flow {
            PaymentFlow::Authorization => {
                self.run_authorization_flow(ctx, fac_req, guard, handler)
                    .await
            }
            PaymentFlow::Upfront => self.run_upfront_flow(ctx, fac_req, guard, handler).await,
            PaymentFlow::Escrow => {
                guard.release();
                self.error_500("escrow flow is not yet supported on inbound routes")
            }
        };

        self.apply_cors(req, &mut resp);
        resp
    }

    async fn run_authorization_flow<H, Fut>(
        &self,
        ctx: FlowContext<'_>,
        fac_req: FacilitatorRequest,
        mut guard: ClaimGuard<'_, R>,
        handler: H,
    ) -> HttpResponse
    where
        H: FnOnce(&HttpRequest) -> Fut,
        Fut: Future<Output = HttpResponse>,
    {
        let verify_res = match self.facilitator.verify(fac_req.clone()).await {
            Ok(v) => v,
            Err(err) => {
                guard.release();
                return self.facilitator_error_response(err);
            }
        };

        if !verify_res.is_valid {
            guard.release();
            let reason = verify_res
                .invalid_reason
                .as_deref()
                .unwrap_or("payment verification failed");
            return self.challenge_402(ctx.canonical, ctx.route, Some(reason));
        }

        let verify_payer = non_empty_payer(verify_res.payer.as_deref());
        if let Some(vp) = verify_payer {
            if !is_valid_payer(vp) {
                guard.release();
                return self.challenge_402(
                    ctx.canonical,
                    ctx.route,
                    Some("invalid facilitator payer"),
                );
            }
            if let Some(hint) = ctx.payer_hint
                && !wire::addresses_equal(&fac_req.payment_requirements.network, hint, vp)
            {
                guard.release();
                return self.challenge_402(
                    ctx.canonical,
                    ctx.route,
                    Some("verification payer mismatch"),
                );
            }
        }

        // Execute protected resource handler ONLY after verify succeeds.
        let mut upstream_resp = handler(ctx.req).await;

        // Only settle on 2xx responses; never settle on 3xx, 4xx, or 5xx (R36).
        if !(200..300).contains(&upstream_resp.status) {
            guard.release();
            upstream_resp.set_header("cache-control", "private, no-store");
            return upstream_resp;
        }

        let matched_req = fac_req.payment_requirements.clone();
        guard.begin_settle();
        let settle_res = match self.facilitator.settle(fac_req).await {
            Ok(s) => s,
            Err(err) => {
                guard.mark_pending();
                return self.facilitator_error_response(err);
            }
        };

        if let Some(failed_resp) = self.check_settle_outcome(ctx, &matched_req, &settle_res) {
            if settle_res.error_reason.as_deref() == Some(ERR_SETTLEMENT_PENDING)
                || settle_res.success
                || !settle_res.transaction.is_empty()
            {
                guard.mark_pending();
            } else {
                guard.release();
            }
            return failed_resp;
        }

        if let Some(sp) = non_empty_payer(settle_res.payer.as_deref()) {
            if !is_valid_payer(sp) {
                guard.mark_pending();
                return self.challenge_402(
                    ctx.canonical,
                    ctx.route,
                    Some("invalid settlement payer"),
                );
            }
            if let Some(vp) = verify_payer
                && !wire::addresses_equal(&matched_req.network, vp, sp)
            {
                guard.mark_pending();
                return self.challenge_402(
                    ctx.canonical,
                    ctx.route,
                    Some("settlement payer mismatch"),
                );
            }
            if let Some(hint) = ctx.payer_hint
                && !wire::addresses_equal(&matched_req.network, hint, sp)
            {
                guard.mark_pending();
                return self.challenge_402(
                    ctx.canonical,
                    ctx.route,
                    Some("settlement payer mismatch"),
                );
            }
        }

        let receipt = self.scheme.build_receipt(&settle_res).ok();
        guard.commit(settle_res);
        self.stamp_paid_response_with_receipt(&mut upstream_resp, receipt);
        upstream_resp
    }

    async fn run_upfront_flow<H, Fut>(
        &self,
        ctx: FlowContext<'_>,
        fac_req: FacilitatorRequest,
        mut guard: ClaimGuard<'_, R>,
        handler: H,
    ) -> HttpResponse
    where
        H: FnOnce(&HttpRequest) -> Fut,
        Fut: Future<Output = HttpResponse>,
    {
        let matched_req = fac_req.payment_requirements.clone();
        // R19: settle BEFORE handler executes.
        guard.begin_settle();
        let settle_res = match self.facilitator.settle(fac_req).await {
            Ok(s) => s,
            Err(err) => {
                guard.mark_pending();
                return self.facilitator_error_response(err);
            }
        };

        if let Some(failed_resp) = self.check_settle_outcome(ctx, &matched_req, &settle_res) {
            if settle_res.error_reason.as_deref() == Some(ERR_SETTLEMENT_PENDING)
                || settle_res.success
                || !settle_res.transaction.is_empty()
            {
                guard.mark_pending();
            } else {
                guard.release();
            }
            return failed_resp;
        }

        if let Some(sp) = non_empty_payer(settle_res.payer.as_deref()) {
            if !is_valid_payer(sp) {
                guard.mark_pending();
                return self.challenge_402(
                    ctx.canonical,
                    ctx.route,
                    Some("invalid settlement payer"),
                );
            }
            if let Some(hint) = ctx.payer_hint
                && !wire::addresses_equal(&matched_req.network, hint, sp)
            {
                guard.mark_pending();
                return self.challenge_402(
                    ctx.canonical,
                    ctx.route,
                    Some("settlement payer mismatch"),
                );
            }
        }

        let receipt = self.scheme.build_receipt(&settle_res).ok();
        guard.commit(settle_res);

        // Execute handler; even if handler fails with 5xx, emit receipt header with tx hash (R36).
        let mut upstream_resp = handler(ctx.req).await;
        self.stamp_paid_response_with_receipt(&mut upstream_resp, receipt);
        upstream_resp
    }

    fn check_settle_outcome(
        &self,
        ctx: FlowContext<'_>,
        matched_req: &PaymentRequirements,
        settle: &SettleResponse,
    ) -> Option<HttpResponse> {
        let err_msg = match validate_settle_response(settle, matched_req, ctx.cred_amount) {
            Ok(()) => return None,
            Err(msg) => msg,
        };
        let reason = if err_msg == ERR_SETTLEMENT_PENDING {
            ERR_SETTLEMENT_PENDING
        } else if !settle.success {
            settle.error_reason.as_deref().unwrap_or(err_msg)
        } else {
            err_msg
        };
        let mut resp = self.challenge_402(ctx.canonical, ctx.route, Some(reason));
        if !settle.success
            && let Ok(receipt) = self.scheme.build_receipt(settle)
        {
            resp.set_header(receipt.name, receipt.value);
        }
        Some(resp)
    }

    fn stamp_paid_response_with_receipt(
        &self,
        resp: &mut HttpResponse,
        receipt: Option<ReceiptHeader>,
    ) {
        if let Some(receipt) = receipt {
            resp.set_header(receipt.name, receipt.value);
        }
        // R17: prevent shared caches from serving paid responses to unpaid callers.
        resp.set_header("cache-control", "private, no-store");
        let vary_hdr = self.scheme.credential_header().to_ascii_uppercase();
        resp.append_vary(&vary_hdr);
    }

    fn scheme_error_response(
        &self,
        canonical: &str,
        route: &RoutePolicy,
        err: SchemeError,
    ) -> HttpResponse {
        match err {
            SchemeError::MalformedCredential(msg) => self.error_400(msg),
            SchemeError::RequirementMismatch(msg) => {
                self.challenge_402(canonical, route, Some(msg))
            }
            SchemeError::Internal(msg) => self.error_500(msg),
        }
    }

    fn error_400(&self, msg: &str) -> HttpResponse {
        HttpResponse {
            status: 400,
            headers: vec![
                ("content-type".to_owned(), "application/json".to_owned()),
                ("cache-control".to_owned(), "private, no-store".to_owned()),
            ],
            body: wire::redacted_error_body("invalid_payment", msg).into_bytes(),
        }
    }

    fn error_500(&self, msg: &str) -> HttpResponse {
        HttpResponse {
            status: 500,
            headers: vec![
                ("content-type".to_owned(), "application/json".to_owned()),
                ("cache-control".to_owned(), "private, no-store".to_owned()),
            ],
            body: wire::redacted_error_body("payment_error", msg).into_bytes(),
        }
    }

    fn facilitator_error_response(&self, err: FacilitatorError) -> HttpResponse {
        let (status, code, msg) = match err {
            FacilitatorError::Unavailable(m) => (503, "facilitator_unavailable", m),
            FacilitatorError::Protocol(m) => (502, "facilitator_error", m),
        };
        HttpResponse {
            status,
            headers: vec![
                ("content-type".to_owned(), "application/json".to_owned()),
                ("cache-control".to_owned(), "private, no-store".to_owned()),
            ],
            body: wire::redacted_error_body(code, msg).into_bytes(),
        }
    }

    fn challenge_402(
        &self,
        canonical: &str,
        route: &RoutePolicy,
        reason: Option<&str>,
    ) -> HttpResponse {
        let resource_url = build_resource_url(canonical, route);
        let challenge = self
            .scheme
            .build_challenge(&resource_url, route, reason)
            .or_else(|_| {
                self.scheme
                    .build_challenge(&route.resource.url, route, Some("payment required"))
            });
        let ch = match challenge {
            Ok(ch) => ch,
            Err(err) => return self.error_500(err.message()),
        };
        let default_msg = format!(
            "{} header is required",
            self.scheme.credential_header().to_ascii_uppercase()
        );
        let body = wire::redacted_error_body("payment_required", reason.unwrap_or(&default_msg))
            .into_bytes();
        HttpResponse {
            status: 402,
            headers: vec![
                ("content-type".to_owned(), "application/json".to_owned()),
                ("cache-control".to_owned(), "private, no-store".to_owned()),
                (ch.name.to_owned(), ch.value),
            ],
            body,
        }
    }

    fn handle_cors_preflight(&self, req: &HttpRequest, route: &RoutePolicy) -> HttpResponse {
        let mut resp = HttpResponse {
            status: 204,
            headers: vec![("vary".to_owned(), "Origin".to_owned())],
            body: Vec::new(),
        };
        if let Some(origin) = req.header("origin")
            && self
                .settings
                .cors
                .allowed_origins
                .iter()
                .any(|o| o.eq_ignore_ascii_case(origin))
        {
            let mut allow_methods = route.methods.join(", ");
            if !route
                .methods
                .iter()
                .any(|m| m.eq_ignore_ascii_case("OPTIONS"))
            {
                if !allow_methods.is_empty() {
                    allow_methods.push_str(", ");
                }
                allow_methods.push_str("OPTIONS");
            }
            let cred_hdr = self.scheme.credential_header().to_ascii_uppercase();
            resp.set_header("access-control-allow-origin", origin);
            resp.set_header(
                "access-control-allow-headers",
                format!("{cred_hdr}, Content-Type"),
            );
            resp.set_header("access-control-allow-methods", allow_methods);
            resp.set_header(
                "access-control-expose-headers",
                format!(
                    "{}, {}",
                    self.scheme.challenge_header(),
                    self.scheme.receipt_header()
                ),
            );
            resp.set_header(
                "access-control-max-age",
                self.settings.cors.max_age_s.to_string(),
            );
        }
        resp
    }

    fn apply_cors(&self, req: &HttpRequest, resp: &mut HttpResponse) {
        let Some(origin) = req.header("origin") else {
            return;
        };
        if !self
            .settings
            .cors
            .allowed_origins
            .iter()
            .any(|o| o.eq_ignore_ascii_case(origin))
        {
            return;
        }
        resp.set_header("access-control-allow-origin", origin);
        resp.set_header(
            "access-control-expose-headers",
            format!(
                "{}, {}",
                self.scheme.challenge_header(),
                self.scheme.receipt_header()
            ),
        );
        resp.append_vary("Origin");
    }
}

#[derive(Clone, Copy)]
struct FlowContext<'a> {
    req: &'a HttpRequest,
    canonical: &'a str,
    route: &'a RoutePolicy,
    cred_amount: &'a str,
    payer_hint: Option<&'a str>,
}

/// Derives the canonical resource URL from the trusted origin configured on `route.resource.url`
/// combined with `canonical_path`, never trusting client-supplied `Host` or `:authority`.
#[must_use]
pub(crate) fn build_resource_url(canonical_path: &str, route: &RoutePolicy) -> String {
    let base = &route.resource.url;
    let rest_opt = base
        .strip_prefix("https://")
        .map(|r| ("https://", r))
        .or_else(|| base.strip_prefix("http://").map(|r| ("http://", r)));
    let Some((scheme, rest)) = rest_opt else {
        return base.clone();
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        return base.clone();
    }
    format!("{scheme}{authority}{canonical_path}")
}

/// Decision produced by outbound spend governance over an upstream HTTP 402 challenge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OutboundDecision {
    /// Upstream payment option is approved under policy.
    Approve(PaymentRequirements),
    /// Upstream challenge is refused under spend or rail policy.
    Deny(&'static str),
}

/// Evaluates an upstream `PaymentRequired` challenge against [`OutboundSettings`] and cumulative
/// session spend (`spent_atomic`).
#[must_use]
pub fn evaluate_outbound_challenge(
    policy: &OutboundSettings,
    challenge: &PaymentRequired,
    spent_atomic: u128,
) -> OutboundDecision {
    if challenge.x402_version != X402_VERSION {
        return OutboundDecision::Deny("unsupported upstream x402Version");
    }
    if challenge.accepts.is_empty() {
        return OutboundDecision::Deny("upstream PaymentRequired has empty accepts[]");
    }
    if policy.allowed_networks.is_empty() {
        return OutboundDecision::Deny("no outbound networks are allowlisted");
    }

    // Prefer `authorization` flow over pre-handler settlement flows per x402 v2 section 6.1.
    let mut last_reason = "no upstream payment offer matched outbound policy";
    for pass in 0..2u8 {
        for offer in &challenge.accepts {
            let flow = offer
                .extra
                .as_ref()
                .and_then(|e| e.get("paymentFlow"))
                .and_then(|v| v.as_str());
            let bucket = if matches!(flow, None | Some("authorization")) {
                0u8
            } else {
                1u8
            };
            if bucket != pass {
                continue;
            }
            match check_single_outbound_offer(policy, offer, &offer.amount, spent_atomic) {
                Ok(()) => return OutboundDecision::Approve(offer.clone()),
                Err(reason) => last_reason = reason,
            }
        }
    }
    OutboundDecision::Deny(last_reason)
}

fn check_single_outbound_offer(
    policy: &OutboundSettings,
    offer: &PaymentRequirements,
    effective_amount: &str,
    spent_atomic: u128,
) -> Result<(), &'static str> {
    if wire::validate_requirements(offer).is_err() {
        return Err("upstream offer failed requirement validation");
    }
    if !policy.allowed_schemes.iter().any(|s| s == &offer.scheme) {
        return Err("upstream payment scheme is not allowlisted");
    }
    if !policy.allowed_networks.iter().any(|n| n == &offer.network) {
        return Err("upstream payment network is not allowlisted");
    }
    if !policy.allowed_assets.is_empty()
        && !policy
            .allowed_assets
            .iter()
            .any(|a| wire::addresses_equal(&offer.network, a, &offer.asset))
    {
        return Err("upstream payment asset is not allowlisted");
    }
    if let Some(ref cap) = policy.max_amount_per_request
        && wire::cmp_atomic_amount(effective_amount, cap) == Ordering::Greater
    {
        return Err("upstream payment amount exceeds max_amount_per_request");
    }
    if let Some(ref session_cap) = policy.max_session_spend {
        let Ok(req_amt) = effective_amount.parse::<u128>() else {
            return Err("upstream payment amount exceeds u128 budget meter");
        };
        let Ok(cap_amt) = session_cap.parse::<u128>() else {
            return Err("outbound max_session_spend exceeds u128 budget meter");
        };
        if spent_atomic
            .checked_add(req_amt)
            .is_none_or(|t| t > cap_amt)
        {
            return Err("upstream payment would exceed max_session_spend");
        }
    }
    Ok(())
}

pub(crate) fn verify_outbound_payload_and_charge(
    policy: &OutboundSettings,
    payload: &PaymentPayload,
    spent_atomic: u128,
) -> Result<Option<u128>, &'static str> {
    if payload.x402_version != X402_VERSION {
        return Err("unsupported upstream x402Version");
    }
    if policy.allowed_networks.is_empty() {
        return Err("no outbound networks are allowlisted");
    }
    if !payload.accepted.network.starts_with("eip155:") {
        return Err("outbound payment verification is only supported on eip155:* networks");
    }
    let signed_amount =
        crate::x402::validate_evm_payload_and_extract_amount(payload).map_err(|e| e.message())?;
    let effective_amount =
        if wire::cmp_atomic_amount(&signed_amount, &payload.accepted.amount) == Ordering::Greater {
            signed_amount.as_str()
        } else {
            payload.accepted.amount.as_str()
        };
    check_single_outbound_offer(policy, &payload.accepted, effective_amount, spent_atomic)?;
    if policy.max_session_spend.is_some() {
        let amt = effective_amount
            .parse::<u128>()
            .map_err(|_| "upstream payment amount exceeds u128 budget meter")?;
        Ok(Some(amt))
    } else {
        Ok(None)
    }
}
