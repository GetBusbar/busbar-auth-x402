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

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::scheme::{PaymentFlow, PaymentScheme, SchemeError};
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
    /// Marks `key` as settlement-pending until expiry so `ERR_SETTLEMENT_PENDING` does not leak
    /// in-flight slots indefinitely.
    fn mark_pending(&self, key: &str) {
        self.commit(
            key,
            SettleResponse {
                success: false,
                error_reason: Some(ERR_SETTLEMENT_PENDING.to_owned()),
                error_message: None,
                payer: None,
                transaction: String::new(),
                network: String::new(),
                amount: None,
                extensions: None,
            },
        );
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
    committed: BTreeMap<String, CommittedEntry>,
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
}

fn purge_expired(state: &mut MemoryReplayState, now: Instant) {
    state.committed.retain(|_, entry| entry.expires_at > now);
    state.pending.retain(|_, expires_at| *expires_at > now);
}

impl ReplayStore for MemoryReplayStore {
    fn claim(&self, key: &str) -> bool {
        let Ok(mut guard) = self.state.lock() else {
            return false;
        };
        let now = Instant::now();
        purge_expired(&mut guard, now);
        if guard.committed.contains_key(key)
            || guard.pending.contains_key(key)
            || guard.in_flight.contains(key)
        {
            return false;
        }
        let total = guard.in_flight.len() + guard.committed.len() + guard.pending.len();
        if total >= self.max_entries {
            return false;
        }
        guard.in_flight.insert(key.to_owned());
        true
    }

    fn release(&self, key: &str) {
        if let Ok(mut guard) = self.state.lock() {
            guard.in_flight.remove(key);
        }
    }

    fn commit(&self, key: &str, response: SettleResponse) {
        if let Ok(mut guard) = self.state.lock() {
            guard.in_flight.remove(key);
            guard.pending.remove(key);
            let expires_at = Instant::now() + self.ttl;
            guard.committed.insert(
                key.to_owned(),
                CommittedEntry {
                    response,
                    expires_at,
                },
            );
        }
    }

    fn mark_pending(&self, key: &str) {
        if let Ok(mut guard) = self.state.lock() {
            guard.in_flight.remove(key);
            let expires_at = Instant::now() + self.ttl;
            guard.pending.insert(key.to_owned(), expires_at);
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

/// RAII guard that releases claimed replay/idempotency keys if an async flow is cancelled/dropped.
pub(crate) struct ClaimGuard<'a, R: ReplayStore> {
    replay: &'a R,
    replay_key: String,
    idemp_key: Option<String>,
    armed: bool,
}

impl<'a, R: ReplayStore> ClaimGuard<'a, R> {
    pub(crate) fn new(replay: &'a R, replay_key: String, idemp_key: Option<String>) -> Self {
        Self {
            replay,
            replay_key,
            idemp_key,
            armed: true,
        }
    }

    pub(crate) fn release(mut self) {
        if self.armed {
            self.armed = false;
            self.replay.release(&self.replay_key);
            if let Some(ref ik) = self.idemp_key {
                self.replay.release(ik);
            }
        }
    }

    pub(crate) fn commit(mut self, settle: SettleResponse) {
        if self.armed {
            self.armed = false;
            self.replay.commit(&self.replay_key, settle.clone());
            if let Some(ref ik) = self.idemp_key {
                self.replay.commit(ik, settle);
            }
        }
    }

    pub(crate) fn mark_pending(mut self) {
        if self.armed {
            self.armed = false;
            self.replay.mark_pending(&self.replay_key);
            if let Some(ref ik) = self.idemp_key {
                self.replay.mark_pending(ik);
            }
        }
    }
}

impl<R: ReplayStore> Drop for ClaimGuard<'_, R> {
    fn drop(&mut self) {
        if self.armed {
            self.armed = false;
            self.replay.release(&self.replay_key);
            if let Some(ref ik) = self.idemp_key {
                self.replay.release(ik);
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
pub(crate) fn payers_match(network: &str, a: &str, b: &str) -> bool {
    if network.starts_with("eip155:") {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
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

fn percent_decode_ascii(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            let decoded = (hi << 4) | lo;
            if (0x20..=0x7E).contains(&decoded) {
                out.push(decoded);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| input.to_owned())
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
        Self {
            settings,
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
        let canonical = canonicalize_path(&req.path);
        let Some(route) = self.settings.match_route(&canonical) else {
            return HttpResponse {
                status: 404,
                headers: vec![("content-type".to_owned(), "application/json".to_owned())],
                body: wire::redacted_error_body("not_found", "route not found").into_bytes(),
            };
        };

        if req.method.eq_ignore_ascii_case("OPTIONS") {
            return self.handle_cors_preflight(req, route);
        }

        let cred_header_name = self.scheme.credential_header();
        let mut cred_iter = req.header_values(cred_header_name);
        let raw_cred = cred_iter.next();
        if cred_iter.next().is_some() {
            let mut resp = HttpResponse {
                status: 400,
                headers: vec![
                    ("content-type".to_owned(), "application/json".to_owned()),
                    ("cache-control".to_owned(), "private, no-store".to_owned()),
                ],
                body: wire::redacted_error_body("invalid_payment", "duplicate payment header")
                    .into_bytes(),
            };
            self.apply_cors(req, &mut resp);
            return resp;
        }

        let is_head = req.method.eq_ignore_ascii_case("HEAD");

        // R16 / R16a: unpaid HEAD returns 402 + PAYMENT-REQUIRED with empty body; paid HEAD never settles.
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
                let mut challenge_resp = self.challenge_402(
                    req,
                    &canonical,
                    route,
                    Some("PAYMENT-SIGNATURE header is required"),
                );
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
            let mut resp = self.challenge_402(
                req,
                &canonical,
                route,
                Some("PAYMENT-SIGNATURE header is required"),
            );
            self.apply_cors(req, &mut resp);
            return resp;
        };

        // Parse & structurally validate before any facilitator call (R24).
        let parsed = match self.scheme.parse_credential(raw_header) {
            Ok(p) => p,
            Err(SchemeError::MalformedCredential(msg)) => {
                let mut resp = HttpResponse {
                    status: 400,
                    headers: vec![
                        ("content-type".to_owned(), "application/json".to_owned()),
                        ("cache-control".to_owned(), "private, no-store".to_owned()),
                    ],
                    body: wire::redacted_error_body("invalid_payment", msg).into_bytes(),
                };
                self.apply_cors(req, &mut resp);
                return resp;
            }
            Err(err) => {
                let mut resp = self.challenge_402(req, &canonical, route, Some(err.message()));
                self.apply_cors(req, &mut resp);
                return resp;
            }
        };

        let resource_url = build_resource_url(req, &canonical, route);
        let matched = match self.scheme.match_requirement(&parsed, route, &resource_url) {
            Ok(m) => m,
            Err(err) => {
                let mut resp = self.challenge_402(req, &canonical, route, Some(err.message()));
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

        // Reserve replay key atomically BEFORE verification/settlement.
        if !self.replay.claim(&replay_key) {
            let mut resp = self.challenge_402(
                req,
                &canonical,
                route,
                Some("payment already used or in flight"),
            );
            self.apply_cors(req, &mut resp);
            return resp;
        }
        if let Some(ref ik) = idemp_key
            && !self.replay.claim(ik)
        {
            self.replay.release(&replay_key);
            let mut resp = self.challenge_402(
                req,
                &canonical,
                route,
                Some("duplicate payment-identifier already settled or in flight"),
            );
            self.apply_cors(req, &mut resp);
            return resp;
        }

        let guard = ClaimGuard::new(&self.replay, replay_key, idemp_key);

        let payload = match X402V2Scheme::decode_payload(&parsed) {
            Ok(p) => p,
            Err(err) => {
                guard.release();
                let mut resp = HttpResponse {
                    status: 400,
                    headers: vec![
                        ("content-type".to_owned(), "application/json".to_owned()),
                        ("cache-control".to_owned(), "private, no-store".to_owned()),
                    ],
                    body: wire::redacted_error_body("invalid_payment", err.message()).into_bytes(),
                };
                self.apply_cors(req, &mut resp);
                return resp;
            }
        };

        let cred_amount = parsed.amount;
        let fac_req = FacilitatorRequest {
            x402_version: X402_VERSION,
            payment_payload: payload,
            payment_requirements: matched.requirement,
        };
        let ctx = FlowContext {
            req,
            canonical: &canonical,
            route,
            cred_amount: &cred_amount,
        };

        let mut resp = match matched.flow {
            PaymentFlow::Authorization => {
                self.run_authorization_flow(ctx, fac_req, guard, handler)
                    .await
            }
            PaymentFlow::Upfront | PaymentFlow::Escrow => {
                self.run_upfront_flow(ctx, fac_req, guard, handler).await
            }
        };

        self.apply_cors(req, &mut resp);
        resp
    }

    async fn run_authorization_flow<H, Fut>(
        &self,
        ctx: FlowContext<'_>,
        fac_req: FacilitatorRequest,
        guard: ClaimGuard<'_, R>,
        handler: H,
    ) -> HttpResponse
    where
        H: FnOnce(&HttpRequest) -> Fut,
        Fut: Future<Output = HttpResponse>,
    {
        let verify_res = match self.facilitator.verify(fac_req.clone()).await {
            Ok(v) => v,
            Err(_) => {
                guard.release();
                return self.challenge_402(
                    ctx.req,
                    ctx.canonical,
                    ctx.route,
                    Some("facilitator verification unavailable"),
                );
            }
        };

        if !verify_res.is_valid {
            guard.release();
            let reason = verify_res
                .invalid_reason
                .as_deref()
                .unwrap_or("payment verification failed");
            return self.challenge_402(ctx.req, ctx.canonical, ctx.route, Some(reason));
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
        let settle_res = match self.facilitator.settle(fac_req).await {
            Ok(s) => s,
            Err(_) => {
                guard.release();
                return self.challenge_402(
                    ctx.req,
                    ctx.canonical,
                    ctx.route,
                    Some("payment settlement unavailable"),
                );
            }
        };

        if let (Some(vp), Some(sp)) = (verify_res.payer.as_deref(), settle_res.payer.as_deref())
            && !payers_match(&matched_req.network, vp, sp)
        {
            guard.release();
            return self.challenge_402(
                ctx.req,
                ctx.canonical,
                ctx.route,
                Some("settlement payer mismatch"),
            );
        }

        if let Some(failed_resp) = self.check_settle_outcome(ctx, &matched_req, &settle_res) {
            if settle_res.error_reason.as_deref() == Some(ERR_SETTLEMENT_PENDING) {
                guard.mark_pending();
            } else {
                guard.release();
            }
            return failed_resp;
        }

        guard.commit(settle_res.clone());
        self.stamp_paid_response(&mut upstream_resp, &settle_res);
        upstream_resp
    }

    async fn run_upfront_flow<H, Fut>(
        &self,
        ctx: FlowContext<'_>,
        fac_req: FacilitatorRequest,
        guard: ClaimGuard<'_, R>,
        handler: H,
    ) -> HttpResponse
    where
        H: FnOnce(&HttpRequest) -> Fut,
        Fut: Future<Output = HttpResponse>,
    {
        let matched_req = fac_req.payment_requirements.clone();
        // R19: settle BEFORE handler executes.
        let settle_res = match self.facilitator.settle(fac_req).await {
            Ok(s) => s,
            Err(_) => {
                guard.release();
                return self.challenge_402(
                    ctx.req,
                    ctx.canonical,
                    ctx.route,
                    Some("payment settlement unavailable"),
                );
            }
        };

        if let Some(failed_resp) = self.check_settle_outcome(ctx, &matched_req, &settle_res) {
            if settle_res.error_reason.as_deref() == Some(ERR_SETTLEMENT_PENDING) {
                guard.mark_pending();
            } else {
                guard.release();
            }
            return failed_resp;
        }

        guard.commit(settle_res.clone());

        // Execute handler; even if handler fails with 5xx, emit PAYMENT-RESPONSE with tx hash (R36).
        let mut upstream_resp = handler(ctx.req).await;
        self.stamp_paid_response(&mut upstream_resp, &settle_res);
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
        let mut resp = self.challenge_402(ctx.req, ctx.canonical, ctx.route, Some(reason));
        if !settle.success
            && let Ok(receipt) = self.scheme.build_receipt(settle)
        {
            resp.set_header(receipt.name, receipt.value);
        }
        Some(resp)
    }

    fn stamp_paid_response(&self, resp: &mut HttpResponse, settle: &SettleResponse) {
        if let Ok(receipt) = self.scheme.build_receipt(settle) {
            resp.set_header(receipt.name, receipt.value);
        }
        // R17: prevent shared caches from serving paid responses to unpaid callers.
        resp.set_header("cache-control", "private, no-store");
        let vary_hdr = self.scheme.credential_header().to_ascii_uppercase();
        if let Some(existing) = resp.header("vary").map(str::to_owned) {
            if !existing
                .split(',')
                .any(|v| v.trim().eq_ignore_ascii_case(&vary_hdr))
            {
                resp.set_header("vary", format!("{existing}, {vary_hdr}"));
            }
        } else {
            resp.set_header("vary", vary_hdr);
        }
    }

    fn challenge_402(
        &self,
        req: &HttpRequest,
        canonical: &str,
        route: &RoutePolicy,
        reason: Option<&str>,
    ) -> HttpResponse {
        let resource_url = build_resource_url(req, canonical, route);
        let mut headers = vec![
            ("content-type".to_owned(), "application/json".to_owned()),
            ("cache-control".to_owned(), "private, no-store".to_owned()),
        ];
        let challenge = self
            .scheme
            .build_challenge(&resource_url, route, reason)
            .or_else(|_| {
                self.scheme
                    .build_challenge(&route.resource.url, route, Some("payment required"))
            });
        if let Ok(ch) = challenge {
            headers.push((ch.name.to_owned(), ch.value));
        }
        let body = wire::redacted_error_body(
            "payment_required",
            reason.unwrap_or("PAYMENT-SIGNATURE header is required"),
        )
        .into_bytes();
        HttpResponse {
            status: 402,
            headers,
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
        if let Some(existing) = resp.header("vary").map(str::to_owned) {
            if !existing
                .split(',')
                .any(|v| v.trim().eq_ignore_ascii_case("origin"))
            {
                resp.set_header("vary", format!("{existing}, Origin"));
            }
        } else {
            resp.set_header("vary", "Origin");
        }
    }
}

#[derive(Clone, Copy)]
struct FlowContext<'a> {
    req: &'a HttpRequest,
    canonical: &'a str,
    route: &'a RoutePolicy,
    cred_amount: &'a str,
}

fn build_resource_url(req: &HttpRequest, canonical_path: &str, route: &RoutePolicy) -> String {
    if !req.authority.is_empty() {
        let scheme = if route.resource.url.starts_with("http://") {
            "http"
        } else {
            "https"
        };
        format!("{scheme}://{}{canonical_path}", req.authority)
    } else {
        route.resource.url.clone()
    }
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
    let mut ordered: Vec<&PaymentRequirements> = challenge.accepts.iter().collect();
    ordered.sort_by_key(|req| {
        let flow = req
            .extra
            .as_ref()
            .and_then(|e| e.get("paymentFlow"))
            .and_then(|v| v.as_str());
        if matches!(flow, None | Some("authorization")) {
            0u8
        } else {
            1u8
        }
    });

    let mut last_reason = "no upstream payment offer matched outbound policy";
    for offer in ordered {
        match check_single_outbound_offer(policy, offer, &offer.amount, spent_atomic) {
            Ok(()) => return OutboundDecision::Approve(offer.clone()),
            Err(reason) => last_reason = reason,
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
        && !policy.allowed_assets.iter().any(|a| {
            if offer.network.starts_with("eip155:") {
                a.eq_ignore_ascii_case(&offer.asset)
            } else {
                a == &offer.asset
            }
        })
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
    let signed_amount = if payload.accepted.network.starts_with("eip155:") {
        crate::x402::validate_evm_payload_and_extract_amount(payload).map_err(|e| e.message())?
    } else {
        None
    };
    let effective_amount = match signed_amount.as_deref() {
        Some(sa) if wire::cmp_atomic_amount(sa, &payload.accepted.amount) == Ordering::Greater => {
            sa
        }
        _ => payload.accepted.amount.as_str(),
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
