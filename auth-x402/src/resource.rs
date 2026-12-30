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
use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use busbar_plugin_sdk::json;

use crate::scheme::{PaymentFlow, PaymentScheme, ReceiptHeader, SchemeError};
use crate::settings::{OutboundSettings, RoutePolicy, Settings};
use crate::wire::{
    self, ERR_SETTLEMENT_PENDING, FacilitatorRequest, PaymentRequired, PaymentRequirements,
    SettleResponse, VerifyResponse, X402_VERSION,
};
use crate::x402::X402V2Scheme;

/// Default replay-protection window in seconds.
pub const DEFAULT_REPLAY_TTL_S: u64 = 300;
/// Default maximum number of tracked replay entries in [`MemoryReplayStore`].
pub const DEFAULT_MAX_REPLAY_ENTRIES: usize = 100_000;
const MAX_SINGLE_RECEIPT_BYTES: usize = 8 * 1024;
const DEFAULT_MAX_RECEIPT_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_MAX_KEY_BYTES: usize = 16 * 1024 * 1024;
const MAX_FACILITATOR_REASON_BYTES: usize = 128;
const MAX_PAYER_BYTES: usize = 128;
const PURGE_BUDGET: usize = 64;
const MAX_RECEIPT_PURGE_SCAN: usize = 256;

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
    fn header_values(&self, name: &str) -> impl Iterator<Item = &str> {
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

/// Error returned by [`ReplayStore::claim_pair_checked`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplayClaimError {
    /// One or more requested keys are already committed, pending, or in flight.
    Conflict(&'static str),
    /// The replay store could not accept new claims due to capacity exhaustion or lock failure.
    Unavailable(&'static str),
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
    /// Atomically reserves `primary` and optional `secondary`, distinguishing replay conflicts
    /// from store unavailability (capacity exhaustion or poisoned locks).
    fn claim_pair_checked(
        &self,
        primary: &str,
        secondary: Option<&str>,
    ) -> Result<(), ReplayClaimError> {
        self.claim_pair(primary, secondary)
            .map_err(ReplayClaimError::Conflict)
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
    max_receipt_bytes: usize,
    max_key_bytes: usize,
    state: Mutex<MemoryReplayState>,
}

enum ReplayStatus {
    InFlight,
    Pending {
        expires_at: Instant,
    },
    Committed {
        response: Option<Arc<SettleResponse>>,
        receipt_bytes: usize,
        expires_at: Instant,
    },
}

struct ReplayEntry {
    key: Arc<str>,
    status: ReplayStatus,
}

#[derive(Default)]
struct MemoryReplayState {
    entries: BTreeMap<Arc<str>, ReplayEntry>,
    expiry: BTreeSet<(Instant, Arc<str>)>,
    total_receipt_bytes: usize,
    total_key_bytes: usize,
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
    pub fn with_limits(ttl_s: u64, max_entries: usize) -> Self {
        Self::with_receipt_budget(ttl_s, max_entries, DEFAULT_MAX_RECEIPT_BYTES)
    }

    /// Creates a key-only replay store that never retains serialized settlement receipts.
    #[must_use]
    pub(crate) fn key_only(ttl_s: u64, max_entries: usize) -> Self {
        Self::with_receipt_budget(ttl_s, max_entries, 0)
    }

    fn with_receipt_budget(ttl_s: u64, max_entries: usize, max_receipt_bytes: usize) -> Self {
        let clamped_s = ttl_s.min(365 * 86_400);
        Self {
            ttl: Duration::from_secs(clamped_s),
            max_entries,
            max_receipt_bytes,
            max_key_bytes: DEFAULT_MAX_KEY_BYTES,
            state: Mutex::new(MemoryReplayState::default()),
        }
    }

    fn purge_expired_bounded(
        &self,
        state: &mut MemoryReplayState,
        now: Instant,
        budget: usize,
        needed_entries: usize,
        needed_receipt_bytes: usize,
        needed_key_bytes: usize,
    ) {
        let mut inspected = 0usize;
        while let Some((exp, _)) = state.expiry.first() {
            if *exp > now {
                break;
            }
            let need_entry_room = needed_entries > 0
                && state.entries.len().saturating_add(needed_entries) > self.max_entries;
            let need_receipt_room = needed_receipt_bytes > 0
                && inspected < MAX_RECEIPT_PURGE_SCAN
                && state
                    .total_receipt_bytes
                    .saturating_add(needed_receipt_bytes)
                    > self.max_receipt_bytes;
            let need_key_room = needed_key_bytes > 0
                && state.total_key_bytes.saturating_add(needed_key_bytes) > self.max_key_bytes;
            if inspected >= budget && !need_entry_room && !need_receipt_room && !need_key_room {
                break;
            }
            let Some((_, key)) = state.expiry.pop_first() else {
                break;
            };
            inspected = inspected.saturating_add(1);
            if let Entry::Occupied(occ) = state.entries.entry(key) {
                let should_remove = match occ.get().status {
                    ReplayStatus::InFlight => false,
                    ReplayStatus::Pending { expires_at }
                    | ReplayStatus::Committed { expires_at, .. } => expires_at <= now,
                };
                if should_remove {
                    let removed = occ.remove();
                    state.total_key_bytes = state.total_key_bytes.saturating_sub(removed.key.len());
                    release_entry_receipt(&mut state.total_receipt_bytes, &removed.status);
                }
            }
        }
    }

    fn mark_pending_locked(&self, state: &mut MemoryReplayState, key: &str, now: Instant) {
        evict_if_expired(state, key, now);
        let expires_at = now + self.ttl;
        if let Some(entry) = state.entries.get_mut(key) {
            match entry.status {
                ReplayStatus::Committed { .. } => return,
                ReplayStatus::Pending {
                    expires_at: old_exp,
                } => {
                    state.expiry.remove(&(old_exp, Arc::clone(&entry.key)));
                }
                ReplayStatus::InFlight => {}
            }
            let key_arc = Arc::clone(&entry.key);
            entry.status = ReplayStatus::Pending { expires_at };
            state.expiry.insert((expires_at, key_arc));
            return;
        }
        self.purge_expired_bounded(state, now, PURGE_BUDGET, 1, 0, key.len());
        if state.entries.len() >= self.max_entries
            || state.total_key_bytes.saturating_add(key.len()) > self.max_key_bytes
        {
            return;
        }
        let key_arc: Arc<str> = Arc::from(key);
        state.total_key_bytes = state.total_key_bytes.saturating_add(key_arc.len());
        state.expiry.insert((expires_at, Arc::clone(&key_arc)));
        state.entries.insert(
            Arc::clone(&key_arc),
            ReplayEntry {
                key: key_arc,
                status: ReplayStatus::Pending { expires_at },
            },
        );
    }
}

fn estimate_receipt_bytes(resp: &SettleResponse) -> usize {
    match json::to_vec(resp) {
        Ok(encoded) => encoded.len(),
        Err(_) => MAX_SINGLE_RECEIPT_BYTES.saturating_add(1),
    }
}

/// Decrements `total_receipt_bytes` only when dropping the sole remaining `Arc` handle to a
/// cached settlement receipt under `MemoryReplayStore::state`'s mutex.
fn release_entry_receipt(total_receipt_bytes: &mut usize, status: &ReplayStatus) {
    if let ReplayStatus::Committed {
        response: Some(arc),
        receipt_bytes,
        ..
    } = status
        && Arc::strong_count(arc) == 1
    {
        *total_receipt_bytes = total_receipt_bytes.saturating_sub(*receipt_bytes);
    }
}

fn evict_if_expired(state: &mut MemoryReplayState, key: &str, now: Instant) {
    let expired_at = match state.entries.get(key) {
        Some(entry) => match entry.status {
            ReplayStatus::InFlight => None,
            ReplayStatus::Pending { expires_at } | ReplayStatus::Committed { expires_at, .. } => {
                (expires_at <= now).then_some(expires_at)
            }
        },
        None => None,
    };
    if let Some(exp) = expired_at
        && let Some(removed) = state.entries.remove(key)
    {
        state.total_key_bytes = state.total_key_bytes.saturating_sub(removed.key.len());
        state.expiry.remove(&(exp, removed.key));
        release_entry_receipt(&mut state.total_receipt_bytes, &removed.status);
    }
}

impl ReplayStore for MemoryReplayStore {
    fn claim(&self, key: &str) -> bool {
        self.claim_pair_checked(key, None).is_ok()
    }

    fn claim_pair(&self, primary: &str, secondary: Option<&str>) -> Result<(), &'static str> {
        self.claim_pair_checked(primary, secondary)
            .map_err(|err| match err {
                ReplayClaimError::Conflict(msg) | ReplayClaimError::Unavailable(msg) => msg,
            })
    }

    fn claim_pair_checked(
        &self,
        primary: &str,
        secondary: Option<&str>,
    ) -> Result<(), ReplayClaimError> {
        let Ok(mut guard) = self.state.lock() else {
            return Err(ReplayClaimError::Unavailable("replay store unavailable"));
        };
        let state = &mut *guard;
        let now = Instant::now();
        self.purge_expired_bounded(state, now, PURGE_BUDGET, 0, 0, 0);
        evict_if_expired(state, primary, now);
        if state.entries.contains_key(primary) {
            return Err(ReplayClaimError::Conflict(
                "payment already used or in flight",
            ));
        }
        let sec_distinct = secondary.filter(|&s| s != primary);
        if let Some(sec) = sec_distinct {
            evict_if_expired(state, sec, now);
            if state.entries.contains_key(sec) {
                return Err(ReplayClaimError::Conflict(
                    "duplicate payment-identifier already settled or in flight",
                ));
            }
        }
        let needed = if sec_distinct.is_some() { 2 } else { 1 };
        let needed_key_bytes = primary
            .len()
            .saturating_add(sec_distinct.map_or(0, str::len));
        if state.entries.len().saturating_add(needed) > self.max_entries
            || state.total_key_bytes.saturating_add(needed_key_bytes) > self.max_key_bytes
        {
            self.purge_expired_bounded(state, now, 0, needed, 0, needed_key_bytes);
        }
        if state.entries.len().saturating_add(needed) > self.max_entries
            || state.total_key_bytes.saturating_add(needed_key_bytes) > self.max_key_bytes
        {
            return Err(ReplayClaimError::Unavailable(
                "replay store capacity exceeded",
            ));
        }
        let p_arc: Arc<str> = Arc::from(primary);
        state.total_key_bytes = state.total_key_bytes.saturating_add(p_arc.len());
        state.entries.insert(
            Arc::clone(&p_arc),
            ReplayEntry {
                key: p_arc,
                status: ReplayStatus::InFlight,
            },
        );
        if let Some(sec) = sec_distinct {
            let s_arc: Arc<str> = Arc::from(sec);
            state.total_key_bytes = state.total_key_bytes.saturating_add(s_arc.len());
            state.entries.insert(
                Arc::clone(&s_arc),
                ReplayEntry {
                    key: s_arc,
                    status: ReplayStatus::InFlight,
                },
            );
        }
        Ok(())
    }

    fn release(&self, key: &str) {
        self.release_pair(key, None);
    }

    fn release_pair(&self, primary: &str, secondary: Option<&str>) {
        if let Ok(mut guard) = self.state.lock() {
            for key in [Some(primary), secondary.filter(|&s| s != primary)]
                .into_iter()
                .flatten()
            {
                if matches!(
                    guard.entries.get(key).map(|e| &e.status),
                    Some(ReplayStatus::InFlight)
                ) && let Some(removed) = guard.entries.remove(key)
                {
                    guard.total_key_bytes = guard.total_key_bytes.saturating_sub(removed.key.len());
                }
            }
        }
    }

    fn commit(&self, key: &str, response: SettleResponse) {
        self.commit_pair(key, None, response);
    }

    fn commit_pair(&self, primary: &str, secondary: Option<&str>, response: SettleResponse) {
        let cached = if self.max_receipt_bytes == 0 {
            None
        } else {
            let size = estimate_receipt_bytes(&response);
            if size <= MAX_SINGLE_RECEIPT_BYTES && size <= self.max_receipt_bytes {
                Some((Arc::new(response), size))
            } else {
                None
            }
        };
        if let Ok(mut guard) = self.state.lock() {
            let state = &mut *guard;
            let now = Instant::now();
            self.purge_expired_bounded(state, now, PURGE_BUDGET, 0, 0, 0);
            let sec_distinct = secondary.filter(|&s| s != primary);
            let mut missing = usize::from(!state.entries.contains_key(primary));
            let mut missing_key_bytes = if state.entries.contains_key(primary) {
                0
            } else {
                primary.len()
            };
            if let Some(sec) = sec_distinct
                && !state.entries.contains_key(sec)
            {
                missing += 1;
                missing_key_bytes = missing_key_bytes.saturating_add(sec.len());
            }
            if (missing > 0 && state.entries.len().saturating_add(missing) > self.max_entries)
                || (missing_key_bytes > 0
                    && state.total_key_bytes.saturating_add(missing_key_bytes) > self.max_key_bytes)
            {
                self.purge_expired_bounded(state, now, 0, missing, 0, missing_key_bytes);
            }
            for key in [Some(primary), sec_distinct].into_iter().flatten() {
                if let Some(entry) = state.entries.get_mut(key) {
                    let old_status = std::mem::replace(&mut entry.status, ReplayStatus::InFlight);
                    match old_status {
                        ReplayStatus::InFlight => {}
                        ReplayStatus::Pending {
                            expires_at: old_exp,
                        } => {
                            state.expiry.remove(&(old_exp, Arc::clone(&entry.key)));
                        }
                        ReplayStatus::Committed {
                            expires_at: old_exp,
                            ..
                        } => {
                            state.expiry.remove(&(old_exp, Arc::clone(&entry.key)));
                            release_entry_receipt(&mut state.total_receipt_bytes, &old_status);
                        }
                    }
                }
            }
            let primary_exists = state.entries.contains_key(primary);
            let will_insert_primary = primary_exists
                || (state.entries.len() < self.max_entries
                    && state.total_key_bytes.saturating_add(primary.len()) <= self.max_key_bytes);
            let extra_entries = usize::from(!primary_exists && will_insert_primary);
            let extra_key_bytes = if !primary_exists && will_insert_primary {
                primary.len()
            } else {
                0
            };
            let will_insert_sec = sec_distinct.is_some_and(|sec| {
                state.entries.contains_key(sec)
                    || (state.entries.len().saturating_add(extra_entries) < self.max_entries
                        && state
                            .total_key_bytes
                            .saturating_add(extra_key_bytes)
                            .saturating_add(sec.len())
                            <= self.max_key_bytes)
            });
            let needed_receipt = cached.as_ref().map_or(0, |(_, size)| *size);
            if (will_insert_primary || will_insert_sec)
                && needed_receipt > 0
                && state.total_receipt_bytes.saturating_add(needed_receipt) > self.max_receipt_bytes
            {
                self.purge_expired_bounded(state, now, 0, 0, needed_receipt, 0);
            }
            // Bill the shared Arc<SettleResponse> at most once across primary and secondary keys.
            let admitted = if (will_insert_primary || will_insert_sec)
                && let Some((arc_resp, size)) = cached
                && state.total_receipt_bytes.saturating_add(size) <= self.max_receipt_bytes
            {
                state.total_receipt_bytes = state.total_receipt_bytes.saturating_add(size);
                Some((arc_resp, size))
            } else {
                None
            };
            let expires_at = now + self.ttl;
            for (key, can_insert) in [
                (Some(primary), will_insert_primary),
                (sec_distinct, will_insert_sec),
            ] {
                let Some(key) = key else {
                    continue;
                };
                if !can_insert {
                    continue;
                }
                let (response, receipt_bytes) = match admitted {
                    Some((ref arc, size)) => (Some(Arc::clone(arc)), size),
                    None => (None, 0),
                };
                if let Some(entry) = state.entries.get_mut(key) {
                    let key_arc = Arc::clone(&entry.key);
                    entry.status = ReplayStatus::Committed {
                        response,
                        receipt_bytes,
                        expires_at,
                    };
                    state.expiry.insert((expires_at, key_arc));
                } else if state.entries.len() < self.max_entries
                    && state.total_key_bytes.saturating_add(key.len()) <= self.max_key_bytes
                {
                    let key_arc: Arc<str> = Arc::from(key);
                    state.total_key_bytes = state.total_key_bytes.saturating_add(key_arc.len());
                    state.expiry.insert((expires_at, Arc::clone(&key_arc)));
                    state.entries.insert(
                        Arc::clone(&key_arc),
                        ReplayEntry {
                            key: key_arc,
                            status: ReplayStatus::Committed {
                                response,
                                receipt_bytes,
                                expires_at,
                            },
                        },
                    );
                }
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
        match guard.entries.get(key)?.status {
            ReplayStatus::Committed {
                ref response,
                expires_at,
                ..
            } if expires_at > now => response.as_deref().cloned(),
            _ => None,
        }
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
        && payer.len() <= MAX_PAYER_BYTES
        && !payer.eq_ignore_ascii_case("anonymous-payer")
        && !payer
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || b == b':')
}

#[must_use]
pub(crate) fn is_valid_payer_for_network(network: &str, payer: &str) -> bool {
    if !is_valid_payer(payer) {
        return false;
    }
    if network.starts_with("solana:") {
        return wire::is_valid_solana_pubkey(payer);
    }
    true
}

#[must_use]
pub(crate) fn sanitize_facilitator_reason<'a>(
    raw: Option<&'a str>,
    fallback: &'static str,
) -> &'a str {
    match raw {
        Some(s)
            if !s.is_empty()
                && s.len() <= MAX_FACILITATOR_REASON_BYTES
                && !s.trim().is_empty()
                && s.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b' ' | b'.')
                }) =>
        {
            s
        }
        _ => fallback,
    }
}

#[must_use]
pub(crate) fn should_mark_pending(settle: &SettleResponse, reason: &str) -> bool {
    reason == ERR_SETTLEMENT_PENDING || settle.success || !settle.transaction.is_empty()
}

pub(crate) fn validate_verify_payer(
    network: &str,
    verify_payer: Option<&str>,
    payer_hint: Option<&str>,
) -> Result<(), &'static str> {
    let Some(vp) = verify_payer else {
        return Ok(());
    };
    if !is_valid_payer_for_network(network, vp) {
        return Err("invalid facilitator payer");
    }
    if let Some(hint) = payer_hint
        && !wire::addresses_equal(network, hint, vp)
    {
        return Err("verification payer mismatch");
    }
    Ok(())
}

pub(crate) fn validate_settlement_payer(
    network: &str,
    settle_payer: Option<&str>,
    verify_payer: Option<&str>,
    payer_hint: Option<&str>,
) -> Result<(), &'static str> {
    let Some(sp) = settle_payer else {
        return Ok(());
    };
    if !is_valid_payer_for_network(network, sp) {
        return Err("invalid settlement payer");
    }
    if let Some(vp) = verify_payer
        && !wire::addresses_equal(network, vp, sp)
    {
        return Err("settlement payer mismatch");
    }
    if let Some(hint) = payer_hint
        && !wire::addresses_equal(network, hint, sp)
    {
        return Err("settlement payer mismatch");
    }
    Ok(())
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
    if settle
        .error_reason
        .as_deref()
        .is_some_and(|reason| !reason.is_empty())
    {
        return Err("settlement succeeded with contradictory errorReason");
    }
    if settle.transaction.len() > 256
        || settle
            .transaction
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err("settlement transaction identifier is invalid");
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
/// Strips raw `?` query and `#` fragment suffixes before percent-decoding unreserved ASCII and
/// `/` bytes (leaving encoded delimiters such as `%3F`, `%23`, and `%20` encoded), collapses
/// repeated slashes, resolves `.` and `..` segments, removes trailing slashes (except `/`), and
/// lowercases ASCII characters for route matching.
#[must_use]
pub fn canonicalize_path(raw: &str) -> String {
    canonicalize_path_cow(raw).into_owned()
}

/// Zero-allocation variant of [`canonicalize_path`] borrowing `raw` when already canonical.
#[must_use]
pub(crate) fn canonicalize_path_cow(raw: &str) -> Cow<'_, str> {
    let path_only = raw.split(['?', '#']).next().unwrap_or(raw);
    if crate::settings::is_already_canonical_path(path_only) {
        return Cow::Borrowed(path_only);
    }
    let decoded = percent_decode_ascii(path_only);
    let mut parts: Vec<&str> = Vec::new();
    for seg in decoded.split(['/', '\\']) {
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
        return Cow::Borrowed("/");
    }
    let mut out = String::with_capacity(decoded.len() + 1);
    for seg in parts {
        out.push('/');
        for ch in seg.chars() {
            out.push(ch.to_ascii_lowercase());
        }
    }
    Cow::Owned(out)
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
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/' | b'\\')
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
        let canonical = canonicalize_path_cow(&req.path);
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

        // R16 / R16a: unpaid HEAD returns 402 + challenge header with empty body (when GET or HEAD
        // is allowed on the route); paid HEAD and HEAD on non-GET/HEAD routes return 405 and never settle.
        if is_head {
            let head_allowed = route
                .methods
                .iter()
                .any(|m| m.eq_ignore_ascii_case("GET") || m.eq_ignore_ascii_case("HEAD"));
            let mut resp = if raw_cred.is_some() || !head_allowed {
                let allow = route
                    .methods
                    .iter()
                    .filter(|m| !m.eq_ignore_ascii_case("HEAD"))
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(", ");
                HttpResponse {
                    status: 405,
                    headers: vec![
                        ("allow".to_owned(), allow),
                        ("cache-control".to_owned(), "private, no-store".to_owned()),
                    ],
                    body: Vec::new(),
                }
            } else {
                let missing_cred_msg = format!(
                    "{} header is required",
                    cred_header_name.to_ascii_uppercase()
                );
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
            let missing_cred_msg = format!(
                "{} header is required",
                cred_header_name.to_ascii_uppercase()
            );
            let mut resp = self.challenge_402(&canonical, route, Some(&missing_cred_msg));
            self.apply_cors(req, &mut resp);
            return resp;
        };

        // Parse, match, and build facilitator request in one pass before any facilitator call (R24).
        let resource_url = build_resource_url(&canonical, route);
        let (matched, fac_req, replay_key, idemp_key, cred_amount, payer_hint) = {
            let (parsed, matched, fac_req) =
                match self
                    .scheme
                    .prepare_payment(raw_header, route, &resource_url)
                {
                    Ok(triple) => triple,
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
            (
                matched,
                fac_req,
                replay_key,
                idemp_key,
                parsed.amount,
                parsed.payer_hint,
            )
        };

        // Reserve replay and idempotency keys atomically BEFORE verification/settlement.
        if let Err(err) = self
            .replay
            .claim_pair_checked(&replay_key, idemp_key.as_deref())
        {
            let mut resp = match err {
                ReplayClaimError::Conflict(reason) => {
                    self.challenge_402(&canonical, route, Some(reason))
                }
                ReplayClaimError::Unavailable(reason) => self.error_503(reason),
            };
            self.apply_cors(req, &mut resp);
            return resp;
        }

        let guard = ClaimGuard::new(&self.replay, replay_key, idemp_key);
        let ctx = FlowContext {
            req,
            canonical: &canonical,
            route,
            matched_req: &matched.requirement,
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
        guard: ClaimGuard<'_, R>,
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
            let reason = sanitize_facilitator_reason(
                verify_res.invalid_reason.as_deref(),
                "payment verification failed",
            );
            return self.challenge_402(ctx.canonical, ctx.route, Some(reason));
        }

        let verify_payer = non_empty_payer(verify_res.payer.as_deref());
        if let Err(reason) =
            validate_verify_payer(&ctx.matched_req.network, verify_payer, ctx.payer_hint)
        {
            guard.release();
            return self.challenge_402(ctx.canonical, ctx.route, Some(reason));
        }

        // Execute protected resource handler ONLY after verify succeeds.
        let mut upstream_resp = handler(ctx.req).await;

        // Only settle on 2xx responses; never settle on 3xx, 4xx, or 5xx (R36).
        if !(200..300).contains(&upstream_resp.status) {
            guard.release();
            upstream_resp.set_header("cache-control", "private, no-store");
            return upstream_resp;
        }

        let receipt = match self
            .settle_and_commit(ctx, fac_req, verify_payer, guard)
            .await
        {
            Ok(r) => r,
            Err(resp) => return resp,
        };
        self.stamp_paid_response_with_receipt(&mut upstream_resp, receipt);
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
        // R19: settle BEFORE handler executes.
        let receipt = match self.settle_and_commit(ctx, fac_req, None, guard).await {
            Ok(r) => r,
            Err(resp) => return resp,
        };

        // Execute handler; even if handler fails with 5xx, emit receipt header with tx hash (R36).
        let mut upstream_resp = handler(ctx.req).await;
        self.stamp_paid_response_with_receipt(&mut upstream_resp, receipt);
        upstream_resp
    }

    async fn settle_and_commit(
        &self,
        ctx: FlowContext<'_>,
        fac_req: FacilitatorRequest,
        verify_payer: Option<&str>,
        mut guard: ClaimGuard<'_, R>,
    ) -> Result<Option<ReceiptHeader>, HttpResponse> {
        guard.begin_settle();
        let settle_res = match self.facilitator.settle(fac_req).await {
            Ok(s) => s,
            Err(err) => {
                guard.mark_pending();
                return Err(self.facilitator_error_response(err));
            }
        };

        if let Err(err_msg) =
            validate_settle_response(&settle_res, ctx.matched_req, ctx.cred_amount)
        {
            if should_mark_pending(&settle_res, err_msg) {
                guard.mark_pending();
            } else {
                guard.release();
            }
            return Err(self.build_failed_settle_response(ctx, &settle_res, err_msg));
        }

        let settle_payer = non_empty_payer(settle_res.payer.as_deref());
        if let Err(reason) = validate_settlement_payer(
            &ctx.matched_req.network,
            settle_payer,
            verify_payer,
            ctx.payer_hint,
        ) {
            guard.mark_pending();
            return Err(self.challenge_402(ctx.canonical, ctx.route, Some(reason)));
        }

        let receipt = self
            .scheme
            .build_receipt(&settle_res)
            .or_else(|_| {
                let minimal = SettleResponse {
                    success: settle_res.success,
                    error_reason: None,
                    error_message: None,
                    payer: settle_res.payer.clone(),
                    transaction: settle_res.transaction.clone(),
                    network: settle_res.network.clone(),
                    amount: settle_res.amount.clone(),
                    extensions: None,
                };
                self.scheme.build_receipt(&minimal)
            })
            .ok();
        guard.commit(settle_res);
        Ok(receipt)
    }

    fn build_failed_settle_response(
        &self,
        ctx: FlowContext<'_>,
        settle: &SettleResponse,
        err_msg: &'static str,
    ) -> HttpResponse {
        let reason = if err_msg == ERR_SETTLEMENT_PENDING {
            ERR_SETTLEMENT_PENDING
        } else if !settle.success {
            sanitize_facilitator_reason(settle.error_reason.as_deref(), err_msg)
        } else {
            err_msg
        };
        let mut resp = self.challenge_402(ctx.canonical, ctx.route, Some(reason));
        if !settle.success {
            let safe_tx = if settle.transaction.len() <= 256
                && !settle
                    .transaction
                    .bytes()
                    .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
            {
                settle.transaction.clone()
            } else {
                String::new()
            };
            let sanitized = SettleResponse {
                success: false,
                error_reason: Some(reason.to_owned()),
                error_message: None,
                payer: None,
                transaction: safe_tx,
                network: ctx.matched_req.network.clone(),
                amount: None,
                extensions: None,
            };
            if let Ok(receipt) = self.scheme.build_receipt(&sanitized) {
                resp.set_header(receipt.name, receipt.value);
            }
        }
        resp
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

    fn error_503(&self, msg: &str) -> HttpResponse {
        HttpResponse {
            status: 503,
            headers: vec![
                ("content-type".to_owned(), "application/json".to_owned()),
                ("cache-control".to_owned(), "private, no-store".to_owned()),
            ],
            body: wire::redacted_error_body("replay_store_unavailable", msg).into_bytes(),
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
                    .build_challenge(&resource_url, route, Some("payment required"))
            })
            .or_else(|_| {
                self.scheme
                    .build_challenge(&route.resource.url, route, Some("payment required"))
            });
        let ch = match challenge {
            Ok(ch) => ch,
            Err(err) => return self.error_500(err.message()),
        };
        let default_msg;
        let msg = match reason {
            Some(r) => r,
            None => {
                default_msg = format!(
                    "{} header is required",
                    self.scheme.credential_header().to_ascii_uppercase()
                );
                &default_msg
            }
        };
        let body = wire::redacted_error_body("payment_required", msg).into_bytes();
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
    matched_req: &'a PaymentRequirements,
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
    let candidate = format!("{scheme}{authority}{canonical_path}");
    if candidate.len() <= 2048 && wire::validate_http_url(&candidate, true, true).is_ok() {
        candidate
    } else {
        base.clone()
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
    let max_session_spend = policy.max_session_spend.as_deref().map(|raw| {
        if wire::is_positive_atomic_amount(raw) {
            raw.parse::<u128>().ok()
        } else {
            None
        }
    });
    let mut last_reason = "no upstream payment offer matched outbound policy";
    for pass in 0..2u8 {
        for offer in &challenge.accepts {
            let flow = PaymentFlow::from_extra(offer.extra.as_ref());
            let bucket = if matches!(flow, Ok(PaymentFlow::Authorization)) {
                0u8
            } else {
                1u8
            };
            if bucket != pass {
                continue;
            }
            if wire::validate_requirements(offer).is_err() {
                last_reason = "upstream offer failed requirement validation";
                continue;
            }
            let session_cap = match max_session_spend {
                Some(Some(cap)) => Some(cap),
                Some(None) => {
                    last_reason = "outbound max_session_spend is invalid or exceeds u128";
                    continue;
                }
                None => None,
            };
            match check_outbound_policy(policy, offer, &offer.amount, session_cap, spent_atomic) {
                Ok(()) => return OutboundDecision::Approve(offer.clone()),
                Err(reason) => last_reason = reason,
            }
        }
    }
    OutboundDecision::Deny(last_reason)
}

pub(crate) fn check_outbound_policy(
    policy: &OutboundSettings,
    offer: &PaymentRequirements,
    effective_amount: &str,
    max_session_spend: Option<u128>,
    spent_atomic: u128,
) -> Result<(), &'static str> {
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
    if let Some(ref cap) = policy.max_amount_per_request {
        if !wire::is_positive_atomic_amount(cap) {
            return Err("outbound max_amount_per_request is invalid");
        }
        if wire::cmp_atomic_amount(effective_amount, cap) == Ordering::Greater {
            return Err("upstream payment amount exceeds max_amount_per_request");
        }
    }
    if let Some(cap_amt) = max_session_spend {
        let Ok(req_amt) = effective_amount.parse::<u128>() else {
            return Err("upstream payment amount exceeds u128 budget meter");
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
