// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Busbar 1.6.0-ABI `Auth` plugin door for `busbar-auth-x402`.
//!
//! Uses only the frozen 1.6.0 `busbar-plugin-sdk` (`typed::Plugin`, `typed::auth::Auth`,
//! `Need::FETCH`, `HostExt::digest_into(Hash::Sha256)`). Zero crypto crates in the plugin graph.

use std::sync::Mutex;

use busbar_plugin_sdk::codec;
use busbar_plugin_sdk::host::{Digest, Hash, HostExt};
use busbar_plugin_sdk::json;
use busbar_plugin_sdk::need::TrustHandle;
use busbar_plugin_sdk::typed::auth::{
    Answer, Auth, Deny, DescribeAuth, Input, Later, Methods, Outbound, OutboundIn, Refreshed,
    Request, Style, Verdict,
};
use busbar_plugin_sdk::typed::{
    Ctx, Describe, Endpoints, Fail, Fetch, Plugin, egress, failed, refused,
};

use crate::resource::{
    ClaimGuard, MemoryReplayStore, ReplayStore, build_idempotency_key, build_replay_key,
    canonicalize_path, payers_match, validate_settle_response, verify_outbound_payload_and_charge,
};
use crate::scheme::{PaymentFlow, PaymentScheme};
use crate::settings::Settings;
use crate::wire::{
    self, ERR_SETTLEMENT_PENDING, FacilitatorRequest, HEADER_PAYMENT_SIGNATURE,
    HEADER_PAYMENT_SIGNATURE_LOWER, MAX_PAYMENT_SIGNATURE_HEADER_BYTES, SettleResponse,
    SupportedResponse, VerifyResponse, X402_VERSION,
};
use crate::x402::{X402_SCHEME_ID, X402V2Scheme};

/// Embedded JSON Schema of instance settings declared in `describe`.
pub const SETTINGS_SCHEMA: &str = include_str!("../settings.schema.json");

const MAX_FACILITATOR_BODY: u64 = 256 * 1024;
const DEFAULT_REFRESH_S: u64 = 300;
const MAX_REPLAY_ENTRIES: usize = 100_000;

fn config_refusal(text: &'static str) -> Fail {
    Fail::refused_because(refused::R_CONFIG, text)
}

#[derive(Default)]
struct OutboundBudget {
    spent: u128,
}

/// One opened `busbar-auth-x402` plugin instance.
pub struct X402Auth {
    settings: Settings,
    scheme: X402V2Scheme,
    replay: MemoryReplayStore,
    outbound_spent: Mutex<OutboundBudget>,
}

impl X402Auth {
    /// Returns the validated settings for this instance.
    #[must_use]
    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    async fn facilitator_headers(
        &self,
        cx: Ctx<'static>,
    ) -> Result<Option<busbar_plugin_sdk::secure::SecureVec>, Fail> {
        let Some(secret_ref) = self.settings.facilitator_auth_secret else {
            return Ok(None);
        };
        let resolved = cx.need(secret_ref.handle()).await.map_err(|_| {
            Fail::failed_because(
                failed::F_UNAVAILABLE,
                "failed to resolve facilitator_auth_secret",
            )
        })?;
        Ok(Some(resolved))
    }

    async fn post_facilitator(
        &self,
        cx: Ctx<'static>,
        url: &str,
        body: &[u8],
    ) -> Result<Vec<u8>, Fail> {
        let auth = self.facilitator_headers(cx).await?;
        let mut headers: Vec<(&str, &[u8])> = vec![
            ("content-type", b"application/json"),
            ("accept", b"application/json"),
            ("accept-encoding", b"identity"),
        ];
        if let Some(ref secret) = auth {
            headers.push(("authorization", secret.as_slice()));
        }
        let fetch = Fetch {
            method: "POST",
            url,
            headers: &headers,
            body,
            max_body: MAX_FACILITATOR_BODY,
            trust: TrustHandle::NONE,
            cert: None,
            egress: egress::PROVIDER,
        };
        let fetched = cx.need(&fetch).await.map_err(|_| {
            Fail::failed_because(failed::F_UNAVAILABLE, "facilitator request failed")
        })?;
        if fetched.status != 200 {
            return Err(Fail::failed_because(
                failed::F_UPSTREAM,
                "facilitator returned non-200 status",
            ));
        }
        Ok(fetched.body.as_slice().to_vec())
    }
}

impl Plugin for X402Auth {
    const SCHEMA: &'static str = SETTINGS_SCHEMA;

    fn open(_cx: Ctx<'static>, settings: &[u8]) -> Result<Self, Fail> {
        let parsed = Settings::parse(settings).map_err(config_refusal)?;
        let replay = MemoryReplayStore::with_limits(parsed.replay_ttl_s, MAX_REPLAY_ENTRIES);
        Ok(Self {
            settings: parsed,
            scheme: X402V2Scheme::new(),
            replay,
            outbound_spent: Mutex::new(OutboundBudget::default()),
        })
    }

    fn check(_cx: Ctx<'static>, settings: &[u8], ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        let parsed = Settings::parse(settings).map_err(config_refusal)?;
        ends.fetch(&parsed.verify_url(), egress::PROVIDER);
        ends.fetch(&parsed.settle_url(), egress::PROVIDER);
        ends.fetch(&parsed.supported_url(), egress::PROVIDER);
        Ok(())
    }

    fn describe(d: &mut Describe<'_>) {
        d.carrier(HEADER_PAYMENT_SIGNATURE_LOWER, None, false)
            .outbound_style(X402_SCHEME_ID)
            .style_flags(X402_SCHEME_ID, Style::PER_REQUEST);
    }
}

impl Auth for X402Auth {
    const METHODS: Methods = Methods::VERIFY_IO
        .and(Methods::OUTBOUND)
        .and(Methods::REFRESH);

    async fn verify_io<'w>(
        &self,
        cx: Ctx<'static>,
        req: Input<Request<'_>>,
        v: Verdict<'w, Later>,
    ) -> Result<Answer<'w>, Fail> {
        enum VerifyPrecheck {
            NotMine,
            Bad(&'static str),
            Ready {
                route_idx: usize,
                resource_url: String,
                raw_sig: String,
            },
        }

        let precheck = req.read(|r| {
            let mut hdr_iter = r
                .headers()
                .filter(|h| h.name.eq_ignore_ascii_case(HEADER_PAYMENT_SIGNATURE_LOWER));
            let Some(first) = hdr_iter.next() else {
                return VerifyPrecheck::NotMine;
            };
            let canonical = canonicalize_path(r.path);
            let Some(route_idx) = self.settings.match_route_idx(&canonical) else {
                return VerifyPrecheck::NotMine;
            };
            if hdr_iter.next().is_some() {
                return VerifyPrecheck::Bad("duplicate PAYMENT-SIGNATURE header");
            }
            if first.value.len() > MAX_PAYMENT_SIGNATURE_HEADER_BYTES {
                return VerifyPrecheck::Bad("oversized PAYMENT-SIGNATURE header");
            }
            let Ok(raw_str) = core::str::from_utf8(first.value) else {
                return VerifyPrecheck::Bad("PAYMENT-SIGNATURE header is not valid UTF-8");
            };
            // R16: paid HEAD on a protected route must never verify or settle.
            if r.method.eq_ignore_ascii_case("HEAD") {
                return VerifyPrecheck::Bad("HEAD requests cannot carry x402 payment");
            }
            let route = &self.settings.routes[route_idx];
            if !route
                .methods
                .iter()
                .any(|m| m.eq_ignore_ascii_case(r.method))
            {
                return VerifyPrecheck::Bad("HTTP method not allowed for paid route");
            }
            let resource_url = if !r.authority.is_empty() {
                let proto = if route.resource.url.starts_with("http://") {
                    "http"
                } else {
                    "https"
                };
                format!("{proto}://{}{canonical}", r.authority)
            } else {
                route.resource.url.clone()
            };
            VerifyPrecheck::Ready {
                route_idx,
                resource_url,
                raw_sig: raw_str.to_owned(),
            }
        });

        let (route, resource_url, raw_sig) = match precheck {
            VerifyPrecheck::NotMine => return Err(Deny::NotMine.into()),
            VerifyPrecheck::Bad(reason) => return Err(Deny::BadCredential.because(reason)),
            VerifyPrecheck::Ready {
                route_idx,
                resource_url,
                raw_sig,
            } => (&self.settings.routes[route_idx], resource_url, raw_sig),
        };

        let parsed = self
            .scheme
            .parse_credential(&raw_sig)
            .map_err(|e| Deny::BadCredential.because(e.message()))?;

        let matched = self
            .scheme
            .match_requirement(&parsed, route, &resource_url)
            .map_err(|e| Deny::BadCredential.because(e.message()))?;

        let payload = X402V2Scheme::decode_payload(&parsed)
            .map_err(|e| Deny::BadCredential.because(e.message()))?;

        let replay_key = build_replay_key(
            X402_SCHEME_ID,
            &matched.requirement.network,
            &parsed.replay_material,
        );
        let idemp_key = parsed
            .idempotency_id
            .as_deref()
            .map(|id| build_idempotency_key(&matched.requirement.network, id));

        // Compute deterministic host SHA-256 replay key before reserving local slots.
        let mut digest = Digest::empty();
        cx.services()
            .digest_into(Hash::Sha256, replay_key.as_bytes(), &mut digest)
            .map_err(|_| Fail::failed_because(failed::F_INTERNAL, "host SHA-256 failed"))?;
        let replay_key_hash = format!("x402/{}", codec::hex_lower(digest.as_slice()));

        if !self.replay.claim(&replay_key) {
            return Err(Deny::BadCredential.because("payment already used or in flight"));
        }
        if let Some(ref ik) = idemp_key
            && !self.replay.claim(ik)
        {
            self.replay.release(&replay_key);
            return Err(Deny::BadCredential
                .because("duplicate payment-identifier already settled or in flight"));
        }
        let guard = ClaimGuard::new(&self.replay, replay_key, idemp_key);

        let cred_amount = parsed.amount;
        let fac_req = FacilitatorRequest {
            x402_version: X402_VERSION,
            payment_payload: payload,
            payment_requirements: matched.requirement.clone(),
        };
        let fac_body = json::to_vec(&fac_req)
            .map_err(|_| Fail::failed_because(failed::F_INTERNAL, "failed to encode request"))?;

        let (payer, tx_hash) = match matched.flow {
            PaymentFlow::Authorization => {
                let raw_verify = self
                    .post_facilitator(cx, &self.settings.verify_url(), &fac_body)
                    .await?;
                let verify: VerifyResponse = json::parse(&raw_verify).map_err(|_| {
                    Fail::failed_because(
                        failed::F_UPSTREAM,
                        "malformed facilitator verify response",
                    )
                })?;
                if !verify.is_valid {
                    guard.release();
                    return Err(Deny::BadCredential.because("facilitator rejected payment"));
                }

                let raw_settle = self
                    .post_facilitator(cx, &self.settings.settle_url(), &fac_body)
                    .await?;
                let settle: SettleResponse = json::parse(&raw_settle).map_err(|_| {
                    Fail::failed_because(
                        failed::F_UPSTREAM,
                        "malformed facilitator settle response",
                    )
                })?;
                if let (Some(vp), Some(sp)) = (verify.payer.as_deref(), settle.payer.as_deref())
                    && !payers_match(&matched.requirement.network, vp, sp)
                {
                    guard.release();
                    return Err(Deny::BadCredential.because("settlement payer mismatch"));
                }
                if let Err(reason) =
                    validate_settle_response(&settle, &matched.requirement, &cred_amount)
                {
                    if reason == ERR_SETTLEMENT_PENDING {
                        guard.mark_pending();
                    } else {
                        guard.release();
                    }
                    return Err(Deny::BadCredential.because(reason));
                }
                guard.commit(settle.clone());
                let payer = settle
                    .payer
                    .or(verify.payer)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "anonymous-payer".to_owned());
                (payer, settle.transaction)
            }
            PaymentFlow::Upfront | PaymentFlow::Escrow => {
                let raw_resp = self
                    .post_facilitator(cx, &self.settings.settle_url(), &fac_body)
                    .await?;
                let settle: SettleResponse = json::parse(&raw_resp).map_err(|_| {
                    Fail::failed_because(
                        failed::F_UPSTREAM,
                        "malformed facilitator settle response",
                    )
                })?;
                if let Err(reason) =
                    validate_settle_response(&settle, &matched.requirement, &cred_amount)
                {
                    if reason == ERR_SETTLEMENT_PENDING {
                        guard.mark_pending();
                    } else {
                        guard.release();
                    }
                    return Err(Deny::BadCredential.because(reason));
                }
                guard.commit(settle.clone());
                let payer = settle
                    .payer
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "anonymous-payer".to_owned());
                (payer, settle.transaction)
            }
        };

        let subject = format!("x402:{}:{payer}", matched.requirement.network);
        let mut id = v.allow(&subject)?;
        id.claim("x402.network", matched.requirement.network.as_bytes())?;
        id.claim("x402.scheme", matched.requirement.scheme.as_bytes())?;
        id.claim("x402.amount", matched.requirement.amount.as_bytes())?;
        id.claim("x402.asset", matched.requirement.asset.as_bytes())?;
        id.claim("x402.pay_to", matched.requirement.pay_to.as_bytes())?;
        id.claim("x402.flow", matched.flow.as_str().as_bytes())?;
        id.claim("x402.transaction", tx_hash.as_bytes())?;
        id.strip(HEADER_PAYMENT_SIGNATURE_LOWER)?;
        id.cache_s(0)?;
        id.replay(&replay_key_hash, self.settings.replay_ttl_s)?;
        Ok(id.done())
    }

    async fn outbound(
        &self,
        _cx: Ctx<'static>,
        req: Input<OutboundIn<'_>>,
        out: &mut Outbound<'_>,
    ) -> Result<(), Fail> {
        let Some(ref policy) = self.settings.outbound else {
            return Err(Fail::refused_because(
                refused::R_DENIED,
                "outbound x402 spend policy is not configured",
            ));
        };

        enum OutHeader {
            Missing,
            Duplicate,
            Oversized,
            InvalidUtf8,
            Valid(String),
        }

        let candidate = req.read(|r| {
            let mut hdr_iter = r
                .headers()
                .filter(|h| h.name.eq_ignore_ascii_case(HEADER_PAYMENT_SIGNATURE_LOWER));
            let Some(first) = hdr_iter.next() else {
                return OutHeader::Missing;
            };
            if hdr_iter.next().is_some() {
                return OutHeader::Duplicate;
            }
            if first.value.len() > MAX_PAYMENT_SIGNATURE_HEADER_BYTES {
                return OutHeader::Oversized;
            }
            match core::str::from_utf8(first.value) {
                Ok(s) => OutHeader::Valid(s.to_owned()),
                Err(_) => OutHeader::InvalidUtf8,
            }
        });

        let raw_sig = match candidate {
            OutHeader::Missing => {
                return Err(Fail::refused_because(
                    refused::R_DENIED,
                    "no signed outbound PAYMENT-SIGNATURE credential supplied",
                ));
            }
            OutHeader::Duplicate => {
                return Err(Fail::refused_because(
                    refused::R_DENIED,
                    "duplicate outbound PAYMENT-SIGNATURE header",
                ));
            }
            OutHeader::Oversized => {
                return Err(Fail::refused_because(
                    refused::R_DENIED,
                    "oversized outbound PAYMENT-SIGNATURE header",
                ));
            }
            OutHeader::InvalidUtf8 => {
                return Err(Fail::refused_because(
                    refused::R_DENIED,
                    "outbound PAYMENT-SIGNATURE header is not valid UTF-8",
                ));
            }
            OutHeader::Valid(s) => s,
        };

        let parsed = self
            .scheme
            .parse_credential(&raw_sig)
            .map_err(|e| Fail::refused_because(refused::R_DENIED, e.message()))?;
        let payload = X402V2Scheme::decode_payload(&parsed)
            .map_err(|e| Fail::refused_because(refused::R_DENIED, e.message()))?;

        if policy.max_session_spend.is_some() {
            let mut budget = self.outbound_spent.lock().map_err(|_| {
                Fail::refused_because(refused::R_DENIED, "outbound spend meter unavailable")
            })?;
            let charge = verify_outbound_payload_and_charge(policy, &payload, budget.spent)
                .map_err(|reason| Fail::refused_because(refused::R_DENIED, reason))?;
            let new_spent = charge
                .and_then(|amt| budget.spent.checked_add(amt))
                .ok_or_else(|| {
                    Fail::refused_because(
                        refused::R_DENIED,
                        "upstream payment would exceed max_session_spend",
                    )
                })?;
            out.header(HEADER_PAYMENT_SIGNATURE, raw_sig.as_bytes())?;
            out.cache_s(0)?;
            budget.spent = new_spent;
        } else {
            verify_outbound_payload_and_charge(policy, &payload, 0)
                .map_err(|reason| Fail::refused_because(refused::R_DENIED, reason))?;
            out.header(HEADER_PAYMENT_SIGNATURE, raw_sig.as_bytes())?;
            out.cache_s(0)?;
        }
        Ok(())
    }

    async fn refresh(&self, cx: Ctx<'static>, out: &mut Refreshed<'_>) -> Result<(), Fail> {
        let auth = self.facilitator_headers(cx).await?;
        let mut headers: Vec<(&str, &[u8])> = vec![
            ("accept", b"application/json"),
            ("accept-encoding", b"identity"),
        ];
        if let Some(ref secret) = auth {
            headers.push(("authorization", secret.as_slice()));
        }
        let url = self.settings.supported_url();
        let fetch = Fetch {
            method: "GET",
            url: &url,
            headers: &headers,
            body: &[],
            max_body: MAX_FACILITATOR_BODY,
            trust: TrustHandle::NONE,
            cert: None,
            egress: egress::PROVIDER,
        };
        let fetched = cx.need(&fetch).await.map_err(|_| {
            Fail::failed_because(failed::F_UNAVAILABLE, "facilitator /supported fetch failed")
        })?;
        if fetched.status != 200 {
            return Err(Fail::failed_because(
                failed::F_UPSTREAM,
                "facilitator /supported returned non-200",
            ));
        }
        let supported: SupportedResponse = json::parse(fetched.body.as_slice()).map_err(|_| {
            Fail::failed_because(failed::F_UPSTREAM, "malformed facilitator /supported JSON")
        })?;
        wire::validate_supported(&supported)
            .map_err(|reason| Fail::failed_because(failed::F_UPSTREAM, reason))?;

        out.next_refresh_s(DEFAULT_REFRESH_S)?;
        Ok(())
    }
}

busbar_plugin_sdk::typed_plugin!(Auth, X402Auth, former_names: "x402");
