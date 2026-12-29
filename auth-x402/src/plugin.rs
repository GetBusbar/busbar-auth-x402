// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Busbar 1.6.0-ABI `Auth` plugin door for `busbar-auth-x402`.
//!
//! Uses only the frozen 1.6.0 `busbar-plugin-sdk` (`typed::Plugin`, `typed::auth::Auth`,
//! `Need::FETCH`, `HostExt::digest_into(Hash::Sha256)`). Zero crypto crates in the plugin graph.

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

use crate::resource::{canonicalize_path, verify_outbound_payload_policy};
use crate::scheme::{PaymentFlow, PaymentScheme};
use crate::settings::Settings;
use crate::wire::{
    self, ERR_SETTLEMENT_PENDING, FacilitatorRequest, HEADER_PAYMENT_SIGNATURE,
    HEADER_PAYMENT_SIGNATURE_LOWER, SettleResponse, SupportedResponse, VerifyResponse,
    X402_VERSION,
};
use crate::x402::{X402_SCHEME_ID, X402V2Scheme};

/// Embedded JSON Schema of instance settings declared in `describe`.
pub const SETTINGS_SCHEMA: &str = include_str!("../settings.schema.json");

const MAX_FACILITATOR_BODY: u64 = 256 * 1024;
const DEFAULT_REFRESH_S: u64 = 300;

fn config_refusal(text: &'static str) -> Fail {
    Fail::refused_because(refused::R_CONFIG, text)
}

/// One opened `busbar-auth-x402` plugin instance.
pub struct X402Auth {
    settings: Settings,
    scheme: X402V2Scheme,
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
        Ok(Self {
            settings: parsed,
            scheme: X402V2Scheme::new(),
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
        let (method, path, authority, raw_sig) = req.read(|r| {
            let sig = r
                .headers()
                .find(|h| h.name.eq_ignore_ascii_case(HEADER_PAYMENT_SIGNATURE_LOWER))
                .and_then(|h| core::str::from_utf8(h.value).ok())
                .map(str::to_owned);
            (
                r.method.to_owned(),
                r.path.to_owned(),
                r.authority.to_owned(),
                sig,
            )
        });

        let Some(raw_sig) = raw_sig else {
            return Err(Deny::NotMine.into());
        };

        // R16: paid HEAD must never verify or settle.
        if method.eq_ignore_ascii_case("HEAD") {
            return Err(Deny::BadCredential.because("HEAD requests cannot carry x402 payment"));
        }

        let canonical = canonicalize_path(&path);
        let Some(route) = self.settings.match_route(&canonical) else {
            return Err(Deny::NotMine.into());
        };

        let parsed = self
            .scheme
            .parse_credential(&raw_sig)
            .map_err(|e| Deny::BadCredential.because(e.message()))?;

        let resource_url = if !authority.is_empty() {
            let proto = if route.resource.url.starts_with("http://") {
                "http"
            } else {
                "https"
            };
            format!("{proto}://{authority}{canonical}")
        } else {
            route.resource.url.clone()
        };

        let matched = self
            .scheme
            .match_requirement(&parsed, route, &resource_url)
            .map_err(|e| Deny::BadCredential.because(e.message()))?;

        let payload = X402V2Scheme::decode_payload(&parsed)
            .map_err(|e| Deny::BadCredential.because(e.message()))?;

        // Compute deterministic replay claim key via Busbar host SHA-256 (zero crypto crates).
        let replay_input = format!(
            "{}:{}:{}:{}:{}",
            X402_SCHEME_ID,
            matched.requirement.network,
            parsed.payer_hint.as_deref().unwrap_or(""),
            parsed.replay_material,
            canonical,
        );
        let mut digest = Digest::empty();
        cx.services()
            .digest_into(Hash::Sha256, replay_input.as_bytes(), &mut digest)
            .map_err(|_| Fail::failed_because(failed::F_INTERNAL, "host SHA-256 failed"))?;
        let replay_key = format!("x402/{}", codec::hex_lower(digest.as_slice()));

        let fac_req = FacilitatorRequest {
            x402_version: X402_VERSION,
            payment_payload: payload,
            payment_requirements: matched.requirement.clone(),
        };
        let fac_body = json::to_vec(&fac_req)
            .map_err(|_| Fail::failed_because(failed::F_INTERNAL, "failed to encode request"))?;

        let (payer, tx_hash) = match matched.flow {
            PaymentFlow::Authorization => {
                let raw_resp = self
                    .post_facilitator(cx, &self.settings.verify_url(), &fac_body)
                    .await?;
                let verify: VerifyResponse = json::parse(&raw_resp).map_err(|_| {
                    Fail::failed_because(
                        failed::F_UPSTREAM,
                        "malformed facilitator verify response",
                    )
                })?;
                if !verify.is_valid {
                    return Err(Deny::BadCredential.because("facilitator rejected payment"));
                }
                let payer = verify
                    .payer
                    .or(parsed.payer_hint)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "anonymous-payer".to_owned());
                (payer, None)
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
                let pending = settle.error_reason.as_deref() == Some(ERR_SETTLEMENT_PENDING);
                if !settle.success || pending || settle.transaction.is_empty() {
                    return Err(Deny::BadCredential.because("facilitator settlement not final"));
                }
                let payer = settle
                    .payer
                    .or(parsed.payer_hint)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "anonymous-payer".to_owned());
                (payer, Some(settle.transaction))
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
        if let Some(ref tx) = tx_hash {
            id.claim("x402.transaction", tx.as_bytes())?;
        }
        id.strip(HEADER_PAYMENT_SIGNATURE_LOWER)?;
        id.cache_s(0)?;
        id.replay(&replay_key, self.settings.replay_ttl_s)?;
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

        let candidate_header = req.read(|r| {
            r.headers()
                .find(|h| h.name.eq_ignore_ascii_case(HEADER_PAYMENT_SIGNATURE_LOWER))
                .and_then(|h| core::str::from_utf8(h.value).ok())
                .map(str::to_owned)
        });

        let Some(raw_sig) = candidate_header else {
            return Err(Fail::refused_because(
                refused::R_DENIED,
                "no signed outbound PAYMENT-SIGNATURE credential supplied",
            ));
        };

        let parsed = self
            .scheme
            .parse_credential(&raw_sig)
            .map_err(|e| Fail::refused_because(refused::R_DENIED, e.message()))?;
        let payload = X402V2Scheme::decode_payload(&parsed)
            .map_err(|e| Fail::refused_because(refused::R_DENIED, e.message()))?;
        verify_outbound_payload_policy(policy, &payload, 0)
            .map_err(|reason| Fail::refused_because(refused::R_DENIED, reason))?;

        out.header(HEADER_PAYMENT_SIGNATURE, raw_sig.as_bytes())?;
        out.cache_s(0)?;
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
