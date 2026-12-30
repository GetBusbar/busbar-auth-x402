// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Busbar 1.6.0 C-ABI integration tests for `busbar-auth-x402`.
//!
//! Drives `busbar_auth_x402::PLUGIN` across the real `busbar-plugin-sdk` ABI boundary:
//! `Admitted::linked`, `describe`, `open`, `auth::Proxy::verify_io`, `outbound`, and `refresh`,
//! plus `SchemaCheck::with_settings_profile` validation of `settings.schema.json`.

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use busbar_auth_x402::wire::{
    self, HEADER_PAYMENT_SIGNATURE, HEADER_PAYMENT_SIGNATURE_LOWER, PaymentPayload,
    PaymentRequirements, X402_VERSION,
};
use busbar_auth_x402::{PLUGIN, SETTINGS_SCHEMA, X402Auth};
use busbar_plugin_sdk::auth::{self, Proxy};
use busbar_plugin_sdk::ffi::host::OpenAnswer;
use busbar_plugin_sdk::ffi::image::Admitted;
use busbar_plugin_sdk::ffi::{Host, KindCode, Status};
use busbar_plugin_sdk::host::{alg, crypto_status};
use busbar_plugin_sdk::host_side::caller::{CallStack, Caller, InstanceLimits};
use busbar_plugin_sdk::host_side::codec::auth as acodec;
use busbar_plugin_sdk::host_side::driver::{Driver, Image, Instance, InstanceParts, SlotCell};
use busbar_plugin_sdk::host_side::entry::guard_fixed;
use busbar_plugin_sdk::host_side::host_vt::{CryptoOut, HostCrypto, Req, StreamDigest, host};
use busbar_plugin_sdk::host_side::needs::{
    ConnId, DirNeed, FetchNeed, NeedErr, NeedOut, Needs, OpenNeed, RecordNeed, TlsMode,
};
use busbar_plugin_sdk::host_side::out_bufs::BufQueues;
use busbar_plugin_sdk::host_side::scrub::Scrub;
use busbar_plugin_sdk::json::{self, SchemaCheck, Value};
use busbar_plugin_sdk::records::{MaskRec, Records, tag as g};
use busbar_plugin_sdk::typed::auth::{Auth, Methods};
use busbar_plugin_sdk::types::{Pair, Str};

const OUT_MAX: usize = 1 << 20;

const BASE_SEPOLIA: &str = "eip155:84532";
const BASE_SEPOLIA_USDC: &str = "0x036CbD53842c5426634e7929541eC2318f3dCF7e";
const PAY_TO: &str = "0x209693Bc6afc0C5328bA36FaF03C514EF312287C";
const PAYER: &str = "0x857b06519E91e3A54538791bDbb0E22373e36b66";

/// Minimal pure-Rust SHA-256 test double for `HostCrypto` (dev/test only).
struct TestCrypto;

fn sha256_test(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

impl HostCrypto for TestCrypto {
    fn crypto(r: &Req<'_>) -> CryptoOut {
        if r.alg == alg::SHA256 {
            let d = sha256_test(r.data);
            return CryptoOut::written(32, |buf| {
                buf.copy_from_slice(&d);
                Ok(())
            });
        }
        CryptoOut::status(crypto_status::INVALID)
    }

    fn random(out: &mut [u8]) -> Result<(), u32> {
        for (i, b) in out.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(31).wrapping_add(7);
        }
        Ok(())
    }

    fn hmac_sha256_parts(_key: &[u8], _parts: &[&[u8]]) -> Result<[u8; 32], u32> {
        Err(crypto_status::INVALID)
    }

    fn digest_stream(_digest: u32) -> Result<Box<dyn StreamDigest>, u32> {
        Err(crypto_status::INVALID)
    }
}

static TEST_HOST: Host = host::<TestCrypto>();

#[derive(Clone, Copy)]
enum FetchScenario {
    VerifyOk,
    VerifyOkOmittedPayer,
    VerifyOkSettle500,
    VerifyOkSettleEmptyTx,
    VerifyOkSettleWrongNetwork,
    VerifyOkSettlePendingEmptyPayer,
    VerifyOkSettlePartial,
    VerifyMismatchPayer,
    VerifyColonPayer,
    VerifyInvalid,
    VerifyOkSolana,
    SettleOk,
    SettlePending,
    Facilitator500,
    SupportedOk,
    SupportedMalformedJson,
    SupportedEmptyKinds,
}

#[derive(Clone, Debug)]
struct RecordedFetch {
    method: String,
    url: String,
    headers: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
}

struct FakeNeeds {
    scenario: FetchScenario,
    fetches: AtomicUsize,
    calls: std::sync::Mutex<Vec<RecordedFetch>>,
    secret_value: Option<Vec<u8>>,
}

impl FakeNeeds {
    fn new(scenario: FetchScenario) -> Self {
        Self {
            scenario,
            fetches: AtomicUsize::new(0),
            calls: std::sync::Mutex::new(Vec::new()),
            secret_value: None,
        }
    }

    fn with_secret(scenario: FetchScenario, secret: &[u8]) -> Self {
        Self {
            scenario,
            fetches: AtomicUsize::new(0),
            calls: std::sync::Mutex::new(Vec::new()),
            secret_value: Some(secret.to_vec()),
        }
    }
}

impl Needs for FakeNeeds {
    async fn open(
        &self,
        _: &Caller<'_>,
        _: OpenNeed<'_>,
        _: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        Err(NeedErr::Denied)
    }
    async fn starttls(
        &self,
        _: &Caller<'_>,
        _: ConnId,
        _: TlsMode<'_>,
        _: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        Err(NeedErr::Denied)
    }
    async fn write(
        &self,
        _: &Caller<'_>,
        _: ConnId,
        _: &[u8],
        _: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        Err(NeedErr::Denied)
    }
    async fn read(
        &self,
        _: &Caller<'_>,
        _: ConnId,
        _: u32,
        _: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        Err(NeedErr::Denied)
    }
    async fn close(&self, _: &Caller<'_>, _: ConnId, _: bool) {}

    async fn fetch(
        &self,
        _: &Caller<'_>,
        n: FetchNeed<'_>,
        res: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        self.fetches.fetch_add(1, Ordering::SeqCst);
        let headers = n
            .headers
            .flatten()
            .filter_map(|rec| rec.pair().ok().map(|(k, v)| (k.to_owned(), v.to_vec())))
            .collect();
        self.calls.lock().expect("lock").push(RecordedFetch {
            method: n.method.to_owned(),
            url: n.url.to_owned(),
            headers,
            body: n.body.to_vec(),
        });
        let (status, body): (u64, &[u8]) = match self.scenario {
            FetchScenario::VerifyOk => {
                if n.url.ends_with("/v2/x402/verify") {
                    (200, br#"{"isValid":true,"payer":"0x857b06519E91e3A54538791bDbb0E22373e36b66"}"#)
                } else {
                    assert!(
                        n.url.ends_with("/v2/x402/settle"),
                        "expected /verify or /settle, got {}",
                        n.url
                    );
                    (
                        200,
                        br#"{"success":true,"transaction":"0xabcdef1234567890","network":"eip155:84532","payer":"0x857b06519E91e3A54538791bDbb0E22373e36b66"}"#,
                    )
                }
            }
            FetchScenario::VerifyOkOmittedPayer => {
                if n.url.ends_with("/v2/x402/verify") {
                    (200, br#"{"isValid":true}"#)
                } else {
                    assert!(
                        n.url.ends_with("/v2/x402/settle"),
                        "expected /verify or /settle, got {}",
                        n.url
                    );
                    (
                        200,
                        br#"{"success":true,"transaction":"0xabcdef1234567890","network":"eip155:84532"}"#,
                    )
                }
            }
            FetchScenario::VerifyOkSettle500 => {
                if n.url.ends_with("/v2/x402/verify") {
                    (200, br#"{"isValid":true,"payer":"0x857b06519E91e3A54538791bDbb0E22373e36b66"}"#)
                } else {
                    (500, b"settle boom")
                }
            }
            FetchScenario::VerifyOkSettleEmptyTx => {
                if n.url.ends_with("/v2/x402/verify") {
                    (200, br#"{"isValid":true,"payer":"0x857b06519E91e3A54538791bDbb0E22373e36b66"}"#)
                } else {
                    (
                        200,
                        br#"{"success":true,"transaction":"","network":"eip155:84532","payer":"0x857b06519E91e3A54538791bDbb0E22373e36b66"}"#,
                    )
                }
            }
            FetchScenario::VerifyOkSettleWrongNetwork => {
                if n.url.ends_with("/v2/x402/verify") {
                    (200, br#"{"isValid":true,"payer":"0x857b06519E91e3A54538791bDbb0E22373e36b66"}"#)
                } else {
                    (
                        200,
                        br#"{"success":true,"transaction":"0xabcdef1234567890","network":"eip155:1","payer":"0x857b06519E91e3A54538791bDbb0E22373e36b66"}"#,
                    )
                }
            }
            FetchScenario::VerifyOkSettlePendingEmptyPayer => {
                if n.url.ends_with("/v2/x402/verify") {
                    (200, br#"{"isValid":true,"payer":"0x857b06519E91e3A54538791bDbb0E22373e36b66"}"#)
                } else {
                    (
                        200,
                        br#"{"success":false,"errorReason":"settlement_pending","transaction":"0xabcdef1234567890","network":"eip155:84532","payer":""}"#,
                    )
                }
            }
            FetchScenario::VerifyOkSettlePartial => {
                if n.url.ends_with("/v2/x402/verify") {
                    (200, br#"{"isValid":true,"payer":"0x857b06519E91e3A54538791bDbb0E22373e36b66"}"#)
                } else {
                    (
                        200,
                        br#"{"success":true,"transaction":"0xabcdef1234567890","network":"eip155:84532","payer":"0x857b06519E91e3A54538791bDbb0E22373e36b66","amount":"4200"}"#,
                    )
                }
            }
            FetchScenario::VerifyMismatchPayer => (
                200,
                br#"{"isValid":true,"payer":"0x9999999999999999999999999999999999999999"}"#,
            ),
            FetchScenario::VerifyColonPayer => (
                200,
                br#"{"isValid":true,"payer":"bad:payer"}"#,
            ),
            FetchScenario::VerifyInvalid => {
                (200, br#"{"isValid":false,"invalidReason":"insufficient_funds"}"#)
            }
            FetchScenario::VerifyOkSolana => {
                if n.url.ends_with("/v2/x402/verify") {
                    (
                        200,
                        br#"{"isValid":true,"payer":"9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin"}"#,
                    )
                } else {
                    assert!(
                        n.url.ends_with("/v2/x402/settle"),
                        "expected /verify or /settle, got {}",
                        n.url
                    );
                    (
                        200,
                        br#"{"success":true,"transaction":"5j7s6NiJS3JAkvgkoc18WVAsiSaci2pxB2A6ueCJP4tprA2TFg9wSyTLeYouxPBJEMzJinENTkpA52YStRW5Dia7","network":"solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp","payer":"9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin"}"#,
                    )
                }
            }
            FetchScenario::SettleOk => {
                assert!(n.url.ends_with("/v2/x402/settle"), "expected /settle, got {}", n.url);
                (
                    200,
                    br#"{"success":true,"transaction":"0xabcdef1234567890","network":"eip155:84532","payer":"0x857b06519E91e3A54538791bDbb0E22373e36b66"}"#,
                )
            }
            FetchScenario::SettlePending => (
                200,
                br#"{"success":false,"errorReason":"settlement_pending","transaction":"0xabcdef1234567890","network":"eip155:84532"}"#,
            ),
            FetchScenario::Facilitator500 => (500, b"internal error"),
            FetchScenario::SupportedOk => {
                assert!(n.url.ends_with("/supported"), "expected /supported, got {}", n.url);
                (
                    200,
                    br#"{"kinds":[{"x402Version":2,"scheme":"exact","network":"eip155:84532"}],"extensions":["payment-identifier"],"signers":{"eip155:*":["0x1111111111111111111111111111111111111111"]}}"#,
                )
            }
            FetchScenario::SupportedMalformedJson => (200, b"{not-json"),
            FetchScenario::SupportedEmptyKinds => (
                200,
                br#"{"kinds":[],"extensions":[],"signers":{}}"#,
            ),
        };
        res.set(status, 0);
        res.put0(body)?;
        res.pair1("content-type", b"application/json")?;
        Ok(())
    }

    async fn secret(&self, _: &Caller<'_>, _: u32, res: &mut NeedOut<'_>) -> Result<(), NeedErr> {
        let Some(ref value) = self.secret_value else {
            return Err(NeedErr::Absent);
        };
        res.set(0, 0);
        res.put0(value)?;
        Ok(())
    }
    async fn record(
        &self,
        _: &Caller<'_>,
        _: RecordNeed<'_>,
        _: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        Err(NeedErr::Denied)
    }
    async fn directory(
        &self,
        _: &Caller<'_>,
        _: DirNeed<'_>,
        _: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        Err(NeedErr::Denied)
    }
    fn release(&self, _: &Caller<'_>) {}
}

fn valid_config_json(flow: Option<&str>) -> Vec<u8> {
    valid_config_with_outbound(flow, "20000", None)
}

fn valid_config_with_outbound(
    flow: Option<&str>,
    max_per_req: &str,
    max_session: Option<&str>,
) -> Vec<u8> {
    let mut extra = json::Map::new();
    extra.insert("name".to_owned(), Value::String("USDC".to_owned()));
    extra.insert("version".to_owned(), Value::String("2".to_owned()));
    if let Some(f) = flow {
        extra.insert("paymentFlow".to_owned(), Value::String(f.to_owned()));
    }
    let mut outbound = json::json!({
        "max_amount_per_request": max_per_req,
        "allowed_networks": [BASE_SEPOLIA],
        "allowed_assets": [BASE_SEPOLIA_USDC],
        "allowed_schemes": ["exact"]
    });
    if let Some(session_cap) = max_session {
        outbound["max_session_spend"] = Value::String(session_cap.to_owned());
    }
    json::to_vec(&json::json!({
        "scheme": "x402",
        "facilitator_url": "http://127.0.0.1:4021",
        "facilitator_api_prefix": "/v2/x402",
        "replay_ttl_s": 300,
        "routes": [{
            "path_prefix": "/paid",
            "methods": ["GET", "POST"],
            "resource": {
                "url": "https://api.example/paid",
                "description": "Paid endpoint",
                "mimeType": "application/json"
            },
            "accepts": [{
                "scheme": "exact",
                "network": BASE_SEPOLIA,
                "amount": "10000",
                "asset": BASE_SEPOLIA_USDC,
                "payTo": PAY_TO,
                "maxTimeoutSeconds": 60,
                "extra": extra
            }]
        }],
        "outbound": outbound
    }))
    .expect("encode config")
}

fn open_proxy(config: Vec<u8>, slot: u32) -> Proxy {
    let admitted = Admitted::linked(&PLUGIN).expect("admit linked x402 plugin");
    let mut buf = vec![0u8; OUT_MAX];
    let open_ans = guard_fixed(slot, 1, &mut buf, |lease| {
        admitted.open::<auth::Marker>(&TEST_HOST, config, 0, lease)
    })
    .expect("guard");
    let live = match open_ans {
        OpenAnswer::Done(Status::OK, Some(inst)) => inst,
        OpenAnswer::Done(st, _) => panic!("open failed with status {st:?}"),
        OpenAnswer::Chain(_) => panic!("unexpected open NEED chain"),
    };
    let ceilings = [5_000_000u32; 64];
    let cell = Arc::new(SlotCell::new(1, &ceilings));
    let image = Arc::new(Image::Linked);
    let parts = InstanceParts {
        image,
        identity: Arc::from("busbar-auth-x402"),
        name: Arc::from("x402-test"),
        id: 1,
        slot,
        cell,
        epoch: 1,
        limits: InstanceLimits {
            timeout_ms: 5_000,
            connect_timeout_ms: 2_000,
            max_inflight: 64,
            accept: Default::default(),
        },
        max_out: OUT_MAX,
        methods: auth::M_VERIFY_IO | auth::M_OUTBOUND | auth::M_REFRESH,
        facts: 0,
        scrub: Arc::new(Scrub::new()),
        tether: Box::new(()),
    };
    let instance = Instance::new::<auth::Marker>(parts, live);
    Proxy::bind(instance).expect("bind auth Proxy")
}

fn make_caller(slot: u32) -> Caller<'static> {
    Caller {
        plugin: "busbar-auth-x402",
        kind: KindCode::Auth,
        name: "x402-test",
        instance: 1,
        slot,
        chain: 0,
        deadline: Instant::now() + Duration::from_secs(5),
        stack: CallStack {
            ids: [0; 4],
            depth: 0,
        },
        out_of_process: false,
        mono_ns: 0,
        limits: InstanceLimits {
            timeout_ms: 5_000,
            connect_timeout_ms: 2_000,
            max_inflight: 64,
            accept: Default::default(),
        },
    }
}

fn signed_payment_header(amount: &str) -> String {
    signed_payment_header_with(amount, amount, "0x01020304", PAYER, None)
}

fn signed_payment_header_full(
    scheme: &str,
    accepted_amount: &str,
    auth_value: &str,
    nonce: &str,
    from: &str,
    flow: Option<&str>,
    payment_id: Option<&str>,
) -> String {
    let mut extra = json::Map::new();
    extra.insert("name".to_owned(), Value::String("USDC".to_owned()));
    extra.insert("version".to_owned(), Value::String("2".to_owned()));
    if let Some(f) = flow {
        extra.insert("paymentFlow".to_owned(), Value::String(f.to_owned()));
    }
    let mut payload_map = json::Map::new();
    payload_map.insert(
        "signature".to_owned(),
        Value::String("0xdeadbeef".to_owned()),
    );
    payload_map.insert(
        "authorization".to_owned(),
        json::json!({
            "from": from,
            "to": PAY_TO,
            "value": auth_value,
            "validAfter": "1700000000",
            "validBefore": "1900000000",
            "nonce": nonce
        }),
    );
    let extensions = payment_id.map(|id| {
        let mut map = json::Map::new();
        map.insert(
            "payment-identifier".to_owned(),
            json::json!({ "info": { "id": id } }),
        );
        map
    });
    let payload = PaymentPayload {
        x402_version: X402_VERSION,
        resource: None,
        accepted: PaymentRequirements {
            scheme: scheme.to_owned(),
            network: BASE_SEPOLIA.to_owned(),
            amount: accepted_amount.to_owned(),
            asset: BASE_SEPOLIA_USDC.to_owned(),
            pay_to: PAY_TO.to_owned(),
            max_timeout_seconds: 60,
            extra: Some(extra),
        },
        payload: payload_map,
        extensions,
    };
    wire::encode_base64_json(&payload).expect("encode payment")
}

fn signed_payment_header_with(
    accepted_amount: &str,
    auth_value: &str,
    nonce: &str,
    from: &str,
    payment_id: Option<&str>,
) -> String {
    signed_payment_header_full(
        "exact",
        accepted_amount,
        auth_value,
        nonce,
        from,
        None,
        payment_id,
    )
}

#[test]
fn settings_schema_validates_good_and_rejects_unknown_keys() {
    let checker =
        SchemaCheck::with_settings_profile(SETTINGS_SCHEMA.as_bytes()).expect("valid schema");
    let good = valid_config_json(None);
    assert!(
        checker.validate(&good).is_ok(),
        "valid config must pass schema"
    );

    let missing_url = br#"{"scheme": "x402"}"#;
    assert!(checker.validate(missing_url).is_err());

    let unknown_key = br#"{"facilitator_url": "https://x402.org/facilitator", "bogus": true}"#;
    assert!(checker.validate(unknown_key).is_err());
}

#[test]
fn describe_declares_carrier_outbound_style_and_methods() {
    let admitted = Admitted::linked(&PLUGIN).expect("admit linked plugin");
    let mut buf = vec![0u8; OUT_MAX];
    let bytes = guard_fixed(1, 0, &mut buf, |lease| {
        assert_eq!(admitted.describe(&TEST_HOST, lease), Status::OK);
        lease.with_answer(|b| b.to_vec())
    })
    .expect("guard");

    let carriers = acodec::decode_carriers(Records::new(&bytes)).expect("decode carriers");
    assert_eq!(carriers.len(), 1);
    assert_eq!(carriers[0].field.as_ref(), HEADER_PAYMENT_SIGNATURE_LOWER);

    let mut saw_outbound_style = false;
    let mut saw_style_flags = false;
    let mut methods_mask = None;
    for rec in Records::new(&bytes).flatten() {
        if rec.tag == auth::tag::D_OUTBOUND_STYLE && rec.text().ok() == Some("x402") {
            saw_outbound_style = true;
        }
        if rec.tag == auth::tag::D_STYLE_FLAGS
            && let Some((flag_bytes, name)) = rec.body.split_first_chunk::<8>()
            && u64::from_le_bytes(*flag_bytes) == auth::STYLE_PER_REQUEST
            && name == b"x402"
        {
            saw_style_flags = true;
        }
        if rec.tag == g::D_METHODS {
            methods_mask = rec.pod::<MaskRec>().ok().map(|m| m.mask);
        }
    }
    assert!(
        saw_outbound_style,
        "describe must declare D_OUTBOUND_STYLE x402"
    );
    assert!(
        saw_style_flags,
        "describe must declare D_STYLE_FLAGS Style::PER_REQUEST for x402"
    );
    assert_eq!(
        methods_mask,
        Some(auth::M_VERIFY_IO | auth::M_OUTBOUND | auth::M_REFRESH),
        "describe must declare VERIFY_IO | OUTBOUND | REFRESH methods"
    );
    assert_eq!(
        X402Auth::METHODS,
        Methods::VERIFY_IO
            .and(Methods::OUTBOUND)
            .and(Methods::REFRESH)
    );
}

#[test]
fn open_refuses_invalid_v1_network_and_missing_eip712_domain() {
    let admitted = Admitted::linked(&PLUGIN).expect("admit");
    let bad_v1 = json::to_vec(&json::json!({
        "facilitator_url": "http://127.0.0.1:4021",
        "routes": [{
            "path_prefix": "/paid",
            "resource": {"url": "https://api.example/paid"},
            "accepts": [{
                "scheme": "exact",
                "network": "base-sepolia",
                "amount": "10000",
                "asset": BASE_SEPOLIA_USDC,
                "payTo": PAY_TO,
                "maxTimeoutSeconds": 60,
                "extra": {"name": "USDC", "version": "2"}
            }]
        }]
    }))
    .expect("json");
    let mut buf = vec![0u8; OUT_MAX];
    let res = guard_fixed(2, 1, &mut buf, |lease| {
        admitted.open::<auth::Marker>(&TEST_HOST, bad_v1, 0, lease)
    })
    .expect("guard");
    assert!(matches!(res, OpenAnswer::Done(Status::REFUSED, None)));

    let missing_domain = json::to_vec(&json::json!({
        "facilitator_url": "http://127.0.0.1:4021",
        "routes": [{
            "path_prefix": "/paid",
            "resource": {"url": "https://api.example/paid"},
            "accepts": [{
                "scheme": "exact",
                "network": BASE_SEPOLIA,
                "amount": "10000",
                "asset": BASE_SEPOLIA_USDC,
                "payTo": PAY_TO,
                "maxTimeoutSeconds": 60,
                "extra": {}
            }]
        }]
    }))
    .expect("json");
    let mut buf2 = vec![0u8; OUT_MAX];
    let res2 = guard_fixed(3, 1, &mut buf2, |lease| {
        admitted.open::<auth::Marker>(&TEST_HOST, missing_domain, 0, lease)
    })
    .expect("guard");
    assert!(matches!(res2, OpenAnswer::Done(Status::REFUSED, None)));
}

#[tokio::test]
async fn verify_io_authorization_and_upfront_and_refresh_and_outbound() {
    // 1. Authorization flow: verify_io calls /verify then /settle, returns identity + tx + replay + strip.
    let proxy = open_proxy(valid_config_json(None), 10);
    let sig = signed_payment_header_with("10000", "10000", "0x01020304", PAYER, None);
    let hdr_pair = [Pair {
        name: Str::new(HEADER_PAYMENT_SIGNATURE_LOWER),
        value: busbar_plugin_sdk::types::Bytes::new(sig.as_bytes()),
    }];
    let auth_in = acodec::AuthIn {
        method: "GET",
        path: "/paid",
        query: "",
        authority: "api.example",
        headers: &hdr_pair,
        peer: "127.0.0.1",
        tls_peer_cert: &[],
        body: &[],
        now_s: 1_800_000_000,
    };
    let mut req_buf = BufQueues::global().acquire(OUT_MAX);
    acodec::encode_verify_io(&mut req_buf, &auth_in, None).expect("encode verify_io");

    let needs_ok = FakeNeeds::new(FetchScenario::VerifyOk);
    let mut drv = Driver::new(&needs_ok, make_caller(10));
    let ans = proxy
        .verify_io(&mut drv, req_buf)
        .await
        .expect("verify_io call");
    let ans_view = ans.answer();
    assert_eq!(ans_view.status, Status::OK);
    assert_eq!(needs_ok.fetches.load(Ordering::SeqCst), 2);

    let decoded = acodec::decode_verify_ok(ans_view.records()).expect("decode verify ok");
    match decoded {
        acodec::VerifyRead::Identity(id) => {
            assert_eq!(id.cache_s, Some(0), "verify_io must emit cache_s(0)");
            assert!(id.replay.is_some(), "must emit atomic REPLAY claim");
            let mut subj = None;
            let mut stripped = false;
            let mut tx_claim = None;
            for rec in Records::new(id.recs.as_slice()).flatten() {
                if rec.tag == g::ID_SUBJECT {
                    subj = rec.text().ok().map(str::to_owned);
                }
                if rec.tag == g::ID_CLAIM
                    && let Ok(("x402.transaction", val)) = rec.pair()
                {
                    tx_claim = core::str::from_utf8(val).ok().map(str::to_owned);
                }
                if rec.tag == auth::tag::STRIP
                    && rec.text().ok() == Some(HEADER_PAYMENT_SIGNATURE_LOWER)
                {
                    stripped = true;
                }
            }
            assert_eq!(
                subj.as_deref(),
                Some("x402:eip155:84532:0x857b06519e91e3a54538791bdbb0e22373e36b66")
            );
            assert_eq!(tx_claim.as_deref(), Some("0xabcdef1234567890"));
            assert!(stripped, "must strip payment-signature header");
        }
        other => panic!("expected Identity, got {other:?}"),
    }

    // Sequential replay of the exact same nonce must be refused with 0 facilitator fetches.
    let mut replay_buf = BufQueues::global().acquire(OUT_MAX);
    acodec::encode_verify_io(&mut replay_buf, &auth_in, None).expect("encode replay");
    let needs_replay = FakeNeeds::new(FetchScenario::VerifyOk);
    let mut drv_replay = Driver::new(&needs_replay, make_caller(10));
    let ans_replay = proxy
        .verify_io(&mut drv_replay, replay_buf)
        .await
        .expect("replay call");
    assert_eq!(ans_replay.answer().status, Status::REFUSED);
    assert_eq!(needs_replay.fetches.load(Ordering::SeqCst), 0);

    // 2. Authorization flow: facilitator rejects (distinct nonce) -> REFUSED.
    let sig_bad = signed_payment_header_with("10000", "10000", "0x01020305", PAYER, None);
    let hdr_bad = [Pair {
        name: Str::new(HEADER_PAYMENT_SIGNATURE_LOWER),
        value: busbar_plugin_sdk::types::Bytes::new(sig_bad.as_bytes()),
    }];
    let auth_bad = acodec::AuthIn {
        headers: &hdr_bad,
        ..auth_in
    };
    let mut req_buf2 = BufQueues::global().acquire(OUT_MAX);
    acodec::encode_verify_io(&mut req_buf2, &auth_bad, None).expect("encode");
    let needs_bad = FakeNeeds::new(FetchScenario::VerifyInvalid);
    let mut drv2 = Driver::new(&needs_bad, make_caller(10));
    let ans2 = proxy.verify_io(&mut drv2, req_buf2).await.expect("call");
    assert_eq!(ans2.answer().status, Status::REFUSED);

    // 3. Facilitator 500 (distinct nonce) -> FAILED (fail closed).
    let sig_500 = signed_payment_header_with("10000", "10000", "0x01020306", PAYER, None);
    let hdr_500 = [Pair {
        name: Str::new(HEADER_PAYMENT_SIGNATURE_LOWER),
        value: busbar_plugin_sdk::types::Bytes::new(sig_500.as_bytes()),
    }];
    let auth_500 = acodec::AuthIn {
        headers: &hdr_500,
        ..auth_in
    };
    let mut req_buf3 = BufQueues::global().acquire(OUT_MAX);
    acodec::encode_verify_io(&mut req_buf3, &auth_500, None).expect("encode");
    let needs_500 = FakeNeeds::new(FetchScenario::Facilitator500);
    let mut drv3 = Driver::new(&needs_500, make_caller(10));
    let ans3 = proxy.verify_io(&mut drv3, req_buf3).await.expect("call");
    assert_eq!(ans3.answer().status, Status::FAILED);

    // 4. Upfront flow: verify_io calls /settle, emits x402.transaction, and rejects settlement_pending.
    let proxy_up = open_proxy(valid_config_json(Some("upfront")), 11);
    let sig_up_ok = signed_payment_header_full(
        "exact",
        "10000",
        "10000",
        "0x01020307",
        PAYER,
        Some("upfront"),
        None,
    );
    let hdr_up_ok = [Pair {
        name: Str::new(HEADER_PAYMENT_SIGNATURE_LOWER),
        value: busbar_plugin_sdk::types::Bytes::new(sig_up_ok.as_bytes()),
    }];
    let auth_up_ok = acodec::AuthIn {
        headers: &hdr_up_ok,
        ..auth_in
    };
    let mut req_up_ok = BufQueues::global().acquire(OUT_MAX);
    acodec::encode_verify_io(&mut req_up_ok, &auth_up_ok, None).expect("encode");
    let needs_settle = FakeNeeds::new(FetchScenario::SettleOk);
    let mut drv_up = Driver::new(&needs_settle, make_caller(11));
    let ans_up = proxy_up
        .verify_io(&mut drv_up, req_up_ok)
        .await
        .expect("call");
    let up_view = ans_up.answer();
    assert_eq!(up_view.status, Status::OK);
    let decoded_up = acodec::decode_verify_ok(up_view.records()).expect("decode upfront");
    match decoded_up {
        acodec::VerifyRead::Identity(id) => {
            assert_eq!(
                id.cache_s,
                Some(0),
                "upfront verify_io must emit cache_s(0)"
            );
            let has_tx = Records::new(id.recs.as_slice()).flatten().any(|rec| {
                rec.tag == g::ID_CLAIM
                    && matches!(rec.pair(), Ok(("x402.transaction", b"0xabcdef1234567890")))
            });
            assert!(has_tx, "upfront flow must emit x402.transaction claim");
        }
        other => panic!("expected Identity, got {other:?}"),
    }

    let sig_up_pend = signed_payment_header_full(
        "exact",
        "10000",
        "10000",
        "0x01020308",
        PAYER,
        Some("upfront"),
        None,
    );
    let hdr_up_pend = [Pair {
        name: Str::new(HEADER_PAYMENT_SIGNATURE_LOWER),
        value: busbar_plugin_sdk::types::Bytes::new(sig_up_pend.as_bytes()),
    }];
    let auth_up_pend = acodec::AuthIn {
        headers: &hdr_up_pend,
        ..auth_in
    };
    let mut req_up_pend = BufQueues::global().acquire(OUT_MAX);
    acodec::encode_verify_io(&mut req_up_pend, &auth_up_pend, None).expect("encode");
    let needs_pend = FakeNeeds::new(FetchScenario::SettlePending);
    let mut drv_pend = Driver::new(&needs_pend, make_caller(11));
    let ans_pend = proxy_up
        .verify_io(&mut drv_pend, req_up_pend)
        .await
        .expect("call");
    assert_eq!(ans_pend.answer().status, Status::REFUSED);

    // 5. Refresh: fetches GET /supported, validates V2 SupportedResponse, and sets next_refresh_s.
    let needs_sup = FakeNeeds::new(FetchScenario::SupportedOk);
    let mut drv_sup = Driver::new(&needs_sup, make_caller(10));
    let ans_sup = proxy
        .refresh(&mut drv_sup, BufQueues::global().acquire(OUT_MAX))
        .await
        .expect("refresh");
    assert_eq!(ans_sup.answer().status, Status::OK);
    assert_eq!(
        acodec::decode_refresh(ans_sup.answer().records()).expect("decode refresh"),
        Some(300)
    );

    // 6. Outbound: allows payment within max_amount_per_request (10000 <= 20000) and refuses 50000.
    let out_in_ok = acodec::UpstreamIn {
        method: "POST",
        url: "https://upstream.example/paid",
        headers: acodec::Head::Pairs(&hdr_pair),
        body_sha256: None,
        caller_cred: &[],
        scope: None,
        caller_grant: None,
        min_valid_s: 0,
        framed: false,
        challenge_status: None,
        challenge_headers: &[],
    };
    let mut out_req = BufQueues::global().acquire(OUT_MAX);
    acodec::encode_outbound(&mut out_req, &out_in_ok).expect("encode outbound");
    let mut drv_out = Driver::new(&needs_ok, make_caller(10));
    let out_ans = proxy
        .outbound(&mut drv_out, out_req)
        .await
        .expect("outbound");
    let out_view = out_ans.answer();
    assert_eq!(out_view.status, Status::OK);
    let parsed_out = acodec::decode_outbound(out_view.records(), false).expect("decode outbound");
    assert_eq!(parsed_out.cache_s, 0, "outbound must report cache_s == 0");
    assert!(
        out_view.records().flatten().any(|rec| {
            rec.tag == g::FACT
                && rec
                    .pod::<busbar_plugin_sdk::records::FactRec>()
                    .is_ok_and(|f| f.key == auth::F_CACHE_S && f.value == 0)
        }),
        "outbound must explicitly emit F_CACHE_S = 0"
    );
    assert!(
        parsed_out
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case(HEADER_PAYMENT_SIGNATURE))
    );

    let big_sig = signed_payment_header("50000");
    let big_pair = [Pair {
        name: Str::new(HEADER_PAYMENT_SIGNATURE_LOWER),
        value: busbar_plugin_sdk::types::Bytes::new(big_sig.as_bytes()),
    }];
    let out_in_big = acodec::UpstreamIn {
        headers: acodec::Head::Pairs(&big_pair),
        ..out_in_ok
    };
    let mut out_req_big = BufQueues::global().acquire(OUT_MAX);
    acodec::encode_outbound(&mut out_req_big, &out_in_big).expect("encode outbound");
    let mut drv_out_big = Driver::new(&needs_ok, make_caller(10));
    let out_ans_big = proxy
        .outbound(&mut drv_out_big, out_req_big)
        .await
        .expect("outbound");
    assert_eq!(out_ans_big.answer().status, Status::REFUSED);
    let (_, big_reason) = out_ans_big.answer().fail().expect("fail reason");
    assert!(
        big_reason.contains("max_amount_per_request"),
        "expected max_amount_per_request refusal, got {big_reason:?}"
    );
}

#[tokio::test]
async fn verify_io_method_head_unmatched_and_header_validation() {
    let proxy = open_proxy(valid_config_json(None), 12);
    let sig = signed_payment_header_with("10000", "10000", "0xdead0001", PAYER, None);
    let hdr_pair = [Pair {
        name: Str::new(HEADER_PAYMENT_SIGNATURE_LOWER),
        value: busbar_plugin_sdk::types::Bytes::new(sig.as_bytes()),
    }];

    // Disallowed HTTP method (DELETE on GET/POST-only route) -> BAD_CREDENTIAL.
    let del_in = acodec::AuthIn {
        method: "DELETE",
        path: "/paid",
        query: "",
        authority: "api.example",
        headers: &hdr_pair,
        peer: "127.0.0.1",
        tls_peer_cert: &[],
        body: &[],
        now_s: 1_800_000_000,
    };
    let mut del_buf = BufQueues::global().acquire(OUT_MAX);
    acodec::encode_verify_io(&mut del_buf, &del_in, None).expect("encode");
    let needs = FakeNeeds::new(FetchScenario::VerifyOk);
    let mut drv = Driver::new(&needs, make_caller(12));
    let del_ans = proxy.verify_io(&mut drv, del_buf).await.expect("call");
    assert_eq!(del_ans.answer().status, Status::REFUSED);
    assert_eq!(
        del_ans.answer().fail().map(|(c, _)| c),
        Some(auth::BAD_CREDENTIAL)
    );

    // HEAD on unmatched path -> NOT_MINE (non-x402 routes must not return BadCredential).
    let head_unmatched = acodec::AuthIn {
        method: "HEAD",
        path: "/public",
        ..del_in
    };
    let mut head_buf = BufQueues::global().acquire(OUT_MAX);
    acodec::encode_verify_io(&mut head_buf, &head_unmatched, None).expect("encode");
    let mut drv_head = Driver::new(&needs, make_caller(12));
    let head_ans = proxy
        .verify_io(&mut drv_head, head_buf)
        .await
        .expect("call");
    assert_eq!(head_ans.answer().status, Status::REFUSED);
    assert_eq!(
        head_ans.answer().fail().map(|(c, _)| c),
        Some(auth::NOT_MINE)
    );

    // Non-UTF-8 PAYMENT-SIGNATURE header on paid route -> BAD_CREDENTIAL (not NotMine).
    let bad_utf8_pair = [Pair {
        name: Str::new(HEADER_PAYMENT_SIGNATURE_LOWER),
        value: busbar_plugin_sdk::types::Bytes::new(&[0xFF, 0xFE, 0xFD]),
    }];
    let utf8_in = acodec::AuthIn {
        method: "GET",
        path: "/paid",
        headers: &bad_utf8_pair,
        ..del_in
    };
    let mut utf8_buf = BufQueues::global().acquire(OUT_MAX);
    acodec::encode_verify_io(&mut utf8_buf, &utf8_in, None).expect("encode");
    let mut drv_utf8 = Driver::new(&needs, make_caller(12));
    let utf8_ans = proxy
        .verify_io(&mut drv_utf8, utf8_buf)
        .await
        .expect("call");
    assert_eq!(utf8_ans.answer().status, Status::REFUSED);
    assert_eq!(
        utf8_ans.answer().fail().map(|(c, _)| c),
        Some(auth::BAD_CREDENTIAL)
    );

    // Duplicate PAYMENT-SIGNATURE headers -> BAD_CREDENTIAL.
    let dup_pairs = [hdr_pair[0], hdr_pair[0]];
    let dup_in = acodec::AuthIn {
        method: "GET",
        path: "/paid",
        headers: &dup_pairs,
        ..del_in
    };
    let mut dup_buf = BufQueues::global().acquire(OUT_MAX);
    acodec::encode_verify_io(&mut dup_buf, &dup_in, None).expect("encode");
    let mut drv_dup = Driver::new(&needs, make_caller(12));
    let dup_ans = proxy.verify_io(&mut drv_dup, dup_buf).await.expect("call");
    assert_eq!(dup_ans.answer().status, Status::REFUSED);
    assert_eq!(
        dup_ans.answer().fail().map(|(c, _)| c),
        Some(auth::BAD_CREDENTIAL)
    );
}

#[tokio::test]
async fn outbound_enforces_session_spend_and_signed_authorization_value() {
    let cfg = json::to_vec(&json::json!({
        "scheme": "x402",
        "facilitator_url": "http://127.0.0.1:4021",
        "facilitator_api_prefix": "/v2/x402",
        "replay_ttl_s": 300,
        "routes": [],
        "outbound": {
            "max_amount_per_request": "20000",
            "max_session_spend": "25000",
            "allowed_networks": [BASE_SEPOLIA],
            "allowed_assets": [BASE_SEPOLIA_USDC],
            "allowed_schemes": ["exact", "upto"]
        }
    }))
    .expect("cfg");
    let proxy = open_proxy(cfg, 13);
    let needs = FakeNeeds::new(FetchScenario::VerifyOk);

    // 1. upto with accepted.amount=10000 and signed authorization.value=15000 debits 15000.
    let sig_15k =
        signed_payment_header_full("upto", "10000", "15000", "0xout01", PAYER, None, None);
    let hdr_15k = [Pair {
        name: Str::new(HEADER_PAYMENT_SIGNATURE_LOWER),
        value: busbar_plugin_sdk::types::Bytes::new(sig_15k.as_bytes()),
    }];
    let out_in = acodec::UpstreamIn {
        method: "POST",
        url: "https://upstream.example/paid",
        headers: acodec::Head::Pairs(&hdr_15k),
        body_sha256: None,
        caller_cred: &[],
        scope: None,
        caller_grant: None,
        min_valid_s: 0,
        framed: false,
        challenge_status: None,
        challenge_headers: &[],
    };
    let mut buf1 = BufQueues::global().acquire(OUT_MAX);
    acodec::encode_outbound(&mut buf1, &out_in).expect("encode");
    let mut drv1 = Driver::new(&needs, make_caller(13));
    let ans1 = proxy.outbound(&mut drv1, buf1).await.expect("outbound");
    assert_eq!(ans1.answer().status, Status::OK);

    // 2. Second request of 15000 exceeds cumulative session spend (30000 > 25000) -> REFUSED.
    let sig_15k_2 = signed_payment_header_with("15000", "15000", "0xout02", PAYER, None);
    let hdr_15k_2 = [Pair {
        name: Str::new(HEADER_PAYMENT_SIGNATURE_LOWER),
        value: busbar_plugin_sdk::types::Bytes::new(sig_15k_2.as_bytes()),
    }];
    let out_in_2 = acodec::UpstreamIn {
        headers: acodec::Head::Pairs(&hdr_15k_2),
        ..out_in
    };
    let mut buf2 = BufQueues::global().acquire(OUT_MAX);
    acodec::encode_outbound(&mut buf2, &out_in_2).expect("encode");
    let mut drv2 = Driver::new(&needs, make_caller(13));
    let ans2 = proxy.outbound(&mut drv2, buf2).await.expect("outbound");
    assert_eq!(ans2.answer().status, Status::REFUSED);
    let (_, reason2) = ans2.answer().fail().expect("fail reason");
    assert!(
        reason2.contains("max_session_spend"),
        "expected max_session_spend refusal, got {reason2:?}"
    );

    // 3. upto with accepted.amount=10000 and signed authorization.value=50000 > 20000 -> REFUSED.
    let sig_inflated =
        signed_payment_header_full("upto", "10000", "50000", "0xout03", PAYER, None, None);
    let hdr_inflated = [Pair {
        name: Str::new(HEADER_PAYMENT_SIGNATURE_LOWER),
        value: busbar_plugin_sdk::types::Bytes::new(sig_inflated.as_bytes()),
    }];
    let out_in_inflated = acodec::UpstreamIn {
        headers: acodec::Head::Pairs(&hdr_inflated),
        ..out_in
    };
    let mut buf3 = BufQueues::global().acquire(OUT_MAX);
    acodec::encode_outbound(&mut buf3, &out_in_inflated).expect("encode");
    let mut drv3 = Driver::new(&needs, make_caller(13));
    let ans3 = proxy.outbound(&mut drv3, buf3).await.expect("outbound");
    assert_eq!(ans3.answer().status, Status::REFUSED);
    let (_, reason3) = ans3.answer().fail().expect("fail reason");
    assert!(
        reason3.contains("max_amount_per_request"),
        "expected max_amount_per_request refusal, got {reason3:?}"
    );

    // 4. Refused requests did not debit the budget: remaining 10000 (15000 + 10000 == 25000) succeeds.
    let sig_10k = signed_payment_header_with("10000", "10000", "0xout04", PAYER, None);
    let hdr_10k = [Pair {
        name: Str::new(HEADER_PAYMENT_SIGNATURE_LOWER),
        value: busbar_plugin_sdk::types::Bytes::new(sig_10k.as_bytes()),
    }];
    let out_in_4 = acodec::UpstreamIn {
        headers: acodec::Head::Pairs(&hdr_10k),
        ..out_in
    };
    let mut buf4 = BufQueues::global().acquire(OUT_MAX);
    acodec::encode_outbound(&mut buf4, &out_in_4).expect("encode");
    let mut drv4 = Driver::new(&needs, make_caller(13));
    let ans4 = proxy.outbound(&mut drv4, buf4).await.expect("outbound");
    assert_eq!(ans4.answer().status, Status::OK);
}

#[tokio::test]
async fn verify_io_blocks_payment_identifier_replay_and_ignores_unverified_payer_hint() {
    let proxy = open_proxy(valid_config_json(None), 14);
    let sig1 = signed_payment_header_with("10000", "10000", "0xidem01", PAYER, Some("idem-abi-1"));
    let hdr1 = [Pair {
        name: Str::new(HEADER_PAYMENT_SIGNATURE_LOWER),
        value: busbar_plugin_sdk::types::Bytes::new(sig1.as_bytes()),
    }];
    let auth_in = acodec::AuthIn {
        method: "GET",
        path: "/paid",
        query: "",
        authority: "api.example",
        headers: &hdr1,
        peer: "127.0.0.1",
        tls_peer_cert: &[],
        body: &[],
        now_s: 1_800_000_000,
    };

    // Facilitator omits payer: subject must NOT trust unverified authorization.from (payer_hint).
    let mut buf1 = BufQueues::global().acquire(OUT_MAX);
    acodec::encode_verify_io(&mut buf1, &auth_in, None).expect("encode");
    let needs_omitted = FakeNeeds::new(FetchScenario::VerifyOkOmittedPayer);
    let mut drv1 = Driver::new(&needs_omitted, make_caller(14));
    let ans1 = proxy.verify_io(&mut drv1, buf1).await.expect("verify_io");
    let view1 = ans1.answer();
    assert_eq!(view1.status, Status::OK);
    let decoded1 = acodec::decode_verify_ok(view1.records()).expect("decode");
    match decoded1 {
        acodec::VerifyRead::Identity(id) => {
            let subj = Records::new(id.recs.as_slice())
                .flatten()
                .find(|r| r.tag == g::ID_SUBJECT)
                .and_then(|r| r.text().ok().map(str::to_owned));
            assert_eq!(
                subj.as_deref(),
                Some("x402:eip155:84532:anonymous-payer"),
                "must never trust unverified payer_hint as authenticated subject"
            );
        }
        other => panic!("expected Identity, got {other:?}"),
    }

    // Different nonce and different payer, but same payment-identifier -> refused before facilitator.
    let sig2 = signed_payment_header_with(
        "10000",
        "10000",
        "0xidem02",
        "0x9999999999999999999999999999999999999999",
        Some("idem-abi-1"),
    );
    let hdr2 = [Pair {
        name: Str::new(HEADER_PAYMENT_SIGNATURE_LOWER),
        value: busbar_plugin_sdk::types::Bytes::new(sig2.as_bytes()),
    }];
    let auth_in2 = acodec::AuthIn {
        headers: &hdr2,
        ..auth_in
    };
    let mut buf2 = BufQueues::global().acquire(OUT_MAX);
    acodec::encode_verify_io(&mut buf2, &auth_in2, None).expect("encode");
    let needs_ok = FakeNeeds::new(FetchScenario::VerifyOk);
    let mut drv2 = Driver::new(&needs_ok, make_caller(14));
    let ans2 = proxy.verify_io(&mut drv2, buf2).await.expect("verify_io");
    assert_eq!(ans2.answer().status, Status::REFUSED);
    assert_eq!(needs_ok.fetches.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn verify_io_post_verify_settle_500_and_empty_payer_pending_mark_pending() {
    let proxy = open_proxy(valid_config_json(None), 15);
    let sig_500 = signed_payment_header_with("10000", "10000", "0xsettle500", PAYER, None);
    let hdr_500 = [Pair {
        name: Str::new(HEADER_PAYMENT_SIGNATURE_LOWER),
        value: busbar_plugin_sdk::types::Bytes::new(sig_500.as_bytes()),
    }];
    let auth_500 = acodec::AuthIn {
        method: "GET",
        path: "/paid",
        query: "",
        authority: "api.example",
        headers: &hdr_500,
        peer: "127.0.0.1",
        tls_peer_cert: &[],
        body: &[],
        now_s: 1_800_000_000,
    };
    let mut buf = BufQueues::global().acquire(OUT_MAX);
    acodec::encode_verify_io(&mut buf, &auth_500, None).expect("encode");
    let needs_500 = FakeNeeds::new(FetchScenario::VerifyOkSettle500);
    let mut drv = Driver::new(&needs_500, make_caller(15));
    let ans = proxy.verify_io(&mut drv, buf).await.expect("verify_io");
    assert_eq!(ans.answer().status, Status::FAILED);

    let mut retry_buf = BufQueues::global().acquire(OUT_MAX);
    acodec::encode_verify_io(&mut retry_buf, &auth_500, None).expect("encode");
    let needs_retry = FakeNeeds::new(FetchScenario::VerifyOk);
    let mut drv_retry = Driver::new(&needs_retry, make_caller(15));
    let retry_ans = proxy
        .verify_io(&mut drv_retry, retry_buf)
        .await
        .expect("verify_io");
    assert_eq!(retry_ans.answer().status, Status::REFUSED);
    assert_eq!(needs_retry.fetches.load(Ordering::SeqCst), 0);

    let sig_pend = signed_payment_header_with("10000", "10000", "0xpendempty", PAYER, None);
    let hdr_pend = [Pair {
        name: Str::new(HEADER_PAYMENT_SIGNATURE_LOWER),
        value: busbar_plugin_sdk::types::Bytes::new(sig_pend.as_bytes()),
    }];
    let auth_pend = acodec::AuthIn {
        headers: &hdr_pend,
        ..auth_500
    };
    let mut buf_p = BufQueues::global().acquire(OUT_MAX);
    acodec::encode_verify_io(&mut buf_p, &auth_pend, None).expect("encode");
    let needs_p = FakeNeeds::new(FetchScenario::VerifyOkSettlePendingEmptyPayer);
    let mut drv_p = Driver::new(&needs_p, make_caller(15));
    let ans_p = proxy.verify_io(&mut drv_p, buf_p).await.expect("verify_io");
    assert_eq!(ans_p.answer().status, Status::REFUSED);
    let (_, reason) = ans_p.answer().fail().expect("fail reason");
    assert_eq!(reason, "settlement_pending");

    let mut retry_p = BufQueues::global().acquire(OUT_MAX);
    acodec::encode_verify_io(&mut retry_p, &auth_pend, None).expect("encode");
    let needs_rp = FakeNeeds::new(FetchScenario::VerifyOk);
    let mut drv_rp = Driver::new(&needs_rp, make_caller(15));
    let ans_rp = proxy
        .verify_io(&mut drv_rp, retry_p)
        .await
        .expect("verify_io");
    assert_eq!(ans_rp.answer().status, Status::REFUSED);
    assert_eq!(needs_rp.fetches.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn verify_io_rejects_payer_hint_mismatch_and_invalid_payer_chars() {
    let proxy = open_proxy(valid_config_json(None), 16);
    for (nonce, scenario) in [
        ("0xmismatch1", FetchScenario::VerifyMismatchPayer),
        ("0xcolon1", FetchScenario::VerifyColonPayer),
    ] {
        let sig = signed_payment_header_with("10000", "10000", nonce, PAYER, None);
        let hdr = [Pair {
            name: Str::new(HEADER_PAYMENT_SIGNATURE_LOWER),
            value: busbar_plugin_sdk::types::Bytes::new(sig.as_bytes()),
        }];
        let auth_in = acodec::AuthIn {
            method: "GET",
            path: "/paid",
            query: "",
            authority: "api.example",
            headers: &hdr,
            peer: "127.0.0.1",
            tls_peer_cert: &[],
            body: &[],
            now_s: 1_800_000_000,
        };
        let mut buf = BufQueues::global().acquire(OUT_MAX);
        acodec::encode_verify_io(&mut buf, &auth_in, None).expect("encode");
        let needs = FakeNeeds::new(scenario);
        let mut drv = Driver::new(&needs, make_caller(16));
        let ans = proxy.verify_io(&mut drv, buf).await.expect("verify_io");
        assert_eq!(ans.answer().status, Status::REFUSED);
    }
}

#[tokio::test]
async fn outbound_rejects_solana_and_unsigned_evm_and_canonicalizes_header() {
    let svm_network = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp";
    let svm_fp = "11111111111111111111111111111111";
    let cfg = json::to_vec(&json::json!({
        "scheme": "x402",
        "facilitator_url": "http://127.0.0.1:4021",
        "facilitator_api_prefix": "/v2/x402",
        "replay_ttl_s": 300,
        "routes": [],
        "outbound": {
            "max_amount_per_request": "20000",
            "allowed_networks": [BASE_SEPOLIA, svm_network],
            "allowed_assets": [BASE_SEPOLIA_USDC, svm_fp],
            "allowed_schemes": ["exact"]
        }
    }))
    .expect("cfg");
    let proxy = open_proxy(cfg, 17);
    let needs = FakeNeeds::new(FetchScenario::VerifyOk);

    let send_outbound = |hdr_val: String| {
        let pair = [Pair {
            name: Str::new(HEADER_PAYMENT_SIGNATURE_LOWER),
            value: busbar_plugin_sdk::types::Bytes::new(hdr_val.as_bytes()),
        }];
        let out_in = acodec::UpstreamIn {
            method: "POST",
            url: "https://upstream.example/paid",
            headers: acodec::Head::Pairs(&pair),
            body_sha256: None,
            caller_cred: &[],
            scope: None,
            caller_grant: None,
            min_valid_s: 0,
            framed: false,
            challenge_status: None,
            challenge_headers: &[],
        };
        let mut buf = BufQueues::global().acquire(OUT_MAX);
        acodec::encode_outbound(&mut buf, &out_in).expect("encode");
        buf
    };

    let svm_payload = PaymentPayload {
        x402_version: X402_VERSION,
        resource: None,
        accepted: PaymentRequirements {
            scheme: "exact".to_owned(),
            network: svm_network.to_owned(),
            amount: "10000".to_owned(),
            asset: svm_fp.to_owned(),
            pay_to: svm_fp.to_owned(),
            max_timeout_seconds: 60,
            extra: Some({
                let mut m = json::Map::new();
                m.insert("feePayer".to_owned(), Value::String(svm_fp.to_owned()));
                m
            }),
        },
        payload: {
            let mut m = json::Map::new();
            m.insert(
                "transaction".to_owned(),
                Value::String(busbar_plugin_sdk::codec::base64_encode(b"svm-tx")),
            );
            m
        },
        extensions: None,
    };
    let mut drv1 = Driver::new(&needs, make_caller(17));
    let ans_svm = proxy
        .outbound(
            &mut drv1,
            send_outbound(wire::encode_base64_json(&svm_payload).expect("encode")),
        )
        .await
        .expect("outbound");
    assert_eq!(ans_svm.answer().status, Status::REFUSED);

    let unsigned_evm = PaymentPayload {
        x402_version: X402_VERSION,
        resource: None,
        accepted: PaymentRequirements {
            scheme: "exact".to_owned(),
            network: BASE_SEPOLIA.to_owned(),
            amount: "10000".to_owned(),
            asset: BASE_SEPOLIA_USDC.to_owned(),
            pay_to: PAY_TO.to_owned(),
            max_timeout_seconds: 60,
            extra: Some({
                let mut m = json::Map::new();
                m.insert("name".to_owned(), Value::String("USDC".to_owned()));
                m.insert("version".to_owned(), Value::String("2".to_owned()));
                m
            }),
        },
        payload: {
            let mut m = json::Map::new();
            m.insert(
                "authorization".to_owned(),
                json::json!({
                    "from": PAYER,
                    "to": PAY_TO,
                    "value": "10000",
                    "validAfter": "1700000000",
                    "validBefore": "1900000000",
                    "nonce": "0xunsigned"
                }),
            );
            m
        },
        extensions: None,
    };
    let mut drv2 = Driver::new(&needs, make_caller(17));
    let ans_unsig = proxy
        .outbound(
            &mut drv2,
            send_outbound(wire::encode_base64_json(&unsigned_evm).expect("encode")),
        )
        .await
        .expect("outbound");
    assert_eq!(ans_unsig.answer().status, Status::REFUSED);

    let valid_sig = signed_payment_header_with("10000", "10000", "0xcrlf01", PAYER, None);
    let mut drv3 = Driver::new(&needs, make_caller(17));
    let ans_crlf = proxy
        .outbound(&mut drv3, send_outbound(format!("\r\n{valid_sig}")))
        .await
        .expect("outbound");
    assert_eq!(ans_crlf.answer().status, Status::REFUSED);

    let decoded_json =
        busbar_plugin_sdk::codec::base64_decode(valid_sig.as_bytes()).expect("decode");
    let padded_json = format!(
        "  {}  ",
        core::str::from_utf8(decoded_json.as_slice()).expect("utf8")
    );
    let padded_hdr = busbar_plugin_sdk::codec::base64_encode(padded_json.as_bytes());
    let mut drv4 = Driver::new(&needs, make_caller(17));
    let ans_canon = proxy
        .outbound(&mut drv4, send_outbound(padded_hdr.clone()))
        .await
        .expect("outbound");
    let view = ans_canon.answer();
    assert_eq!(view.status, Status::OK);
    let parsed_out = acodec::decode_outbound(view.records(), false).expect("decode outbound");
    assert_eq!(parsed_out.cache_s, 0, "outbound must report cache_s == 0");
    assert!(
        view.records().flatten().any(|rec| {
            rec.tag == g::FACT
                && rec
                    .pod::<busbar_plugin_sdk::records::FactRec>()
                    .is_ok_and(|f| f.key == auth::F_CACHE_S && f.value == 0)
        }),
        "outbound must explicitly emit F_CACHE_S = 0"
    );
    let (_, emitted) = parsed_out
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(HEADER_PAYMENT_SIGNATURE))
        .expect("emitted header");
    let emitted_str = core::str::from_utf8(emitted.as_ref()).expect("utf8");
    assert_ne!(emitted_str, padded_hdr);
    assert_eq!(emitted_str, valid_sig);
}

#[tokio::test]
async fn verify_io_upto_emits_settled_amount_claim() {
    let cfg = json::to_vec(&json::json!({
        "scheme": "x402",
        "facilitator_url": "http://127.0.0.1:4021",
        "facilitator_api_prefix": "/v2/x402",
        "replay_ttl_s": 300,
        "routes": [{
            "path_prefix": "/paid",
            "methods": ["GET"],
            "resource": { "url": "https://api.example/paid" },
            "accepts": [{
                "scheme": "upto",
                "network": BASE_SEPOLIA,
                "amount": "10000",
                "asset": BASE_SEPOLIA_USDC,
                "payTo": PAY_TO,
                "maxTimeoutSeconds": 60,
                "extra": { "name": "USDC", "version": "2" }
            }]
        }]
    }))
    .expect("cfg");
    let proxy = open_proxy(cfg, 18);
    let sig = signed_payment_header_full("upto", "10000", "10000", "0xupto01", PAYER, None, None);
    let hdr = [Pair {
        name: Str::new(HEADER_PAYMENT_SIGNATURE_LOWER),
        value: busbar_plugin_sdk::types::Bytes::new(sig.as_bytes()),
    }];
    let auth_in = acodec::AuthIn {
        method: "GET",
        path: "/paid",
        query: "",
        authority: "api.example",
        headers: &hdr,
        peer: "127.0.0.1",
        tls_peer_cert: &[],
        body: &[],
        now_s: 1_800_000_000,
    };
    let mut buf = BufQueues::global().acquire(OUT_MAX);
    acodec::encode_verify_io(&mut buf, &auth_in, None).expect("encode");
    let needs = FakeNeeds::new(FetchScenario::VerifyOkSettlePartial);
    let mut drv = Driver::new(&needs, make_caller(18));
    let ans = proxy.verify_io(&mut drv, buf).await.expect("verify_io");
    let view = ans.answer();
    assert_eq!(view.status, Status::OK);
    let decoded = acodec::decode_verify_ok(view.records()).expect("decode");
    match decoded {
        acodec::VerifyRead::Identity(id) => {
            let amt = Records::new(id.recs.as_slice())
                .flatten()
                .find(|r| r.tag == g::ID_CLAIM && matches!(r.pair(), Ok(("x402.amount", _))))
                .and_then(|r| r.pair().ok().map(|(_, v)| v.to_vec()));
            assert_eq!(amt.as_deref(), Some(b"4200".as_slice()));
        }
        other => panic!("expected Identity, got {other:?}"),
    }
}

#[tokio::test]
async fn verify_io_post_verify_empty_tx_and_wrong_network_mark_pending() {
    let proxy = open_proxy(valid_config_json(None), 19);
    for (nonce, scenario) in [
        ("0xemptytx1", FetchScenario::VerifyOkSettleEmptyTx),
        ("0xwrongnet1", FetchScenario::VerifyOkSettleWrongNetwork),
    ] {
        let sig = signed_payment_header_with("10000", "10000", nonce, PAYER, None);
        let hdr = [Pair {
            name: Str::new(HEADER_PAYMENT_SIGNATURE_LOWER),
            value: busbar_plugin_sdk::types::Bytes::new(sig.as_bytes()),
        }];
        let auth_in = acodec::AuthIn {
            method: "GET",
            path: "/paid",
            query: "",
            authority: "api.example",
            headers: &hdr,
            peer: "127.0.0.1",
            tls_peer_cert: &[],
            body: &[],
            now_s: 1_800_000_000,
        };
        let mut buf = BufQueues::global().acquire(OUT_MAX);
        acodec::encode_verify_io(&mut buf, &auth_in, None).expect("encode");
        let needs = FakeNeeds::new(scenario);
        let mut drv = Driver::new(&needs, make_caller(19));
        let ans = proxy.verify_io(&mut drv, buf).await.expect("verify_io");
        assert_eq!(ans.answer().status, Status::REFUSED);
        assert_eq!(needs.fetches.load(Ordering::SeqCst), 2);

        let mut retry_buf = BufQueues::global().acquire(OUT_MAX);
        acodec::encode_verify_io(&mut retry_buf, &auth_in, None).expect("encode");
        let retry_needs = FakeNeeds::new(FetchScenario::VerifyOk);
        let mut retry_drv = Driver::new(&retry_needs, make_caller(19));
        let retry_ans = proxy
            .verify_io(&mut retry_drv, retry_buf)
            .await
            .expect("verify_io");
        assert_eq!(retry_ans.answer().status, Status::REFUSED);
        assert_eq!(retry_needs.fetches.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn facilitator_auth_secret_sent_on_all_calls_and_absent_fails_closed() {
    let auth_hdr = b"Bearer test-auth";
    let cfg = json::to_vec(&json::json!({
        "scheme": "x402",
        "facilitator_url": "https://facilitator.example",
        "facilitator_api_prefix": "/v2/x402",
        "facilitator_auth_secret": { "$secret": 7 },
        "replay_ttl_s": 300,
        "routes": [{
            "path_prefix": "/paid",
            "methods": ["GET"],
            "resource": { "url": "https://api.example/paid" },
            "accepts": [{
                "scheme": "exact",
                "network": BASE_SEPOLIA,
                "amount": "10000",
                "asset": BASE_SEPOLIA_USDC,
                "payTo": PAY_TO,
                "maxTimeoutSeconds": 60,
                "extra": { "name": "USDC", "version": "2" }
            }]
        }]
    }))
    .expect("cfg");
    let proxy = open_proxy(cfg, 20);

    let sig = signed_payment_header_with("10000", "10000", "0xsecret01", PAYER, None);
    let hdr = [Pair {
        name: Str::new(HEADER_PAYMENT_SIGNATURE_LOWER),
        value: busbar_plugin_sdk::types::Bytes::new(sig.as_bytes()),
    }];
    let auth_in = acodec::AuthIn {
        method: "GET",
        path: "/paid",
        query: "",
        authority: "api.example",
        headers: &hdr,
        peer: "127.0.0.1",
        tls_peer_cert: &[],
        body: &[],
        now_s: 1_800_000_000,
    };
    let mut buf = BufQueues::global().acquire(OUT_MAX);
    acodec::encode_verify_io(&mut buf, &auth_in, None).expect("encode");
    let needs_ok = FakeNeeds::with_secret(FetchScenario::VerifyOk, auth_hdr);
    let mut drv_ok = Driver::new(&needs_ok, make_caller(20));
    let ans_ok = proxy.verify_io(&mut drv_ok, buf).await.expect("verify_io");
    assert_eq!(ans_ok.answer().status, Status::OK);
    for call in needs_ok.calls.lock().expect("lock").iter() {
        let auth_val = call
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
            .map(|(_, v)| v.as_slice());
        assert_eq!(auth_val, Some(auth_hdr.as_slice()));
    }

    let needs_sup = FakeNeeds::with_secret(FetchScenario::SupportedOk, auth_hdr);
    let mut drv_sup = Driver::new(&needs_sup, make_caller(20));
    let ans_sup = proxy
        .refresh(&mut drv_sup, BufQueues::global().acquire(OUT_MAX))
        .await
        .expect("refresh");
    assert_eq!(ans_sup.answer().status, Status::OK);
    {
        let calls = needs_sup.calls.lock().expect("lock");
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].url,
            "https://facilitator.example/v2/x402/supported"
        );
        let auth_val = calls[0]
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
            .map(|(_, v)| v.as_slice());
        assert_eq!(auth_val, Some(auth_hdr.as_slice()));
    }

    let sig_absent = signed_payment_header_with("10000", "10000", "0xsecret02", PAYER, None);
    let hdr_absent = [Pair {
        name: Str::new(HEADER_PAYMENT_SIGNATURE_LOWER),
        value: busbar_plugin_sdk::types::Bytes::new(sig_absent.as_bytes()),
    }];
    let auth_absent = acodec::AuthIn {
        headers: &hdr_absent,
        ..auth_in
    };
    let mut buf_abs = BufQueues::global().acquire(OUT_MAX);
    acodec::encode_verify_io(&mut buf_abs, &auth_absent, None).expect("encode");
    let needs_abs = FakeNeeds::new(FetchScenario::VerifyOk);
    let mut drv_abs = Driver::new(&needs_abs, make_caller(20));
    let ans_abs = proxy
        .verify_io(&mut drv_abs, buf_abs)
        .await
        .expect("verify_io");
    assert_eq!(ans_abs.answer().status, Status::FAILED);
    assert_eq!(needs_abs.fetches.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn refresh_failure_paths_check_endpoints_paid_head_and_outbound_permit2_cap() {
    let cfg = valid_config_json(None);
    let proxy = open_proxy(cfg.clone(), 21);

    for scenario in [
        FetchScenario::Facilitator500,
        FetchScenario::SupportedMalformedJson,
        FetchScenario::SupportedEmptyKinds,
    ] {
        let needs = FakeNeeds::new(scenario);
        let mut drv = Driver::new(&needs, make_caller(21));
        let ans = proxy
            .refresh(&mut drv, BufQueues::global().acquire(OUT_MAX))
            .await
            .expect("refresh");
        assert_eq!(ans.answer().status, Status::FAILED);
    }

    let admitted = Admitted::linked(&PLUGIN).expect("admit");
    let mut buf = vec![0u8; OUT_MAX];
    let urls = guard_fixed(22, 1, &mut buf, |lease| {
        let ans = admitted.open::<auth::Marker>(
            &TEST_HOST,
            cfg,
            busbar_plugin_sdk::plugin::OPEN_DRY_RUN,
            lease,
        );
        assert!(matches!(ans, OpenAnswer::Done(Status::OK, None)));
        lease.with_answer(|bytes| {
            Records::new(bytes)
                .flatten()
                .filter(|r| r.tag == g::ENDPOINT)
                .map(|r| {
                    let (ep, tail) = r
                        .pod_tail::<busbar_plugin_sdk::records::EndpointRec>()
                        .expect("endpoint");
                    assert_eq!(ep.op, busbar_plugin_sdk::need::op::FETCH);
                    core::str::from_utf8(tail).expect("utf8").to_owned()
                })
                .collect::<Vec<_>>()
        })
    })
    .expect("guard");
    assert_eq!(
        urls,
        vec![
            "http://127.0.0.1:4021/v2/x402/verify",
            "http://127.0.0.1:4021/v2/x402/settle",
            "http://127.0.0.1:4021/v2/x402/supported",
        ]
    );

    let head_cfg = json::to_vec(&json::json!({
        "scheme": "x402",
        "facilitator_url": "http://127.0.0.1:4021",
        "facilitator_api_prefix": "/v2/x402",
        "replay_ttl_s": 300,
        "routes": [{
            "path_prefix": "/paid",
            "methods": ["GET", "HEAD"],
            "resource": { "url": "https://api.example/paid" },
            "accepts": [{
                "scheme": "exact",
                "network": BASE_SEPOLIA,
                "amount": "10000",
                "asset": BASE_SEPOLIA_USDC,
                "payTo": PAY_TO,
                "maxTimeoutSeconds": 60,
                "extra": { "name": "USDC", "version": "2" }
            }]
        }]
    }))
    .expect("head_cfg");
    let head_proxy = open_proxy(head_cfg, 23);
    let sig_head = signed_payment_header_with("10000", "10000", "0xhead01", PAYER, None);
    let hdr_head = [Pair {
        name: Str::new(HEADER_PAYMENT_SIGNATURE_LOWER),
        value: busbar_plugin_sdk::types::Bytes::new(sig_head.as_bytes()),
    }];
    let head_in = acodec::AuthIn {
        method: "HEAD",
        path: "/paid",
        query: "",
        authority: "api.example",
        headers: &hdr_head,
        peer: "127.0.0.1",
        tls_peer_cert: &[],
        body: &[],
        now_s: 1_800_000_000,
    };
    let mut head_buf = BufQueues::global().acquire(OUT_MAX);
    acodec::encode_verify_io(&mut head_buf, &head_in, None).expect("encode");
    let needs_head = FakeNeeds::new(FetchScenario::VerifyOk);
    let mut drv_head = Driver::new(&needs_head, make_caller(23));
    let head_ans = head_proxy
        .verify_io(&mut drv_head, head_buf)
        .await
        .expect("verify_io");
    assert_eq!(head_ans.answer().status, Status::REFUSED);
    assert_eq!(
        head_ans.answer().fail().map(|(c, _)| c),
        Some(auth::BAD_CREDENTIAL)
    );
    assert_eq!(needs_head.fetches.load(Ordering::SeqCst), 0);

    let mut p2_extra = json::Map::new();
    p2_extra.insert(
        "assetTransferMethod".to_owned(),
        Value::String("permit2".to_owned()),
    );
    let mut p2_map = json::Map::new();
    p2_map.insert(
        "signature".to_owned(),
        Value::String("0xdeadbeef".to_owned()),
    );
    p2_map.insert(
        "permit2Authorization".to_owned(),
        json::json!({
            "from": PAYER,
            "nonce": "7",
            "permitted": { "token": BASE_SEPOLIA_USDC, "amount": "50000" },
            "spender": PAY_TO,
            "deadline": "1900000000",
            "witness": { "to": PAY_TO }
        }),
    );
    let p2_hdr = wire::encode_base64_json(&PaymentPayload {
        x402_version: X402_VERSION,
        resource: None,
        accepted: PaymentRequirements {
            scheme: "exact".to_owned(),
            network: BASE_SEPOLIA.to_owned(),
            amount: "10000".to_owned(),
            asset: BASE_SEPOLIA_USDC.to_owned(),
            pay_to: PAY_TO.to_owned(),
            max_timeout_seconds: 60,
            extra: Some(p2_extra),
        },
        payload: p2_map,
        extensions: None,
    })
    .expect("encode");
    let p2_pair = [Pair {
        name: Str::new(HEADER_PAYMENT_SIGNATURE_LOWER),
        value: busbar_plugin_sdk::types::Bytes::new(p2_hdr.as_bytes()),
    }];
    let p2_out = acodec::UpstreamIn {
        method: "POST",
        url: "https://upstream.example/paid",
        headers: acodec::Head::Pairs(&p2_pair),
        body_sha256: None,
        caller_cred: &[],
        scope: None,
        caller_grant: None,
        min_valid_s: 0,
        framed: false,
        challenge_status: None,
        challenge_headers: &[],
    };
    let mut p2_buf = BufQueues::global().acquire(OUT_MAX);
    acodec::encode_outbound(&mut p2_buf, &p2_out).expect("encode");
    let needs_p2 = FakeNeeds::new(FetchScenario::VerifyOk);
    let mut drv_p2 = Driver::new(&needs_p2, make_caller(21));
    let p2_ans = proxy.outbound(&mut drv_p2, p2_buf).await.expect("outbound");
    assert_eq!(p2_ans.answer().status, Status::REFUSED);
    let (_, p2_fail) = p2_ans.answer().fail().expect("refusal message");
    assert!(
        p2_fail.contains("max_amount_per_request") || p2_fail.contains("exceeds"),
        "Permit2 cap refusal must cite spend limit, got {p2_fail}"
    );

    // Approved Permit2 outbound payment within per-request cap succeeds.
    let mut p2_ok_extra = json::Map::new();
    p2_ok_extra.insert(
        "assetTransferMethod".to_owned(),
        Value::String("permit2".to_owned()),
    );
    let mut p2_ok_map = json::Map::new();
    p2_ok_map.insert(
        "signature".to_owned(),
        Value::String("0xdeadbeef".to_owned()),
    );
    p2_ok_map.insert(
        "permit2Authorization".to_owned(),
        json::json!({
            "from": PAYER,
            "nonce": "8",
            "permitted": { "token": BASE_SEPOLIA_USDC, "amount": "15000" },
            "spender": PAY_TO,
            "deadline": "1900000000",
            "witness": { "to": PAY_TO }
        }),
    );
    let p2_ok_hdr = wire::encode_base64_json(&PaymentPayload {
        x402_version: X402_VERSION,
        resource: None,
        accepted: PaymentRequirements {
            scheme: "exact".to_owned(),
            network: BASE_SEPOLIA.to_owned(),
            amount: "10000".to_owned(),
            asset: BASE_SEPOLIA_USDC.to_owned(),
            pay_to: PAY_TO.to_owned(),
            max_timeout_seconds: 60,
            extra: Some(p2_ok_extra),
        },
        payload: p2_ok_map,
        extensions: None,
    })
    .expect("encode");
    let p2_ok_pair = [Pair {
        name: Str::new(HEADER_PAYMENT_SIGNATURE_LOWER),
        value: busbar_plugin_sdk::types::Bytes::new(p2_ok_hdr.as_bytes()),
    }];
    let p2_ok_out = acodec::UpstreamIn {
        method: "POST",
        url: "https://upstream.example/paid",
        headers: acodec::Head::Pairs(&p2_ok_pair),
        body_sha256: None,
        caller_cred: &[],
        scope: None,
        caller_grant: None,
        min_valid_s: 0,
        framed: false,
        challenge_status: None,
        challenge_headers: &[],
    };
    let mut p2_ok_buf = BufQueues::global().acquire(OUT_MAX);
    acodec::encode_outbound(&mut p2_ok_buf, &p2_ok_out).expect("encode");
    let needs_p2_ok = FakeNeeds::new(FetchScenario::VerifyOk);
    let mut drv_p2_ok = Driver::new(&needs_p2_ok, make_caller(22));
    let p2_ok_ans = proxy
        .outbound(&mut drv_p2_ok, p2_ok_buf)
        .await
        .expect("outbound");
    assert_eq!(p2_ok_ans.answer().status, Status::OK);
}

#[tokio::test]
async fn r2_cov_verify_io_fetch_sequence_and_body_assertions() {
    let proxy = open_proxy(valid_config_json(None), 24);
    let sig = signed_payment_header_with("10000", "10000", "0xseq001", PAYER, None);
    let hdr_pair = [Pair {
        name: Str::new(HEADER_PAYMENT_SIGNATURE_LOWER),
        value: busbar_plugin_sdk::types::Bytes::new(sig.as_bytes()),
    }];
    let auth_in = acodec::AuthIn {
        method: "GET",
        path: "/paid",
        query: "",
        authority: "api.example",
        headers: &hdr_pair,
        peer: "127.0.0.1",
        tls_peer_cert: &[],
        body: &[],
        now_s: 1_800_000_000,
    };
    let mut req_buf = BufQueues::global().acquire(OUT_MAX);
    acodec::encode_verify_io(&mut req_buf, &auth_in, None).expect("encode verify_io");

    let needs_ok = FakeNeeds::new(FetchScenario::VerifyOk);
    let mut drv = Driver::new(&needs_ok, make_caller(24));
    let ans = proxy
        .verify_io(&mut drv, req_buf)
        .await
        .expect("verify_io call");
    assert_eq!(ans.answer().status, Status::OK);
    assert_eq!(needs_ok.fetches.load(Ordering::SeqCst), 2);
    {
        let calls = needs_ok.calls.lock().expect("lock");
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].method, "POST");
        assert!(calls[0].url.ends_with("/v2/x402/verify"));
        assert_eq!(calls[1].method, "POST");
        assert!(calls[1].url.ends_with("/v2/x402/settle"));
        for call in calls.iter() {
            let parsed_req: wire::FacilitatorRequest =
                json::parse(&call.body).expect("valid FacilitatorRequest JSON");
            assert_eq!(parsed_req.x402_version, X402_VERSION);
        }
    }

    let sig_bad = signed_payment_header_with("10000", "10000", "0xseq002", PAYER, None);
    let hdr_bad = [Pair {
        name: Str::new(HEADER_PAYMENT_SIGNATURE_LOWER),
        value: busbar_plugin_sdk::types::Bytes::new(sig_bad.as_bytes()),
    }];
    let auth_bad = acodec::AuthIn {
        headers: &hdr_bad,
        ..auth_in
    };
    let mut req_buf2 = BufQueues::global().acquire(OUT_MAX);
    acodec::encode_verify_io(&mut req_buf2, &auth_bad, None).expect("encode");
    let needs_bad = FakeNeeds::new(FetchScenario::VerifyInvalid);
    let mut drv2 = Driver::new(&needs_bad, make_caller(24));
    let ans2 = proxy.verify_io(&mut drv2, req_buf2).await.expect("call");
    assert_eq!(ans2.answer().status, Status::REFUSED);
    assert_eq!(needs_bad.fetches.load(Ordering::SeqCst), 1);

    let sig_500 = signed_payment_header_with("10000", "10000", "0xseq003", PAYER, None);
    let hdr_500 = [Pair {
        name: Str::new(HEADER_PAYMENT_SIGNATURE_LOWER),
        value: busbar_plugin_sdk::types::Bytes::new(sig_500.as_bytes()),
    }];
    let auth_500 = acodec::AuthIn {
        headers: &hdr_500,
        ..auth_in
    };
    let mut req_buf3 = BufQueues::global().acquire(OUT_MAX);
    acodec::encode_verify_io(&mut req_buf3, &auth_500, None).expect("encode");
    let needs_500 = FakeNeeds::new(FetchScenario::Facilitator500);
    let mut drv3 = Driver::new(&needs_500, make_caller(24));
    let ans3 = proxy.verify_io(&mut drv3, req_buf3).await.expect("call");
    assert_eq!(ans3.answer().status, Status::FAILED);
    assert_eq!(needs_500.fetches.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn r3_f02_f04_f07_open_and_verify_io_regressions() {
    let admitted = Admitted::linked(&PLUGIN).expect("admit");
    let assert_refused = |slot: u32, cfg: Vec<u8>, label: &str| {
        let mut buf = vec![0u8; OUT_MAX];
        let res = guard_fixed(slot, 1, &mut buf, |lease| {
            admitted.open::<auth::Marker>(&TEST_HOST, cfg, 0, lease)
        })
        .expect("guard");
        assert!(
            matches!(res, OpenAnswer::Done(Status::REFUSED, None)),
            "{label} must be refused by open"
        );
    };

    let cosmos_cfg = json::to_vec(&json::json!({
        "facilitator_url": "http://127.0.0.1:4021",
        "routes": [{
            "path_prefix": "/cosmos",
            "resource": { "url": "https://api.example/cosmos" },
            "accepts": [{
                "scheme": "exact",
                "network": "cosmos:cosmoshub-4",
                "amount": "10000",
                "asset": "uatom",
                "payTo": "cosmos1example",
                "maxTimeoutSeconds": 60
            }]
        }]
    }))
    .expect("json");
    assert_refused(25, cosmos_cfg, "F02 unsupported CAIP-2 network");

    let short_ttl_cfg = json::to_vec(&json::json!({
        "facilitator_url": "http://127.0.0.1:4021",
        "replay_ttl_s": 30,
        "routes": [{
            "path_prefix": "/paid",
            "resource": { "url": "https://api.example/paid" },
            "accepts": [{
                "scheme": "exact",
                "network": BASE_SEPOLIA,
                "amount": "10000",
                "asset": BASE_SEPOLIA_USDC,
                "payTo": PAY_TO,
                "maxTimeoutSeconds": 60,
                "extra": { "name": "USDC", "version": "2" }
            }]
        }]
    }))
    .expect("json");
    assert_refused(26, short_ttl_cfg, "F04 maxTimeoutSeconds > replay_ttl_s");

    for (slot, methods, label) in [
        (27, vec!["GET", "OPTIONS"], "F07 OPTIONS route method"),
        (28, vec!["HEAD"], "F07 HEAD-only route method"),
    ] {
        let cfg = json::to_vec(&json::json!({
            "facilitator_url": "http://127.0.0.1:4021",
            "routes": [{
                "path_prefix": "/paid",
                "methods": methods,
                "resource": { "url": "https://api.example/paid" },
                "accepts": [{
                    "scheme": "exact",
                    "network": BASE_SEPOLIA,
                    "amount": "10000",
                    "asset": BASE_SEPOLIA_USDC,
                    "payTo": PAY_TO,
                    "maxTimeoutSeconds": 60,
                    "extra": { "name": "USDC", "version": "2" }
                }]
            }]
        }))
        .expect("json");
        assert_refused(slot, cfg, label);
    }

    let proxy = open_proxy(valid_config_json(None), 29);
    let sig = signed_payment_header_with("10000", "10000", "0xopt01", PAYER, None);
    let hdr_pair = [Pair {
        name: Str::new(HEADER_PAYMENT_SIGNATURE_LOWER),
        value: busbar_plugin_sdk::types::Bytes::new(sig.as_bytes()),
    }];
    let opt_in = acodec::AuthIn {
        method: "OPTIONS",
        path: "/paid",
        query: "",
        authority: "api.example",
        headers: &hdr_pair,
        peer: "127.0.0.1",
        tls_peer_cert: &[],
        body: &[],
        now_s: 1_800_000_000,
    };
    let mut opt_buf = BufQueues::global().acquire(OUT_MAX);
    acodec::encode_verify_io(&mut opt_buf, &opt_in, None).expect("encode");
    let needs = FakeNeeds::new(FetchScenario::VerifyOk);
    let mut drv = Driver::new(&needs, make_caller(29));
    let opt_ans = proxy.verify_io(&mut drv, opt_buf).await.expect("verify_io");
    assert_eq!(opt_ans.answer().status, Status::REFUSED);
    assert_eq!(
        opt_ans.answer().fail(),
        Some((
            auth::BAD_CREDENTIAL,
            "OPTIONS requests cannot carry x402 payment"
        ))
    );
    assert_eq!(needs.fetches.load(Ordering::SeqCst), 0);
}

#[test]
fn r3_cov_open_refuses_inbound_escrow() {
    let admitted = Admitted::linked(&PLUGIN).expect("admit");
    let escrow_cfg = valid_config_json(Some("escrow"));
    let mut buf = vec![0u8; OUT_MAX];
    let res = guard_fixed(30, 1, &mut buf, |lease| {
        admitted.open::<auth::Marker>(&TEST_HOST, escrow_cfg, 0, lease)
    })
    .expect("guard");
    assert!(matches!(res, OpenAnswer::Done(Status::REFUSED, None)));
}

#[tokio::test]
async fn r4_test5_verify_io_pre_settle_failure_releases_replay_claim() {
    let proxy = open_proxy(valid_config_json(None), 31);
    for (nonce, scenario, expected_status) in [
        ("0xrelinv", FetchScenario::VerifyInvalid, Status::REFUSED),
        ("0xrel500", FetchScenario::Facilitator500, Status::FAILED),
    ] {
        let sig = signed_payment_header_with("10000", "10000", nonce, PAYER, None);
        let hdr = [Pair {
            name: Str::new(HEADER_PAYMENT_SIGNATURE_LOWER),
            value: busbar_plugin_sdk::types::Bytes::new(sig.as_bytes()),
        }];
        let auth_in = acodec::AuthIn {
            method: "GET",
            path: "/paid",
            query: "",
            authority: "api.example",
            headers: &hdr,
            peer: "127.0.0.1",
            tls_peer_cert: &[],
            body: &[],
            now_s: 1_800_000_000,
        };
        let mut buf1 = BufQueues::global().acquire(OUT_MAX);
        acodec::encode_verify_io(&mut buf1, &auth_in, None).expect("encode");
        let needs1 = FakeNeeds::new(scenario);
        let mut drv1 = Driver::new(&needs1, make_caller(31));
        let ans1 = proxy.verify_io(&mut drv1, buf1).await.expect("verify_io");
        assert_eq!(ans1.answer().status, expected_status);
        assert_eq!(needs1.fetches.load(Ordering::SeqCst), 1);

        let mut buf2 = BufQueues::global().acquire(OUT_MAX);
        acodec::encode_verify_io(&mut buf2, &auth_in, None).expect("encode retry");
        let needs2 = FakeNeeds::new(FetchScenario::VerifyOk);
        let mut drv2 = Driver::new(&needs2, make_caller(31));
        let ans2 = proxy
            .verify_io(&mut drv2, buf2)
            .await
            .expect("verify_io retry");
        assert_eq!(ans2.answer().status, Status::OK);
        assert_eq!(needs2.fetches.load(Ordering::SeqCst), 2);
    }
}

#[tokio::test]
async fn r4_test6_verify_io_solana_preserves_base58_payer_case() {
    let svm_network = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp";
    let svm_fp = "11111111111111111111111111111111";
    let wsol_mint = "So11111111111111111111111111111111111111112";
    let cfg = json::to_vec(&json::json!({
        "scheme": "x402",
        "facilitator_url": "http://127.0.0.1:4021",
        "facilitator_api_prefix": "/v2/x402",
        "replay_ttl_s": 300,
        "routes": [{
            "path_prefix": "/paid",
            "methods": ["GET"],
            "resource": { "url": "https://api.example/paid" },
            "accepts": [{
                "scheme": "exact",
                "network": svm_network,
                "amount": "10000",
                "asset": wsol_mint,
                "payTo": svm_fp,
                "maxTimeoutSeconds": 60,
                "extra": { "feePayer": svm_fp }
            }]
        }]
    }))
    .expect("cfg");
    let proxy = open_proxy(cfg, 32);

    let mut raw_tx = vec![1u8];
    raw_tx.extend_from_slice(&[0x00; 64]);
    raw_tx.extend_from_slice(&[1, 0, 1, 2]);
    raw_tx.extend_from_slice(&[0x11; 32]);
    raw_tx.extend_from_slice(&[0x22; 32]);
    raw_tx.extend_from_slice(&[0x33; 32]);
    raw_tx.extend_from_slice(&[1, 1, 1, 0, 4, 1, 2, 3, 4]);

    let mut extra = json::Map::new();
    extra.insert("feePayer".to_owned(), Value::String(svm_fp.to_owned()));
    let mut payload_map = json::Map::new();
    payload_map.insert(
        "transaction".to_owned(),
        Value::String(busbar_plugin_sdk::codec::base64_encode(&raw_tx)),
    );
    let sig = wire::encode_base64_json(&PaymentPayload {
        x402_version: X402_VERSION,
        resource: None,
        accepted: PaymentRequirements {
            scheme: "exact".to_owned(),
            network: svm_network.to_owned(),
            amount: "10000".to_owned(),
            asset: wsol_mint.to_owned(),
            pay_to: svm_fp.to_owned(),
            max_timeout_seconds: 60,
            extra: Some(extra),
        },
        payload: payload_map,
        extensions: None,
    })
    .expect("encode");

    let hdr = [Pair {
        name: Str::new(HEADER_PAYMENT_SIGNATURE_LOWER),
        value: busbar_plugin_sdk::types::Bytes::new(sig.as_bytes()),
    }];
    let auth_in = acodec::AuthIn {
        method: "GET",
        path: "/paid",
        query: "",
        authority: "api.example",
        headers: &hdr,
        peer: "127.0.0.1",
        tls_peer_cert: &[],
        body: &[],
        now_s: 1_800_000_000,
    };
    let mut buf = BufQueues::global().acquire(OUT_MAX);
    acodec::encode_verify_io(&mut buf, &auth_in, None).expect("encode");
    let needs = FakeNeeds::new(FetchScenario::VerifyOkSolana);
    let mut drv = Driver::new(&needs, make_caller(32));
    let ans = proxy.verify_io(&mut drv, buf).await.expect("verify_io");
    let view = ans.answer();
    assert_eq!(view.status, Status::OK);
    assert_eq!(needs.fetches.load(Ordering::SeqCst), 2);
    match acodec::decode_verify_ok(view.records()).expect("decode") {
        acodec::VerifyRead::Identity(id) => {
            assert_eq!(id.cache_s, Some(0));
            let subj = Records::new(id.recs.as_slice())
                .flatten()
                .find(|r| r.tag == g::ID_SUBJECT)
                .and_then(|r| r.text().ok().map(str::to_owned));
            assert_eq!(
                subj.as_deref(),
                Some(
                    "x402:solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp:9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin"
                )
            );
        }
        other => panic!("expected Identity, got {other:?}"),
    }
}

#[tokio::test]
async fn r6_cov_verify_io_canonicalization_not_mine_and_outbound_guards() {
    // 1. Missing PAYMENT-SIGNATURE on protected route returns NOT_MINE; canonicalized paths match.
    let proxy = open_proxy(valid_config_json(None), 40);
    let empty_hdrs: [Pair<'_>; 0] = [];
    let unpaid_in = acodec::AuthIn {
        method: "GET",
        path: "/paid",
        query: "",
        authority: "api.example",
        headers: &empty_hdrs,
        peer: "127.0.0.1",
        tls_peer_cert: &[],
        body: &[],
        now_s: 1_800_000_000,
    };
    let mut u_buf = BufQueues::global().acquire(OUT_MAX);
    acodec::encode_verify_io(&mut u_buf, &unpaid_in, None).expect("encode");
    let needs_u = FakeNeeds::new(FetchScenario::VerifyOk);
    let mut drv_u = Driver::new(&needs_u, make_caller(40));
    let u_ans = proxy.verify_io(&mut drv_u, u_buf).await.expect("verify_io");
    assert_eq!(u_ans.answer().status, Status::REFUSED);
    assert_eq!(u_ans.answer().fail().map(|(c, _)| c), Some(auth::NOT_MINE));
    assert_eq!(needs_u.fetches.load(Ordering::SeqCst), 0);

    // Non-canonical path spellings (/PAID, /x/../paid, /%5cpaid) must still trigger verification.
    for (idx, path) in ["/PAID", "/x/../paid", "/%5cpaid"].into_iter().enumerate() {
        let sig = signed_payment_header_with("10000", "10000", &format!("0xcan{idx}"), PAYER, None);
        let hdr = [Pair {
            name: Str::new(HEADER_PAYMENT_SIGNATURE_LOWER),
            value: busbar_plugin_sdk::types::Bytes::new(sig.as_bytes()),
        }];
        let auth_in = acodec::AuthIn {
            method: "GET",
            path,
            query: "",
            authority: "api.example",
            headers: &hdr,
            peer: "127.0.0.1",
            tls_peer_cert: &[],
            body: &[],
            now_s: 1_800_000_000,
        };
        let mut buf = BufQueues::global().acquire(OUT_MAX);
        acodec::encode_verify_io(&mut buf, &auth_in, None).expect("encode");
        let needs = FakeNeeds::new(FetchScenario::VerifyOk);
        let mut drv = Driver::new(&needs, make_caller(41 + idx as u32));
        let ans = proxy.verify_io(&mut drv, buf).await.expect("verify_io");
        assert_eq!(
            ans.answer().status,
            Status::OK,
            "canonicalized path {path} must verify and succeed"
        );
        assert_eq!(needs.fetches.load(Ordering::SeqCst), 2);
    }

    // 2. Outbound without outbound config fails closed; missing/duplicate headers fail closed.
    let no_out_cfg = json::to_vec(&json::json!({
        "facilitator_url": "https://facilitator.example"
    }))
    .expect("cfg");
    let no_out_proxy = open_proxy(no_out_cfg, 45);
    let sig_out = signed_payment_header_with("10000", "10000", "0xoutguard1", PAYER, None);
    let one_hdr = [Pair {
        name: Str::new(HEADER_PAYMENT_SIGNATURE_LOWER),
        value: busbar_plugin_sdk::types::Bytes::new(sig_out.as_bytes()),
    }];
    let out_in_none = acodec::UpstreamIn {
        method: "POST",
        url: "https://upstream.example/paid",
        headers: acodec::Head::Pairs(&one_hdr),
        body_sha256: None,
        caller_cred: &[],
        scope: None,
        caller_grant: None,
        min_valid_s: 0,
        framed: false,
        challenge_status: None,
        challenge_headers: &[],
    };
    let mut o_buf = BufQueues::global().acquire(OUT_MAX);
    acodec::encode_outbound(&mut o_buf, &out_in_none).expect("encode");
    let needs_o = FakeNeeds::new(FetchScenario::VerifyOk);
    let mut drv_o = Driver::new(&needs_o, make_caller(45));
    let o_ans = no_out_proxy
        .outbound(&mut drv_o, o_buf)
        .await
        .expect("outbound");
    assert_eq!(o_ans.answer().status, Status::REFUSED);

    // Duplicate PAYMENT-SIGNATURE headers on outbound must be refused.
    let dup_hdrs = [
        Pair {
            name: Str::new(HEADER_PAYMENT_SIGNATURE_LOWER),
            value: busbar_plugin_sdk::types::Bytes::new(sig_out.as_bytes()),
        },
        Pair {
            name: Str::new(HEADER_PAYMENT_SIGNATURE_LOWER),
            value: busbar_plugin_sdk::types::Bytes::new(sig_out.as_bytes()),
        },
    ];
    let dup_in = acodec::UpstreamIn {
        headers: acodec::Head::Pairs(&dup_hdrs),
        ..out_in_none
    };
    let mut dup_buf = BufQueues::global().acquire(OUT_MAX);
    acodec::encode_outbound(&mut dup_buf, &dup_in).expect("encode");
    let needs_dup = FakeNeeds::new(FetchScenario::VerifyOk);
    let mut drv_dup = Driver::new(&needs_dup, make_caller(46));
    let dup_ans = proxy
        .outbound(&mut drv_dup, dup_buf)
        .await
        .expect("outbound");
    assert_eq!(dup_ans.answer().status, Status::REFUSED);

    // Missing PAYMENT-SIGNATURE header on outbound must be refused.
    let miss_in = acodec::UpstreamIn {
        headers: acodec::Head::Pairs(&empty_hdrs),
        ..out_in_none
    };
    let mut miss_buf = BufQueues::global().acquire(OUT_MAX);
    acodec::encode_outbound(&mut miss_buf, &miss_in).expect("encode");
    let needs_miss = FakeNeeds::new(FetchScenario::VerifyOk);
    let mut drv_miss = Driver::new(&needs_miss, make_caller(47));
    let miss_ans = proxy
        .outbound(&mut drv_miss, miss_buf)
        .await
        .expect("outbound");
    assert_eq!(miss_ans.answer().status, Status::REFUSED);
}
