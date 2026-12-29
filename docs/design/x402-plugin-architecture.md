# x402 (HTTP 402 Payment Protocol v2) Plugin Architecture

Status: Draft design and prototype for `GetBusbar/busbar#488`
Target ABI: Busbar 1.6.0 (`busbar-plugin-sdk` `auth` ABI 3, revision 2; zero core ABI changes)

## 1. Summary

This document specifies how Busbar supports the Linux Foundation / x402 Foundation **x402 v2**
HTTP payment protocol as a standalone auth/payment plugin (`busbar-auth-x402`), while preserving a
clean pluggable HTTP 402 scheme seam so adjacent HTTP 402 challenge schemes (such as RFC 7235
Machine Payments Protocol / MPP) can plug in later without breaking configuration or ABI.

This plugin lives in its standalone repository `GetBusbar/busbar-auth-x402` (workspace crates
`auth-x402` and `auth-x402-plugin`) so CI compiles, lints, tests, and exercises conformance
without touching 1.6.0 QA, `dist/default`, `busbar-ci`, `busbar-release`, or any frozen ABI / RC3
core crate.

## 2. Protocol Scope (x402 v2)

Target upstream specifications (`x402-foundation/x402`):

- Core specification: `specs/x402-specification-v2.md`
- HTTP transport: `specs/transports-v2/http.md`
- Adjacent agent bindings (follow-up plane plugin updates on the 1.6.0 ABI):
  - MCP: `specs/transports-v2/mcp.md` (`@x402/mcp`, `_meta["x402/payment"]` and structured
    `PaymentRequired` tool results in `GetBusbar/busbar-plane-mcp`)
  - A2A: `specs/transports-v2/a2a.md` (`google-agentic-commerce/a2a-x402` extension handling in
    `GetBusbar/busbar-plane-a2a`)

Key wire invariants enforced by `busbar-auth-x402`:

1. **HTTP Headers**: Base64-encoded JSON in `PAYMENT-REQUIRED` (server -> client on HTTP 402,
   enforced `<= 8,190` bytes), `PAYMENT-SIGNATURE` (client -> server on retry), and
   `PAYMENT-RESPONSE` (server -> client settlement receipt).
2. **CAIP-2 Network IDs**: strict `^[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}$` validation (e.g.
   `eip155:8453`, `eip155:84532`, `solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp`). V1 network names
   are rejected. `wire::is_valid_caip2` and `wire::validate_requirements` remain general per
   x402 v2 P3, while inbound route offers currently accept only `eip155:*` and `solana:*`.
3. **Schemes and Flows (V2 section 6.1)**:
   - `authorization` (default): `verify -> handler -> settle -> respond`. Never settles or emits
     `PAYMENT-RESPONSE` when the protected handler returns `5xx` (conformance R36).
   - `upfront`: `settle -> handler -> respond`. Settles before handler executes and emits
     `PAYMENT-RESPONSE` naming the transaction even if the handler later returns `5xx` (R19, R36).
   - `escrow`: kept valid in `wire::validate_requirements` (requiring explicit
     `extra.paymentFlow`, P7), while inbound routes currently refuse `escrow` with `R_CONFIG`
     (and `ResourceServer` fails closed with HTTP 500 if bypassed).
4. **Facilitator API (V2 section 7)**:
   - `POST <prefix>/verify` (read-only verification)
   - `POST <prefix>/settle` (state-committing settlement)
   - `GET <prefix>/supported` (`kinds[]`, `extensions[]`, `signers{}` validated on `refresh`)
5. **Security and Conformance Safety Properties**:
   - Strict fail-closed handling on `settlement_pending`, facilitator timeout, non-200, malformed
     JSON, or empty `transaction` (R18).
   - Atomic replay and `payment-identifier` idempotency enforcement via two global keys hashed
     with host SHA-256: replay key `(scheme, network, replay_material)` and idempotency key
     `(network, id)` (neither is scoped to `canonical_path`, so cross-route replay is blocked,
     and `payment-identifier` is globally unique across payers; R11, R12, R40, R41).
   - Path canonicalization defeating trailing-slash, double-slash, case, and percent-encoding
     bypasses (R40).
   - Unpaid `HEAD` answers HTTP 402 with `PAYMENT-REQUIRED` and empty body without reaching the
     handler; paid `HEAD` returns 405 and never settles (R16, R16a).
   - Malformed `PAYMENT-SIGNATURE` headers return HTTP 400 with zero facilitator calls (R24).
   - Paid responses carry `Cache-Control: private, no-store` and `Vary: PAYMENT-SIGNATURE` (R17).
   - Error responses never echo raw `PAYMENT-SIGNATURE` or `Authorization` values (R43).
   - Browser CORS preflight (`OPTIONS` answered 204 without payment) and explicit
     `Access-Control-Expose-Headers: PAYMENT-REQUIRED, PAYMENT-RESPONSE` and
     `Access-Control-Allow-Headers: PAYMENT-SIGNATURE, Content-Type`.

## 3. Pluggable HTTP 402 Payment Scheme Seam

`auth-x402/src/scheme.rs` defines the protocol-neutral `PaymentScheme` trait and
`SchemeRegistry`:

- `PaymentScheme::id()` (`"x402"`, `"mpp"`, ...)
- `PaymentScheme::credential_header()` (`payment-signature` for x402 v2; `authorization` for MPP)
- `PaymentScheme::challenge_header()` (`PAYMENT-REQUIRED` for x402 v2; `WWW-Authenticate` for MPP)
- `PaymentScheme::receipt_header()` (`PAYMENT-RESPONSE` for x402 v2; `Payment-Receipt` for MPP)
- `build_challenge`, `parse_credential`, `match_requirement`, `build_facilitator_request`,
  `build_receipt`

Because `Settings.scheme` defaults to `"x402"` and all replay protection, path canonicalization,
CORS handling, flow state machine, and outbound spend governance operate against `PaymentScheme`,
adding an RFC 7235 Machine Payments Protocol (MPP) adapter later requires zero changes to the
gateway orchestration or Busbar's plugin ABI.

## 4. Busbar 1.6.0 Plugin ABI Gap Analysis

Inspecting the frozen 1.6.0 `busbar-plugin-sdk` (`auth` ABI 3 rev 2, `hook` ABI 2 rev 2),
`busbar-host`, and `busbar-engine` establishes the exact boundary:

### What works today on frozen 1.6.0 ABI (`auth-x402/src/plugin.rs`)

- **Inbound verification (`M_VERIFY_IO`)**: declares `D_CARRIER("payment-signature")`, decodes and
  validates `PaymentPayload`, computes replay claim keys via `HostExt::digest_into(Hash::Sha256)`
  (zero crypto crates in plugin dependencies), calls facilitator `/verify` then `/settle`
  pre-handler for `authorization` (or `/settle` for `upfront`) via `Need::FETCH`
  (`egress::PROVIDER`), resolves optional `facilitator_auth_secret` via `SecretHandle`, strips
  `payment-signature`, attaches payer identity and audit claims, and claims atomic replay via
  `Identity::replay`.
- **Facilitator discovery (`M_REFRESH`)**: fetches `GET <prefix>/supported` via `Need::FETCH` and validates
  V2 `SupportedResponse` (`kinds[]`, `extensions[]`, `signers{}`).
- **Outbound spend governance (`M_OUTBOUND`)**: declares `D_OUTBOUND_STYLE("x402")` with
  `Style::PER_REQUEST` and enforces `max_amount_per_request`, cumulative `max_session_spend`, and
  network/asset/scheme allowlists before emitting canonicalized `PAYMENT-SIGNATURE`. Outbound
  payload verification is currently limited to `eip155:*` networks.

### Exact minimal additive ABI extension needed for native in-engine HTTP 402 (Auth rev 3, post-1.6.0)

Three specific capabilities are absent from the frozen 1.6.0 ABI (`auth` rev 2) and are tracked
for a small, backward-compatible additive **Auth Revision 3** extension (post-1.6.0):

1. **Dynamic HTTP 402 challenge refusal from `verify` / `verify_io`**:
   - In 1.6.0, `Outcome::Unverified` in `busbar-engine/src/pipeline.rs` always answers HTTP 401
     with `WWW-Authenticate` (`D_CHALLENGE` is capped at 256 bytes and fixed to `WWW-Authenticate`),
     while `D_RESPONDER`'s `RSP_STATUS` is clamped to `200..=299` and sync-only.
   - Proposed additive Auth rev 3 item: allow an auth verifier to return a structured challenge
     refusal (`CHALLENGE_STATUS` in `400 | 401 | 402` + `CHALLENGE_FIELD*` up to 8,190 bytes +
     `CHALLENGE_BODY?`).
2. **Post-response settlement callback (`M_SETTLE` / `on_response`)**:
   - In 1.6.0, `Auth` has no post-handler hook to settle after a `2xx` upstream response and stamp
     `PAYMENT-RESPONSE` + `Cache-Control: private, no-store` onto the client response (while
     skipping settlement on `5xx` for the default `authorization` flow).
   - Proposed additive Auth rev 3 method: optional `M_SETTLE` receiving `(upstream_status,
     verified_claims, usage_units)` and returning `RSP_FIELD*` (`PAYMENT-RESPONSE`, `Cache-Control`,
     `Vary`) or a fail-closed 402 override when settlement fails or is `settlement_pending`.
3. **Outbound HTTP 402 challenge interception and `upto` metering**:
   - Auth rev 2 added `STYLE_CHALLENGE` (`L_CHALLENGE`) for upstream HTTP 401 `WWW-Authenticate`
     Bearer challenges. Extending `STYLE_CHALLENGE` (or adding `STYLE_PAYMENT_CHALLENGE`) to pass
     upstream HTTP 402 `PAYMENT-REQUIRED` / `WWW-Authenticate: Payment` challenges and final
     upstream usage units enables fully automated outbound `exact` and `upto` delegation.

Until Auth rev 3 ships, `auth-x402/src/resource.rs` provides the full HTTP 402
resource-server state machine tested end-to-end against third-party conformance.

## 5. Third-Party Conformance Suite (`atsp-protocol/x402-conformance`)

Per Busbar's conformance rule (no support claim until a third-party conformance suite is pinned and
passing):

- **Suite**: `atsp-protocol/x402-conformance` (Apache-2.0, pure Python 3.10+ stdlib, zero pip
  dependencies).
- **Pinned release**: `v2.2.1`
  - Commit SHA: `eb962d0ddac9806b93b3f670b6b509836ddb2b15`
  - Archive SHA-256: `ba7727434a29bded5cc91c408cf50dec5fdaa11c3078775688a7a819a84dd47f`
- **Harness**: `testing/conformance/x402_conformance.py` implements Busbar's three-leg
  conformance protocol (`busbar.conformance.verdict/1`):
  1. **Control leg**: `x402conf offline` (F1-F24, F3a, F14a, S5 reference & faulty facilitator checks).
  2. **Negative control leg**: intentionally broken 402 server must grade red on
     `x402conf resource --malformed-header --unpaid-head --fail-on-error`.
  3. **Subject leg**: compiled `busbar-auth-x402` loopback HTTP server (`auth-x402/examples/x402_resource_server.rs`)
     plus loopback facilitator graded by `x402conf resource --malformed-header --unpaid-head --fail-on-error`
     (P1-P7, P11, P12, P15, R16a, R24) and `x402conf live --fail-on-error` (S0-S4).
- **In-workspace Rust CI tests (`auth-x402/tests/` and `auth-x402-plugin/tests/`)**:
  - `auth-x402-plugin/tests/plugin_abi.rs`: drives `PLUGIN` across the real 1.6.0 C-ABI (`Admitted::linked`, `describe`,
    `check`, `open`, `verify_io`, `outbound`, `refresh`, `SchemaCheck`).
  - `auth-x402/tests/scheme_seams.rs`: exercises `X402V2Scheme` alongside a mock RFC 7235 MPP adapter on the shared
    `PaymentScheme` / `SchemeRegistry` seam.
  - `auth-x402/tests/conformance_http.rs`: boots the real `ResourceServer` and fault-injecting
    facilitator doubles, verifying P1-P7, P11, P15, R0-R11, R12, R16, R16a, R17, R18,
    R19, R22, R24 (all 12 malformed header vectors), R36, R40, R41, R43, CORS, and outbound spend
    governance.

## 6. Standalone Repository Layout and Follow-Ups (`GetBusbar/busbar-auth-x402`)

The standalone plugin repository is now populated with:

1. **GitLab project** (`GetBusbar/busbar-auth-x402`):
   - Default branch: `dev` (protected), promotion branches `qa`, `main`
   - CI config path: `pipeline/plugin.yml@example-private/busbar-release:live`
2. **Workspace crate layout**:
   - `auth-x402/`: core rlib, schema (`settings.schema.json`), example (`examples/x402_resource_server.rs`), and HTTP/scheme tests.
   - `auth-x402-plugin/`: thin cdylib crate exporting `busbar_plugin_sdk::export!(busbar_auth_x402::PLUGIN)` under feature `dropped-in`, plus C-ABI integration tests.
   - `testing/conformance/`: `suites.tsv`, `x402_conformance.py`, and `cases.toml` for `busbar-plugin-conformance`.
3. **Register in `busbar-release` and `conformance/registry.toml`**:
   - Stage `atsp-protocol/x402-conformance` `v2.2.1` (SHA-256 pinned) in `busbar-release`
     `ci/instruments.tsv`.
   - Add `[[suite]] id = "x402-conformance"` with `repo = "GetBusbar/busbar-auth-x402"`,
     `origin = "third-party"`, `tier = "conformant"`,
     `instrument = "atsp-protocol/x402-conformance v2.2.1"`.
4. **Follow-up plane bindings** (independent 1.6.0-ABI plane releases):
   - `GetBusbar/busbar-plane-mcp`: `@x402/mcp` structured `PaymentRequired` tool-result signaling
     and `_meta["x402/payment"]` extraction.
   - `GetBusbar/busbar-plane-a2a`: `a2a-x402` Agent Card extension advertisement and JSON-RPC task
     payment metadata forwarding.
