# busbar-auth-x402

HTTP 402 payment protocol (**x402 v2**) auth plugin for Busbar (`module: x402`, `kind: auth`) with a pluggable HTTP 402 payment-scheme seam.

## Capabilities

- **x402 v2 wire validation**: base64-encoded JSON `PAYMENT-REQUIRED` (`<= 8,190` bytes), `PAYMENT-SIGNATURE`, and `PAYMENT-RESPONSE` headers with strict CAIP-2 network ID validation (`eip155:*`, `solana:*`).
- **Payment flows**: inbound routes support `authorization` (verify -> handler -> settle, never settling on `5xx`) and `upfront` (settle before handler); `escrow` is validated at the wire-schema layer but rejected fail-closed on inbound routes until specified.
- **Facilitator integration**: `POST <prefix>/verify`, `POST <prefix>/settle`, and `GET <prefix>/supported` discovery (`M_REFRESH`) over Busbar `Need::FETCH` with fail-closed handling on `settlement_pending`, timeouts, or malformed payloads.
- **Replay and security invariants**: atomic replay keys derived with Engine host SHA-256 (`HostExt`), path canonicalization, unpaid `HEAD` 402 / paid `HEAD` 405 enforcement, `Cache-Control: private, no-store`, `Vary: PAYMENT-SIGNATURE`, zero secret reflection, and CORS headers.
- **Pluggable scheme seam**: `scheme::PaymentScheme` and `scheme::SchemeRegistry` decouple gateway orchestration from x402 wire formats so adjacent HTTP 402 challenge protocols (such as RFC 7235 Machine Payments Protocol / MPP) can plug in cleanly.
- **Outbound spend governance**: `M_OUTBOUND` (`D_OUTBOUND_STYLE("x402")`, `Style::PER_REQUEST`) enforces per-request caps and network/asset/scheme allowlists.

## Architecture and Design

See [docs/design/x402-plugin-architecture.md](docs/design/x402-plugin-architecture.md).

## Conformance

Pins [`atsp-protocol/x402-conformance`](https://github.com/atsp-protocol/x402-conformance) `v2.2.1` (commit `eb962d0ddac9806b93b3f670b6b509836ddb2b15`, SHA-256 `ba7727434a29bded5cc91c408cf50dec5fdaa11c3078775688a7a819a84dd47f`). See [testing/conformance/README.md](testing/conformance/README.md).

## License

Licensed under Apache-2.0. See [LICENSE](LICENSE).
