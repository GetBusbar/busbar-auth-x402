# x402 v2 Third-Party Conformance Harness

Pins [`atsp-protocol/x402-conformance`](https://github.com/atsp-protocol/x402-conformance)
`v2.2.1` (Apache-2.0, pure Python 3.10+ stdlib, zero pip dependencies):

- Commit SHA: `eb962d0ddac9806b93b3f670b6b509836ddb2b15`
- Archive SHA-256: `ba7727434a29bded5cc91c408cf50dec5fdaa11c3078775688a7a819a84dd47f`

## Running

Either `X402_CONFORMANCE_SRC=/path/to/x402-conformance/src` (local runs) or
`BUSBAR_CONFORMANCE_INPUTS=/path/to/inputs.json` (CI runs) is **required**; the runner does not
download the upstream archive when unset.

```bash
cargo build --locked -p busbar-auth-x402 --example x402_resource_server
X402_CONFORMANCE_SRC=/path/to/x402-conformance/src python3 -I testing/conformance/x402_conformance.py
```

## Three Legs

1. **Control**: `x402conf offline` (reference and faulty facilitator checks F1-F24, F3a, F14a, S5).
2. **Negative control**: intentionally broken HTTP 402 server (missing `PAYMENT-REQUIRED`, leaks
   200 on malformed `PAYMENT-SIGNATURE` and `HEAD`) must grade red.
3. **Subject**: compiled `busbar-auth-x402` loopback resource server (`x402_resource_server`) +
   loopback facilitator graded by `x402conf resource --malformed-header --unpaid-head --fail-on-error`
   (P1-P7, P11, P12, P15, R16a, R24) and `x402conf live --fail-on-error` (S0-S4).
