# CipherPay `exact` fixtures

Derived by hand from `docs/spec/x402-zcash-client.md` (which cites CipherPay's
`scheme_exact_zcash.md`, read 2026-11-11). **Not captured from a live merchant or facilitator.**
They check that this client accepts and refuses what the spec says; they do not by themselves
meet ADR-0002's compatibility-test requirement. Replace or extend them with recorded vectors
when a CipherPay endpoint is available.

- `accept-*`: payable testnet challenges.
- `reject-*`: one field differs from `accept-spec-example.json`; the expected refusal reason
  is in `EXPECTED_REJECTIONS` in `tests/cipherpay_fixtures.rs`.
- `settlement-*`: `PAYMENT-RESPONSE` bodies.
