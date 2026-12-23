# ADR-0002: x402 v2 with CipherPay-compatible `exact` scheme plus optional memo binding

- **Status:** Accepted
- **Date:** 2026-11-10

**Amendment 2026-11-13:** "pays existing merchants from day one" is a design goal, not a tested result. Compatibility with the CipherPay `exact` format comes from reading its specification; no public CipherPay testnet endpoint existed, so the client has only been exercised against the demo merchant ([roadmap](../roadmap.md), Phase 3). The decision above is otherwise unchanged.

**Amendment 2026-12-23:** CipherPay's documentation now describes a hosted testnet (<https://cipherpay.app/en/docs/sandbox>, read 2026-12-23; the page carries no date or version): a dashboard at testnet.cipherpay.app and an API at api.testnet.cipherpay.app, for merchants who register there with a testnet viewing key and receive an API key. That page does not mention x402, and the x402 page (<https://cipherpay.app/en/docs/x402>, read the same day) names only `zcash:mainnet` and the mainnet verification endpoint; whether a registered testnet merchant can serve x402 challenges there is UNVERIFIED (the pages' collapsed sections were not read). Zenvoy402 has not paid against that testnet: the only run of CipherPay's format is the one against its code run locally (2026-11-20, [results/20261120T0115Z-gate2-cipherpay-transcript.txt](../../results/20261120T0115Z-gate2-cipherpay-transcript.txt)). The sentence "no public CipherPay testnet endpoint existed" above records what was found on 2026-11-13.

## Context

As of 2026-11-10 ([research note](../research/2026-11-10-competitive-analysis.md)), the Zcash x402 format in use is CipherPay's (npm package `@cipherpay/x402`, version 0.7.0 noted 2026-11-10; the gate 2 run used the middleware at git commit f9b944a): x402 v2 headers, `scheme: "exact"`, `network: "zcash:mainnet" | "zcash:testnet"` (CAIP-2), amount in zatoshis, `payTo` a Unified Address, payload `{txid}`. The CipherPay middleware and the Zipher buyer client (atmospherelabs-dev/zipher-app, unversioned; read 2026-11-10) use it; upstream spec PR x402-foundation/x402#1634 was open on that date. It has no binding between a payment and a specific challenge: any confirmed payment of the right amount to `payTo` qualifies, and a leaked txid can be redeemed by someone else. Kage (nicolasholman/kage-zcash, commits of 2026-10-20 to 2026-10-28; read 2026-11-10) binds via a memo nonce, with x402 v1 and its own scheme `zcash-shielded`.

## Decision

1. Speak x402 **v2** (`PAYMENT-REQUIRED` / `PAYMENT-SIGNATURE` / `PAYMENT-RESPONSE`) and emit/accept the CipherPay `exact` format unchanged, so Zenvoy402 pays existing merchants from day one.
2. Define an **optional memo-binding extension**: when the challenge carries a nonce (in `extra`), the payer writes it into the 512-byte encrypted memo; merchants that understand it verify nonce + single use; merchants that don't simply ignore the memo. Exact field names and memo encoding are specified in `docs/spec/` during Phase 3 and proposed upstream as a comment on #1634, not as a competing scheme.
3. Never put URLs or other plaintext request data in the memo — nonce only.

## Alternatives rejected

- Invent a new scheme (`zcash-shielded`): fragments a tiny ecosystem, no merchants.
- x402 v1: superseded by v2 upstream (the [CDP migration guide](https://docs.cdp.coinbase.com/x402/migration-guide.md) moves v1 integrations to v2; read 2026-11-10). Two earlier Zcash proposals in x402-foundation/x402, PR #1501 (closed by a maintainer on 2026-03-09, no reason given on the page) and PR #1990 (closed by its author on 2026-07-29, who wrote that the repository requires a specification first), are not merged (read 2026-11-28).

## Security and privacy trade-offs

The base format lets the payer commit funds before the merchant commits; binding reduces replay/theft but not that trust gap. The memo is visible only to the recipient's viewing key.

## Consequences

Compatibility tests against CipherPay's published format are required. If #1634 changes, follow it via a new ADR.
