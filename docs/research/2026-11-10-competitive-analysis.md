# Competitive and Ecosystem Analysis — 2026-11-10

Method: source code read (shallow clones, not executed) plus primary docs. README claims are distinguished from observed code. Re-verify before citing externally; these projects move fast.

Note (2026-11-28): the projects below were read at commits that were not recorded; the claims are the reviewer's reading of the code on 2026-11-10, not verified statements by those projects.

Note (2026-12-26): the entries for Zipher and Kage were shortened to the facts that shaped this project's compatibility choices, and out-of-date or wrong statements about both were removed after reading them again (Zipher at `b719f62`, Kage at `1bc5a82`). This page compares designs; it is not a security review of either project.

## Ecosystem facts

- **NU6.3 Ironwood** activated 2026-07-28, block 3,428,143, after an Orchard circuit soundness flaw (found May 2026; emergency NU6.2 in June). Orchard is exit-only. Sources: [ZIP 258](https://zips.z.cash/zip-0258), [z.cash NU6.3](https://z.cash/upgrade/nu6-3/), [protocol spec v2026.8.0](https://zips.z.cash/protocol/protocol.pdf).
- **NU7** activated on mainnet 2026-11-06 at block 3,543,405: 25 s target block time, v4/Sprout transactions disabled, 60% of fees to a reserve. Sources: [CryptoTicker](https://cryptoticker.io/en/zcash-nu7-activation-block-height-set/), [Bitcoinist](https://bitcoinist.com/zcash-activates-nu7-upgrade-as-private-payments-become-3x-faster), [CoinCentral](https://coincentral.com/zcash-nu7-mainnet-activation-sprout-freeze); activation heights confirmed in `zcash_protocol` 0.11 source (mainnet 3,543,405; testnet 4,465,026); mainnet height 3,559,794 observed 2026-11-10 (Blockchair).
- **librustzcash** (update): current releases are `zcash_client_backend` 0.25 / `zcash_client_sqlite` 0.23 (2026-10-21). Earlier: `zcash_client_backend` 0.24 / `zcash_client_sqlite` 0.22 final 2026-08-19 with Ironwood scanning; open issues [#2617](https://github.com/zcash/librustzcash/issues/2617), [#2630](https://github.com/zcash/librustzcash/issues/2630) indicate incomplete Ironwood test coverage. Mempool RPC caveat: [#1484](https://github.com/zcash/librustzcash/issues/1484).
- **Z3 stack** = Zebra + Zaino + Zallet; Zallet alpha; Zaino not reliably serving wallets against current nodes — public endpoints run lightwalletd. Sources: [Zcash Z3](https://zecdev.github.io/zcash-z3), [Zaino](https://github.com/zingolabs/zaino), [forum](https://forum.zcashcommunity.com/t/lightwalletd-rs-a-rust-implementation-of-lightwalletd-for-light-wallets/56779).
- **x402 v2** headers: `PAYMENT-REQUIRED`, `PAYMENT-SIGNATURE`, `PAYMENT-RESPONSE` (base64 JSON); v1 used `X-PAYMENT`. Spec: x402-foundation/x402 `specs/`. Sources: [docs.x402.org](https://docs.x402.org/core-concepts/http-402), [CDP migration guide](https://docs.cdp.coinbase.com/x402/migration-guide.md).
- **No Zcash scheme merged upstream.** PR #1634 (CipherPay, `scheme_exact_zcash.md`) open, no reviews since March 2026; #1501 and #1990 closed (maintainers want spec first, v2 only).
  - Correction (read 2026-11-28): #1501 was closed by a maintainer on 2026-03-09 with no reason given on the page; #1990 was closed by its author on 2026-07-29, who wrote that the repository requires a specification first. Neither page says v2 only.
- "zpay" (mentioned in the original plan) — not found.

## Projects reviewed

### Zipher (atmospherelabs-dev/zipher-app)
- Wallet with a Rust engine, CLI, MCP server and mobile app, built on librustzcash. MIT.
- x402 v2, CipherPay `exact` format, payload `{txid}`, which carries no request binding.
- Ironwood is supported on the main branch (read 2026-12-26).
- Its documentation states the trust boundary of a wallet that runs as the same OS user as an agent with shell access, and recommends a separate OS user or a container (`docs/hitl-relay-protocol.md`, read 2026-12-26).

### Kage (nicolasholman/kage-zcash)
- Rust workspace and SDK; its own scheme `zcash-shielded` on x402 v1, payload `{txid, memoNonce}`, with the nonce in the encrypted memo; its own facilitator verifies with a UIVK. MIT.
- Testnet only; Ironwood payments recorded on testnet.
- The model cannot approve its own payments; blind-RSA "Tab" tokens reduce latency and linkability.

### zcash-toolkit (sammy-XXIV)
- TypeScript project (2026-10-27), Orchard only.

### Grants
- ZCG #445 "Shielded x402" — **declined**; no wire format published.
- Forum "x402-Compatible Payment Bridge" — **declined** 2026-02-16 (custodial-style gateway).

### CipherPay (merchant side)
- x402 v2 middleware (npm `@cipherpay/x402` 0.7.0, version noted 2026-11-10), `exact` / `zcash:<net>`, payload `{txid}`; backend trial-decrypts Orchard + Ironwood; replay = txid consumed once per merchant; code requires ≥1 confirmation (spec says mempool "typically sufficient"); defaults to hosted `api.cipherpay.app`.

## Gap Zenvoy402 targets

In both projects read with working payment code (Zipher, Kage), the wallet runs by default under the same OS user as the agent. The dominant wire format (CipherPay `exact`) does not bind a payment to a request; Kage binds in its own scheme. → OS-level isolation + tamper-resistant guard + memo binding (compatible extension) + Tor + concurrency, proven by attack demos.
