# Glossary

Terms are shared with other DeegaLabs projects where possible (e.g. stellar-402-spendguard). Where Zenvoy402 differs, the difference is stated. The SpendGuard and cronos-shield column describes those projects as read on 2026-11-11 (unversioned); CipherPay as of 2026-11-10 (npm `@cipherpay/x402`, version 0.7.0 noted that day).

| Term | Meaning in Zenvoy402 | Notes / mapping |
|---|---|---|
| **Operator** | The human who owns the funds, holds the keystore passphrase and writes `policy.toml`. | SpendGuard: *owner*. |
| **Agent** | The AI process that asks zenvoyd to pay. Untrusted (prompt injection, hallucination). Never holds secrets. | Same as SpendGuard *agent*. |
| **Merchant** | The seller behind an HTTP 402 paywall. Zenvoy402 is the **buyer** side. | Same term everywhere. |
| **Buyer side / seller side** | x402 has a payer (buyer: holds spending keys, decides whether to pay) and a payee (seller: issues the challenge, verifies payment). Zenvoy402 is buyer-only; the Phase 4 mock merchant exists only for demos. | cronos-shield and CipherPay are seller side. |
| **Spend policy** | Operator rules in `policy.toml`: per-call cap, rolling 24 h budget, fee ceiling, rate limit, internal-ops cap, merchant allowlist. | - |
| **Merchant allowlist** | Allowed merchants keyed **by domain**, each with a **pinned payee address** (`pay_to`) and price cap. Deny by default. | SpendGuard allowlists payee *addresses* (it calls it a whitelist; we say allowlist). |
| **Payee pinning** | A domain may only be paid at its configured `pay_to`; a 402 asking for another address is denied. | SpendGuard (as read on 2026-11-11, unverified in this repo) trusts the challenge `payTo` within its whitelist. |
| **Per-call cap** | `max_per_call_zats`: maximum for any single payment. | SpendGuard `max_tx_value`. |
| **Daily budget** | `daily_budget_zats`: **rolling 24 h** window, computed from the ledger and the wallet's own record. Every payment counts its price plus the fee ceiling (`max_fee_zats`); note splits count their fee ceiling. | SpendGuard `daily_limit` uses a fixed window that resets lazily (as read on 2026-11-11, unverified in this repo). |
| **Price cap** | `max_price_zats` per domain: maximum for one resource from that merchant. | None found in SpendGuard as read on 2026-11-11 (unverified in this repo). |
| **Rate limit** | `max_payments_per_minute`, rolling 60 s. | None found in SpendGuard as read on 2026-11-11 (unverified in this repo). |
| **Kill switch** | Operator-only pause: while paused, every payment and internal operation is denied. Recorded in the ledger. | SpendGuard `emergency_pause` / `unpause`. |
| **Guard** | The component that evaluates every spend intent against the policy and ledger *before* any transaction is built. | - |
| **Reservation** | An approved amount recorded in the ledger before payment; it counts against budgets until committed (with a txid) or released. | - |
| **Spend ledger** | Append-only, HMAC-chained `ledger.jsonl`; missing or tampered → fail closed. | SpendGuard uses on-chain events (public); ours is local (private). |
| **Fail closed** | On any doubt (missing/corrupt state, unknown input), refuse to pay. | - |
| **Ironwood** | The shielded pool introduced by NU6.3 (2026-07-28); all new shielded notes go here. | Orchard is exit-only. |
| **Note splitting** | Self-transfer that turns one note into several spendable notes so payments can run concurrently. | - |
| **Memo binding** | Writing the merchant's per-challenge nonce into the encrypted memo so a payment is accepted for exactly one challenge. Tying that challenge to one request is the merchant's part (server rules in [docs/spec/x402-zcash-client.md](spec/x402-zcash-client.md) §3). Optional extension of the CipherPay `exact` format. | - |
| **Pending payment** | A payment broadcast and sent to the merchant that the merchant has not accepted yet. zenvoyd keeps it in `pending.json`, also across restarts, so a retry of the same request presents the same proof instead of paying again, until the entry expires. | [ADR-0030](adr/0030-pending-payments-across-restarts.md), I-053, I-141, I-170 in [INVARIANTS](INVARIANTS.md). |
| **Policy acceptance** | The operator's explicit approval of one `policy.toml`, by its sha256 (`zenvoyd policy-accept --sha256 <hex>`), recorded in the ledger. `run`, `send` and `split` refuse to start under any other policy. | [ADR-0039](adr/0039-policy-changes-need-acceptance.md), I-206 in [INVARIANTS](INVARIANTS.md). |
| **Hybrid TLS key exchange** | zenvoyd's TLS clients (lightwalletd over gRPC, merchants over HTTPS) offer X25519MLKEM768 (X25519 combined with the post-quantum ML-KEM-768) first and plain X25519 second, through the aws-lc-rs provider. The aim: traffic recorded today is not readable by someone who later breaks X25519 alone. A server without the hybrid group still connects over X25519. The Tor paths are not measured (#211). | [ADR-0040](adr/0040-hybrid-post-quantum-tls.md), I-207 in [INVARIANTS](INVARIANTS.md). |
| **Ironwood-only funding** | Payments and splits spend Ironwood notes only, and their change goes back to Ironwood. Funds in Orchard or Sapling notes are not spent: a payment they would have covered is refused with `FundsOutsideIronwood`, and `zenvoyd status` warns the operator. | [ADR-0001](adr/0001-target-ironwood-pool.md) (amendment 2026-12-08), I-208, I-209 in [INVARIANTS](INVARIANTS.md). |
| **zats** | Zatoshis; 1 ZEC = 100,000,000 zats. All amounts in config and APIs are integer zats. | SpendGuard uses stroops (1e-7 USDC). |
