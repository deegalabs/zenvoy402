# Phase 0 Results — Ironwood Spend Spike (2026-11-10)

**Verdict: PASS.** `zcash_client_backend` 0.25.0 / `zcash_client_sqlite` 0.23.0 receive, spend and decrypt Ironwood notes on Zcash testnet after NU7. ADR-0004 moves to Accepted.

Spike code: [spikes/ironwood-spend/](../../spikes/ironwood-spend/) (throwaway, testnet only).

## Environment

- Hardware: Intel Core i7-8750H (6 cores / 12 threads, 2.20 GHz), 24 GB RAM, WSL2 Ubuntu 26.04 on Windows 11.
- Rust 1.99.1, release build. Crates pinned exactly: `zcash_client_backend` 0.25.0, `zcash_client_sqlite` 0.23.0, `zcash_keys` 0.17.0, `zcash_protocol` 0.11.0, `zcash_primitives` / `zcash_proofs` 0.31.0 (`bundled-prover`).
- lightwalletd: `https://testnet.zec.rocks:443`. Testnet tip ≈ 4,606,100–4,606,190 (NU7 active since 4,465,026).

## Evidence (testnet txids)

| Step | txid | Mined at |
|---|---|---|
| Faucet → our Orchard-receiver UA (landed in **Ironwood** pool) | `e3272f26b6ee50aae1578214efc465471a577b19c25c1594892f67e12f2ec534` | 4,606,165 |
| Ironwood → Ironwood, 1,000,000 zats + memo | `2c5c8bd0768f11973ba22595fb8bdd6fe7769956f5bf12d8d8fb1f46c5737666` | 4,606,176 |
| Sample 1, 100,000 zats + memo | `2a0a38c192ede36132c4faac79d909356dde00552774ca0c5c0b6220324161b4` | 4,606,183 |
| Sample 2, 100,000 zats + memo | `58c411451563c100feae48d859cec69ac8999c2f868b00234975026859a93e8d` | 4,606,187 |
| Sample 3, 100,000 zats + memo (sent 7 s after sample 2) | `06872cd028b1e12c0374633696e81ed560fce01408b69f6445178e45c7529fc0` | 4,606,188 |

Explorer: the link originally given here no longer answers (HTTP 403 on 2026-11-18, 404 on 2026-11-12); see [PROOF.md](../PROOF.md). Final balance 9,960,000 zats = 10,000,000 − 4 × 10,000 fee, all in Ironwood.

## Measurements

| Metric | Samples | Result |
|---|---|---|
| Proposal (note selection, fees) | 7, 7, 7, 8 ms | ~7 ms |
| **Prove + sign (create_proposed_transactions)** | 4001, 4341, 4070, 3905 ms | **median ≈ 4.04 s** (fresh process, includes the one-time key build) |
| Broadcast (gRPC `SendTransaction`) | 424, 427, 414, 422 ms | ~0.42 s |
| Broadcast → mined (first spend) | 1 | ~36 s (10 s poll granularity) |
| Recipient trial-decrypt + store of full tx | 1 | 73 ms |
| Sync, ~100 blocks near tip | 3 | 1.5–1.9 s |
| Transaction size | 4 | 9,166 bytes every time (v6) |
| Fee (ZIP 317) | 4 | 10,000 zats per 1-in/2-out payment |

## Findings

1. **Ironwood spending works** in the released crates; proposals, proving, broadcast and scanning all target `ShieldedPool::Ironwood` with no code changes beyond choosing it as the fallback change pool.
2. **Memo binding works end to end.** The recipient recovered `zenvoy402 phase0 x402:v1:nonce=7f3c9a1e5b2d4086` by trial-decrypting the full transaction (compact blocks do not carry memos; a merchant must fetch the full tx — 73 ms). Validates ADR-0002's extension mechanism.
3. **Prove + sign in a fresh process takes ~4 s (note 2026-11-18: ≈ 2.1 s one-time proving-key build + ≈ 1.7 s proof, see [results/README.md](../../results/README.md)), above the 1–3 s assumed for a cold process; ≈ 1.8 s with a warm key.** This is a significant part of per-payment latency; it is CPU-bound and cannot be precomputed (depends on recipient/amount/anchor). Implication: concurrency via multiple notes and possibly a proving worker pool matter more than "note pre-allocation".
4. **Multiple spendable notes give concurrency.** Sample 3 went out 7 s after sample 2 without waiting for confirmations because a second note was spendable. Confirms the note-splitting design (Phase 1).
5. **NU7 block times help a lot:** ~36 s from broadcast to mined, vs ~75 s+ before NU7.
6. **Constant transaction size (9,166 bytes)** across payments — bundle padding hides input/output counts at this shape. Worth preserving (do not disable padding).
7. **Spendability delay:** externally received funds needed 10 confirmations (~4 min) under the default `ConfirmationsPolicy`; own change needed 3. Operational impact: funding the daemon must happen well before payments.
8. **Sapling params are required** by `create_proposed_transactions` even for pure Ironwood spends; `bundled-prover` embeds them (release binary 70 MB). Revisit download-on-first-run for the product.
9. **Rustls crypto provider must be installed explicitly** (both `ring` and `aws-lc-rs` end up in the graph); the spike picks `ring`.

## Ecosystem notes from this run

- Valar faucet (`faucet.testnet.valargroup.dev`) rejected every Unified Address ("the wallet cannot pay this address") and showed `paidCount: 0` — not usable post-NU7 at test time.
- `zcash-faucet` (zcash-devtool-backed, Argon2id PoW) paid 0.1 TAZ to an Orchard-only UA within ~1 minute; funds landed in Ironwood.

## Not covered by this spike

- ~~Payment to a *separate* merchant wallet~~ — covered in Phase 1: zenvoyd paid the spike wallet (`e0547366fcc126a6b7e981d5f77546fc4052739e29217bc513c77bc6a9cc9c55`, mined 4,606,333) and the recipient decrypted `x402:v1:nonce=c0ffee04 concurrency test` (non-change note) in 60 ms.
- Mainnet, Tor, Windows/macOS builds, key isolation (all later phases).
- Library behavior under concurrent proposals from multiple tasks (input locking exists: `lock_inputs`).
