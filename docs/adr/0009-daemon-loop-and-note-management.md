# ADR-0009: Daemon loop and note management for concurrent payments

- **Status:** Accepted
- **Date:** 2026-11-10

**Note 2026-11-21 (#141):** `--interval` now takes 1 to 3600 s, refused at parse time outside. 0 made the wallet task's timer panic after start, and a round interval above the guard's 7200 s clock tolerance would leave payments refused between rounds; a compile-time check keeps the maximum below that tolerance.

**Note 2026-11-21 (#146):** `--target-notes` (and `split --notes`) takes 1 to 1,000 (`NoteSplit::MAX_TARGET_NOTES`) and `--min-note-zats` (on `run`, `split` and `status`) 0 to 2,100,000,000,000,000 zats (21,000,000 ZEC), refused at parse time outside (exit code 2), before the passphrase. Before, both passed the parser and `zenvoyd doctor`, and the daemon refused them after the passphrase. The bounds are what the wallet's `NoteSplit` accepts; `run` and `split` still build it before the passphrase. Why the note count has a maximum of 1,000: see ADR-0028's #146 amendment.

**Note 2026-12-06 (#197):** the fees in this ADR were priced at 5,000 zats per action; from the ZIP 2009 height the wallet pays 1,000 per action ([ADR-0038](0038-zip2009-fee-at-the-target-height.md)). Splitting into more notes still costs more actions, at the lower price.

**Note 2026-11-13:** the ~4 s figure included a one-time proving-key build of ≈ 2.1 s; the per-payment proof is ≈ 1.7 s ([results/1794400688-prove-i7-8750H-wsl2.json](../../results/1794400688-prove-i7-8750H-wsl2.json), [results/README.md](../../results/README.md)).

## Context

Phase 0 measured ~4 s to prove a payment, and showed that a spent note's change is unavailable until it confirms (3 confirmations for own change under the default policy). With one large note the daemon can pay once per ~1–2 minutes. Proofs cannot be precomputed (they depend on recipient, amount and anchor), so the original "note pre-allocation" idea reduces to keeping **several spendable notes**.

## Decision

- `zenvoyd run` executes rounds: **sync** (in-memory compact block cache, `zcash_client_backend::sync::run`) → **status** → **note management** → sleep `--interval` (default 15 s) or exit on Ctrl-C.
- Note management keeps at least `--target-notes` (default 4) unspent Ironwood notes above `--min-note-zats` (default 1,000,000). When below target, spendable balance covers `target × min + 20,000`, and no change is pending, it self-sends 1,000 zats with `MultiOutputChangeStrategy` + `SplitPolicy` so the change is split into `target` notes.
- Every payment also uses the split change strategy, so the note count is replenished as a side effect of normal spending.
- Errors in a round are logged and retried next round (the daemon does not exit on transient network failures).

## Alternatives rejected

- Proving worker pool with precomputed proofs: impossible (proof inputs unknown in advance).
- Many small notes by default: higher fees per payment (more actions) and larger anonymity-set footprint; target is configurable instead.

## Security and privacy trade-offs

Split transactions are self-transfers visible as transactions (not their contents); their timing reveals wallet activity to an observer of the operator's IP — mitigated later by Tor (Phase 5). Payment concurrency is bounded by the note count: when exhausted, payments fail with an explicit insufficient-balance error rather than blocking.

## Consequences

Measured on testnet (2026-11-10): automatic split into 4 notes, then 4 back-to-back payments in 31 s with the 5th rejected cleanly. Phase 3 must serialize wallet DB access behind one owner task once the agent API can issue concurrent requests (today each CLI invocation opens its own connection).
