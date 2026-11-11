# Mainnet readiness

**Status (2026-11-11): NOT READY.** zenvoyd is pre-alpha, unaudited software. Every claim in this repository is backed by testnet evidence only ([PROOF.md](PROOF.md)).

`zenvoyd --network mainnet` refuses to run unless `--allow-mainnet` is also passed (I-042). The flag acknowledges the risk; it does not make the software ready. Use it only with an amount you are prepared to lose.

## Blockers

Each item must be closed, with its evidence linked, before this document can say "ready".

| Area | Blocker | Tracking |
|---|---|---|
| Audit | No external security review of the guard, wallet integration, or isolation model. | Roadmap Phase 5 |
| Privacy | Tor is available with `--tor` (ADR-0013) but is not the default. Decide default-on after a latency benchmark on reference hardware. The wallet birthday is bucketed to ~2.9-day windows (ADR-0015); the scan cost on mainnet is unmeasured. | ADR-0013, ADR-0015, #19 |
| Deployment | Linux has a hardened systemd unit with a human unlock (ADR-0014). There are no macOS/Windows isolation equivalents and no container packaging yet. | #14, #16 |
| Supply chain | Three advisory exceptions are open. Sapling parameters are bundled rather than downloaded and verified. | #1, #2, #3, #6 |
| Evidence | No mainnet txid has been recorded for any flow. | [PROOF.md](PROOF.md) |

## What is already in place

Each item below is backed by a test listed in [INVARIANTS.md](INVARIANTS.md):

- Mainnet is never a default (I-040), and it needs an explicit opt-in flag (I-042).
- Payments go only to Unified Addresses with an Orchard receiver, so they land in the Ironwood pool. Transparent and Sapling-only recipients are refused (I-041).
- Spending keys and the seed never reach the wallet DB (I-007).
- The policy is deny-all by default. The guard runs before network access, and every spend path goes through it.
- The HMAC-chained ledger fails closed when it is missing or corrupt. Truncating it cannot reopen budgets, because the wallet's own outgoing payments of the last 24 h still count (I-034).

## Before you pass `--allow-mainnet`

1. Run the isolated deployment ([ADR-0012](adr/0012-isolated-reference-deployment.md)). Without OS separation, a compromised agent can read the keystore.
2. Keep `policy.toml` caps and the daily budget at amounts you can afford to lose.
3. Fund the wallet with only what the policy can spend.
4. Back up the mnemonic (`zenvoyd backup`) on a terminal, offline.
