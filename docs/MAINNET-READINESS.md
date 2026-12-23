# Mainnet readiness

**Status (2026-12-14; row Payments added 2026-12-23): NOT READY.** zenvoyd is pre-alpha, unaudited software. Every claim in this repository is backed by testnet evidence only ([PROOF.md](PROOF.md)).

`zenvoyd --network mainnet` refuses to run unless `--allow-mainnet` is also passed (I-042). `zenvoyd run` on mainnet also refuses to start unless its own start-up facts show a boundary hint: a container (a marker file, PID 1's cgroup or an overlay root) or a service account (system uid) with a login uid that is unset or another uid, both read in the host's own user namespace (rootless and remapped containers need the flag), and a socket the group can connect to (`--socket-mode 660`). It refuses an owner-only socket, a daemon under a login account, and any start with no such evidence (an absent or unreadable login uid is not evidence; only a value that reads as unset is), unless `--allow-unisolated-mainnet` is passed (ADR-0036, I-189). This is a hint, not proof of isolation: it cannot see which account the agent uses. The flags acknowledge the risk; they do not make the software ready. Use it only with an amount you are prepared to lose.

## Blockers

Each item must be closed, with its evidence linked, before this document can say "ready".

| Area | Blocker | Tracking |
|---|---|---|
| Audit | No external security review of the guard, wallet integration, or isolation model. | Roadmap Phase 5 |
| Privacy | Tor is available with `--tor` (ADR-0013) and stays opt-in after the latency benchmark of 2026-11-11 ([results/1794425676-tor-latency-i7-8750H-wsl2.json](../results/1794425676-tor-latency-i7-8750H-wsl2.json), n=5, i7-8750H under WSL2). That benchmark did not include a paid x402 payment over Tor; a default-on decision still needs one. The wallet birthday is bucketed to ~2.9-day windows (ADR-0015); the scan cost on mainnet is unmeasured. | ADR-0013, ADR-0015, #19 |
| Deployment | Linux has a hardened systemd unit with a human unlock (ADR-0014) and a Docker Compose deployment checked in CI (ADR-0016). There are no macOS/Windows isolation equivalents. | #16 |
| Supply chain | Seven advisory exceptions are open (`deny.toml`). Sapling parameters are bundled rather than downloaded and verified. | #1, #2, #3, #6, #17, #18, #66, `deny.toml` |
| Payments | A paid request repeated after its pending entry ended is a new payment decision and can be paid again, with no time limit; unless the first transaction expired unmined (after 120 blocks, about 50 minutes), the payee can receive both. The entry can end after as little as 121 s with the default `--max-wait` (1 s with `--max-wait 0`), and the merchant sets part of its life. All such payments stay inside the caps and budgets. No code change yet. | [Threat model](threat-model.md#accepted-residuals-of-the-payment-flow-2026-11-18) |
| Evidence | No mainnet txid has been recorded for any flow. | [PROOF.md](PROOF.md) |

## What is already in place

Each item below is backed by a test listed in [INVARIANTS.md](INVARIANTS.md):

- Mainnet is never a default (I-040), and it needs an explicit opt-in flag (I-042).
- Payments go only to Unified Addresses with an Orchard receiver, so they land in the Ironwood pool. Transparent and Sapling-only recipients are refused (I-041).
- Payments and splits spend only Ironwood notes, and their change returns to Ironwood (I-208, I-209). A wallet holding Orchard or Sapling funds refuses a payment those notes would have funded; see [MIGRATIONS.md](MIGRATIONS.md).
- Hybrid post-quantum TLS (X25519MLKEM768) to lightwalletd and merchants, where the server supports it (I-207, ADR-0040); measured in zenvoyd itself on testnet.zec.rocks only (the spike also saw the mainnet and regional zec.rocks servers and cipherpay.app, with a plain client, not zenvoyd), the merchant client in-process only, and the Tor paths not measured.
- The Zcash crates know NU8 (#243): `zcash_protocol` 0.12.1 sets its activation at mainnet height 3,685,000 and testnet height 4,726,000 (read 2026-12-19; the mainnet date is UNVERIFIED). A binary built before #243 does not know NU8, so it cannot build a valid transaction once a network passes that height. Evidence after NU8 is testnet only ([PROOF.md](PROOF.md)).
- Spending keys and the seed never reach the wallet DB (I-007).
- The policy is deny-all by default. The guard runs before network access, and every spend path goes through it.
- The HMAC-chained ledger fails closed when it is missing or corrupt. Truncating it cannot reopen budgets, because the wallet's own outgoing payments of the last 24 h still count (I-034).
- An interrupted reservation is released automatically only against the wallet database the ledger recorded before the reservation was made; a database recreated from the seed after it leaves the reservation counting (I-162, ADR-0032).
- A clock moved forward or back cannot reopen budgets: payments are decided only while the clock and the ledger agree with the wallet's chain view within 2 h, on both sides, and the operator log names the disagreement and the way out once (I-161, ADR-0031). The chain view rests on block times from lightwalletd.

## Before you pass `--allow-mainnet`

1. Run the isolated deployment ([ADR-0012](adr/0012-isolated-reference-deployment.md)); `run` needs `--socket-mode 660` on mainnet, and `--allow-unisolated-mainnet` is for an operator who knowingly accepts no boundary ([ADR-0036](adr/0036-refuse-mainnet-without-isolation.md)). Without OS separation, a compromised agent can read the keystore. The deployment must also meet the requirement in [ADR-0023](adr/0023-isolation-precondition-and-trusted-artefacts.md).
2. Keep `policy.toml` caps and the daily budget at amounts you can afford to lose. The budget counts each payment at its price plus `max_fee_zats` (default 25000, ADR-0019); set the ceiling deliberately and check it with `zenvoyd policy-check`. From block 3,590,000 the wallet pays the ZIP 2009 fee of 1,000 zats per action, so a two-action payment costs 2,000 ([ADR-0038](adr/0038-zip2009-fee-at-the-target-height.md)).
3. Give every domain the narrowest `paths` and `methods` its merchant needs (I-203, [MIGRATIONS.md](MIGRATIONS.md)). Without them a listed domain may be fetched and paid at any path with any method; requiring them on mainnet is proposed as a follow-up.
4. Fund the wallet with only what the policy can spend.
5. Back up the mnemonic (`zenvoyd backup`) on a terminal, offline.
