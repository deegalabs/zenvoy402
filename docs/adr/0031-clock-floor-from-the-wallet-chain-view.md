# ADR-0031: The guard's clock is held to the wallet's chain view

- **Status:** Accepted
- **Date:** 2026-11-20

## Context

Every time-based rule of the guard reads one input, the `now` its caller passes: the rolling 24 h budgets (global and per domain), the per-minute payment limit, the per-day count of internal operations, the per-minute cap on recorded denials, and the ten-minute memory of merchant challenges. ADR-0010 clamps that time to the ledger's last entry, so a clock set back cannot reopen a budget (I-018). Nothing bounded a clock that runs ahead: a system clock 24 h or more in the future (a wrong real-time clock, an unauthenticated time source) made the window look empty, and the guard approved payments the budgets should have refused. Remembered challenges and the denial window expired early for the same reason. Issue #78 asks for a floor, and docs/MAINNET-READINESS.md lists it as a blocker.

The daemon already holds an independent measure of elapsed time: the chain its wallet scans. The wallet's sync stores every block it scans, with the block's header time, in the `blocks` table of `wallet.sqlite` (`zcash_client_backend` 0.25 `put_blocks` calls `put_block_meta` for each block; `zcash_client_sqlite` 0.23 `put_block` inserts the row; read 2026-11-20). zenvoyd reads that database for the wallet cross-check (I-034) on every sync round, at start, and in the operator's `send`, `split` and `ledger verify`. Blocks arrive every 25 s on target since NU7 (CLAUDE.md, verified facts of 2026-11-10).

## Decision

1. **Source: the chain view.** The chain view is the header time of the highest block the wallet has scanned (`Wallet::chain_time`, `SELECT time FROM blocks ORDER BY height DESC LIMIT 1`), `None` when it has scanned none. It is read with the cross-check, through the one function that loads the guard's wallet view (`service::wallet_view`, used by `refresh_observed`, `load_wallet_view` and `send_guard`). There is no other source of chain time or height for the guard, and the daemon never asks lightwalletd for the time separately.
2. **Disagreement: refuse, never move time forward.** When the clock, or the ledger's last entry, is more than the tolerance ahead of the chain view, the guard refuses every new payment and every internal operation (note splits from the daemon round and from `zenvoyd split`, and the operator's `send`) with `Denial::ClockAhead`. The agent sees the existing `unavailable` code (retryable, owner action); no new code. The chain's word is used only to hold the clock back, never to advance it.
3. **Tolerance: 2 h** (`CLOCK_TOLERANCE_SECS`), the same slack reconciliation allows between a block's time and the local clock (ADR-0019).
4. **One clock for every use of "now".** `Guard::time(now)` = `now`, capped at the chain view plus the tolerance, then never earlier than the ledger's last entry. Decisions, `usage`, the denial window, remembered challenges, reconciliation and every ledger entry (pause, resume, policy, wallet database, commit, release) use it. A decision is taken only when the uncapped time is within the tolerance, so a decision's time is the clock itself; entries written while the clock is ahead carry the capped time and never push the ledger further ahead.
5. **Part of the cross-check gate.** The chain view is loaded and cleared with the wallet cross-check (`Guard::set_chain_view`, `Guard::clear_observed_spends`). A guard that has no chain view refuses like one without the cross-check (I-034), so a restart with a jumped clock approves nothing before the wallet view is read, and nothing against a stale one.
6. **Backward clamp unchanged.** A clock set back is still clamped to the ledger's last entry (I-018). A chain view ahead of the clock is not an error and moves nothing.
7. **Log once per transition, no metadata.** The daemon logs a fixed sentence when the clock becomes ahead of the chain view and one when they agree again (`service::log_clock_transition`, from each sync round's refresh, each payment decision and each split authorization). No time, height, amount or host is written.

## Alternatives rejected

- **Authenticated network time (Roughtime, NTS).** A new dependency and a new trust root, extra traffic from the daemon, and with `--tor` either a privacy leak (a clearnet time query) or another service to route through Tor. The chain is already fetched.
- **Moving the clock forward to the chain's time, or taking the chain's time as the clock.** Lets the chain's data (from lightwalletd) decide budgets in the unsafe direction too; refusing keeps the chain as a check only.
- **A new agent error code (`clock_skew`).** It would tell the agent about the host's clock state; `unavailable` already means "the daemon cannot decide now, the operator must act".
- **Height times the target spacing.** Needs a reference point and is wrong whenever block production is uneven; the header time is what reconciliation already uses.
- **A second read of the chain tip from lightwalletd before each decision.** A network round trip on the payment path, and a second source to keep consistent with the wallet's.

## Security and privacy trade-offs

- **What it closes.** A clock any amount ahead can no longer reopen a budget, cut the per-minute limit, or expire the denial window or remembered challenges beyond the tolerance. Within the tolerance, the 24 h window starts at most 2 h later than the chain view supports, so at most the spends of one 2 h slice leave the window early (tested in `guard_properties`, I-135).
- **What it rests on.** The chain view is block header times served by lightwalletd, which the wallet does not verify, as ADR-0019 states for reconciliation. A lightwalletd that serves block times in the future lifts the cap by as much; one that stalls or withholds blocks makes the daemon refuse payments. Neither is controlled by the agent.
- **Liveness.** A stale chain view (lightwalletd unreachable, the chain stalled, the daemon stopped for more than 2 h) refuses payments until the wallet's next sync. At `zenvoyd run` start the first round syncs immediately. The operator's `send` and `split` read the wallet as stored and contact lightwalletd only after the guard decides; after more than 2 h without a sync they are refused with a message that says to sync (`zenvoyd run --once`) or correct the clock. A testnet that stalls for hours stops payments for that time.
- **Entries written before a chain view is loaded** (the policy record when `open_guard` runs, the operator's `pause` and `resume`) carry the uncapped time. With a jumped clock they put the ledger's last entry ahead, which refuses payments until the chain view catches up (liveness only: decisions still never run more than the tolerance ahead of the chain view).
- **Privacy.** No new traffic, file or log field. A refusal is recorded like any other denial (listed host or the fixed unlisted label, and the code `unavailable`), within the per-minute cap.

## Consequences

- `zenvoy_guard`: `CLOCK_TOLERANCE_SECS`, `Denial::ClockAhead` (code `unavailable`), `Guard::set_chain_view` / `with_chain_view`, `Guard::clock_ahead`, `Guard::clock_transition`. `zenvoy_wallet`: `Wallet::chain_time`, and the `fixture_scanned_block` test fixture. `zenvoyd`: `service::WalletView`, `wallet_view`, `load_wallet_view`, `log_clock_transition`; `ledger verify` says when the clock is ahead.
- The persisted-pending store of #74 keeps its clock, `max(wall, ledger last time)`; there is nothing for it to switch to. An entry it expires early because the clock jumped ahead cannot lead to a second payment while the clock is ahead: the re-payment goes through the guard and is refused. Within the tolerance an entry can expire at most 2 h early, as any time-based rule can.
- A ledger checkpoint (#80) carries nothing for this rule: the chain view lives in the wallet database.
- Invariant I-161 in `docs/INVARIANTS.md`; ADR-0010 is amended by a pointer; the residual in `docs/threat-model.md` is rewritten and the Clock blocker in `docs/MAINNET-READINESS.md` is closed.
- Revisit when the wallet verifies the headers it scans (the chain view would then rest on proof of work), or if operators need a different tolerance.
