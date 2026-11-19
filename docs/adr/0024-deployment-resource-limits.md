# ADR-0024: Deployment resource limits

- **Status:** Accepted
- **Date:** 2026-11-19
- **Amends:** [ADR-0020](0020-compose-hardening.md) (Limits: its 2 GiB figure; ADR-0020 stays as written), [ADR-0017](0017-agent-api-resource-limits.md) (the deployment bound it left open)
- **Related:** [ADR-0008](0008-keystore-and-unlock.md) (scrypt work factor and the memory floor it sets)

## Context

ADR-0017 bounds what the agent API accepts and says that bounding the process memory belongs to the deployment. ADR-0020 set `mem_limit: 2g` in Compose as an unmeasured upper bound and promised to revisit it after a live flood (#46). The systemd unit set no limit at all. The limits of ADR-0017 had only been tested in-process (I-061).

ADR-0008 (amendment of 2026-11-13) lets unlock accept a keystore written with scrypt work factor up to `MAX_UNLOCK_WORK_FACTOR` = 21. scrypt needs 2^(N+10) bytes: 256 MiB at N = 18, 512 MiB at 19, 1 GiB at 20, 2 GiB at 21. ADR-0008 therefore requires that any memory limit of the service stay above about 2.5 GiB while the bound is 21. A first version of this ADR set 1.5 GiB and missed that; an audit caught it.

A live run on 2026-11-19 ([results/20261119T2030Z-agent-api-flood.md](../../results/20261119T2030Z-agent-api-flood.md); AMD Ryzen 7 5700X3D, Docker Desktop on WSL2, testnet, no funds) measured the daemon (same binary as the container image), sampling `VmRSS` and `VmHWM` every 20 ms:

- **The peak is the keystore unlock, not the proving key.** With a factor-19 keystore the process went from 8.7 to 24.1 MiB while waiting for the passphrase, to 521.2 MiB within about 1 s of unlock (512 MiB of scrypt + 9.2 MiB), and fell to 13.9 MiB right after. With a factor-20 keystore the peak was 1,033.1 MiB. (The first version of this ADR attributed the 521 MiB to the proving-key build; that was wrong.)
- After the unlock: 36 to 56 MiB while the proving key is built (1.9 s), 57 to 67 MiB at rest, up to 81 MiB after the flood scenarios of ADR-0017 (connections, line size, rate, churn, idle); 35 threads.
- The limits held against the live daemon: extra connections got `busy`, over-rate requests `too_many_requests`, oversized lines `invalid_request`, an idle connection was closed after 30.0 s, `status` answered after every scenario and sync rounds continued every 15 s.
- A daemon under `mem_limit: 96m` was OOM-killed during the unlock (`OOMKilled=true`, exit 137) and printed nothing.

Not measured: building and proving a payment (no funds), a 10 MiB merchant body held in a response (no merchant), a factor-21 unlock (computed, not run).

## Decision

- **Memory:** `mem_limit: 3g` for the daemon and the `operator` service (Compose) and `MemoryMax=3G` in the systemd unit. Basis: the unlock needs 2 GiB + about 9 MiB at factor 21 (the bound, ADR-0008); after the unlock the daemon needs 57 to 81 MiB measured, plus ADR-0017's bound for 16 slots with 10 MiB bodies and a few copies each (several hundred MiB; a bound, not a measurement) and proving a payment (not measured). The unlock happens before the API listens and its buffer is freed, so the two do not add up; the rest of the 3 GiB is headroom for the bodies and proving. The operator service unlocks the keystore for `backup`, `ledger` and `send`, so it needs the same floor (it had 2g). The agent container keeps 256m (its client ran under 32m). The `zenvoyd` figure rises from the 1.5 GiB of the first version, and the 2 GiB of ADR-0020 was below the floor too.
- **ADR-0008 is not changed.** The work factor bound stays at 21. Lowering it to 20 would let the limit be 2 GiB, but it touches the key path and is for the founders to decide; if it is lowered, this limit can follow.
- **A keystore above the limit's factor dies at unlock.** An OOM kill during the unlock leaves no message from the daemon (observed). `zenvoyd unlock-service` hands the passphrase over and returns without watching the unit, so it does not report it; the operator sees `oom-kill` in `systemctl status` or the journal, or exit 137 and `OOMKilled` in `docker inspect`. The limits above are set so that a keystore the daemon accepts (N up to 21) fits; the factor-21 need (2 GiB + about 9 MiB) is computed from 2^(N+10) and checked at N = 19 and 20, not run.
- **No swap:** `memswap_limit` equal to `mem_limit` for every Compose service, `MemorySwapMax=0` in the unit. A swapped page could write the seed or a spending key to disk, which invariant 1 forbids.
- **Tasks:** `pids_limit: 256` (kept) and `TasksMax=256` against 35 measured threads at rest and during every flood scenario.
- **Logs:** unchanged from ADR-0020 (`local` driver, `max-size: 10m`, `max-file: 3`, image passes `--log-json`); the flood showed the throttle of ADR-0017 keeps the log small (13 lines, 2,678 bytes, in the window of a flood of about 1.3 million connection attempts), so rotation is not what bounds it.
- **No CPU limit.** Proving a payment uses all cores for about 1.7 s; a `cpus` or `CPUQuota=` limit would stretch that and no measurement shows a need.
- **Checks:** `deploy/docker/lint.sh` reads `MAX_UNLOCK_WORK_FACTOR` from the keystore source and fails on: a daemon or operator `mem_limit` below 2^(N+10) + 512 MiB (2.5 GiB at 21) or above 4 GiB; a service without `memswap_limit` equal to `mem_limit`; a log driver without `max-file`; an image entrypoint without `--log-json`; a unit whose `MemoryMax=` is missing, outside that range or different from the Compose daemon limit; and a unit without `MemorySwapMax=0` and `TasksMax=`. It would catch a future raise of the work factor.

## Alternatives rejected

- **1.5 GiB (the first version).** Below the unlock need at factors 20 and 21, so a keystore the daemon accepts would be killed at unlock.
- **Keeping 2 GiB.** Also below the 2.5 GiB floor of ADR-0008 at factor 21.
- **Lowering `MAX_UNLOCK_WORK_FACTOR` to 20 and the limit to about 1.5 GiB.** It changes the key path (ADR-0008 amendment and code) and belongs to the founders.
- **A limit just above the post-unlock measurement (about 768 MiB).** It cannot hold the unlock, and a merchant-body burst or a payment proof (not measured) could OOM-kill the daemon in the middle of a payment.
- **`MemoryHigh=` as a soft limit.** Throttling a daemon that holds a payment open lengthens the window of an uncertain outcome; a hard limit with a human restart is simpler.
- **A CPU limit.** See Decision.

## Security and privacy trade-offs

- An OOM kill is an availability loss, not a safety loss for the ledger: nothing is spent without the guard, and the unfinished reservation stays counted (#22). It does need a human to unlock again, as every start does.
- An OOM kill between the broadcast and the retry with `PAYMENT-SIGNATURE` is a loss for the buyer: the money is spent and the agent never receives the resource. Reconciliation at the next start commits the spend to the budget; nothing re-delivers, and a retry by the agent is a new challenge and a new payment. The 3 GiB limit makes this unlikely (the daemon needs under 100 MiB after unlock plus the bounded bodies), not impossible.
- With no swap, a memory spike kills the daemon instead of slowing it. That is the intended trade for keeping secrets out of swap.
- The limits are in files the agent cannot change (the unit is root-owned; Compose is the operator's).

## Consequences

- Revisit the 3 GiB figure when a paid `pay_and_fetch` flood against a real merchant has been measured, or when `MAX_UNLOCK_WORK_FACTOR` changes (the lint then moves the floor by itself). Both the Compose file and the unit carry the number; the lint requires them to be equal.
- The systemd figures come from the container run, not from the unit; the unit was parsed (`systemd-analyze verify`) but not started for this change.
- A wallet restored from an older birthday scans more blocks than the 357 measured here; the in-memory block cache of that case is not measured.
