# ADR-0024: Deployment resource limits

- **Status:** Accepted
- **Date:** 2026-11-19

## Context

ADR-0017 bounds what the agent API accepts and says that bounding the process memory belongs to the deployment. ADR-0020 set `mem_limit: 2g` in Compose as an unmeasured upper bound and promised to lower it after a live flood (#46). The systemd unit set no limit at all. The limits of ADR-0017 had only been tested in-process (I-061).

A live run on 2026-11-19 ([results/20261119T2030Z-agent-api-flood.md](../../results/20261119T2030Z-agent-api-flood.md); AMD Ryzen 7 5700X3D, Docker Desktop on WSL2, testnet, no funds) measured the daemon (three starts, same binary as the container):

- peak resident size 521 MiB (`VmHWM`, 533.3 to 533.6 MB), reached while the proving key is built, before the agent API listens;
- 66 to 68 MB at rest; 76 to 83 MB after the flood scenarios of ADR-0017 (connections, line size, rate, churn, idle); 35 threads;
- the limits held against the live daemon: extra connections got `busy`, over-rate requests `too_many_requests`, oversized lines `invalid_request`, an idle connection was closed after 30.0 s, `status` answered after every scenario and sync rounds continued every 15 s.

Not measured: building and proving a payment (no funds), and a 10 MiB merchant body held in a response (no merchant).

## Decision

- **Memory:** `mem_limit: 1536m` (Compose, daemon) and `MemoryMax=1536M` (systemd). Basis: the measured 521 MiB startup peak and 66 to 83 MB at rest, plus ADR-0017's bound for 16 slots with 10 MiB bodies and a few copies each (several hundred MiB; a bound, not a measurement). The key build happens before the API listens, so the two do not add up; the sum of the resting size and the body bound stays near 0.7 to 0.8 GiB, and the rest of the 1.5 GiB is headroom for proving a payment, which was not measured. Down from the 2 GiB of ADR-0020.
- **No swap:** `memswap_limit` equal to `mem_limit` for every Compose service, `MemorySwapMax=0` in the unit. A swapped page could write the seed or a spending key to disk, which invariant 1 forbids.
- **Tasks:** `pids_limit: 256` (kept) and `TasksMax=256` against 35 measured threads at rest and during every flood scenario.
- **Logs:** unchanged from ADR-0020 (`local` driver, `max-size: 10m`, `max-file: 3`, image passes `--log-json`); the flood showed the throttle of ADR-0017 keeps the log small (13 lines, 2,678 bytes, in the window of a flood that made about 1.3 million connection attempts), so rotation is not what bounds it.
- **No CPU limit.** Proving a payment uses all cores for about 1.7 s; a `cpus` or `CPUQuota=` limit would stretch that and no measurement shows a need.
- **Checks:** `deploy/docker/lint.sh` fails on a service without `memswap_limit` equal to `mem_limit`, a log driver without `max-file`, a daemon `mem_limit` outside 1 to 2 GiB, an image entrypoint without `--log-json`, and a unit without `MemoryMax=`, `MemorySwapMax=0` and `TasksMax=`.

## Alternatives rejected

- **Keeping 2 GiB.** It is not wrong, but it was an unmeasured guess and it leaves 4x the measured peak free for a compromised-agent flood to grow into.
- **A limit just above the measurement (about 768 MiB).** A merchant-body burst or a payment proof that was not measured could then OOM-kill the daemon in the middle of a payment; the guard and ledger fail closed (the reservation stays open and counted), but a human would have to unlock it again.
- **`MemoryHigh=` as a soft limit.** Throttling a daemon that holds a payment open lengthens the window of an uncertain outcome; a hard limit with a human restart is simpler.
- **A CPU limit.** See Decision.

## Security and privacy trade-offs

- An OOM kill is an availability loss, not a safety loss: nothing is spent without the guard, and the unfinished reservation stays counted (#22). It does need a human to unlock again, as every start does.
- With no swap, a memory spike kills the daemon instead of slowing it. That is the intended trade for keeping secrets out of swap.
- The limits are in files the agent cannot change (the unit is root-owned; Compose is the operator's).

## Consequences

- Revisit the 1.5 GiB figure when a paid `pay_and_fetch` flood against a real merchant has been measured; both the Compose file and the unit carry the number, and `lint.sh` pins only the 1 to 2 GiB range.
- The systemd figures come from the container run, not from the unit; the unit was parsed (`systemd-analyze verify`) but not started for this change.
- A wallet restored from an older birthday scans more blocks than the 357 measured here; the in-memory block cache of that case is not measured.
