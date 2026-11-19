# Agent API flood and daemon memory, live (issue #46, ADR-0024)

Date: 2026-11-19. Host: AMD Ryzen 7 5700X3D (8 cores, 16 threads), WSL2 Ubuntu, Docker Desktop 29.9.3
(Compose v5.7.0, Linux VM with 16 CPUs and 20.0 GB). Code: commit `96c4c82` plus the Compose and unit
changes of this issue; image built from the repository `Dockerfile` (release build). The daemon ran
on testnet against the public lightwalletd (`testnet.zec.rocks`) with a fresh wallet that holds no funds
and a throwaway passphrase (deleted after the run). Wallet birthday 4,640,000, tip 4,640,357.

## What was measured, and how

- **Daemon memory.** `VmHWM` (peak resident size) and `VmRSS` of the `zenvoyd` process, read from
  `/proc/<pid>/status` through a busybox container joined to the daemon container's PID namespace
  (`--pid container:zenvoyd-b8`, read-only, no capabilities). `docker stats --no-stream` gives the
  cgroup figure beside it. `VmHWM` is the peak since process start, so it also covers the startup.
- **Flood.** A throwaway std-only Rust client ([client source](20261119T2030Z-agent-api-flood-client.rs),
  136 lines, not part of the product) runs in a container shaped like the example agent: uid 10001, gid 10500,
  only the `zenvoy-sock` volume, no network, read-only root, no capabilities. Scenarios follow the table in
  ADR-0017.
- After each scenario the client asks for `status` and a second container reads the memory figures.
- The daemon log (`--log-json`, `info`) was kept to count the lines the flood caused.

## Memory by phase (fine-grained, 20 ms samples)

An earlier version of this file read `VmHWM` once, 40 s after the start, and attributed the 521 MiB
peak to the proving-key build. That was wrong: the sampler below shows it is the keystore unlock
(scrypt). `/proc` reports `kB`, which is KiB; all figures here are KiB or MiB.

Method: the daemon container waits for the passphrase on stdin; a busybox sampler joined to its PID
namespace read `VmRSS` and `VmHWM` of the `zenvoyd` process every 20 ms (706 samples over 40 s) while the
passphrase was sent 8 s after the container started. Keystore written by `zenvoyd init` on this
machine; its scrypt work factor N is the third field of the `-> scrypt` line in the (non-secret) header:
N = 19 here. scrypt needs 2^(N+10) bytes = 512 MiB at N = 19.

| Phase | VmRSS | Note |
|---|---|---|
| Started, waiting for the passphrase (274 samples) | 8.7 to 24.1 MiB | |
| Unlock (scrypt), about 1 s | rises from 46.8 MiB to 521.2 MiB in 20 steps of about 23 MiB | peak `VmHWM` 533,696 kB = 521.2 MiB = 512 MiB + 9.2 MiB |
| Right after the unlock | 13.9 MiB | scrypt buffer freed |
| Account created, proving key being built | 36 to 56 MiB | `proving key warmed` after 1,901 ms |
| At rest (first sync done, 20 s after the start) | 66.6 MiB | |

So the proving key and the sync add about 50 MiB; the peak is the unlock, and it moves with the work
factor. An earlier fine-grained run (a keystore with N = 20, sampler started late, so the wait before the
unlock is missing) went from 656 MiB to a peak of 1,033.1 MiB (`VmHWM` 1,057,932 kB = 2^30 + 9 MiB), fell to
15 MiB, and was at 57 MiB with the proving key built. Three `init` runs on this machine today chose N = 19, 20, 18 and
19: `age` picks the factor from a timing, so it varies with load.

The four earlier whole-process readings (`VmHWM` 533,300 to 533,552 kB, `VmRSS` 66,036 to 68,364 kB at
rest, one read 40 s after each start) agree with N = 19: 520.8 to 521.1 MiB at peak, 64.5 to 66.8 MiB at rest.
Their keystores' factor was not read at the time (inferred). 35 PIDs (threads) in the cgroup at rest and
during every flood scenario.

### Unlock under a limit that is too low

A daemon under `mem_limit: 96m` (a fresh keystore, N = 19, passphrase on stdin) was killed during the
unlock: `docker inspect` shows `OOMKilled=true`, `ExitCode=137`, and the container printed nothing at all
(no log line, no message). With `systemd` the unit would end `oom-kill`; `zenvoyd unlock-service` hands the
passphrase over and returns without watching the unit afterwards (read from `main.rs`, not run), so it does
not report it either; the operator sees it in `systemctl status` or the journal. This is the case ADR-0008
warns about: a keystore at work factor 21 (2 GiB) under a limit below about 2.5 GiB dies the same way.

## Flood results

Both runs used the same script against a fresh start; run 2 under a 1.5 GiB container limit and run 1 under
2 GiB. The final limit (3 GiB, ADR-0024) was set after them and the flood was not repeated under it: none of the
scenarios came near any of the three limits (`VmHWM` stayed at its unlock value). The `kB` in the raw output is KiB.
Raw output of both:

### Run 2 (limit then 1.5 GiB)

```
date: 2026-11-19T20:37:39Z
== 0 baseline
status: ok
--- rss: zenvoyd pid=7 VmHWM: 533300 kB VmRSS: 67208 kB Threads: 34  cgroup mem=47.13MiB / 1.5GiB pids=35 cpu=0.00%
== 1 connections: 200 at once, held 8 s
probe during hold: busy (0 ms)
200 connections, first reply each: {"busy": 184, "ok": 16}
status: ok
--- rss: zenvoyd pid=7 VmHWM: 533300 kB VmRSS: 67664 kB Threads: 34  cgroup mem=48.91MiB / 1.5GiB pids=35 cpu=1.44%
== 2 requests on one connection: 100 back to back
100 back-to-back on one connection, replies: {"closed_no_reply": 1, "ok": 20, "too_many_requests": 1}
status: ok
--- rss: zenvoyd pid=7 VmHWM: 533300 kB VmRSS: 68256 kB Threads: 34  cgroup mem=48.26MiB / 1.5GiB pids=35 cpu=0.00%
== 3 requests: 1 connection, 1000 blank lines
1000 blank lines, then: too_many_requests
status: ok
--- rss: zenvoyd pid=7 VmHWM: 533300 kB VmRSS: 68256 kB Threads: 34  cgroup mem=48.01MiB / 1.5GiB pids=35 cpu=0.00%
== 4 requests across connections: 10 x 10 at once
10 connections x 10 requests, replies: {"ok": 55, "too_many_requests": 10}
status: ok
--- rss: zenvoyd pid=7 VmHWM: 533300 kB VmRSS: 68256 kB Threads: 33  cgroup mem=49.67MiB / 1.5GiB pids=35 cpu=1.37%
== 5 line size: 16 connections x 2 MiB line
16 connections x one 2097152-byte line, replies: {"invalid_request": 16}
status: ok
--- rss: zenvoyd pid=7 VmHWM: 533300 kB VmRSS: 73676 kB Threads: 34  cgroup mem=53.27MiB / 1.5GiB pids=35 cpu=0.00%
== 6 line size: 16 connections x 12 MiB line
16 connections x one 12582912-byte line, replies: {"invalid_request": 16}
status: ok
--- rss: zenvoyd pid=7 VmHWM: 533300 kB VmRSS: 75744 kB Threads: 34  cgroup mem=55.3MiB / 1.5GiB pids=35 cpu=0.00%
== 7 connect churn 10 s
churn for 10 s: 671051 connects, 0 connect errors
status: ok
--- rss: zenvoyd pid=7 VmHWM: 533300 kB VmRSS: 76064 kB Threads: 34  cgroup mem=55.86MiB / 1.5GiB pids=35 cpu=0.00%
== 8 idle connection (35 s)
idle connection: read=Ok(0) after 30.0 s
status: ok
--- rss: zenvoyd pid=7 VmHWM: 533300 kB VmRSS: 76636 kB Threads: 34  cgroup mem=56.11MiB / 1.5GiB pids=35 cpu=0.00%
== 9 combined: churn+conns+bigline in parallel (10 s)
16 connections x one 2097152-byte line, replies: {"busy": 8, "invalid_request": 8}
probe during hold: busy (0 ms)
100 connections, first reply each: {"busy": 83, "ok": 16, "reset": 1}
churn for 10 s: 661880 connects, 0 connect errors
status: ok
--- rss: zenvoyd pid=7 VmHWM: 533300 kB VmRSS: 80588 kB Threads: 34  cgroup mem=60.24MiB / 1.5GiB pids=35 cpu=0.00%
```

### Run 1 (limit then 2 GiB)

```
date: 2026-11-19T20:29:44Z
== 0 baseline
status: ok
--- rss: zenvoyd pid=7 VmHWM: 533552 kB VmRSS: 68364 kB Threads: 34  cgroup mem=47.42MiB / 2GiB pids=35 cpu=0.00%
== 1 connections: 200 at once, held 8 s
probe during hold: busy (0 ms)
200 connections, first reply each: {"busy": 164, "ok": 16, "reset": 20}
status: ok
--- rss: zenvoyd pid=7 VmHWM: 533552 kB VmRSS: 68756 kB Threads: 34  cgroup mem=47.59MiB / 2GiB pids=35 cpu=0.00%
== 2 requests on one connection: 100 back to back
100 back-to-back on one connection, replies: {"closed_no_reply": 1, "ok": 20, "too_many_requests": 1}
status: ok
--- rss: zenvoyd pid=7 VmHWM: 533552 kB VmRSS: 68812 kB Threads: 34  cgroup mem=47.65MiB / 2GiB pids=35 cpu=0.00%
== 3 requests: 1 connection, 1000 blank lines
1000 blank lines, then: too_many_requests
status: ok
--- rss: zenvoyd pid=7 VmHWM: 533552 kB VmRSS: 68812 kB Threads: 34  cgroup mem=47.65MiB / 2GiB pids=35 cpu=0.00%
== 4 requests across connections: 10 x 10 at once
10 connections x 10 requests, replies: {"ok": 55, "too_many_requests": 10}
status: ok
--- rss: zenvoyd pid=7 VmHWM: 533552 kB VmRSS: 68876 kB Threads: 34  cgroup mem=49.23MiB / 2GiB pids=35 cpu=1.65%
== 5 line size: 16 connections x 2 MiB line
16 connections x one 2097152-byte line, replies: {"invalid_request": 16}
status: ok
--- rss: zenvoyd pid=7 VmHWM: 533552 kB VmRSS: 81588 kB Threads: 34  cgroup mem=60.14MiB / 2GiB pids=35 cpu=0.00%
== 6 line size: 16 connections x 12 MiB line
16 connections x one 12582912-byte line, replies: {"invalid_request": 16}
status: ok
--- rss: zenvoyd pid=7 VmHWM: 533552 kB VmRSS: 80984 kB Threads: 34  cgroup mem=59.57MiB / 2GiB pids=35 cpu=0.00%
== 7 connect churn 10 s
churn for 10 s: 587521 connects, 0 connect errors
status: ok
--- rss: zenvoyd pid=7 VmHWM: 533552 kB VmRSS: 81520 kB Threads: 34  cgroup mem=60.49MiB / 2GiB pids=35 cpu=0.00%
== 8 idle connection (35 s)
idle connection: read=Ok(0) after 30.0 s
status: ok
--- rss: zenvoyd pid=7 VmHWM: 533552 kB VmRSS: 81960 kB Threads: 34  cgroup mem=60.73MiB / 2GiB pids=35 cpu=0.00%
== 9 combined: churn+conns+bigline in parallel (10 s)
16 connections x one 2097152-byte line, replies: {"busy": 16}
probe during hold: busy (1 ms)
100 connections, first reply each: {"busy": 84, "ok": 16}
churn for 10 s: 611812 connects, 0 connect errors
status: ok
--- rss: zenvoyd pid=7 VmHWM: 533552 kB VmRSS: 83092 kB Threads: 34  cgroup mem=62.39MiB / 2GiB pids=35 cpu=0.00%
```

Reading, against ADR-0017:

- **Connections (16 at once):** of 200 simultaneous connections 16 were served and the rest got `busy`
  (164 in run 1, 184 in run 2) or were closed without a reply (20 in run 1, none in run 2; ADR-0017 allows 64 `busy` replies
  written at once and drops the rest). A probe connection made while the slots were held got `busy` in 0 to 1 ms.
- **Requests per connection (20 back to back):** 100 requests in one write: 20 answered, then
  `too_many_requests` and a close. 1000 blank lines: `too_many_requests`.
- **Requests across connections (50 back to back):** 10 connections x 10 requests: 55 answered
  and 10 refused (50 from the burst plus refill during the run).
- **Line size (1 MiB):** 16 connections each sending a 2 MiB line and 16 each sending a 12 MiB line:
  all 32 got `invalid_request`. Resident size rose by 2 to 12 MiB over the two scenarios (run 2: 66.7 to 72.0 to 74.0 MiB;
  run 1: 67.3 to 79.7 to 79.1 MiB) and stayed well below the unlock peak.
- **Connection churn:** about 590,000 to 670,000 connects in 10 s (one client container) with no connect
  error; the daemon kept accepting.
- **Idle:** a connection that sends nothing was closed by the daemon after 30.0 s.
- **Combined (churn, 100 held connections and 2 MiB lines at once):** `status` still answered afterwards.
- **`status` after every scenario:** `ok` in all 10 checks of each run.
- **Sync kept running:** sync rounds continued every 14 to 16 s through the flood (7 rounds between the
  start of the run-2 flood and its end, `sync_ms` 800 to 1,450).
- **Memory:** resident size at rest 64 to 67 MiB before the flood and up to 78.7 MiB (run 2) and 81.1 MiB (run 1) after it;
  `VmHWM` did not move from the unlock value, so the flood never reached the unlock peak.
- **Logs:** run 2 produced 13 JSON lines (2,678 bytes) in the window, 5 of them the throttled
  "agent connection refused or closed" lines (their `suppressed` counters carried 184, 11, 1010 and 92
  held-back refusals): the throttle of ADR-0017 holds, and a flood does not fill the 10 MiB x 3 rotation.
- **Example agent container:** `agent status` completed under `--memory 32m --memory-swap 32m`, so the
  256 MiB limit of the `agent` service has room.

## What this does not show

- **No payment was made** (no funds): the memory of building and proving a payment is not measured, nor
  is the memory of a 10 MiB merchant body held in a response (no merchant ran). The 3 GiB limit rests on
  the unlock need (2 GiB + 9 MiB at work factor 21, computed from scrypt's 2^(N+10) bytes and checked at N = 19 and 20),
  the measured 57 to 81 MiB after it, and ADR-0017's bound for the bodies (UNVERIFIED: a bound, not a measurement).
  A `pay_and_fetch` flood against a real merchant is still open.
- **An OOM kill between the broadcast and the retry** was not provoked. In that window the money is spent
  and the agent gets no resource: reconciliation at the next start commits the spend to the budget, nothing
  re-delivers, and a retry by the agent is a new challenge and a new payment.
- **The first sync here covered 357 blocks.** A wallet restored from an older birthday scans more; the block
  cache is in memory in batches of 1000 blocks, and its peak on a long scan was not measured.
- **Flooding came from one client container**, one uid, over a Docker named volume on Docker Desktop (WSL2).
  A native Linux socket, other kernels and a flood that also saturates the CPU may behave differently.
- **Only the container shape was run.** The systemd unit's `MemoryMax=`, `MemorySwapMax=` and `TasksMax=`
  were checked for syntax with `systemd-analyze verify` (no complaint other than the missing binary) but
  the unit was not started here; the figures were measured in the container with the same binary. The OOM
  kill at unlock was provoked only in the container, with a deliberately low limit (96m), not at the final limit.
- **Not measured:** CPU (no `cpus` limit was set, see ADR-0024), the Windows named-pipe path, `--tor`.
- Hardware and virtualisation: one machine (above). Numbers are one sample of each scenario per run;
  two runs agree on every count that is a limit and differ only where timing decides (the `busy`/reset split).
