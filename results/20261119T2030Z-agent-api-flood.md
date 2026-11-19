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
  131 lines, not part of the product) runs in a container shaped like the example agent: uid 10001, gid 10500,
  only the `zenvoy-sock` volume, no network, read-only root, no capabilities. Scenarios follow the table in
  ADR-0017.
- After each scenario the client asks for `status` and a second container reads the memory figures.
- The daemon log (`--log-json`, `info`) was kept to count the lines the flood caused.

## Startup memory (three fresh starts, 2 GiB limit, then one start at 1.5 GiB)

Read about 40 s after the start, after the first sync round:

| Start | VmHWM (peak) | VmRSS (at rest) | Proving key warmed |
|---|---|---|---|
| 1 | 533,552 kB | 68,244 kB | 2,218 ms |
| 2 | 533,496 kB | 66,036 kB | 1,938 ms |
| 3 | 533,536 kB | 66,992 kB | 2,070 ms |
| 4 (1.5 GiB limit) | 533,300 kB | 67,204 kB | not recorded |

Peak 533.5 MB = 521 MiB, reached while the proving key is built (before the agent API listens);
66 to 68 MB at rest. 35 PIDs (threads) in the cgroup at rest and during every flood scenario.

## Flood results

Run 2 is under the new 1.5 GiB limit (`mem_limit: 1536m`, no swap, 256 PIDs). Run 1 is the same script
against a fresh start under the earlier 2 GiB limit. Raw output of both:

### Run 2 (1.5 GiB)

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

### Run 1 (2 GiB)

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
  all 32 got `invalid_request`. Resident size rose by 2 to 13 MB over the two scenarios (run 2: 68.3 to 73.7 to 75.7 MB;
  run 1: 68.9 to 81.6 to 81.0 MB) and stayed well below the startup peak.
- **Connection churn:** about 590,000 to 670,000 connects in 10 s (one client container) with no connect
  error; the daemon kept accepting.
- **Idle:** a connection that sends nothing was closed by the daemon after 30.0 s.
- **Combined (churn, 100 held connections and 2 MiB lines at once):** `status` still answered afterwards.
- **`status` after every scenario:** `ok` in all 10 checks of each run.
- **Sync kept running:** sync rounds continued every 14 to 16 s through the flood (7 rounds between the
  start of the run-2 flood and its end, `sync_ms` 800 to 1,450).
- **Memory:** resident size at rest 66 MB before the flood and 76 to 83 MB after it; `VmHWM` did not move
  from the startup value, so the flood never reached the startup peak.
- **Logs:** run 2 produced 13 JSON lines (2,678 bytes) in the window, 5 of them the throttled
  "agent connection refused or closed" lines (their `suppressed` counters carried 184, 11, 1010 and 92
  held-back refusals): the throttle of ADR-0017 holds, and a flood does not fill the 10 MiB x 3 rotation.
- **Example agent container:** `agent status` completed under `--memory 32m --memory-swap 32m`, so the
  256 MiB limit of the `agent` service has room.

## What this does not show

- **No payment was made** (no funds): the memory of building and proving a payment is not measured, nor
  is the memory of a 10 MiB merchant body held in a response (no merchant ran). The 1.5 GiB limit rests on
  the measured 521 MiB peak, the measured 66 to 83 MB at rest, and ADR-0017's bound for the bodies (UNVERIFIED:
  a bound, not a measurement). A `pay_and_fetch` flood against a real merchant is still open.
- **The first sync here covered 357 blocks.** A wallet restored from an older birthday scans more; the block
  cache is in memory in batches of 1000 blocks, and its peak on a long scan was not measured.
- **Flooding came from one client container**, one uid, over a Docker named volume on Docker Desktop (WSL2).
  A native Linux socket, other kernels and a flood that also saturates the CPU may behave differently.
- **Only the container shape was run.** The systemd unit's `MemoryMax=`, `MemorySwapMax=` and `TasksMax=`
  were checked for syntax with `systemd-analyze verify` (no complaint other than the missing binary) but
  the unit was not started here; the figures were measured in the container with the same binary. An OOM
  kill at the limit was not provoked.
- **Not measured:** CPU (no `cpus` limit was set, see ADR-0024), the Windows named-pipe path, `--tor`.
- Hardware and virtualisation: one machine (above). Numbers are one sample of each scenario per run;
  two runs agree on every count that is a limit and differ only where timing decides (the `busy`/reset split).
