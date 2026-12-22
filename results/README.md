# Results

Raw benchmark outputs. Every number quoted in docs, ADRs or posts points to a file here, to a txid in [../docs/PROOF.md](../docs/PROOF.md), or to a dated research note that lists its raw samples; known exceptions include the "no proof" rows of the [index in PROOF.md](../docs/PROOF.md#index-roadmap-phases-and-exit-criteria). That index covers the roadmap, README, AUDIT and MAINNET-READINESS, not the ADRs or posts, where some measurements have no file here (for example the unlock timings in ADR-0008). Single-run numbers (for example broadcast → mined ≈ 36 s, n=1) are only in the Phase 0 research note, not in a file here.

## Files

`<unix-time>-<benchmark>-<label>.json` — one file per run, containing raw samples, medians and provenance (git commit (short HEAD hash; uncommitted changes are not recorded); CPU model, threads, OS, build profile). Medians are recomputable from the raw `*_ms` arrays.

`*-transcript.txt`: live runs (isolation attack demo, Tor check). Each one has a header saying what it shows and what it does not. The first isolation demo transcript (`*phase4-demo-transcript.txt`) was recorded on WSL2 before ADR-0023 and is not evidence for a native-Linux deployment.

`20261124T1326Z-native-linux-demo-transcript.txt`: the isolation attack demo on native Linux (#32), recorded on a Vercel Sandbox microVM (Ubuntu 26.04.1, kernel 6.18.56, own kernel, not WSL), built from cc80b33 (`git archive` of origin/main, release build). 20 PASS, 0 FAIL, exit 0; every precondition line CHECK. Its only header is what the run printed: three comment lines at the top and the exit code at the end. What it does not show: a production or bare-metal host (in the maintainers' assessment, not tested by the demo, root on that host is reachable by the sandbox provider's control plane and not by the agent account); a long-lived deployment (the sandbox was removed after the run); the systemd unit or Docker Compose (the daemon ran from `run-demo.sh`). Two environment steps were taken outside the scripts: `/usr/local/bin` was chowned to root and the data dir was created by hand (the setup defect, fixed in 9a215bd; the built source cc80b33 predates that fix). A4 (the repeated-payment loop check) differs from the WSL2 run: the fresh wallet's note split ran in the same 24 h window and its fee ceiling counts against the budget (I-098), so 100,000 of the 150,000-zat budget was used after the one paid request and attempt 1 was already `budget_exhausted`. The transcript shows the 100,000 total and 75,000 for the merchant; that the other 25,000 is the split's fee ceiling is inferred by subtraction (the transcript does not print the split).

`20261120T0115Z-gate2-cipherpay-transcript.txt`: gate 2, one paid x402 payment on testnet against CipherPay's open-source middleware (`@cipherpay/x402`, git f9b944af) and a self-hosted CipherPay facilitator (cipherpay-api, git 0f2f1fa2), all local in Docker (`demo/gate2-cipherpay/run.sh`, DEMO ONLY). The facilitator read the chain through our explorer shim over lightwalletd, not through its own explorer; not an isolation demonstration.

`20261222T1112Z-proof-txid-recheck.txt`: read-only lookup of every txid in [../docs/PROOF.md](../docs/PROOF.md), with its height. Its header says what it does not show.

`check-proof.sh`: checks, offline, that every `results/` file, relative link, txid and invariant PROOF.md cites exists, and that every file here is cited there. It does not check heights, Actions runs or anchors. Run it after changing PROOF.md or adding a file here: `results/check-proof.sh`. A txid added later needs its own lookup row in the re-check file, or the script fails. CI does not run it.

Files not described on this page (systemd unit, Tor, birthday sync, reproducible build, playground, pending-store cost, post-quantum handshakes, aws-lc size) are listed in PROOF.md next to the claim each one supports.

## Proving benchmark (`zenvoy-bench`)

```sh
cargo build --release -p zenvoy-bench
target/release/zenvoy-bench --label <machine-label> --samples 5 --key-samples 3
```

Method:
- **Circuit:** post-NU6.3 (`BundleVersion::ironwood_v3()`), native, multithreaded (orchard default features), release build.
- **`key_build_ms`:** fresh `ProvingKey::build` each sample. In the daemon this is paid once per process (zcash_primitives caches it), and zenvoyd pre-warms it at startup.
- **`prove_ms`:** `Bundle::create_proof` with a warm key on a `BundleType::DEFAULT` bundle (outputs padded with dummy spends to ≥ 2 actions — the shape of a 1-input/2-output payment). The first sample is reported separately (`prove_first_ms`).
- n ≥ 5 proof samples, ≥ 3 key-build samples per run.

## What these numbers do not show

- End-to-end payment latency (note selection, signing, serialization, broadcast, mining) — see the Phase 0/1 results and txids for those.
- Behavior on other CPUs, under thermal throttling, or single-threaded/WASM builds (Konclave's prove-poc, a DeegaLabs project read 2026-11-11, unversioned, measures WASM; not comparable).
- Variance across machines: one label = one machine.

## Summary of runs

| Date (UTC) | Label | Key build median | Prove median (2 actions) | File |
|---|---|---|---|---|
| 2026-11-11 | i7-8750H-wsl2 (6c/12t) | 2,130 ms | 1,715 ms | [1794400688-prove-i7-8750H-wsl2.json](1794400688-prove-i7-8750H-wsl2.json) |

Interpretation: the Phase 0 figure (prove+sign ≈ 4.0 s per payment, each payment a fresh process) ≈ key build (~2.1 s) + proof (~1.7 s) + signing/assembly. A long-running daemon with a pre-warmed key pays only the proof per payment.

## Tor latency (`bench/tor_latency.py`, issue #19)

```sh
python3 bench/tor_latency.py --bin target/release/zenvoyd --label <machine-label> --samples 5
```

Throwaway unfunded wallet; `run --once` rounds (clearnet, Tor cold with the Arti state deleted, Tor warm) and `agent fetch` through a running daemon (first request per host, then repeats). Process start is included in fetch times.

| Date (UTC) | Label | Tor bootstrap cold / warm | Sync round clearnet / Tor | HTTPS fetch first clearnet / Tor | Repeat clearnet / Tor | File |
|---|---|---|---|---|---|---|
| 2026-11-11 | i7-8750H-wsl2 | 7,394 / 287 ms | 764 / 5,045 ms | 122 / 3,048 ms | 29 / 2,571 ms | [1794425676-tor-latency-i7-8750H-wsl2.json](1794425676-tor-latency-i7-8750H-wsl2.json) |

What it does not show: a paid x402 payment over Tor (that needs a public merchant); other networks or relays (Tor latency varies a lot run to run: cold bootstrap ranged 6.8–18.6 s); mainnet.

## Agent API flood and daemon memory (Compose, live)

[20261119T2030Z-agent-api-flood.md](20261119T2030Z-agent-api-flood.md): the ADR-0017 limits exercised against a running daemon in the Compose deployment, with the daemon's memory by phase (the unlock is the peak: 521 MiB at scrypt work factor 19, 1,033 MiB at 20; 67 MiB at rest) and an OOM kill at unlock under a deliberately low limit. It names what it does not show (no payment, no merchant body, one machine). The throwaway client is [20261119T2030Z-agent-api-flood-client.rs](20261119T2030Z-agent-api-flood-client.rs).

## End-to-end payment time on testnet (gate 2 setup, internal)

[20261120T1032Z-e2e-payment-time.md](20261120T1032Z-e2e-payment-time.md): 20 paid x402 requests from zenvoyd to CipherPay's middleware and a self-hosted facilitator (`demo/gate2-cipherpay/run.sh ... watch fund latency`), with t0..t7 per run in [20261120T1032Z-e2e-payment-time.json](20261120T1032Z-e2e-payment-time.json). Medians after broadcast: 1.2 s to mempool sight, 20.5 s to the first block seen, 22.4 s to the facilitator's decision (p90 44.3 s); buyer side t0 -> t3 median 3.5 s (AMD Ryzen 7 5700X3D, Docker Desktop on WSL2). It names what it does not show (one endpoint, clearnet, local seller and facilitator, testnet blocks faster than the target, 1-confirmation request-driven facilitator, no 0-conf acceptance, n=20).
