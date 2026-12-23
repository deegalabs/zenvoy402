# Proof

On-chain evidence for claims made in this repository. All transactions are on **Zcash testnet** (post-NU7). Verify a txid with any testnet explorer or with lightwalletd `GetTransaction`. No explorer link is given: on 2026-11-18 `testnet.zcashexplorer.app/transactions/<txid>` and `/tx/<txid>` answered HTTP 403 (they answered 404 on 2026-11-12), and `blockexplorer.one/zcash/testnet/tx/<txid>` answered 200 for a real and for an all-zero txid, so it could not be confirmed to resolve a transaction.

Every txid below was looked up again on 2026-12-22 with one lightwalletd server, read-only, and found in the block at its height: [../results/20261222T1112Z-proof-txid-recheck.txt](../results/20261222T1112Z-proof-txid-recheck.txt). That shows that the transaction exists and where it was mined. It does not show payee, amount, fee, memo, pool or timing; those rest on the source named in the row. Heights marked † were not recorded at the time and come from that lookup.

This page has three parts: the transactions, an [index by roadmap phase](#index-roadmap-phases-and-exit-criteria), and an [index of claims in other documents](#index-claims-in-readme-audit-and-mainnet-readiness).

## Transactions

| Date | Claim | txid | Mined at | Source |
|---|---|---|---|---|
| 2026-11-10 | Faucet payment to an Orchard-receiver UA lands in the **Ironwood** pool | `e3272f26b6ee50aae1578214efc465471a577b19c25c1594892f67e12f2ec534` | 4,606,165 | Phase 0 |
| 2026-11-10 | First Ironwood→Ironwood spend with memo (librustzcash 0.25/0.23) | `2c5c8bd0768f11973ba22595fb8bdd6fe7769956f5bf12d8d8fb1f46c5737666` | 4,606,176 | Phase 0 |
| 2026-11-10 | Proving samples 1 to 3 (memo payments) | `2a0a38c192ede36132c4faac79d909356dde00552774ca0c5c0b6220324161b4`, `58c411451563c100feae48d859cec69ac8999c2f868b00234975026859a93e8d`, `06872cd028b1e12c0374633696e81ed560fce01408b69f6445178e45c7529fc0` | 4,606,183 / 187 / 188 | Phase 0 |
| 2026-11-10 | Payment between two **separate** wallets (spike → zenvoyd) | `7d53e16a40a6da6053ce67dcb4e7ca4ab27a694fb93a94ca2d944a2686392795` | 4,606,305 † | Phase 1 |
| 2026-11-10 | Daemon automatically split its balance into 4 notes | `f67ef445f53e78ae6397944e6316a8098f4b09112091900592559e545e2e6ba1` | 4,606,315 † | Phase 1 |
| 2026-11-10 | 4 back-to-back payments in 31 s (5th rejected: insufficient balance) | `6afff179bb1d07bae7fe3d2090cb49d12f627492fc489bb0ec5b26e1598fe1d3`, `5fae205d33deea55906a3a2a57dc3ebd67c49996b7032df0ed992c238d66c08c`, `4578694af2bc47c2d0728dfc4d97d7a5797384cc5af8c02336fa1c43850d5a0a`, `e0547366fcc126a6b7e981d5f77546fc4052739e29217bc513c77bc6a9cc9c55` | 4,606,331 to 333 | Phase 1 |
| 2026-11-10 | Recipient (separate wallet) decrypted memo `x402:v1:nonce=c0ffee04 concurrency test` in 60 ms | `e0547366fcc126a6b7e981d5f77546fc4052739e29217bc513c77bc6a9cc9c55` | 4,606,333 | Phase 1 |
| 2026-11-10 | Guard-approved payments to an allowlisted, payee-pinned domain (payee swap, unlisted domain and budget overrun were denied in the same run) | `5ed13c9de57ef0f30923fb71d27aa93304cd6c1d63ec8a0cc34a96ce634da866`, `84feef0bc6de8029dff61565b5eabb358138f29e2ccf34fa05cc8bc3f0f45a40` | 4,606,465 † | Phase 2 |
| 2026-11-11 | Split proved+signed in 1,842 ms with a pre-warmed proving key (vs 8,830 ms cold in Phase 1) | `0f9832bdffd08d9115194b5fabf044d9749a009eac870003f7ece3a6e4532f94` | 4,608,148 † | Phase 2.5 |
| 2026-11-11 | **Paid end-to-end x402 on testnet**: agent (separate OS user) → zenvoyd → demo merchant, verified by trial decryption with a memo-bound nonce; the agent's forged `PAYMENT-SIGNATURE` header was ignored | `b8350d4f7b29b114cf10e016c19d7dbd78c8b1430d5f63fd6bc4ade381f849f2` | 4,608,336 † | Phase 4, [transcript](../results/20261111T1407Z-phase4-demo-transcript.txt) |
| 2026-11-11 | Same txid replayed with a fresh challenge → merchant answered `402 payment-replayed: txid already used` | `b8350d4f7b29b114cf10e016c19d7dbd78c8b1430d5f63fd6bc4ade381f849f2` | 4,608,336 † | Phase 4 transcript (A6) |
| 2026-11-11 | Earlier demo runs, merchant-verified payments (runs aborted later by script/environment issues, see commit history) | `9db5a617226e2666faedc6b922fdc0cdf757c2dcd0402995810b885c283ebd73`, `25142bbd736e14c2647fe633662d521230c681ca5a79598683ab0db017cfb57c`, `1ba1175c56584e99e31cd0c2404f0a9bd06341bd8f8002faa6e56ddfaf8c8d8d` | 4,608,300 / 4,608,331 † | Phase 4 |
| 2026-11-11 | Faucet funding of the dedicated automated-test wallet | `736966dcabb0774519c0d720f6d888f19d363afc4fe5cd4bd3101e077457970b` | 4,609,121 † | Phase 5 |
| 2026-11-11 | **Paid x402 with zenvoyd under the hardened systemd unit** (MemoryDenyWriteExecute, syscall filter, no capabilities; passphrase via `unlock-service`); prove+sign 1,821 ms; agent as a separate OS user; 10× price refused in the same run | `7fc85684c139c5a4ece149767d4b2f047ce39922fc73fb6ef162e10940f57038` | 4,609,145 † | Phase 5, [transcript](../results/20261111T1940Z-paid-under-systemd-transcript.txt) |
| 2026-11-12 | **Quickstart / local playground**: paid fetch by the `try` script and by the MCP adapter (called through `wsl.exe` as Claude Code on Windows does); payee swap, 10× price, unlisted domain and http refused in the same run. Faucet funding `9120b158b3932f6f993341f206fec9c48b637230e392d2e0502b31c1d33d5242`, daemon split `fb557952db90ae1fd4046240633365a4643cfd281d583849d04ef7e16c7f0214` | `5d6c572b07f1d712062bacffa08e102168385d171c2b2503385968fbb61b41af`, `6a0c0d870b6b09cad8977576d55db0015246fda77198548384c8d533d921227b` | 4,611,590 † | Phase 5, [transcript](../results/20261112T1119Z-local-playground-transcript.txt) |
| 2026-11-20 | **Paid x402 on testnet against CipherPay's open-source code run locally**: challenge from the @cipherpay/x402 middleware (git f9b944af37cd7cdf6288929bcac323fc2390f795, inside our Express wrapper), settled by a self-hosted cipherpay-api (git 0f2f1fa28728197a821b566eff0ee0219a98c7e7), which trial-decrypted the transaction and consumed the txid. The facilitator's chain view came from the public testnet lightwalletd (testnet.zec.rocks) through our DEMO ONLY explorer shim, not from its default explorer; no CipherPay service and no block explorer was contacted. Not an isolation demonstration (Docker Desktop on WSL2). zenvoyd from 6282929; payee swap and 10× price refused, replayed txid refused by the middleware in the same run. Second payment `b0150d334a1101b4dfaa4e617c0bf61ce9e66a158cf58c3e611d4b5b4d96a085` (deadline/reuse check) | `5328146d8778da42d8977e830b7d1a75e883746c4d2d831d646f909106749c08` | 4,641,057 | Gate 2, [transcript](../results/20261120T0115Z-gate2-cipherpay-transcript.txt) |
| 2026-11-24 | **Isolation attack demo on native Linux** (#32), recorded on a Vercel Sandbox microVM (Ubuntu 26.04.1, kernel 6.18.56, own kernel, not WSL), built from cc80b33; 20/20 attack checks PASS, every precondition line CHECK; paid end to end by the agent (separate OS user) through zenvoyd to the demo merchant, the forged `PAYMENT-SIGNATURE` header ignored; in the maintainers' assessment, not tested by the demo, root on that host is reachable by the sandbox provider's control plane and not by the agent account. Throwaway wallet funded by `505cb86e3dfcedc0cbbe8e1fe004c0ec5df414c7b6b5f10aa1b677c023d9f7ca`. A4 (the repeated-payment loop check) differs from the WSL2 run: the fresh wallet's note split ran in the same 24 h window and its fee ceiling counts against the budget (I-098), so 100,000 of the 150,000-zat budget was used after the one paid request and attempt 1 was already `budget_exhausted` | `5f529d7e1f8ca8c6748abd785f2d837fe94d9fb0ec7e6fb9c06733437dbb89ac` | 4,660,636 † | [transcript](../results/20261124T1326Z-native-linux-demo-transcript.txt) |
| 2026-12-06 | **ZIP 2009 fee** (#197, ADR-0038): a guard-checked `zenvoyd send` of 50,000 zats from the branch build (bf35c32) paid a **2,000-zat** fee for 2 actions (ZIP 317 before Revision 2: 10,000) and was mined; the same throwaway wallet's 4-way note split paid 5,000 for 5 actions (before: 25,000). Fees read from the wallet database. Faucet funding `c9f65f72dc07fce1e45ce2c949b7f2ce326c52e9954c1864f4a14399c91565b6`, split `2ee0641374ed07c270a66642bf48e73d8865ac311f60ce0aab6b180cdbf69897` (4,704,396) | `16c3ce37cf8857b3233486ce44d779aac689ece05528f25673f7384cfba31352` | 4,704,402 | #197 |
| 2026-12-19 | **Guard-checked payment after NU8** (#243): `zenvoyd send` of 1,000,000 zats to a pinned unified address, under an accepted policy with one allowlisted domain, pinned to that payee, with one path; `send` does not fetch the URL, so no merchant was contacted. From a debug build of a tree whose `crates/` and `Cargo.lock` are identical to 5bd8788, mined above the testnet NU8 activation height 4,726,000 that `zcash_protocol` 0.12.1 sets, so the transaction needed the NU8 crate set. Fee 5,000 zats, read from the wallet database; the action count of this transaction was not checked, so this row does not by itself show the ZIP 2009 rate (the 2026-12-06 row does). Prove+sign took 43,937 ms in that unoptimised debug build under WSL2, so it is not a benchmark. Faucet funding `1bdc908e7f42e38c7b33a466ecf8e1b86c41054c5a02933951bdade97849c35a` | `ca3758bb2d6e0c3a4a9e1a207ead2e6c0f15e961e8ec78c19644d3775ec7995a` | 4,763,158 | #243 |

Benchmarks (not on-chain) live in [../results/](../results/).

## Index: roadmap phases and exit criteria

One row per result or exit criterion of [roadmap.md](roadmap.md). Read the columns this way:

- **Proof** is one of: a txid of the table above, by its first 8 characters; a file in [../results/](../results/); an invariant (`I-xxx`), whose row in [INVARIANTS.md](INVARIANTS.md) names the tests; or a GitHub Actions run of this repository, by number. A few rows name something else instead: a dated research note, an ADR, or a recount described in the row.
- **no proof** means that the repository holds no txid, file or test for the claim. The claim may still be true; nobody can check it here.
- An invariant marked UNTESTED in INVARIANTS.md is a design goal. It is never given here as a proof.

| Phase | Claim or exit criterion | Proof | What it does not show |
|---|---|---|---|
| 0 | Exit: testnet txids recorded | `e3272f26`, `2c5c8bd0`, `2a0a38c1`, `58c41145`, `06872cd0` | |
| 0 | Exit: numbers recorded (prove+sign ≈ 4.0 s, broadcast → mined ≈ 36 s, memo in 73 ms) | Raw samples in the [Phase 0 note](research/2026-11-10-phase0-results.md) | No file in `results/`. Broadcast → mined and memo are n=1 |
| 0 | ≈ 1.8 s with a warm key | `7fc85684`, `results/20261111T1940Z-paid-under-systemd-transcript.txt` (1,821 ms) | n=1 |
| 0 | Exit: ADR-0004 accepted | Status line of [ADR-0004](adr/0004-wallet-library.md) | |
| 1 | Payment from a separate wallet received; daemon split into 4 notes | `7d53e16a`, `f67ef445` | The lookup shows the transactions, not the note count |
| 1 | Exit: stays synced on testnet (~9 min) | **no proof**: no log of that run was kept | A later run shows repeated sync rounds (`results/20261119T2030Z-agent-api-flood.md`), not this one |
| 1 | Exit: key never in env, args, logs | I-004, I-005, I-006, I-007 | I-007 does not exercise payment building offline |
| 1 | Exit: concurrent-spend capacity measured (4 payments in 31 s) | `6afff179`, `5fae205d`, `4578694a`, `e0547366` (three consecutive blocks) | **no proof** for the 31 s and the rejected 5th payment: no transcript was kept |
| 1 | 17 tests, incl. 5 secret-leak tests | Counted again on 2026-12-22 at commit 083ef8c: same numbers | A count, not a run |
| 1 | CI matrix on Linux, macOS, Windows | Actions run 42934043040 (commit 083ef8c, 2026-11-11, success) | CI runs on pull requests are Linux only now |
| 2 | Exit: guard suite green, incl. deletion, corruption, replay | I-010 to I-023, I-030 to I-034, I-059 (the tests as they are now); Actions run 42935585054 (the suite as it was at the end of the phase) | Some of the tests these rows name were added after that run (for example those of I-034 and I-059) |
| 2 | 32 unit and 9 process-level fail-closed tests | Counted again on 2026-12-22 at commit c429571: same numbers | A count, not a run |
| 2 | Live payments approved | `5ed13c9d`, `84feef0b` | |
| 2 | Payee swap, unlisted domain, budget overrun denied live; `ledger verify` OK | **no proof** for that run: no transcript was kept | Later runs show a payee swap and an unlisted domain refused (`results/20261112T1119Z-local-playground-transcript.txt`) |
| 2 | CI green on Linux, macOS, Windows at the end of the phase | Actions run 42935585054 (commit c429571, 2026-11-11, success) | |
| 2.5 | Key build 2.1 s once, proof 1.7 s per payment | `results/1794400688-prove-i7-8750H-wsl2.json` | One machine |
| 2.5 | Split prove+sign 8.8 s → 1.8 s with pre-warm | `0f9832bd` for the split | **no proof** for the two timings: no file holds them |
| 2.5 | Kill switch and policy-change audit | I-021, I-023; the live kill switch is in both isolation demo transcripts (phase 4) | The SIGUSR1 path (I-060) has no automated test |
| 3 | Strict x402 client, flow, socket API | I-050 to I-058 | |
| 3 | Live session: status, check, free fetch, http refusal over the 0600 socket | **no proof**: no transcript was kept | A later run shows status, a dry-run refusal and an http refusal (`results/20261112T1119Z-local-playground-transcript.txt`) |
| 3 | Exit: pays a CipherPay-style testnet endpoint | `5328146d`, `b0150d33`, `results/20261120T0115Z-gate2-cipherpay-transcript.txt` | CipherPay's code run locally. **no proof** against a public CipherPay endpoint: none was found on 2026-11-13; on 2026-12-23 CipherPay's documentation describes a hosted testnet for registered merchants (<https://cipherpay.app/en/docs/sandbox>), no payment has been made against it, and neither that page nor the x402 page states that x402 is served there |
| 3 | Exit: pays the mock merchant | `b8350d4f`, `5f529d7e` | |
| 4 | Exit: every attack scenario fails | Native Linux: `results/20261124T1326Z-native-linux-demo-transcript.txt` (20 PASS, exit 0; built from cc80b33 of 2026-11-23, later builds not covered). WSL2: `results/20261111T1407Z-phase4-demo-transcript.txt` (20 PASS) | WSL2 is outside the claim (ADR-0023). Limits of the native host: [../results/README.md](../results/README.md) |
| 4 | Exit: benchmarks published | `results/1794400688-prove-i7-8750H-wsl2.json`, `results/20261120T1032Z-e2e-payment-time.md`, `results/20261120T1032Z-e2e-payment-time.json` | One machine each |
| 4 | Exit: video recorded | **no proof**: not recorded | |
| 4 | Isolation on macOS and Windows | **no proof**: not run (#16) | |
| 4 | Isolation of the Docker deployment | **no proof**: hardening checks in CI, no attack transcript | |
| 5 | Tor for lightwalletd and merchants | I-090, I-091, I-092, `results/20261111T1759Z-tor-live-transcript.txt` | Circuit isolation was not observed on the wire |
| 5 | A paid payment over Tor | **no proof**: not done (#19) | |
| 5 | Tor latency benchmark | `results/1794425676-tor-latency-i7-8750H-wsl2.json` | n=5, one machine, no paid payment |
| 5 | Hardened systemd unit with a human unlock | I-072, I-073, `results/20261111T1903Z-systemd-unit-transcript.txt` (17 PASS) | WSL2 only, outside the isolation claim (ADR-0023); debug build |
| 5 | Paid payment under the systemd unit | `7fc85684`, `results/20261111T1940Z-paid-under-systemd-transcript.txt` | WSL2, one payment, demo merchant |
| 5 | Coarse wallet birthday | I-043, `results/20261111T1945Z-birthday-bucket-sync.txt` | Sync cost is n=1 |
| 5 | `--allow-mainnet` opt-in | I-042 | |
| 5 | Ledger-truncation cross-check | I-034 | |
| 5 | Hardening tests | I-007, I-041, I-057, I-058 | |
| 5 | Python and TypeScript SDKs, MCP adapter | Actions run 43043264871 (commit b5c93da, success); live MCP payment `6a0c0d87` | |
| 5 | Reproducible Linux release artifacts | `results/20261111T2130Z-reproducible-build.txt` | One runner image, commit f7de5cf; not across machines, and the release workflow has not run again since the switch to aws-lc |
| 5 | Provenance attestation | **no proof**: not created | |
| 5 | Local playground | `5d6c572b`, `6a0c0d87`, `results/20261112T1119Z-local-playground-transcript.txt` | No isolation by design |
| 5 | Agent API limits against a running daemon | I-061, I-133, `results/20261119T2030Z-agent-api-flood.md`, `results/20261119T2030Z-agent-api-flood-client.rs` | No payment or merchant body in that run |
| 5 | Reservations interrupted by shutdown are settled (#22) | I-024, I-062, I-175 | [AUDIT.md](AUDIT.md) section 6 lists the residual limits and what was reviewed, not tested |
| 5 | External audit, mainnet use, release tag, installers | **no proof**: not done | |
| After 5 | Error contract (ADR-0029) | I-143 | |
| After 5 | `zenvoyd doctor` (ADR-0028) | I-145 to I-160, I-210, I-212 | **no proof** on a native host: not run. [INVARIANTS.md](INVARIANTS.md) says the root-only engine test has not run either |
| After 5 | Pending payments across restarts (ADR-0030) | I-170 to I-175; write cost in `results/20261120T1038Z-pending-store-write-cost.md` | The write cost is not from the reference machine |
| After 5 | Guard clock held to the chain view (ADR-0031) | I-161 | |
| After 5 | Merchant connections only to public addresses (ADR-0034) | I-168 | |
| After 5 | Mainnet refused without a boundary (ADR-0036) | I-189 | |
| After 5 | Ledger export (ADR-0037) | I-199, I-200 | |
| After 5 | Self-pause on an unauthorised spend (#186) | I-211 | |
| After 5 | ZIP 2009 fee (ADR-0038) | I-201, `16c3ce37`, `2ee06413` | Testnet only |
| After 5 | Policy acceptance (ADR-0039) | I-206 | |
| After 5 | Hybrid post-quantum TLS (ADR-0040) | I-207, `results/20261208T1506Z-lightwalletd-pq-handshake-transcript.txt` (zenvoyd), `results/20261208T1137Z-pq-tls-handshake-transcript.txt` (spike client); size cost in `results/20261208T1616Z-aws-lc-release-build-size-and-reproducibility.md` | **no proof** for the Tor paths: read from the dependencies, not measured. zenvoyd was measured against testnet.zec.rocks only, and its merchant client in-process only |
| After 5 | Ironwood-only funding | I-208, I-209 | |

## Index: claims in README, AUDIT and MAINNET-READINESS

Only claims that rest on a transaction, a measurement or a run, and that the table above does not already cover.

| Document | Claim | Proof | What it does not show |
|---|---|---|---|
| [README](../README.md) | Paid x402 works end to end on testnet | `b8350d4f`, `7fc85684`, `5328146d`, `5f529d7e` | Demo sellers or CipherPay's code run locally; no public third-party merchant |
| README | The isolation property, under its deployment requirement | I-070, I-071, I-130, I-131, `results/20261124T1326Z-native-linux-demo-transcript.txt` | One host, one run, one build (cc80b33); later builds not covered |
| README | The quickstart takes about 30 minutes | `results/20261112T1119Z-local-playground-transcript.txt` (11:01 to 11:20 UTC, empty playground directory to paid fetch) | One run, under WSL2, with an incremental build on a machine already set up; **no proof** for the empty machine the quickstart starts from |
| README | No macOS or Windows CI run started by hand in the last 200 runs | Checked again on 2026-12-22 with `gh run list`: no `workflow_dispatch` run of CI among them | A moving window, true on that date. Older pull request and push runs inside it did run macOS and Windows jobs |
| [AUDIT](AUDIT.md) | 1,092 Rust, 36 Python, 30 TypeScript and 34 MCP test functions at a383dba | Counted again on 2026-12-22 at that commit with the grep AUDIT describes: same numbers | A count, not a run |
| AUDIT | systemd unit: 17 checks, exposure 1.2 | `results/20261111T1903Z-systemd-unit-transcript.txt` | WSL2 only, outside the isolation claim; debug build |
| AUDIT | Daemon memory by phase | I-133, `results/20261119T2030Z-agent-api-flood.md` | One machine |
| AUDIT | 16 unread answers measured 0.8 to 0.9 GiB | **no proof**: the figure is stated in ADR-0017 too, with no raw file | |
| AUDIT | Container hardening checks in CI | Actions run 50514933044 (commit d66231b, job `docker`, success) | Not an attack demo |
| [MAINNET-READINESS](MAINNET-READINESS.md) | Payment valid after testnet NU8 | `ca3758bb` | One `zenvoyd send` from a debug build; no merchant contacted |
| MAINNET-READINESS | NU8 date on mainnet | **no proof**: UNVERIFIED there too | |
| MAINNET-READINESS | Any mainnet flow | **no proof**: no mainnet txid exists | |

[../results/check-proof.sh](../results/check-proof.sh) checks that every `results/` file, relative link, txid and invariant this page cites exists. It does not check heights, Actions runs or anchors, nor that a proof supports its claim; a reader has to.
