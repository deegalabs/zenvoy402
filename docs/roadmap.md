# Roadmap

Each phase ends with **evidence**, not a feeling of done. Mainnet is opt-in and not ready (see [MAINNET-READINESS.md](MAINNET-READINESS.md)); every claim here rests on testnet evidence. Where the proof of each result and exit criterion is, and which have none: [PROOF.md](PROOF.md#index-roadmap-phases-and-exit-criteria). Status updated 2026-12-14.

## Phase 0 — Ironwood spend spike (de-risk first) — ✅ DONE 2026-11-10

Result: PASS — [phase0 results](research/2026-11-10-phase0-results.md). Key numbers: prove+sign ≈ 4.0 s median in a fresh process (includes the ≈ 2.1 s proving-key build; ≈ 1.8 s with a warm key, see [PROOF.md](PROOF.md)), broadcast → mined ≈ 36 s, memo recovered by recipient in 73 ms.

Goal: prove the chosen wallet library can receive and **spend** from the Ironwood pool on testnet.

- Throwaway binary using `zcash_client_backend` / `zcash_client_sqlite` (the latest Ironwood-capable releases on 2026-11-10: 0.25 / 0.23).
- Create wallet → receive testnet ZEC → send Ironwood→Ironwood with a 512-byte memo → confirm.
- Measure: sync time, proof generation time per action, end-to-end broadcast latency (state hardware).

Exit: testnet txid(s) recorded, numbers recorded, ADR-0004 moved from Proposed to Accepted (or alternative chosen).

## Phase 1 — Daemon and wallet core — ✅ DONE 2026-11-10

Result: workspace (`zenvoy-keystore`, `zenvoy-wallet`, `zenvoyd`), 17 tests incl. 5 adversarial secret-leak tests, ADR-0008/0009. Testnet evidence: payment from a separate wallet received (`7d53e16a…2795`); daemon auto-split into 4 notes (`f67ef445…6ba1`) and stayed synced for ~9 min; 4 back-to-back payments in 31 s (`6afff179…`, `5fae205d…`, `4578694a…`, `e0547366…`), 5th rejected with insufficient balance. CI workflow written (it now runs on pull requests, Linux only, and by hand on macOS and Windows; [CONTRIBUTING.md](../CONTRIBUTING.md#ci), #42).

- Cargo workspace, CI matrix (Linux, macOS, Windows), `cargo deny`, clippy `-D warnings`.
- `zenvoyd`: background sync worker, encrypted key store with human unlock at start, zeroization.
- Note management: split balance into N spendable notes so payments do not block on change confirmation.

Exit: `zenvoyd` stays synced on testnet; key never appears in env, args, logs (tested); concurrent-spend capacity measured.

## Phase 2 — Guard (policy + ledger) — ✅ DONE 2026-11-10

Result: `zenvoy-guard` (ADR-0010) wired into every spend path (`send`, `split`, daemon auto-split). 32 unit + 9 process-level fail-closed tests. Live testnet: payments `5ed13c9d…a866` and `84feef0b…5a40` approved and committed; payee swap, unlisted domain and budget overrun denied; `ledger verify` OK. CI was green on Linux/macOS/Windows at the end of Phase 2 (as of 2026-11-10).

- Policy: per-call cap, per-resource price cap, daily budget, domain allowlist, per-domain `payTo` pinning.
- Append-only, tamper-evident ledger; fail closed on missing/corrupt state.
- Adversarial unit/property tests for every rule.

Exit: guard test suite green, including deletion/corruption/replay cases.

## Phase 2.5 — Alignment with sibling projects — ✅ DONE 2026-11-11

After reviewing the DeegaLabs projects konclave, stellar-402-spendguard and cronos-shield (unversioned; 2026-11-11): operator kill switch and policy-change audit (ADR-0010 amendment), staged proving benchmark (key build 2.1 s once vs proof 1.7 s per payment, `results/`), proving-key pre-warm in the daemon (split prove+sign 8.8 s → 1.8 s, `0f9832bd…`), INVARIANTS / PROOF / GLOSSARY / CONTRIBUTING / PR checklist, Conventional Commits, license holder "Zenvoy402 contributors".

Carried into Phase 3: decision log with a stable `type` + `human_readable` field, two-tier errors (coarse to the agent, detailed to the operator), read-only budget check endpoint, API.md with copy-paste examples (a separate INTEGRATION.md was never written; the SDK and MCP READMEs and the quickstart cover it).

## Phase 3 — x402 client and local API — ✅ DONE 2026-11-11 (with one item moved to Phase 4)

Result: `zenvoy-x402` (strict client profile + memo-binding extension, docs/spec/x402-zcash-client.md), `pay_and_fetch` flow, single wallet owner (closes #5), https fetcher, socket/named-pipe agent API with `pay_and_fetch` / `check` / `status` (`check` was later removed in favour of `pay_and_fetch` with `dry_run`, #79, [API.md](API.md#versioning)), `zenvoyd agent` reference client, ADR-0011, docs/API.md. Live testnet session: status, check allowed/denied, free fetch passthrough, http refusal over the 0600 socket.

**Moved to Phase 4:** the paid end-to-end against a merchant. No public CipherPay testnet endpoint was found (as of 2026-11-13, ADR-0002; on 2026-12-23 CipherPay's documentation describes a hosted testnet for registered merchants, against which no payment has been made, see the ADR's amendment of that date), and a meaningful test needs a seller that issues x402 v2 challenges over HTTPS and verifies by trial decryption — that is the Phase 4 mock merchant.

Original plan:

- x402 v2 client compatible with CipherPay `exact` / `zcash:testnet` (scheme document read 2026-11-11, docs/spec/x402-zcash-client.md).
- Memo-binding extension: spec in `docs/spec/`, optional, backward compatible (falls back to plain txid).
- Local IPC API (`pay_and_fetch`, `status`) + thin SDK (Python/TypeScript) holding no secrets.

Exit: pays a real CipherPay-style testnet endpoint and the mock merchant.

## Phase 4 — Isolation proof and demo — ✅ DONE 2026-11-11

Result: demo merchant (`demo/merchant`, HTTPS, x402 v2 challenges with memo-bound nonces, verification by trial decryption with its viewing key only, single-use nonces/txids, hostile routes), isolated reference deployment (`demo/setup-isolation.sh`: daemon user `zenvoy`, agent user in `zenvoy-agents`, 0660 socket in a setgid dir), ledger lock + SIGUSR1 kill switch, ADR-0012. `demo/run-demo.sh` on testnet: **all 20 checks passed** on WSL2 ([transcript](../results/20261111T1407Z-phase4-demo-transcript.txt), paid `b8350d4f…49f2`), and again on native Linux on 2026-11-24 (#32, [transcript](../results/20261124T1326Z-native-linux-demo-transcript.txt), recorded on a Vercel Sandbox microVM (Ubuntu 26.04.1, kernel 6.18.56, own kernel, not WSL), built from cc80b33; in the maintainers' assessment, not tested by the demo, root on that host is reachable by the sandbox provider's control plane and not by the agent account; paid `5f529d7e…89ac`; the repeated-payment loop check (A4) got `budget_exhausted` from attempt 1, because the fresh wallet's note split counted in the same 24 h budget) — paid end-to-end, key/policy/ledger/process-memory access denied to the agent, payee swap and 10× price refused, replayed txid rejected by the merchant, payment loop cut by the budget, kill switch via SIGUSR1.

Not done here (issues): video recording (needs a human at the keyboard), macOS/Windows isolation runs (#16). Docker packaging (#14, ADR-0016/0020) and systemd hardening (#15, ADR-0014) were done later in Phase 5; the Docker deployment has hardening checks in CI but no attack transcript.

Original plan:

- Packaging: daemon as separate OS user / container; agent as unprivileged user / container.
- Attack scenarios executed against Zenvoy402: read key, raise limit, reset ledger, rogue `payTo`, replayed txid, payment loop.
- Mock merchant verifying via UIVK + memo nonce.
- Published benchmarks and demo video.

Exit: every attack scenario fails with a logged guard/OS denial; video recorded.

## Phase 5 — Post-POC — engineering block ✅ CLOSED 2026-11-11

Tor (Arti) on agent and lightwalletd paths, MCP thin adapter, mainnet hardening, prepaid-session model, installers, external audit, forum thread, ZCG application.

Progress (2026-11-11):
- **Done:**
  - pinned toolchain (#4);
  - Python/TypeScript SDKs (#11);
  - MCP adapter (#12);
  - hardening tests for I-007, I-041, I-057 and I-058 (#9, #10, #13);
  - `--allow-mainnet` opt-in plus [MAINNET-READINESS.md](MAINNET-READINESS.md);
  - ledger-truncation cross-check against wallet-observed spends (#8);
  - Tor via Arti with `--tor` (ADR-0013, live transcript in results/);
  - hardened systemd unit with a one-shot human unlock (#15, ADR-0014, live transcript in results/);
  - coarse wallet birthday (#7, ADR-0015);
  - Tor latency benchmark (#19, opt-in kept) and a paid payment under the systemd unit;
  - audit guide ([AUDIT.md](AUDIT.md));
  - reproducible Linux release artifacts with SHA256SUMS (provenance attestation needs a public repo or a paid plan);
  - isolated Docker Compose deployment with a CI smoke test (#14, ADR-0016); Linux is the only platform with demonstrated isolation (#16 deferred).
- **Open, no maintainer input needed:** a paid payment over Tor against a public merchant (#19), verified Sapling-params download (#6), dependency advisories (#1, #2, #3, #17, #18, #66).
- **Waiting for the maintainer:** external audit, forum thread, ZCG application, mainnet go/no-go ([MAINNET-READINESS.md](MAINNET-READINESS.md)), first release tag, repository visibility (enables provenance attestation).
- **Out of scope for now:** prepaid sessions (#23, closed as research; #168 holds the design), installers, macOS/Windows isolation (#16).
- **Closed later:** IPC connection and rate limits (#21, ADR-0017) and settling reservations interrupted by shutdown (#22) are closed issues; [AUDIT.md](AUDIT.md) states what they leave bounded.

## After Phase 5 (status 2026-12-14)

**Shipped** (each with its ADR; tests and invariants in [INVARIANTS.md](INVARIANTS.md)):
- agent API error contract with `retryable` and `owner_action` (ADR-0029, status Proposed);
- deployment self-test `zenvoyd doctor`, platform, accounts, operator, files, trust and unit sections (ADR-0028; the memory and logs sections are not built; open in #34 and #103);
- pending payments kept across restarts, so a retried request presents its proof instead of paying again until the entry expires (ADR-0030);
- the guard's clock held to the wallet's chain view (ADR-0031);
- merchant connections only to publicly routable addresses (ADR-0034);
- mainnet refused when the start-up facts show no boundary (ADR-0036);
- `zenvoyd ledger export` with every wallet spend classified (ADR-0037, status Proposed);
- the running daemon pauses itself on a wallet spend the guard did not authorise (#186, ADR-0010 amendment 2026-12-15);
- the ZIP 2009 fee priced at the target height (ADR-0038);
- policy changes pay nothing until the operator accepts them (ADR-0039);
- hybrid post-quantum TLS key exchange to lightwalletd and merchants (the Tor paths read from the dependencies, not measured), and Ironwood-only funding (ADR-0040, ADR-0001 amendment 2026-12-08).

**Open, by issue:**
- isolation claim wording (#31), macOS and Windows isolation (#16), mainnet boundary evidence (#170);
- CI restore and cost (#42), doctor follow-ups (#34, #103);
- move Orchard and Sapling funds into Ironwood (#221), restore and withdraw (#35);
- Tor default (#19), privacy defaults (#37), upstream post-quantum work (#211);
- dependency advisories (#1, #2, #3, #17, #18, #66) and verified Sapling parameters (#6);
- the rest of the open issues on GitHub (labels: dependencies, security, tech-debt, privacy).

