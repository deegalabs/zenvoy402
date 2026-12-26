# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

**Zenvoy402** is a local-first Rust daemon (`zenvoyd`) that lets AI agents pay HTTP 402 / x402 paywalls with **shielded Zcash (Ironwood pool)**. The property this project is built around (see the [ecosystem research](docs/research/2026-11-10-competitive-analysis.md)):

> A hijacked agent with shell access **cannot read the spending key, raise spend limits, reset the spend ledger, or redirect payments** — because those live behind an OS-level boundary (a separate service user), not behind code the agent can bypass.
>
> This holds under a deployment requirement (ADR-0023): the agent runs under its own account, separate from the operator's login account, with no path to root (no sudo or doas rights, no control of a container runtime) and no access to the daemon's logs; the daemon, unit and scripts are installed from a tree only root can write; and the host is native Linux, not WSL.

Everything else (x402 v2, CipherPay-compatible wire format, memo-bound anti-replay, Tor, concurrent payments) supports that thesis. Scope is deliberately narrow: **payments only** — no multi-chain, swaps, GUI wallet.

**Status:** see [docs/roadmap.md](docs/roadmap.md) for what is done and what is open, and [docs/AUDIT.md](docs/AUDIT.md) for the evidence behind each claim. Zenvoy402 is **buyer side only** (holds spending keys, decides whether to pay); seller-side code (mock merchant) exists only for demos. [spikes/](spikes/) holds throwaway code that must never be imported into the product. Follow-ups live as GitHub issues (labels: dependencies, security, tech-debt, privacy): when you defer something, open an issue rather than leaving a TODO.

Measured baseline to design against (i7-8750H under WSL2, see [results/](results/) and [docs/PROOF.md](docs/PROOF.md)): proving-key build ≈ 2.1 s **once per process** (zenvoyd pre-warms it at startup), proof ≈ 1.7 s per 2-action payment, prove+sign ≈ 1.8 s with a warm key, broadcast → mined ≈ 36 s (n=1), full-tx memo decryption 60–73 ms (n=2), transaction size 9,166 bytes for 21 of the 27 transactions in [docs/PROOF.md](docs/PROOF.md) that the Phase 0 spike or `zenvoyd` built, and 12,322 to 18,634 bytes for the other six, note splits among them (funding transactions not counted; sizes from [results/20261222T1112Z-proof-txid-recheck.txt](results/20261222T1112Z-proof-txid-recheck.txt)). Never quote the old "4.0 s" figure without saying it included key build.

## Non-negotiable project rules

- **English only** for everything that enters the repo: code, comments, docs, ADRs, file/folder names, commit messages, PR titles/bodies, issues.
- **AI disclosure**: a commit prepared with the help of an AI tool carries a `Co-Authored-By:` trailer naming the AI system and its version; a commit written by hand carries none; never add a "Generated with …" line. The author is the person who directed and reviewed the work and is solely responsible for it. Pull requests state AI use (tool, scope, reviewer, automated reviews run). Detail in [CONTRIBUTING.md](CONTRIBUTING.md#ai-use); Claude Code adds the trailer by default and [.claude/settings.json](.claude/settings.json) leaves that default on, so do not override it; with any other tool, add the trailer by hand.
- **Conventional Commits, small and frequent** (`feat(guard): …`, `docs: …`): commit each logical step as soon as it builds and its tests pass; push at milestones. Commit author: the person who directed and reviewed the change, under their own identity. Details in [CONTRIBUTING.md](CONTRIBUTING.md).

## Working mindset

- **Adversarial first.** Before making something work, ask how an attacker breaks it. Three hostile actors: the LLM/agent (prompt injection, hallucination), the network (surveillance, rogue merchants), the dependency tree (supply chain). Validate the unhappy paths, not just the happy path.
- **Proof before adjective.** Never call anything "secure", "fast", "private", or "production-ready" without evidence: a passing adversarial test, a measured benchmark (ms, on stated hardware), or a testnet/mainnet txid. Write the evidence next to the claim.
- **Verify ecosystem facts before asserting them.** The Zcash stack moves fast (Orchard was closed by NU6.3 in July 2026). When a decision depends on an external fact (crate version, protocol detail, upgrade status, behavior of other projects), check the primary source and record source + date. Mark anything unverified as UNVERIFIED.
- **Every architectural decision gets an ADR** in [docs/adr/](docs/adr/) (copy [docs/adr/template.md](docs/adr/template.md)): what was chosen, what was rejected, and the security trade-off. Superseding a decision = new ADR, never silently editing the old one.
- **Challenge shallow solutions**, including the maintainers' and your own. Surface architectural gaps before coding.
- Prefer compatibility with existing ecosystem standards over inventing new ones; extend, don't fork.

## Security invariants (every change must preserve these)

1. **The agent never reaches secrets.** Spending keys/seeds are never passed via env vars, CLI args, IPC payloads, logs, error messages, or files readable by the agent's OS user. Key material is encrypted at rest, unlocked by a human at daemon start, held in `secrecy`/`zeroize` types (`ZeroizeOnDrop`), and never `Clone`d into plain `String`s.
2. **Policy is immutable from the agent side.** The IPC/API surface exposes no command that changes limits, allowlists, or pins. Policy files are owned by the service user and read-only to everyone else.
3. **Fail closed.** Missing/corrupt ledger, policy, or wallet state → refuse to pay. Never silently reset counters, never silently fall back to a mock or to a transparent address.
4. **Every spend path goes through the guard.** No code path builds a transaction without a guard decision.
5. **Payee pinning.** A domain may only pay its pinned Unified Address, within per-resource and per-call price caps; a 402 with a different `payTo` is blocked.
6. **Mainnet is opt-in and explicit**; default network is testnet.

These are design goals until each has a test in the adversarial suite — then they are claims. Track coverage in [docs/threat-model.md](docs/threat-model.md).

## Rust standards

- No `unwrap()`, `expect()`, `panic!`, or unchecked indexing outside tests. Libraries use `thiserror` typed errors; `anyhow` only at binary edges.
- Async on `tokio`; design for graceful cancellation (no orphaned tasks holding locks or secrets).
- Lean dependency tree: justify every new crate (maintenance, audit status, transitive weight). Run `cargo deny` / `cargo audit` before adding.
- Error messages are actionable for developers but never leak secrets, amounts-per-merchant history, or other metadata.
- Structured logs (JSON option) with secrets and payment metadata redacted by type, not by convention.

## Commands

Toolchain is pinned via [rust-toolchain.toml](rust-toolchain.toml) (rustup installs it on first use).

Linux is the reference platform (ADR-0007). On Windows, build and run inside **WSL2** (native Windows builds need the MSVC Build Tools). Keep the target dir on the Linux filesystem: building on a mounted Windows drive (`/mnt/c/...`) is slow. WSL2 is fine for development, but the isolation claim is not made for it (ADR-0023).

Every agent and every worktree builds in its own `CARGO_TARGET_DIR`: a shared target dir mixes sources across worktrees, because the crates have the same names in each and dep-info paths are relative. Example: `export CARGO_TARGET_DIR=$HOME/.cache/zenvoy-target-<worktree>`.

```sh
cargo build --workspace
cargo test --workspace                                   # all tests (offline)
cargo test -p zenvoy-keystore wrong_passphrase           # single test: -p <crate> <name substring>
cargo test -p zenvoyd --test no_secret_leak              # adversarial secret-leak integration tests
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
cargo deny check                                         # licenses, advisories, bans, sources (deny.toml)
```

[deny.toml](deny.toml) carries seven reviewed advisory exceptions (age's crypto-bigint path we don't use, bundled SQLite CVE mitigated by the 0700 data dir, unmaintained basic-toml, Arti's rsa Marvin path a Tor client never uses, unmaintained `paste` proc macro, unmaintained `humantime` via Arti, curve25519-dalek's nightly-only AVX-512 backend via Arti and age, paired with a `[bans]` entry that fails on any curve25519-dalek other than 4.1.3 or ≥ 5.1.0) — re-review them whenever age, Arti or the Zcash crates are bumped; never add an exception without a reason. Arti (+234 crates, 503 → 737) arrives via `zcash_client_backend`'s `tor` feature and pins its version.

Workspace lints deny `unwrap`/`expect`/`panic`/`todo`/`unsafe` in non-test code ([Cargo.toml](Cargo.toml), [clippy.toml](clippy.toml)). Integration-test helper files need `#![allow(clippy::unwrap_used)]`. CI: [.github/workflows/ci.yml](.github/workflows/ci.yml) (build+test, fmt, clippy, cargo-deny, SDK tests, Docker smoke test; CI runs on pull requests (Linux only) and by hand (adds macOS and Windows), not on pushes to `main`, tags or a schedule; docs-only changes skip the Rust jobs; rules and the new-job checklist in [CONTRIBUTING.md](CONTRIBUTING.md#ci), issue #42).

Running the daemon (testnet, data in `~/.zenvoy/testnet`):

```sh
zenvoyd init          # creates keystore.age; passphrase typed twice (TTY, or 2 stdin lines when piped)
zenvoyd backup        # shows mnemonic, terminal only
zenvoyd run           # unlock, create account on first run, sync every 15 s, keep 4 notes ≥ 1,000,000 zats
zenvoyd --tor run     # same, with lightwalletd + merchants over in-process Tor (Arti, state in <dir>/tor); no clearnet fallback (ADR-0013)
zenvoyd status        # no passphrase
zenvoyd address       # fresh Orchard-receiver UA (receives land in Ironwood)
zenvoyd split --notes 4 --min-note-zats 1000000
zenvoyd send --url https://<allowlisted-host>/<path> --to <pinned utest1…> --zats <n> --memo "<text>"   # guard-checked; operator-only manual payment
zenvoyd policy-check                      # validate policy.toml, print its summary and sha256 (deny-all by default; written and accepted by init)
zenvoyd policy-accept --sha256 <hex>      # operator-only, daemon stopped; run/send/split spend only under the last accepted policy (ADR-0039)
zenvoyd ledger verify                     # verify HMAC chain, print 24h usage
zenvoyd ledger export --out <new-file> [--since <ts>] [--format csv|json]   # operator-only, daemon stopped; read-only; ledger rows + classified wallet spends to a new 0600 file; exit 2 = unauthorised spend (ADR-0037)
zenvoyd ledger repair                     # operator-only; verifies the chain, removes an incomplete last line left by a crash (ADR-0021)
zenvoyd ledger reset --confirm-budget-reset   # operator-only; refuses while the daemon runs, carries an engaged pause (ADR-0021); moves old ledger and pending.json aside (wallet-observed spends of the last 24 h still count, #8)
zenvoyd pending discard --confirm-may-pay-again   # operator-only; refuses while the daemon runs; moves pending.json aside (a retry of those requests pays again; ADR-0021 amendment 2026-11-23)
zenvoyd pause --reason "<why>" / zenvoyd resume   # kill switch (passphrase); recorded in the ledger
sudo zenvoyd --dir /var/lib/zenvoy/testnet unlock-service   # start deploy/systemd/zenvoyd.service and hand it the passphrase once (ADR-0014)
zenvoy-bench --label <machine> --samples 5    # staged proving benchmark → results/*.json
zenvoyd agent status | fetch [--dry-run] <https-url>   # agent-side client of the local API (needs `zenvoyd run`)
```

Testnet funds: paste the `utest1…` address into <https://faucet.testnet.valargroup.dev> (0.125 TAZ per request, one per IP address every 24 hours). Last tried 2026-12-24: it paid, txid `c3db5f9d7928e749b24b28271bef9169864df3dad04e466689780372681f9006`. It is a third-party service and needs only the address. `zcash-faucet` 1.2.1 from npm, used in older transcripts, stopped working when NU8 activated on testnet (#284).

## Architecture (see ADRs for rationale)

Implemented crates:
- [crates/zenvoy-keystore](crates/zenvoy-keystore) — age/scrypt-encrypted mnemonic; `Passphrase`, `UnlockedSeed` (zeroizing, redacted `Debug`); exclusive 0600 file creation (ADR-0008).
- [crates/zenvoy-wallet](crates/zenvoy-wallet) — librustzcash wrapper: open/migrate DB, create account (birthday = tip − 100, rounded down to a 10,000-block bucket, ADR-0015), sync via in-memory block cache, status/note counts, `build_payment` / `build_split` (propose → derive USK → prove → sign), `broadcast`. No policy decisions here.
- [crates/zenvoy-guard](crates/zenvoy-guard) — `Policy` (policy.toml), `Ledger` (HMAC-chained ledger.jsonl), `Guard::evaluate` → `Reservation` → `commit`/`release`, `authorize_internal` (ADR-0010). Pure logic + one file; time is passed in (`now`) so tests control the clock.
- [crates/zenvoy-x402](crates/zenvoy-x402) — pure x402 v2 types + strict Zcash `exact` client profile + memo-binding extension ([docs/spec/x402-zcash-client.md](docs/spec/x402-zcash-client.md)).
- [crates/zenvoyd](crates/zenvoyd) — operator CLI and daemon. Modules: `flow` (pay_and_fetch orchestration behind `Fetcher`/`Payer` traits — test new flow behavior there with fakes), `service` (the single task that owns the `Wallet` and seed; payments, status and sync rounds go through its `WalletHandle`), `http` (merchant fetchers: https-only reqwest, or Tor with one isolated circuit per host), `ipc` (JSON-lines socket/named-pipe server + client, ADR-0011), `pending` (the pending-payment store, `pending.json`: a paid request retried later, also after a restart, presents the same proof instead of paying again, until the entry expires; loaded after the ledger and checked against it before ready, ADR-0030). `open_guard` must succeed before any spend; guard decisions happen before network access.

Inside `zenvoyd run` all wallet access goes through the `service` task. Operator one-shot commands (`send`, `split`, `status`) still open their own connection — don't run them against a live daemon's wallet while it is paying.

Target architecture:

```
 agent process (untrusted, OS user A)          zenvoyd (trusted, OS user B / separate container)
 ┌───────────────────────────┐   local IPC   ┌──────────────────────────────────────────────┐
 │ SDK / CLI / MCP adapter   │──────────────▶│ api ─▶ guard ─▶ wallet ─▶ lightwalletd (Tor) │
 │ (holds NO secrets)        │◀──────────────│         │        │                           │
 └───────────────────────────┘  pay_and_fetch │      ledger   key store (encrypted, zeroized) │
                                              │ x402 client ─▶ merchant (HTTPS, Tor)          │
                                              └──────────────────────────────────────────────┘
```

The isolation claim is made for the separate service user only; the container shapes are outside it until they are reviewed again.

Demo (DEMO ONLY code, never product):
- [demo/merchant](demo/merchant) — x402 v2 seller: HTTPS with a local demo CA, memo-bound nonce per challenge, verification by trial decryption with its UFVK, hostile `/rogue` and `/pricey` routes.
- [demo/local-playground.sh](demo/local-playground.sh) — one-user playground behind [docs/QUICKSTART-testnet.md](docs/QUICKSTART-testnet.md): `setup` / `start` / `address` / `try` / `mcp` / `info`, data in `~/.zenvoy-playground`, merchant on :443 (the guard pins hosts without ports, so non-443 merchants are refused). No isolation by design. Don't edit the script while a `start` is running: bash reads scripts lazily.
- [demo/setup-isolation.sh](demo/setup-isolation.sh) + [demo/run-demo.sh](demo/run-demo.sh) — reference isolated deployment (ADR-0012) and the PASS/FAIL attack demo; run as root on native Linux from a root-owned clone (ADR-0023; WSL is fine for trying it but outside the claim), with `SRC_TARGET=<root-owned release dir>` and `PASSFILE=…`; the scripts refuse when the preconditions they can check are false. WSL wipes `/run` and regenerates `/etc/hosts` on restart; run-demo.sh recreates both. The native-Linux run (#32), its host and its limits are recorded in README.md and [docs/AUDIT.md](docs/AUDIT.md); transcript: [results/20261124T1326Z-native-linux-demo-transcript.txt](results/20261124T1326Z-native-linux-demo-transcript.txt), built from cc80b33 (it does not cover later builds). The earlier WSL2 run is outside the claim.
- systemd: `StandardInput=` also applies to `ExecStartPre=`, so the unit must have none (it would eat the one-shot passphrase); test the unit with demo-independent names (see results/*systemd-unit-transcript.txt).
- The ledger holds an exclusive lock: operator commands (`pause`, `send`, `ledger verify`, …) fail with "in use" while `zenvoyd run` is live — use `kill -USR1 <pid>` to pause a running daemon.

Request lifecycle: agent calls `pay_and_fetch(url)` → zenvoyd fetches → on 402 parses `PAYMENT-REQUIRED` → guard checks, in order, the kill switch, HTTPS, allowlist (host, then the domain's optional path and method scope), payee pin, price caps, the wallet cross-check gate, the policy expiry, rate limit and budgets (ADR-0010) → wallet builds Ironwood tx with memo nonce → broadcast → retry with `PAYMENT-SIGNATURE {txid}` → response returned to agent. The agent never sees keys, policy internals, or raw tx data.

## Verified ecosystem facts (as of 2026-11-10, crate versions 2026-12-19 — re-verify if stale)

- **NU6.3 "Ironwood"** activated 2026-07-28 at block 3,428,143 (ZIP 258). Orchard is exit-only; new shielded outputs go to the Ironwood pool (same Orchard protocol/Halo 2, separate tree/nullifiers; note plaintext lead byte 0x03, ZIP 2005).
- **NU7** activated on mainnet 2026-11-06 at block 3,543,405 (testnet: 4,465,026 per `zcash_protocol` 0.11; NU8 is in `zcash_protocol` 0.12). Target block time is now **25 s** (was 75 s); v4 transactions (and thus Sprout) disabled; 60% of fees go to a reserve. Ironwood remains the shielded pool for new notes.
- **ZIP 2009** (ZIP 317 Revision 2, status Proposed; zcash/zips 5c2b8b4e, read 2026-12-06): the wallet marginal fee is 1,000 zats per logical action from block 3,590,000 (mainnet) / 4,465,026 (testnet), chosen by the transaction's target height; 5,000 below. librustzcash ships it from `zcash_primitives` 0.32 / `zcash_client_backend` 0.26 and the wallet uses upstream's `StandardFeeRule::Zip317` (ADR-0038 amendment 2026-12-19). A 2-action testnet payment at 2,000 zats was mined on 2026-12-06 ([docs/PROOF.md](docs/PROOF.md)).
- librustzcash releases in use (the NU8 set, crates.io, 2026-12-19, #243): `zcash_client_backend` 0.26.0, `zcash_client_sqlite` 0.24.0, `zcash_keys` 0.18.1, `zcash_protocol` 0.12.1, `zcash_primitives` 0.32.1, `zcash_proofs` 0.32.0, `zcash_address` 0.15.1, `orchard` 0.17.0; MSRV 1.91. `zcash_address` 0.15 decodes the ZIP 273 post-quantum P2SH item (written only in Revision 2 addresses, read also beside an Orchard item in Revision 0); the policy loader refuses a pin carrying it, and any Revision 2 pin (#211, I-205). Ironwood is wired through proposals, input selection, fees and scanning (no `ironwood` feature flag; it rides on `orchard`). `create_proposed_transactions` still takes Sapling provers, so Sapling params are needed. Upstream [librustzcash#2617](https://github.com/zcash/librustzcash/issues/2617) (Ironwood in the shared pool test suite) is open; #2630 is closed (checked 2026-12-26).
- De facto Zcash x402 format: CipherPay `scheme: "exact"`, `network: "zcash:mainnet" | "zcash:testnet"`, amount in zatoshis, payload `{txid}`, x402 v2 headers. Upstream PR x402-foundation/x402#1634 is open and unreviewed (as of 2026-11-28). It has **no request binding** (our memo-nonce extension fills this).
- Use **lightwalletd** endpoints; Zaino not yet reliable for wallet serving. lightwalletd exposes `GetMempoolTx` / `GetMempoolStream`.
- Details and sources: [ecosystem research](docs/research/2026-11-10-competitive-analysis.md).

## Docs map

- [docs/roadmap.md](docs/roadmap.md) — phases and exit criteria
- [docs/threat-model.md](docs/threat-model.md) — actors, assets, attacks, mitigation status
- [docs/adr/](docs/adr/) — architecture decision records
- [docs/research/](docs/research/) — dated, sourced research notes
- [docs/INVARIANTS.md](docs/INVARIANTS.md) — numbered invariants (I-xxx) ↔ tests ↔ attacks; add a row whenever you add a guarantee
- [docs/AUDIT.md](docs/AUDIT.md) — guide for external reviewers (scope, risk-ordered review map, evidence, known weaknesses); [docs/MAINNET-READINESS.md](docs/MAINNET-READINESS.md) — open mainnet blockers
- [docs/MIGRATIONS.md](docs/MIGRATIONS.md) — what an operator must change, or know, when a change refuses a configuration that loaded before
- [docs/PROOF.md](docs/PROOF.md) — testnet txids behind every on-chain claim
- [docs/GLOSSARY.md](docs/GLOSSARY.md) — shared DeegaLabs terms (operator, agent, merchant, allowlist, kill switch)
- [docs/QUICKSTART-testnet.md](docs/QUICKSTART-testnet.md) — hands-on testnet walkthrough (playground, faucet, agent scenarios, Claude Code over MCP)
- [docs/API.md](docs/API.md) — agent API methods, examples, error codes; [docs/spec/](docs/spec/) — x402 client profile
- [results/](results/) — raw benchmark JSON + method and "what this does not show"
