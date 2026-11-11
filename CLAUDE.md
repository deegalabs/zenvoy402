# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

**Zenvoy402** is a local-first Rust daemon (`zenvoyd`) that lets AI agents pay HTTP 402 / x402 paywalls with **shielded Zcash (Ironwood pool)**. The one property that sets it apart (see [docs/research/2026-11-10-competitive-analysis.md](docs/research/2026-11-10-competitive-analysis.md)):

> A hijacked agent with shell access **cannot read the spending key, raise spend limits, reset the spend ledger, or redirect payments** — because those live behind an OS-level boundary (separate service user / container), not behind code the agent can bypass.

Everything else (x402 v2, CipherPay-compatible wire format, memo-bound anti-replay, Tor, concurrent payments) supports that thesis. Scope is deliberately narrow: **payments only** — no multi-chain, swaps, GUI wallet.

**Status (2026-11-10):** Phases 0–2 done (see [docs/roadmap.md](docs/roadmap.md)). Next: Phase 3 (x402 v2 client + local agent API). GitHub: private repo `deegalabs/zenvoy402` (DeegaLabs organization; the maintainer operates through the personal account `dayanebismark`); follow-ups live as issues (labels: dependencies, security, tech-debt, privacy) — when you defer something, open an issue rather than leaving a TODO. [spikes/](spikes/) holds throwaway code that must never be imported into the product.

Measured baseline to design against (i7-8750H): prove+sign ≈ 4.0 s per payment, broadcast → mined ≈ 36 s, full-tx memo decryption 73 ms, constant 9,166-byte v6 transactions.

## Non-negotiable project rules

- **English only** for everything that enters the repo: code, comments, docs, ADRs, file/folder names, commit messages, PR titles/bodies, issues. (Conversation with the maintainer may be in Portuguese.)
- **No AI attribution**: never add `Co-Authored-By: Claude …` or "Generated with Claude Code" to commits or PRs. Enforced in [.claude/settings.json](.claude/settings.json); do not override it.
- Commit or push only when asked. Commit author: Dayane Bismark.

## Working mindset

- **Adversarial first.** Before making something work, ask how an attacker breaks it. Three hostile actors: the LLM/agent (prompt injection, hallucination), the network (surveillance, rogue merchants), the dependency tree (supply chain). Validate the unhappy paths, not just the happy path.
- **Proof before adjective.** Never call anything "secure", "fast", "private", or "production-ready" without evidence: a passing adversarial test, a measured benchmark (ms, on stated hardware), or a testnet/mainnet txid. Write the evidence next to the claim.
- **Verify ecosystem facts before asserting them.** The Zcash stack moves fast (Orchard was closed by NU6.3 in July 2026). When a decision depends on an external fact (crate version, protocol detail, upgrade status, competitor behavior), check the primary source and record source + date. Mark anything unverified as UNVERIFIED.
- **Every architectural decision gets an ADR** in [docs/adr/](docs/adr/) (copy [docs/adr/template.md](docs/adr/template.md)): what was chosen, what was rejected, and the security trade-off. Superseding a decision = new ADR, never silently editing the old one.
- **Challenge shallow solutions**, including the maintainer's and your own. Surface architectural gaps before coding.
- Prefer compatibility with existing ecosystem standards over inventing new ones; extend, don't fork.

## Security invariants (every change must preserve these)

1. **The agent never reaches secrets.** Spending keys/seeds are never passed via env vars, CLI args, IPC payloads, logs, error messages, or files readable by the agent's OS user. Key material is encrypted at rest, unlocked by a human at daemon start, held in `secrecy`/`zeroize` types (`ZeroizeOnDrop`), and never `Clone`d into plain `String`s.
2. **Policy is immutable from the agent side.** The IPC/API surface exposes no command that changes limits, allowlists, or pins. Policy files are owned by the service user and read-only to everyone else.
3. **Fail closed.** Missing/corrupt ledger, policy, or wallet state → refuse to pay. Never silently reset counters, never silently fall back to a mock or to a transparent address.
4. **Every spend path goes through the guard.** No code path builds a transaction without a guard decision (competitors failed exactly here).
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

Toolchain is pinned via [rust-toolchain.toml](rust-toolchain.toml) (rustup installs it on first use; the machine had no default toolchain at setup).

On the maintainer's Windows machine, build and run inside **WSL2 Ubuntu** (native Windows lacks MSVC Build Tools; Linux is the reference platform per ADR-0007). From Git Bash, prefix with `MSYS_NO_PATHCONV=1` or paths get mangled:

```sh
MSYS_NO_PATHCONV=1 wsl.exe -d Ubuntu -- bash -lc 'cd /mnt/c/Users/daygo/Projects/zenvoy402 && cargo build --workspace'
```

Use a Linux-side target dir (`export CARGO_TARGET_DIR=/root/zenvoy-target/ws`) — building on `/mnt/c` is slow.

```sh
cargo build --workspace
cargo test --workspace                                   # all tests (offline)
cargo test -p zenvoy-keystore wrong_passphrase           # single test: -p <crate> <name substring>
cargo test -p zenvoyd --test no_secret_leak              # adversarial secret-leak integration tests
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
cargo deny check                                         # licenses, advisories, bans, sources (deny.toml)
```

[deny.toml](deny.toml) carries three reviewed advisory exceptions (age's crypto-bigint path we don't use, bundled SQLite CVE mitigated by the 0700 data dir, unmaintained basic-toml) — re-review them whenever age or the Zcash crates are bumped; never add an exception without a reason.

Workspace lints deny `unwrap`/`expect`/`panic`/`todo`/`unsafe` in non-test code ([Cargo.toml](Cargo.toml), [clippy.toml](clippy.toml)). Integration-test helper files need `#![allow(clippy::unwrap_used)]`. CI: [.github/workflows/ci.yml](.github/workflows/ci.yml) (Linux/macOS/Windows build+test, fmt, clippy, cargo-deny).

Running the daemon (testnet, data in `~/.zenvoy/testnet`):

```sh
zenvoyd init          # creates keystore.age; passphrase typed twice (TTY, or 2 stdin lines when piped)
zenvoyd backup        # shows mnemonic, terminal only
zenvoyd run           # unlock, create account on first run, sync every 15 s, keep 4 notes ≥ 1,000,000 zats
zenvoyd status        # no passphrase
zenvoyd address       # fresh Orchard-receiver UA (receives land in Ironwood)
zenvoyd split --notes 4 --min-note-zats 1000000
zenvoyd send --url https://<allowlisted-host>/<path> --to <pinned utest1…> --zats <n> --memo "<text>"   # guard-checked; operator path until Phase 3
zenvoyd policy-check                      # validate policy.toml (deny-all by default; written by init)
zenvoyd ledger verify                     # verify HMAC chain, print 24h usage
zenvoyd ledger reset --confirm-budget-reset   # operator-only; moves old ledger aside
```

Testnet funds: `npx zcash-faucet <utest1…>` (Argon2id PoW). The Valar faucet failed post-NU7 when tested.

## Architecture (see ADRs for rationale)

Implemented crates:
- [crates/zenvoy-keystore](crates/zenvoy-keystore) — age/scrypt-encrypted mnemonic; `Passphrase`, `UnlockedSeed` (zeroizing, redacted `Debug`); exclusive 0600 file creation (ADR-0008).
- [crates/zenvoy-wallet](crates/zenvoy-wallet) — librustzcash wrapper: open/migrate DB, create account (birthday = tip − 100), sync via in-memory block cache, status/note counts, `build_payment` / `build_split` (propose → derive USK → prove → sign), `broadcast`. No policy decisions here.
- [crates/zenvoy-guard](crates/zenvoy-guard) — `Policy` (policy.toml), `Ledger` (HMAC-chained ledger.jsonl), `Guard::evaluate` → `Reservation` → `commit`/`release`, `authorize_internal` (ADR-0010). Pure logic + one file; time is passed in (`now`) so tests control the clock.
- [crates/zenvoyd](crates/zenvoyd) — operator CLI + daemon loop (sync → status → note management, ADR-0009). `open_guard` must succeed before any spend; guard decisions happen before network access.

Each CLI invocation currently opens its own SQLite connection; when the agent API lands (Phase 3) all wallet access must go through one owner task.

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

Planned crates (names may change via ADR):
- `zenvoy-x402` (Phase 3) — x402 v2 wire types (`PAYMENT-REQUIRED` / `PAYMENT-SIGNATURE` / `PAYMENT-RESPONSE`), CipherPay `exact` / `zcash:<net>` scheme, memo-binding extension. Pure, no I/O.
- `zenvoy-ipc` (Phase 3) — local API protocol (Unix socket / Windows named pipe), the only surface the agent sees.
- `demo/` (Phase 4) — mock merchant (verifies via UIVK + memo nonce) and attack scenarios for the video.

Request lifecycle: agent calls `pay_and_fetch(url)` → zenvoyd fetches → on 402 parses `PAYMENT-REQUIRED` → guard checks domain pin, price caps, daily budget, ledger → wallet builds Ironwood tx with memo nonce → broadcast → retry with `PAYMENT-SIGNATURE {txid}` → response returned to agent. The agent never sees keys, policy internals, or raw tx data.

## Verified ecosystem facts (as of 2026-11-10 — re-verify if stale)

- **NU6.3 "Ironwood"** activated 2026-07-28 at block 3,428,143 (ZIP 258). Orchard is exit-only; new shielded outputs go to the Ironwood pool (same Orchard protocol/Halo 2, separate tree/nullifiers; note plaintext lead byte 0x03, ZIP 2005).
- **NU7** activated on mainnet 2026-11-06 at block 3,543,405 (testnet: 4,465,026 per `zcash_protocol` 0.11). Target block time is now **25 s** (was 75 s); v4 transactions (and thus Sprout) disabled; 60% of fees go to a reserve. Ironwood remains the shielded pool for new notes.
- librustzcash current releases (crates.io, 2026-11-10): `zcash_client_backend` 0.25, `zcash_client_sqlite` 0.23, `zcash_protocol` 0.11, `zcash_primitives`/`zcash_proofs` 0.31, `orchard` 0.16; MSRV 1.89. Ironwood is wired through proposals, input selection, fees and scanning (no `ironwood` feature flag; it rides on `orchard`). `create_proposed_transactions` still takes Sapling provers, so Sapling params are needed. Open issues (#2617, #2630) → Phase 0 spike.
- De facto Zcash x402 format: CipherPay `scheme: "exact"`, `network: "zcash:mainnet" | "zcash:testnet"`, amount in zatoshis, payload `{txid}`, x402 v2 headers. Upstream PR x402-foundation/x402#1634 is open/unreviewed. It has **no request binding** (our memo-nonce extension fills this).
- Use **lightwalletd** endpoints; Zaino not yet reliable for wallet serving. lightwalletd exposes `GetMempoolTx` / `GetMempoolStream`.
- Details and sources: [docs/research/2026-11-10-competitive-analysis.md](docs/research/2026-11-10-competitive-analysis.md).

## Docs map

- [docs/roadmap.md](docs/roadmap.md) — phases and exit criteria
- [docs/threat-model.md](docs/threat-model.md) — actors, assets, attacks, mitigation status
- [docs/adr/](docs/adr/) — architecture decision records
- [docs/research/](docs/research/) — dated, sourced research notes
