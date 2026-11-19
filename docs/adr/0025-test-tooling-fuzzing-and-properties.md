# ADR-0025: Fuzzing the hostile-input parsers, and the property and contract tests around the guard

- **Status:** Accepted
- **Date:** 2026-11-19
- **Related:** [ADR-0002](0002-x402-wire-format.md) (wire format fixtures), [ADR-0010](0010-guard-policy-and-ledger.md) (guard), [ADR-0011](0011-agent-api-and-payment-flow.md) (agent API), issue #41

## Context

Five parsers read text an untrusted party chooses: the x402 challenge header (a rogue merchant), the memo-binding extension inside it (same), the URL of an agent request and the host in it (the agent), one request line of the agent API (the agent) and `policy.toml` (the operator, but a corrupt file must fail closed). Before this ADR they had example tests and, for the x402 and policy parsers, proptest properties; the first three fuzz targets existed but had never been run (written without a nightly toolchain). The wallet-spend query behind the guard's cross-check was tested on an empty database and on two hand-written rows. The guard's stateful rules (budgets, release, rate limit, denial cap, payee pin, ledger chain) had example tests only.

## Decision

- **Fuzzing: cargo-fuzz (libFuzzer) in `fuzz/`**, a crate outside the workspace with its own `Cargo.lock` and `deny.toml`. Five targets: `x402_challenge`, `x402_memo`, `policy`, `url_host`, `ipc_line`. Each is one line that calls an entry function in `fuzz/oracles.rs`; every entry function checks an oracle beyond "does not panic" (the selected x402 option satisfies the strict profile; an accepted policy keeps its ordering rules; the host the guard decides on is the host the `url` crate, which reqwest uses, reads from the same string; a refused request line echoes the id it was given).
- **One copy of each entry function, two runners.** `fuzz/oracles.rs` is also included by path in `crates/zenvoyd/tests/fuzz_corpus.rs`, which replays the seed corpus (`fuzz/seeds/<target>/`) and every saved crash input (`fuzz/regressions/<target>/`) on the pinned stable toolchain in the normal test job. A regression in a parser fails `cargo test --workspace` without a nightly build. A test also asserts that seeds reach the accept paths, because a corpus that only hits early returns replays green and proves nothing (the first policy seed was refused for a missing `max_fee_zats` and the replay passed anyway).
- **The agent's request parser moved to `crates/zenvoyd/src/wire.rs`** (`parse_request`, `parse_url`, `UrlTarget`): `zenvoyd` is a binary crate, so nothing outside it can call a function inside it. `wire.rs` has no `crate::` imports and is included by path by the fuzz crate and the replay test, so the fuzzers run the code the daemon runs. `ipc.rs` now takes the parsed request instead of reading JSON fields itself; the error messages and ids are unchanged. `flow.rs` re-exports `parse_url` and `UrlTarget`.
- **CI:** a `fuzz` job in `ci.yml` builds every target on a dated nightly (`nightly-2026-11-18`) and runs each for 60 s from the seed corpus, uploading `fuzz/artifacts` on a failure; the deny job also checks the fuzz tree.
- **Properties:** `crates/zenvoy-guard/tests/guard_properties.rs` applies random sequences of guard operations to a real guard and ledger and compares with a model after every step (I-135, I-136).
- **Contract test:** `zenvoy-wallet`'s tests write sends into a wallet database the way zcash_client_sqlite 0.23 stores them (external output, change linked to a received note, note split, received funds, expired and unmined transactions, a multi-recipient send, Ironwood and Orchard pools) and assert what `outgoing_since` returns (I-137).

## Alternatives rejected

- **A stable-only fuzzer (proptest with huge case counts, or `arbitrary`-driven tests).** No coverage guidance: proptest already runs on the parsers and finds shallow bugs; the point of libFuzzer is the deep ones. Kept as a complement, not a substitute.
- **cargo-afl or honggfuzz.** Both need more setup (an external fuzzer binary or system libraries) than libFuzzer, which `libfuzzer-sys` builds itself; no benefit for text parsers this size.
- **Making `zenvoyd` a library plus a binary** so the fuzz crate can depend on it. The correct long-term shape, but it moves every module out of `main.rs` and collides with every open change to the daemon. The by-path include of one self-contained file costs one rule (no `crate::` imports in `wire.rs`) and is checked by the build of both runners.
- **Fuzzing `Api::handle` end to end.** It needs a wallet, a guard and a merchant client behind it, and the parts that fetch or pay are not parsers. The framing (`read_bounded_line`: size bound, invalid UTF-8) stays covered by the deterministic tests of ADR-0017 (I-061) and is not fuzzed.
- **An unpinned `nightly` in CI.** A new nightly can break the build for reasons unrelated to the change; the dated nightly is bumped on purpose. The nightly before 2025-06-15 cannot build the guard (it uses `std::fs` file locking, stable only from Rust 1.89), so the fuzz crate needs a nightly from after that.
- **A seed corpus checked in as the whole corpus.** The grown corpus (thousands of inputs) is not committed: it is large, it changes every run, and the seeds are what the replay test needs. `fuzz/corpus` stays git-ignored.

## Security and privacy trade-offs

- A fuzz target finds crashes and oracle violations in the time it runs. 60 s per target in CI is a smoke test, not coverage; it is the same code path on every push, not a proof of absence. No claim here beyond the executions listed below.
- The fuzz crate adds `libfuzzer-sys` (license `(MIT OR Apache-2.0) AND NCSA`; the NCSA part is LLVM's libFuzzer source, allowed in `fuzz/deny.toml` only), and `url` and `base64` (both already in the product tree through reqwest, so no new crate version reaches the product). The fuzz lockfile has about 78 packages, none of which ships. `cargo-fuzz` (0.13.2, installed with `--locked` in CI only) is a build tool.
- `crates/zenvoyd` gains a dev-dependency on `url` for the replay test (already in the product lockfile; one line in `Cargo.lock`).
- Refactoring the request parser touches the agent-facing surface. The move is mechanical and the existing `ipc` and `flow` tests (97 in `zenvoyd`) pass unchanged; the fuzz corpus now also pins the messages and ids a refused line gets.

## Consequences

- A crash input is saved in `fuzz/regressions/<target>/` by the same change that fixes it, and the replay test then keeps it fixed on every push.
- The property tests replicate the 24 h window rule (`ts > now - 24 h`) in their model, so they check consistency, bounds and exact release, not that the window is 24 h; the example tests pin the window.
- The wallet fixture is hand-written rows (as the status fixture of I-132 is). A bump of `zcash_client_sqlite` may require updating it; a real wallet-built send (testnet or a faucet-funded run) is the stronger evidence and is not part of CI.
- Fuzz numbers, one 60 s run per target from `fuzz/seeds` (AMD Ryzen 7 5700X3D, nightly 2026-11-18, 2026-11-19): `x402_challenge` 1,133,542 executions (18.6k/s), `x402_memo` 2,798,390 (45.9k/s), `policy` 832,473 (13.6k/s), `ipc_line` 3,019,052 (49.5k/s), no crash and no oracle failure; `url_host` stopped on its first finding after about 190 executions (below). One run on one machine says little about what longer runs would find.
- **Open: `url_host` has a finding.** Within a second the target found `https://xn--ttp--8a0m/`: the guard accepts the host (letters, digits and hyphens) while the `url` crate refuses the label as invalid punycode. The client cannot fetch such a URL, so this fails closed and is not a bypass; whether the oracle should treat a client refusal as acceptable, or the guard should refuse `xn--` labels that are not valid punycode, is a decision for the maintainers. Until then the CI job runs the target with `continue-on-error`, and the crash input is not in `fuzz/regressions`.
