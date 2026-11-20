# Fuzzing the hostile-input parsers

Five targets (libFuzzer via `cargo-fuzz`). Each is one line that calls an entry function in
[`oracles.rs`](oracles.rs), where its oracle lives (beyond "does not panic"):

| Target | Parser | Oracle |
|---|---|---|
| `x402_challenge` | `PAYMENT-REQUIRED` / `PAYMENT-RESPONSE` header text (also fed as the JSON behind it) | the selected option satisfies the strict profile |
| `x402_memo` | `extra.memoBinding` | nonce charset/length, memo text exact |
| `policy` | `policy.toml` text, `normalize_host` | an accepted policy keeps its ordering rules |
| `url_host` | the URL of an agent request, and the guard's view of its host | no userinfo or delimiter in the host; guard and `url` crate (reqwest) read the same host |
| `ipc_line` | one request line of the agent API (`crates/zenvoyd/src/wire.rs`) | refusals echo the request id; accepted URLs go on through the URL parser |

The decision and what was rejected: [ADR-0025](../docs/adr/0025-test-tooling-fuzzing-and-properties.md).

This crate is **not** a workspace member (`[workspace]` in its manifest), so the pinned stable
toolchain never builds it for a normal build. cargo-fuzz needs a nightly from after 2025-06-15
(the guard uses `std::fs` file locking); CI uses `nightly-2026-11-18`:

```sh
cargo install cargo-fuzz --locked --version 0.13.2   # once
cd fuzz
mkdir -p corpus/x402_challenge && cp seeds/x402_challenge/* corpus/x402_challenge/
cargo +nightly-2026-11-18 fuzz run x402_challenge -- -max_total_time=60
```

Copy the seeds into `corpus/` first: libFuzzer writes the inputs it finds into the corpus
directory, and `seeds/` must stay the small committed set (do not pass it on the command line).

Seed corpus: `seeds/<target>/` (committed, small). Crash inputs land in `artifacts/<target>/`
(git-ignored); do not fix a crash without saving its input first: copy it to
`regressions/<target>/` in the same change that fixes the parser. `corpus/` is git-ignored.

## The same code on the stable toolchain

`crates/zenvoyd/tests/fuzz_corpus.rs` includes `oracles.rs` and `wire.rs` by path and replays
`seeds/` and `regressions/` through the same entry functions, so `cargo test --workspace` fails
when a parser regresses, without a nightly build. `wire.rs` must keep no `crate::` imports.

## Supply chain

`fuzz/` has its own lockfile and [`deny.toml`](deny.toml). The deny job in `ci.yml` checks it
(advisories, licenses, bans, sources) and the daily advisories workflow checks its advisories.
`libfuzzer-sys` is `(MIT OR Apache-2.0) AND NCSA`; NCSA is allowed in this tree only.
