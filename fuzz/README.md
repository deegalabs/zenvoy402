# Fuzzing the hostile-input parsers

Targets (libFuzzer via `cargo-fuzz`), each with an oracle beyond "does not panic":

| Target | Parser | Oracle |
|---|---|---|
| `x402_challenge` | `PAYMENT-REQUIRED` / `PAYMENT-RESPONSE` header text | selected option satisfies the strict profile |
| `x402_memo` | `extra.memoBinding` | nonce charset/length, memo text exact |
| `policy` | `policy.toml` text, `normalize_host` | accepted policy keeps its ordering rules |

This crate is **not** a workspace member (`[workspace]` in its manifest), so the pinned stable
toolchain and CI never build it. cargo-fuzz needs nightly:

```sh
cargo install cargo-fuzz            # once
cd fuzz
cargo +nightly fuzz run x402_challenge -- -max_total_time=60
cargo +nightly fuzz run x402_memo      -- -max_total_time=60
cargo +nightly fuzz run policy         -- -max_total_time=60
```

Crashing inputs land in `fuzz/artifacts/<target>/`; turn each into a regression test in the
owning crate before fixing. `fuzz/corpus` and `fuzz/artifacts` are git-ignored.

Status: the manifest and targets were written without a nightly toolchain available, so they
were only type-checked (`cargo check --manifest-path fuzz/Cargo.toml` on stable) and have not
been fuzzed yet. Targets not included yet (IPC line reader, `parse_url`, ledger open) are
tracked in #41.

Supply chain: `fuzz/` has its own lockfile, which the root `cargo deny check` in ci.yml does
not see. The daily advisories workflow runs a second step against it
(`cargo deny --manifest-path fuzz/Cargo.toml check advisories`, verified locally; the
`manifest-path` input of cargo-deny-action itself has not been exercised on GitHub). Licenses,
bans and sources are not checked for the fuzz tree.
