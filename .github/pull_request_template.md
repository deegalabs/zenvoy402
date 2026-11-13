## What and why

<!-- One paragraph. Link the issue/ADR. -->

## Evidence

<!-- Tests added/changed, benchmark results file, testnet txids. "None" is a valid answer only for docs-only PRs. -->

## AI use

<!-- Tool, scope (code, tests, docs, PR text), who reviewed it, and which automated reviews or audits were run. "None" if no AI tool was used. -->

## Checklist

- [ ] `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` pass
- [ ] `cargo deny check` passes (any new exception has a reason and an issue)
- [ ] No secret (seed, passphrase, key, raw tx with spend authority) can reach logs, errors, URLs, IPC responses or files outside the keystore
- [ ] Every new spend path goes through the guard; failure modes fail closed
- [ ] No `unwrap`/`expect`/`panic` in non-test code; new dependencies justified
- [ ] Docs updated (CLAUDE.md, ADR, threat model, INVARIANTS, GLOSSARY) where behavior changed
- [ ] Deferred work filed as issues
- [ ] English only; Conventional Commit messages; `Co-Authored-By` trailer on commits prepared with AI
