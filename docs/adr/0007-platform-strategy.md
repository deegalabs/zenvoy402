# ADR-0007: Portable core, Linux as security reference, Docker demo

- **Status:** Accepted
- **Date:** 2026-11-10

**Amendment 2026-11-11:** the reference isolation demo is a plain Linux host with two OS users (ADR-0012, `demo/setup-isolation.sh`) rather than Docker, which was not available on the development machine; the property demonstrated (OS-user separation) is the same. Docker packaging is tracked as an issue.

**Amendment 2026-11-13:** Docker Compose packaging shipped (ADR-0016, #14 closed) as a second deployment, checked by a CI smoke test, not by the attack demo; the reference demo stays the Linux host of ADR-0012. OS-specific code is behind `#[cfg(...)]` blocks except for the `Fetcher` and `Payer` traits in `crates/zenvoyd/src/flow.rs`; the "behind traits" intent above was not carried out. The decision above is otherwise unchanged.

**Amendment 2026-11-19:** the macOS and Windows CI legs no longer run on every pull request; they run on every push to `main` that touches code (a docs-only push skips all Rust jobs), on `v*` tags, weekly and on manual dispatch (issue #42; rules and cost figures in CONTRIBUTING.md#ci). Pull requests run Linux only. Trade-off: a change that breaks macOS or Windows is caught after the merge rather than before it, and `main` can be red on those platforms until fixed; a docs-only push that follows a red run shows green without fixing it. Rejected: dropping the two platforms from CI (loses the build-and-test evidence that the platform table in README.md relies on) and keeping them on PRs (macOS and Windows were 80 of the 109.5 weighted billed minutes of each run, 73%, or $0.45 of $0.625 at GitHub's per-minute rates read on 2026-11-19). The decision above is otherwise unchanged.

## Context

Production agents mostly run on Linux servers/containers; desktop agents (MCP clients) run on macOS and Windows. No reliable share data was found, so we do not pick a single OS. The maintainer develops on Windows.

## Decision

- Single Rust codebase compiling on Linux, macOS, Windows; OS-specific code (IPC transport, key store, service install, user isolation) behind traits.
- CI matrix on all three from the first commit with code.
- Linux is the reference platform for isolation guarantees; the demo ships as Docker Compose (agent container + zenvoyd container).

## Alternatives rejected

- Linux-only: loses desktop agent users.
- Windows-first: weaker reproducibility for reviewers.

## Security and privacy trade-offs

Isolation guarantees are documented per platform; any platform where a guarantee is not yet tested is labelled as such.

## Consequences

Docker must be installed on the dev machine for the demo (not installed as of 2026-11-10).

**Amendment 2026-12-06:** CI no longer runs on pushes to `main`, on `v*` tags or weekly; it runs on pull requests (Linux only) and on manual dispatch (macOS and Windows added), by maintainer decision on cost. Trade-off: a macOS or Windows break shows only when someone runs the workflow by hand; nothing schedules that run. The release workflow is unchanged.
