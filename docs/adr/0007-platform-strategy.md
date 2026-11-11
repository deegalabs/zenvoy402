# ADR-0007: Portable core, Linux as security reference, Docker demo

- **Status:** Accepted
- **Date:** 2026-11-10

**Amendment 2026-11-11:** the reference isolation demo is a plain Linux host with two OS users (ADR-0012, `demo/setup-isolation.sh`) rather than Docker, which was not available on the development machine; the property demonstrated (OS-user separation) is the same. Docker packaging is tracked as an issue.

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
