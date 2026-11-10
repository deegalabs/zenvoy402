# ADR-0007: Portable core, Linux as security reference, Docker demo

- **Status:** Accepted
- **Date:** 2026-11-10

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
