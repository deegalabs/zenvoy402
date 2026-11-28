# ADR-0006: Local API first; MCP only as a thin, secret-free adapter

- **Status:** Accepted
- **Date:** 2026-11-10

## Context

A transparent HTTP proxy cannot see a 402 inside TLS without MITM (installing a local CA), which contradicts the sovereignty thesis. In the Zcash agent wallets reviewed on 2026-11-10 (research note; unversioned), the wallet engine runs inside the MCP server process, so the LLM-facing process holds the seed.

## Decision

- Primary interface: local IPC API (`pay_and_fetch`, `status`); zenvoyd performs the HTTPS request itself.
- Thin SDKs (Python, TypeScript) and the CLI call that API and hold no secrets.
- An MCP adapter may be added post-POC as a client of the same API, with no key material and no policy-mutation tools.
- No MITM proxy. A plain-HTTP forward proxy may exist for tests only.

## Alternatives rejected

- MITM proxy with local CA: large attack surface, breaks sovereignty claim.
- Engine-in-MCP: the LLM-facing process would hold the seed (the arrangement in the wallets reviewed on 2026-11-10).

## Security and privacy trade-offs

Agents must integrate explicitly (one call), in exchange for no TLS interception and a hard secret boundary.

## Consequences

API design must assume a hostile caller (input validation, rate limits, no ambient authority).
