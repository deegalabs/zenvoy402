# ADR-0006: Local API first; MCP only as a thin, secret-free adapter

- **Status:** Accepted
- **Date:** 2026-11-10

## Context

A transparent HTTP proxy cannot see a 402 inside TLS without MITM (installing a local CA), which contradicts the sovereignty thesis. When the wallet engine runs inside the MCP server process, the process that serves the model also holds the seed.

Note (2026-12-26): the description of other projects in this section was shortened; the decision is unchanged.

## Decision

- Primary interface: local IPC API (`pay_and_fetch`, `status`); zenvoyd performs the HTTPS request itself.
- Thin SDKs (Python, TypeScript) and the CLI call that API and hold no secrets.
- An MCP adapter may be added post-POC as a client of the same API, with no key material and no policy-mutation tools.
- No MITM proxy. A plain-HTTP forward proxy may exist for tests only.

## Alternatives rejected

- MITM proxy with local CA: large attack surface, breaks sovereignty claim.
- Engine-in-MCP: the LLM-facing process would hold the seed.

## Security and privacy trade-offs

Agents must integrate explicitly (one call), in exchange for no TLS interception and a hard secret boundary.

## Consequences

API design must assume a hostile caller (input validation, rate limits, no ambient authority).

## Amendment 2026-12-26: a third adapter tool that reads what the adapter holds (#288)

The MCP adapter gains `read_body`. A client may keep a result over its own size limit out of the conversation, the payment's amount and txid with it, so the adapter no longer sends a large body in one result: it returns a small result and holds the body in memory, and `read_body` returns a range of it.

- The rule of this ADR is unchanged: no key material and no policy-mutation tools. `read_body` takes a body id, an offset and a size, no URL; it never calls the daemon, so it cannot pay, fetch or learn anything the same adapter process did not already receive.
- Rejected: an MCP resource per body (no range read, and client support varies); a receipt read back through `zenvoy_status` (the body is still lost to the model); writing the body to a file (paid content on disk, readable by other processes of the agent account, and a path the model must be trusted to open).
- Trade-off: the adapter's memory is the only copy of a delivered body. When the adapter exits the bytes are gone, and the daemon does not reuse a payment whose body it delivered (ADR-0030), so a new fetch may pay again. The result and the tool's refusal say so. Keeping delivered bodies in the daemon would close this and is not decided here.
- The adapter holds at most 32 MiB of body bytes, the daemon's largest response, so any one body fits. Twice that was tried and rejected: under the 256 MiB limit of the Compose example the adapter did not always complete at the default response limit, and with 32 MiB it did (`results/20261226T0618Z-mcp-adapter-memory-limit.txt`). A body is paid when the daemon reported a payment for the call that fetched it. One `read_body` result costs at most 8 MiB (bytes, or JSON characters when more, counted from the bytes without building the text): a result is one JSON line built in memory, so its size is bounded. For the same reason `read_body` results are built and written one at a time, the next after the client took the last; a read is answered from the store as it is at its turn. A tool name that is not a string names no tool, and a request id that is not a string, a number or null is refused; the dispatcher and the queue ask one function for the name. A `pay_and_fetch` running beside large reads is not bounded this way: under 256 MiB one call with a large body at a time is the stated limit. A paid body is always held and pushes out bodies that were not paid before older paid ones; a body that was not paid is not held when only dropping a paid one would make room.
