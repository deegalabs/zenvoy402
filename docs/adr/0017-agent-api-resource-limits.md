# ADR-0017: Agent API resource limits

- **Status:** Accepted
- **Date:** 2026-11-12

**Amendment 2026-11-21 (issue #122, ADR-0029 amendment of the same date):** the merchant body limit is an operator setting, `zenvoyd run --max-response-bytes` (10 MiB by default, 64 KiB to 32 MiB). Three consequences for this ADR. (1) Answer lines: a `pay_and_fetch` answer carries the body as base64 on one line, so the bundled clients read answer lines up to 64 MiB (`ipc::MAX_ANSWER_BYTES`; it was 16 MiB in the SDKs, and unbounded in `zenvoyd agent`). 64 MiB holds the base64 of a 32 MiB body (44,739,244 bytes) plus 2 MiB for the rest of the answer: the echoed `id`, now null, an integer or a string of at most 256 bytes (anything else is refused with "id must be null, an integer or a string of at most 256 bytes" and a null id, so it comes back at most about 1.5 KiB long), the merchant's `content-type` (inside hyper's 408 KiB response head buffer, at most doubled by JSON escaping) and the fixed fields. A compile-time assertion keeps the largest setting inside it. The request line limit (1 MiB) is unchanged. (2) Memory: the bound in the trade-offs below scales with the setting. A connection holds up to 11/3 of the body while it answers and 8/3 until the agent has read the answer (measured 2026-11-21); at the 10 MiB default 16 unread answers measured 0.8 to 0.9 GiB, because the allocator keeps blocks of that size rather than returning them, and at the 32 MiB maximum the bound is 16 x 11/3 x 32 MiB = 1,877 MiB. With 1 GiB kept for the rest of the daemon that fits the bundled 3 GiB (ADR-0024); a compile-time check ties the maximum, `max_connections` and that memory limit together, and a test and `deploy/docker/lint.sh` confirm the limit against the unit. (3) The agent still cannot read or change any limit.

## Context

ADR-0011 defines the agent API: JSON lines over a 0600/0660 Unix socket or a local-only named pipe, with requests capped at 1 MiB. `ipc::serve` spawned one task per accepted connection with no limit (#21). A hostile agent, which by design can reach the socket, could open connections without limit, hold them open, flood requests, or stop reading responses, and keep the daemon busy. A failed `accept` (for example when the process runs out of file descriptors) ended the agent API, and with it the daemon. The guard already rate-limits *payments*. Nothing limited *requests*.

This is an availability problem only. The agent still cannot reach secrets, change policy or move money beyond the guard's limits (invariants 1, 2, 4).

## Decision

Limits are daemon constants in `ipc::LIMITS`. The agent cannot read or change them, and they are not operator configuration either.

| Limit | Value | On breach |
|---|---|---|
| Connections served at once | 16 | `busy` reply, connection closed |
| `busy` replies being written at once | 64 (250 ms each) | connection closed without a reply |
| Request line | 1 MiB (unchanged) | `invalid_request`, connection closed |
| Requests per connection | 20 back to back, then 20/s (blank lines count) | `too_many_requests`, connection closed |
| Requests across all connections | 50 back to back, then 50/s | `too_many_requests`, connection closed |
| Idle connection | closed 30 s after connecting or after its last handled non-empty request; blank lines and partial lines do not extend it | closed without a reply |
| Writing one response | 30 s | closed |

- The handling time of a request (a payment can take a minute) is not limited here. The handler always finishes, so the flow and guard settle a payment before any close.
- Admission never waits, so the accept loop keeps draining connections during a flood.
- `accept` errors (Unix) and pipe connect/create errors (Windows) are logged and retried after 100 ms. They no longer stop the API.
- Log lines about refused or closed connections pass a throttle: at most one per 10 s, and the next line that passes reports how many were held back. Agent- or merchant-supplied text in the payment flow's log lines (URLs, error details, hosts) has its control characters escaped and is cut to about 256 bytes. A 1 MiB request can therefore neither inflate the log nor forge log lines.

## Alternatives rejected

- **Operator-configurable limits.** These would add a policy surface and a way to misconfigure it, and no deployment has needed it yet. Reconsider if a real multi-client deployment does.
- **Queueing connections over the cap instead of refusing them.** Queued connections still hold file descriptors, and the client gets no signal. `busy` lets clients back off.
- **Backpressure (delaying reads) instead of refusing over-rate requests.** This is kinder to clients, but a slow connection then holds its slot longer. A refusal plus a close frees the slot.
- **Per-client fairness.** Every client runs as the same agent OS user (ADR-0003). The daemon cannot tell clients apart, so a fair share per client cannot be enforced at this layer.

## Security and privacy trade-offs

- A hostile agent can still keep all 16 slots busy. It can send any non-empty line (even invalid JSON) just under every 30 s, keep reconnecting, or start slow `pay_and_fetch` calls (each still bounded by the guard). It can also spend the global request budget. Every other client allowed on the socket then sees `busy` or `too_many_requests`. That means the same agent user, or all members of the socket's group (for example `zenvoy-agents`) when the socket is 0660. The daemon itself, including sync and an in-flight payment, stays responsive. Operators who give several agents access to one socket accept that one of them can deny service to the others.
- Refusal messages are fixed strings with `"id": null`. They carry no caps, amounts or history (I-056).
- Peak memory per connection is bounded by the 10 MiB merchant body cap. A response holds a few copies of the body, so the worst case across 16 slots is several hundred MiB. Bounding the process memory belongs to the deployment (systemd `MemoryMax=`, container limits), not to this layer. The bundled systemd unit and Compose file do not set one yet, and the Compose file has no log rotation. Both are follow-ups for the deployment, not covered by this ADR.

## Consequences

- Clients must handle `busy` and `too_many_requests` by backing off. The bundled SDKs map both to `Unavailable`, so a bare close and a `busy` reply look the same to callers.
- This ADR bounds resource use only. It does not close every way the agent API can be abused: an external review on 2026-11-12 reported further agent-API findings that these limits do not address. They are tracked separately and will be handled in their own change.
- The limits are tested in-process (I-061). No live flood against a deployed daemon has been run. The Windows branch is covered only by CI compilation, not by a test.
- Revisit the values if a real deployment needs more than 16 concurrent agent calls.
