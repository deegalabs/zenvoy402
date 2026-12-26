# Agent API

How an AI agent (or any program) asks zenvoyd to fetch a paid resource. Design rationale: [ADR-0011](adr/0011-agent-api-and-payment-flow.md).

The agent never handles keys, never builds transactions and never sees the operator's limits. It sends a URL; zenvoyd pays only if the operator's policy allows it.

## Connecting

| Platform | Endpoint |
|---|---|
| Linux / macOS | Unix socket `~/.zenvoy/<network>/zenvoyd.sock` (or `--socket`) |
| Windows | Named pipe `\\.\pipe\zenvoyd-<network>` |

Protocol: one JSON object per line in each direction. Every request may carry an `id`, echoed in the response.

```json
{"id": 1, "method": "<name>", "params": { ... }}
{"id": 1, "ok": true,  "result": { ... }}
{"id": 1, "ok": false, "error": {"code": "<code>", "message": "<text>", "retryable": false, "owner_action": true, "txid": "<optional>"}}
```

Every error carries `retryable` and `owner_action` (see [Error codes](#error-codes)). A client written before they existed ignores them.

### What a request line may contain

The daemon reads a request line strictly and refuses, with `invalid_request` and before anything is sent or paid, what it does not read:

- The top level may carry only `id`, `method` and `params`. Any other key: "unknown field in request".
- `pay_and_fetch` reads only `url`, `method`, `headers`, `body_base64` and `dry_run` in `params`; `status` reads no parameter (a `params` object with any key is refused). Any other parameter: "unknown parameter".
- A key may appear only once in any object of the line, at any depth: the top level, `params`, `headers` (a header name given twice with the same spelling) and objects inside arrays. A repeated key: "repeated key in request". To send two values for one header, join them in one value, separated by `, `. Header names that differ only in letter case are different keys to the parser.
- An unknown `method`: "unknown method".
- `id`, when present, must be null, an integer (no fraction or exponent) or a string of at most 256 bytes; it is echoed in the answer, so its size is bounded (#122). Anything else: "id must be null, an integer or a string of at most 256 bytes", with `"id": null` in the refusal. The bundled clients send integers.

This is how the dry_run flag is parsed strictly on every route: a field a daemon does not read is refused, never ignored. The bundled SDKs and the MCP adapter apply the same rule to their own options and arguments before they send anything, and the agent CLI refuses a `--header` name given twice (compared without case).

### Limits

The daemon protects itself from a misbehaving client. The limits are fixed in the daemon, except the response body limit, which the operator sets when starting it; no method reads or changes any of them.

| Limit | Value | When exceeded |
|---|---|---|
| Connections served at once | 16 | the new connection gets `busy` and is closed; during a connection flood it may be closed with no reply at all |
| Request line | 1 MiB | `invalid_request`, connection closed |
| Requests per connection | 20 back to back, then 20 per second (blank lines count) | `too_many_requests`, connection closed |
| Requests across all connections | 50 back to back, then 50 per second | `too_many_requests`, connection closed |
| Idle connection | 30 s after connecting or after the last answered request (blank lines do not count) | connection closed without a reply |
| Time to read one response | 30 s | connection closed |
| Merchant response body | the operator's `zenvoyd run --max-response-bytes`: 10 MiB by default, 64 KiB to 32 MiB | `response_too_large` (see [Error codes](#error-codes)) |
| Answer line a client must accept | 64 MiB | the bundled clients stop reading there; for `pay_and_fetch` that is the lost-answer case |

The merchant fetch time limits do not grow with the response limit: over clearnet the whole fetch (connect, headers and body) has 30 s, over Tor the body has 60 s once the headers arrived. A merchant therefore has to send at least 2.8 Mbit/s over clearnet and 1.4 Mbit/s over Tor at the 10 MiB default, and 9.0 and 4.5 Mbit/s at the 32 MiB maximum (bytes x 8 / seconds, rounded up to 0.1 Mbit/s; over clearnet the real need is higher, since connect and headers come out of the same 30 s). A slower merchant can be paid and not deliver: `fetch_failed` with the txid. An operator who raises `--max-response-bytes` for a slow merchant should expect that; the limits stay fixed because "How long a call can take" below adds them up (#144, ADR-0029 amendment 2026-11-23). `zenvoyd run --help` states the same figures, checked by a test against the constants.

A `pay_and_fetch` answer carries the merchant's body as base64 on one line, so an answer line is about 4/3 of the body plus the rest of the answer: at the largest response limit (32 MiB) that is 44,739,244 bytes of base64 plus under 1 MiB (the echoed `id`, the merchant's `content-type`). The bundled clients (`zenvoyd agent`, the Python and TypeScript SDKs, and the MCP adapter through the TypeScript SDK) read answer lines up to 64 MiB; a client of your own must accept the same, or a paid answer at the operator's largest setting arrives as more than it reads. The daemon checks at build time that the largest answer fits that line limit (#122, ADR-0017 amendment 2026-11-21). A client also needs memory for it: without a memory limit the bundled clients peaked at about 4 to 8 times the body (141 to 276 MiB for a 32 MiB body), and all three completed under a 256 MiB limit, what the Compose example gives the agent container (measured 2026-11-21). Those runs were one call each. Since 2026-12-26 the MCP adapter also holds bodies too large for one result, up to 32 MiB of them, until it exits: under a 256 MiB limit it completed calls in a row at the default response limit (10 MiB) and not at the largest (32 MiB), where 512 MiB was enough ([sdk/mcp/README.md](../sdk/mcp/README.md#large-bodies)). For the MCP adapter the 256 MiB figure holds at the default response limit only.

Refusals carry `"id": null`, because the request was not parsed; there is no id to match them with. Before closing a connection it refused without reading the whole request (`busy`, a request line over 1 MiB), the daemon reads and discards the rest of that request, up to the end of its line, 8 MiB or 1 s, so a client still writing reads the refusal instead of a reset; it never handles what it discards. A `busy` connection is drained only when one of 64 drain slots is free, otherwise closed right after its refusal. The time a request spends being handled (a payment can take a minute) does not count against the 30 s. The bundled SDKs open one connection per request, so a normal client stays well inside these limits. They report `busy`, `too_many_requests` and a close without a reply as `Unavailable`; retry after a short pause. Rationale: [ADR-0017](adr/0017-agent-api-resource-limits.md).

Quick test from a shell (Linux/macOS):

```sh
echo '{"id":1,"method":"status"}' | socat - UNIX-CONNECT:$HOME/.zenvoy/testnet/zenvoyd.sock
```

Reference client: `zenvoyd agent [--timeout <seconds>] status | fetch [--dry-run]` (prints the response JSON; adds `body_text` for UTF-8 bodies). It takes the URL, the headers and the body as command-line arguments and has no form that reads them from standard input: while it runs, every process that may list the agent account's processes can read them (on Linux, any account unless `/proc` is mounted with `hidepid`). Put nothing secret there, such as a key in a header or in the query string; the SDKs send the request over the socket only. Like the SDKs, it returns an answer the daemon sent before reading the whole request, reports a `pay_and_fetch` whose answer was lost with the fixed lost-answer message, and waits 1200 s by default (`--timeout` takes 1 to 7200 s, see "How long a call can take"). Exit codes: 0 for an `ok` answer; 2 for a daemon error answer (printed on stdout) and for a command-line error; 3 for a `pay_and_fetch` whose answer was lost (a payment may have been made: do not retry, the operator checks); 1 for anything else, such as a daemon that cannot be reached (nothing was sent).

Ready-made clients (no dependencies, no secrets): [Python](../sdk/python/), [TypeScript/Node](../sdk/typescript/), and an [MCP adapter](../sdk/mcp/) exposing `pay_and_fetch` (with `dry_run`), `zenvoy_status` and `read_body` (the rest of a body too large for one result, read from the adapter's memory, never from the daemon) to MCP clients.

## Methods

### `pay_and_fetch`

Fetches an `https` URL. If the server answers `402` with an x402 v2 challenge offering Zcash `exact`, zenvoyd checks the policy, pays, and retries until the server accepts.

```json
{"id": 7, "method": "pay_and_fetch", "params": {
  "url": "https://api.example.com/premium/report",
  "method": "GET",
  "headers": {"Accept": "application/json"},
  "body_base64": null,
  "dry_run": false
}}
```

`dry_run` is optional (default `false`); see [Dry run](#dry-run-a-price-preview-before-paying). Any value other than a JSON boolean, `null` included, is refused with `invalid_request` and the message "dry_run must be a boolean", before anything is sent: a dry run is never read as a request to pay.

Success:

```json
{"id": 7, "ok": true, "result": {
  "status": 200,
  "content_type": "application/json",
  "body_base64": "eyJkYXRhIjo0Mn0=",
  "payment": {"txid": "5ed13c9d…a866", "amount_zats": 50000, "settlement_success": true}
}}
```

`payment` is `null` when no payment was needed (non-402 response).

Of the request `headers`, only `Accept`, `Accept-Language`, `Content-Type` and `Authorization` are forwarded to the merchant. A value must be 1 to 2048 bytes of visible ASCII, space or tab; otherwise that occurrence is dropped. For each name the first valid occurrence is sent. If you send no `Accept`, `Accept: */*` is sent. Every other header, including `User-Agent` and any payment header, is dropped; the daemon sends its own generic `User-Agent` and its own `PAYMENT-SIGNATURE` on the paid retry.

A `GET` or `HEAD` (in any case) with a non-empty `body_base64` is refused with `invalid_request` and the message "a GET or HEAD request cannot carry a body" before anything is sent or paid; an empty body counts as no body. The body is part of what identifies a paid request (below), so the daemon accepts only a body it sends the same way over clearnet and Tor.

Payment broadcast but not yet accepted (e.g. the merchant waits for a confirmation):

```json
{"id": 7, "ok": false, "error": {"code": "not_accepted",
  "message": "payment broadcast but not yet accepted by the merchant; retry the same request (same method, URL and body bytes) later; the daemon reuses the payment until it expires",
  "retryable": true, "owner_action": false, "txid": "5ed13c9d…a866"}}
```

Repeating the same request (same method, URL, payee and body, whatever the merchant's challenge or price looks like this time) reuses that txid instead of paying again, for as long as the daemon keeps the payment (until it expires, see the end of this paragraph), with the proof first sent when one was recorded and otherwise a proof rebuilt from the txid. A request with another body, even one that differs only in whitespace or letter case, is a new payment decision; no body and an empty body count as the same body. Request headers do not count: the same method, URL, payee and body with other headers reuses the payment. URLs are compared with the host in lower case and without a trailing dot (as the operator's allowlist reads it), an empty path as `/` and without the `#fragment`; the path and query are compared byte for byte, so `/report?a=1&b=2` and `/report?b=2&a=1`, or `/report` and `/report/`, are different requests ([client profile, section 4](spec/x402-zcash-client.md#4-retry-and-idempotency)). A URL with a port, even `:443`, is `invalid_request`. The daemon keeps the payment, across restarts, until it expires: the challenge's `maxTimeoutSeconds` plus its retry window (`--max-wait`), counted from the payment, downtime included ([ADR-0030](adr/0030-pending-payments-across-restarts.md)); after that a retry pays again (within the operator's budgets). A pending payment is reused under the operator's current policy: if the merchant's host is no longer allowed, or the daemon is paused, the call is refused before any request and the payment stays pending (until it is delivered after the operator allows the host again or resumes, or it expires).

Only a 2xx answer to the paid request completes a call. Any other answer (a redirect, 4xx, 5xx) is also `not_accepted` with the `txid`, and the payment stays pending. A request other than GET or HEAD is sent with the payment at most twice.

When the merchant refuses the proof for good (a 402 naming a terminal code of [the client profile, section 4](spec/x402-zcash-client.md#4-retry-and-idempotency)), the call ends at once, without waiting for the deadline, with `not_accepted`, the `txid` and one of two fixed messages. The merchant's own text is never passed on. Repeating the same request before the payment expires sends the same proof again, which gets the same refusal, and does not pay again, also after a daemon restart. Once the payment has expired (the challenge's `maxTimeoutSeconds` plus its retry window after the payment), a repetition is a new payment, within the operator's budgets. Reconciling with the merchant is the operator's job. Only a 402 can be such a refusal; any other status is handled as described above.

```json
{"id": 7, "ok": false, "error": {"code": "not_accepted",
  "message": "payment broadcast but the merchant refused its proof as already used (replayed) and will not accept it again; the daemon does not pay the same request (same method, URL and body bytes) again until the payment expires; ask the operator to reconcile the transaction id with the merchant",
  "retryable": false, "owner_action": true, "txid": "5ed13c9d…a866"}}
```

The other message, for a proof rejected as malformed or unsupported, reads "payment broadcast but the merchant rejected its proof as invalid or unsupported and will not accept it as sent; …" with the same ending. Both carry `"retryable": false, "owner_action": true`; a `not_accepted` that is only "not yet" carries `"retryable": true, "owner_action": false`. Both refusal messages contain "will not accept it", which is how the SDKs tell the two cases apart for a daemon that predates the two fields. Any other 402, including one with an error the profile does not list, is retried until the deadline as before.

Before any request, the daemon checks, in this order, that payments are not paused, that the host is listed in the operator's allowlist, that the path and method are within that host's `paths` and `methods` when the operator set them, and that the operator's policy has not expired (`expires_at` in `policy.toml`, compared with the latest time the daemon knows: its clock, the newest block its wallet scanned, or its ledger's last entry; a clock or block times running ahead can stop every call early, paid calls included, and one block time past the expiry keeps them stopped until the daemon restarts with an honest newest block in its wallet); otherwise the call fails with `paused`, `merchant_not_allowed` or `policy_expired` and nothing is fetched. A host given as an IP address is `invalid_request`. After a 402, the guard checks the challenge in this order, first failure wins: the kill switch, HTTPS, the host, the allowlist, the path and method scope, the payee pin, a non-zero amount, the per-call cap, the per-resource price cap, the wallet cross-check and the clock against the chain view, the policy expiry, the payment rate, the domain budget and the global budget ([ADR-0010](adr/0010-guard-policy-and-ledger.md)).

**How long a call can take.** The daemon answers when the merchant delivers, refuses for good, or the retry deadline passes. With its default settings and every network step at its own limit, a paid call under `--tor` takes about 877 s when the wallet has one block range to scan, the ordinary case (a block every 25 s, a sync round every 15 s). This is the one derivation of that figure; the SDKs, the MCP adapter and `zenvoyd agent` refer to it.

| Step | Limit |
|---|---|
| First merchant fetch: Tor connect and TLS 30 s, response headers 60 s, body 60 s (`zcash_client_backend` 0.26 `tor::Timeouts` and `tor/http.rs`, `retry_limit` 0; `crates/zenvoyd/src/http.rs`) | 150 s |
| Wallet step (`service::pay_once`): lightwalletd connect 30 s; sync 360 s, six gRPC calls of up to 60 s each (`zcash_client_backend` 0.26 `sync::run`: `GetSubtreeRoots` for Sapling, Orchard and Ironwood, `GetLatestBlock`, then `GetBlockRange` and `GetTreeState` for the range); proving about 2 s; broadcast 60 s | 452 s |
| Paid retries: the challenge's `maxTimeoutSeconds` capped by `--max-wait` (120 s; the flag takes 0 to 3600 s), one 5 s retry interval, one more fetch (150 s) (`flow.rs`) | 275 s |
| **Total** | **877 s** |

At the tip with nothing to scan, the sync is four calls (240 s) and the total 757 s. Both are floors, not bounds: the 60 s request limit covers a gRPC call's response headers only (a streamed response after them is bounded by keep-alive); a wallet further behind adds two calls per range of up to 1,000 blocks, and a sync starts over when its ranges change; a payment waits behind a running sync round or another payment; the wallet step has no overall bound in the daemon. Over clearnet a merchant fetch is capped at 30 s, and lightwalletd has no timeout. Typical times are far shorter (testnet medians: Tor sync round 5.0 s, first Tor fetch to a host 3.0 s, `results/1794425676-tor-latency-i7-8750H-wsl2.json`; paid end-to-end request over clearnet 25.9 s, `results/20261120T1032Z-e2e-payment-time.md`). The bundled clients wait 1200 s by default (1.37x the 877 s), and a wait that runs out after the request was written is the client's lost-answer case (`unavailable`, see [Error codes](#error-codes)). Change it with `Zenvoy(timeout=…)` (Python, seconds), `new Zenvoy(endpoint, socketTransport(endpoint, ms))` (TypeScript), `--timeout <seconds>` (MCP adapter, at least 1 s) or `zenvoyd agent --timeout <seconds> …` (1 to 7200 s), and raise it when the operator raises `--max-wait`. The agent flag goes to 7200 s, not 3600 s like `unlock-service --timeout`, because a challenge may ask for the profile's largest `maxTimeoutSeconds` (3600 s), which puts the floor above at 4357 s when the operator raises `--max-wait` that far (#132). `--max-wait` itself takes 0 to 3600 s, the same largest `maxTimeoutSeconds` (0 sends the proof once, without polling), and a value outside that range stops `zenvoyd run` at start with exit code 2 (#141), so 4357 s is the largest floor any setting gives. It also bounds how long a payment is remembered for a retry: at most `maxTimeoutSeconds` + `--max-wait`, 7200 s.

### Dry run: a price preview before paying

`pay_and_fetch` with `"dry_run": true` sends the same unpaid first request a `pay_and_fetch` always sends (after the same checks: https, allowlist, kill switch, no body on GET or HEAD) and stops there. If the answer is a `402` with an x402 v2 challenge offering a compatible Zcash `exact` option, the result is that answer plus `verdict`: what the operator's policy would decide about paying that challenge right now.

```json
{"id": 8, "method": "pay_and_fetch", "params": {"url": "https://api.example.com/premium/report", "dry_run": true}}
{"id": 8, "ok": true, "result": {"status": 402, "content_type": "application/json", "body_base64": "…", "payment": null,
  "verdict": {"allowed": false, "code": "payee_mismatch", "amount_zats": 50000}}}
```

| `verdict` field | Meaning |
|---|---|
| `allowed` | A payment of this challenge would pass the policy now: kill switch, payee pin, price caps, the wallet cross-check and the clock check against the wallet's chain view (ADR-0031), rate limit and budgets. |
| `code` | Present only when not allowed: a code from the [error codes](#error-codes) list (`payee_mismatch`, `price_not_allowed`, `rate_limited`, `budget_exhausted`, `unavailable` when the daemon's state or clock would refuse any payment now, …), with the same coarseness as the error a real payment would get. |
| `amount_zats` | The price in the merchant's challenge. |

A dry run never pays, reserves, sends a payment proof, writes the ledger (not even a denial) or touches the daemon's pending payments: a payment an earlier call made for the same request stays pending as it was, its proof is not sent, and the verdict does not say whether one exists (a real `pay_and_fetch` would reuse it rather than pay again). The verdict covers only the challenge received in that call and can change before a real payment, because the merchant may ask for another price or payee next time and the budgets move. The budget check is for the price plus the operator's fee ceiling, so a price that fits the remaining budget by itself can still answer `budget_exhausted`.

Everything else is answered as `pay_and_fetch` answers it: a non-402 answer (a free resource) comes back unchanged, with `payment: null` and no `verdict`; a refusal before the request (`merchant_not_allowed`, `paused`, `policy_expired`, `invalid_request`), an unreachable merchant, a 402 without a usable challenge (`unsupported_challenge`, `no_compatible_option`) or an over-limit answer are the same errors. The unpaid request does reach the merchant, with its method and body, exactly as the first request of a real call would.

A daemon built before this option (issue #79) ignores `dry_run` and handles the call as a real `pay_and_fetch`, which pays; no such daemon was released (see [Versioning](#versioning)). A daemon that supports dry runs lists `"dry_run"` in the `features` of its `status`. A client must send `dry_run` only to a daemon that lists it: the Python and TypeScript SDKs and the MCP adapter read `status` once per client before their first dry run and, when `dry_run` is not listed (or `features` is missing or not a list of strings), refuse locally with `invalid_request`, `retryable: false`, `owner_action: true` and the fixed message "the daemon does not offer dry runs; nothing was sent; …", without sending the request. A failed `status` call is raised as it is and not remembered. A feature list that was read is kept for the life of the client, in both directions: after a daemon downgrade, a client that read `dry_run` earlier still sends it (and an older daemon pays); after an upgrade, a client that read no `dry_run` keeps refusing until it is restarted. Restart long-lived clients, such as the MCP adapter, with the daemon. The reference CLI (`zenvoyd agent fetch --dry-run`) does not read `features`: it assumes the daemon is its own version, which holds only when both are deployed together. The dry_run flag is parsed strictly on every route.

### `status`

```json
{"id": 3, "method": "status"}
{"id": 3, "ok": true, "result": {"api_version": "1", "network": "testnet", "paused": false, "synced": true, "chain_tip": 4608197, "spendable_notes": 2, "features": ["dry_run"]}}
```

| Field | Meaning |
|---|---|
| `api_version` | Version of this API, a string (`"1"`). It changes only when a field or method is removed or changes meaning; adding a field or method does not bump it. A request field added later is refused by a daemon that does not read it ("unknown parameter"), not ignored; only builds from before issue #79, never released, ignore an unknown field. SDKs treat `api_version` as absent on a daemon that predates it. |
| `network` | `"testnet"` or `"mainnet"`, the spelling used by `policy.toml` and the CLI (not the CAIP-2 `zcash:testnet` of the x402 wire format). Absent on a daemon that predates it. |
| `paused` | Operator kill switch engaged. |
| `synced` | Wallet has scanned up to the chain tip. |
| `chain_tip` | Chain tip height known to the daemon. |
| `spendable_notes` | See below. |
| `features` | Optional behaviours this daemon offers, a list of strings: `["dry_run"]` today. A client uses an optional request field only when its feature is listed. A daemon from issue #79 on refuses a field it does not read; the list matters against builds from before issue #79 (never released), which ignore an unknown field, so they would handle a `dry_run` call as a real payment. Absent on a daemon that predates it (read as none). |

These seven keys are the whole result. SDKs expose `api_version` and `network` as absent (TypeScript) or `None` (Python) when an older daemon omits them.

`spendable_notes` counts the notes above the daemon's minimum value that a payment could spend now. Notes still waiting for confirmations are not counted, so `0` right after funding is expected.

## Versioning

`api_version` changes only when a field or method is removed or changes meaning. One removal was made without a bump: the `check` method (and its `no_challenge` result code) was removed and `dry_run` added to `pay_and_fetch` (issue #79, 2026-11-20) before any release of zenvoy402 existed, so no released client or daemon used them, and `api_version` stays `"1"`. A request with `"method": "check"` now gets `invalid_request` ("unknown method"). A second change made the same way, before the first release tag: a request `id` must be null, an integer or a string of at most 256 bytes (issue #122, 2026-11-21); an `id` of another type or length, accepted and echoed before, now gets `invalid_request` ("id must be null, an integer or a string of at most 256 bytes") with `"id": null`. The bundled clients send integers. From the first release on, a removal bumps the version. A field added in a later version and sent to an older daemon from issue #79 on is refused as "unknown parameter", not ignored, so a client learns that the daemon does not read it before anything happens; check `features` first to avoid the refusal.

## Error codes

Every error has three fields an agent can act on:

- `code`: one of the codes below. The list is kept in [crates/zenvoyd/agent-error-codes.json](../crates/zenvoyd/agent-error-codes.json), which the daemon's and the SDKs' tests compare their own tables with.
- `retryable` (boolean): retrying the same request later can succeed with nobody changing anything. With a `txid`, a retry reuses the payment until it expires (the challenge's `maxTimeoutSeconds` plus the daemon's retry window `--max-wait`, counted from the payment; downtime counts and a restart does not end it; as little as about 1 s with `--max-wait 0`, 121 s or more at the default); after that a retry is a new payment, within the operator's budgets. Retry soon, not on a long backoff.
- `owner_action` (boolean): the operator has to act, or at least look, before the request can succeed. Both may be true: "it may clear by itself; if it persists, the operator has to look".

The two booleans depend only on what the error already shows: the code, its fixed message and whether a `txid` is attached. They never say which cap, budget, pin or allowlist entry refused, or how far over a limit a request was; a policy refusal gets the same pair and the same sentence whichever rule of its code refused ([ADR-0029](adr/0029-agent-api-error-contract.md)). Codes and the meaning of the fields do not change within `api_version` `"1"`; a new code or field may be added, so treat an unknown code as `retryable: false, owner_action: true` (the SDKs do).

| Code | Meaning | Money moved? | `retryable` | `owner_action` |
|---|---|---|---|---|
| `invalid_request` | Malformed request (including "unknown field in request", "unknown parameter" and "repeated key in request", see [What a request line may contain](#what-a-request-line-may-contain)), non-https URL, userinfo in URL, unknown method, a body on `GET` or `HEAD`. The SDKs also raise it themselves for a dry run asked of a daemon whose `status` does not list the `dry_run` feature: nothing was sent, and the pair is `false`, `true` (the daemon never sends that pair) | no | false | false (true for the SDK's dry-run refusal) |
| `unsupported_challenge` | 402 without a parseable x402 v2 `PAYMENT-REQUIRED` header | no | false | false |
| `no_compatible_option` | No Zcash `exact` option valid for this network | no | false | false |
| `merchant_not_allowed` | Domain not in the operator's allowlist, or its path or method outside the `paths` or `methods` the operator set for that domain (the query is not compared); checked before the first request, so nothing was fetched | no | false | true |
| `payee_mismatch` | Challenge asks to pay an address other than the one pinned for this domain | no | false | true |
| `price_not_allowed` | Amount above the operator's caps (or zero) | no | false | true |
| `rate_limited` | Too many payments in the last minute | no | true | false |
| `budget_exhausted` | 24 h budget (global or per merchant) exhausted; each payment counts its price plus the operator's fee ceiling. Room comes back as older payments leave the 24 h window | no | true | false |
| `paused` | Operator kill switch engaged (also refuses plain fetches: no new call requests anything while paused; a call already running can still finish, including a payment the guard had approved before the pause, with its retries) | no | false | true |
| `policy_expired` | The operator's policy reached its `expires_at`; nothing is paid or requested, plain fetches included, until the operator sets a later expiry, or removes it, accepts the edited file with `zenvoyd policy-accept` and restarts the daemon. A host outside the allowlist still gets `merchant_not_allowed` | no | false | true |
| `payment_failed` | The wallet could not build/broadcast the payment, including a network fee above the operator's ceiling. If it failed before broadcast (a fee above the ceiling included) the reservation is released; if the outcome is uncertain it keeps counting until the daemon reconciles it at its next start, and `txid` is included when the transaction's id is known (the payment may have been sent; retrying the same request reuses it) | maybe | see below | see below |
| `not_accepted` | Paid, but the merchant has not delivered the content (still answering 402, answering with an error status, or refusing the proof for good as replayed or invalid; the message says which); `txid` included. Until the payment expires a retry reuses it and is not paid again, also after a daemon restart. After a refusal for good a retry gets the same refusal, and once the payment has expired a retry pays again, within the budgets; reconcile with the merchant instead. Also sent when the daemon stops while the call holds a payment (message "the daemon is shutting down; the payment is kept until it expires, …"): retry the same request after it restarts and the daemon reuses the payment (`true`, `false`), or `false`, `true` when the payment could not be written to disk or has no proof to send, so the operator has to look (see [Shutdown](#shutdown)) | **yes** | true if not yet, false if refused for good | false if not yet, true if refused for good |
| `fetch_failed` | Merchant unreachable or timeout, or, without Tor, the merchant's name resolved to an address that is not publicly routable and its domain does not allow private addresses, so no connection was made (ADR-0034) (if after payment, `txid` included and a retry reuses the payment) | maybe | true | false |
| `response_too_large` | The merchant's response is over the daemon's response size limit and was not delivered; a retry meets the same limit. After payment the `txid` is included and the payment stays pending (a retry before it expires is not paid again); without a `txid` this call paid nothing, and a payment an earlier call made for the same request, if any, stays pending. The limit is an operator setting (`zenvoyd run --max-response-bytes`, 10 MiB by default, 64 KiB to 32 MiB, #122); no method reads or changes it, and the message names no size | maybe | false | true |
| `unavailable` | Daemon state unavailable (e.g. ledger problem; the wallet's view or chain view not loaded yet, as right after a start; or the host's clock, or the daemon's spend ledger, more than 2 h away from the chain the wallet has synced, until the wallet syncs or the operator acts; or its pending-payment store is full, could not be written or hit an internal error, refused before any payment: nothing was paid), or the daemon is shutting down. The SDKs also raise it themselves: when they cannot connect (`true`, `true`, nothing was sent) and, for `pay_and_fetch` only, when the request was written but its answer was lost (connection closed with no answer, timeout, unreadable answer). An answer the daemon sent before it read the whole request (`busy`, or `invalid_request` for a request line over 1 MiB) is returned as that error, not as a lost answer. The lost-answer case is never sent by the daemon; it carries `false`, `true` and the fixed message "the request reached zenvoyd but its answer was lost; a payment may have been made; …", because the daemon may have paid, and a payment it could not record (a crash right after paying, or an uncertain outcome without a txid) is not reused | no from the daemon; maybe for the SDK's lost answer | true (false for the SDK's lost answer) | true |
| `busy` | Too many agent connections open at once; retry shortly (see [Limits](#limits)) | no | true | false |
| `too_many_requests` | Too many requests on one connection or across all connections; the connection is closed (see [Limits](#limits)). Not the same as `rate_limited`, which is about payments | no | true | false |

`payment_failed` has five cases, each with its own fixed message:

| Case | `txid` | `retryable` | `owner_action` |
|---|---|---|---|
| "the wallet could not make the payment": nothing was sent. The cause, a fee above the ceiling included, is not in the answer. The daemon's log has it only when the operator started the daemon with `--log-payment-detail`; by default the log line prints `detail=<redacted>`. The operator can also read it in the `reason` of the `released` row that `zenvoyd ledger export --out <new-file>` writes for that payment (daemon stopped, passphrase needed) | no | true | true |
| "the wallet could not confirm the payment; it may have been sent …": a retry of the same request reuses it | yes | true | false |
| "the wallet could not confirm the payment": the id is unknown, so a retry is a new payment decision and may pay again | no | false | true |
| "invalid txid": the proof could not be built, and the same request fails the same way | yes | false | true |
| "a payment for this request was already made but its proof cannot be sent again; …": a recorded payment whose proof the daemon cannot send; it does not pay the same request again until the payment expires | when recorded | false | true |

A dry run's `verdict.code` is a code from the same list; it is part of a result, not an error, and has no `retryable` or `owner_action`.

Messages are intentionally coarse. Operators see full details (caps, amounts, parser errors) in zenvoyd's logs only when the daemon runs with `--log-payment-detail`; by default those values print as `<redacted>`.

## What the agent cannot do

Unlock the wallet, read or change the policy, pause/resume, reset the ledger, export keys, pay an arbitrary address, or send its own payment headers. Those are operator CLI commands that require the passphrase, or are stripped by the daemon.

## Shutdown

When the daemon is stopped (SIGTERM, Ctrl-C) it stops accepting connections, reads no further request on the open ones and answers the calls still running before it exits. The pay step is never cut short by the stop. What a call gets depends on where it is:

| The call is | Answer |
|---|---|
| before the first fetch, in the unpaid first fetch, or about to start a payment | `unavailable` (`true`, `true`); nothing was paid |
| in the pay step when the wait for payments (`--shutdown-wait`, 30 s by default) and the answer drain (at most 5 s) have run out | `payment_failed`, "the wallet could not confirm the payment", `false`, `true`, no `txid`; never a retryable answer, because the payment may have been made. Ask the operator |
| paid, in its retry wait, or about to send the paid request | `not_accepted` with the `txid`; no new send is made. `true`, `false` when the payment is on disk with a proof to send: retry the same request after the restart and the daemon reuses it (a retry after the payment's expiry is a new purchase; the time the daemon is stopped counts). `false`, `true` when it is not on disk |
| a paid request already sent to the merchant | allowed to finish within the drain: the content (2xx), or the normal answer; if the drain runs out, `not_accepted` with the `txid` as above |

An agent whose connection was closed without an answer (the daemon was killed first) is in the lost-answer case described under `unavailable`. So is one whose request was written but not yet read when the daemon stopped: the daemon reads no further request after the stop and closes the connection, so the request was never handled and nothing was paid, but the client cannot tell that from a lost answer; check with `status` after the restart and retry.
