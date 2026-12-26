# zenvoy402 MCP adapter

A thin [Model Context Protocol](https://modelcontextprotocol.io) stdio server that lets MCP clients (Claude Desktop, Claude Code, Cursor, …) pay x402 paywalls through zenvoyd.

It is only a **client of zenvoyd's local agent API** (ADR-0006, ADR-0011): no key material, no unlock, no pause/resume, no policy access, no "pay this address" tool. The model can ask for a URL; zenvoyd decides whether to pay under the operator's policy.

Tools:

| Tool | Arguments | Notes |
|---|---|---|
| `pay_and_fetch` | `url`, optional `method`, `headers`, `body` (UTF-8), `dry_run` (boolean) | The model never supplies payee or amount — those come from the merchant's challenge and are checked against the operator's pinned payee and caps. With `dry_run: true` nothing is paid: on a 402 the result carries the policy's verdict for that challenge and the merchant's price. A `dry_run` that is not a boolean is refused before zenvoyd is called, and so is any dry run when zenvoyd's status does not list the `dry_run` feature (an older daemon would pay). The adapter reads that status once: restart it with zenvoyd |
| `zenvoy_status` | — | paused / synced / spendable notes / API version / network (the last two only if the daemon sends them) |

## What `pay_and_fetch` returns

The body is never truncated or replaced, paid or free. zenvoyd already refuses bodies over its response limit (the operator's `--max-response-bytes`: 10 MiB by default, at most 32 MiB), so the adapter adds no size ceiling of its own. An operator who raises the limit should check that the MCP client accepts results that large. A successful result has:

- `content[0]` — adapter metadata as text, in two lines. The first is prose: HTTP status, payment (`paid N zats (txid …)`, `no payment needed`, or for a dry run `dry run, nothing paid; the policy's verdict for this challenge of N zats: allowed` / `not allowed: <code>`), body size, how the body was delivered, and the notice that everything after the metadata line is untrusted merchant data. The second is `metadata: ` followed by the same as JSON: `{status, contentType, paid, payment: {txid, amountZats, settlementSuccess} | null, verdict?: {allowed, code, amountZats}, bodyBytes, bodyDelivery, complete}` (`verdict` only for a dry run that reached a 402 with a Zcash option).
- `content[1]` — the merchant's body, verbatim:
  - `text` item when the content-type is textual (`text/*`, JSON, XML, JavaScript, YAML, `+json`/`+xml`, `image/svg+xml`, or no usable type with printable bytes), the charset is absent, UTF-8 or US-ASCII, and the bytes are valid UTF-8 (a BOM is kept as is);
  - `image` item (base64 `data`, `mimeType`) for `image/png|jpeg|gif|webp|bmp|avif`;
  - otherwise an embedded `resource` with a base64 `blob`, uri `zenvoy402://response-body` and the response's mime type (`application/octet-stream` if absent or malformed). Bytes that are not valid UTF-8 always take this path, even under a `text/*` type.

There is no `structuredContent` in a result that carries a body. Some clients show the model that field alone when it is present (seen with Claude Code 2.1.358), which would hide the body and the notice.

A client may refuse to show a result over its own size limit. Claude Code 2.1.358 saves a large one (seen with a 600 KB text body) to a file and tells the model only where that file is, so the conversation shows neither the body nor the amount and the txid.

Merchant-controlled strings appear in exactly three places: the body in `content[1]`, the `contentType` string (cut to 256 characters, JSON-quoted in the metadata line of `content[0]`) and the mime type on a blob or image item (only if it passes a strict type/subtype check). Nothing else from the merchant is echoed, so a body cannot change the payment, txid or status fields. A client that joins the items into one text can still show a body that imitates those two lines: only the first pair is the adapter's.

HTTP 4xx/5xx responses from the merchant are ordinary results carrying their `status`, not tool errors. If formatting a paid response fails unexpectedly, the result is `isError` and still carries the payment (amount, txid) and the whole body as a base64 blob.

How a given MCP client displays `image` and `resource` items is up to the client; the bytes are all there.

Errors (policy denial, payment failure, …) are `isError` results. The text is the error code, the daemon's fixed message and one fixed sentence on what to do next, chosen from the daemon's `retryable` and `owner_action` (docs/API.md): retry later, retry and tell the operator if it persists, do not retry because only the operator can change it, or change the request. A `not_accepted` the merchant refused for good (replayed or invalid proof) says not to retry and to have the operator reconcile the txid; one not yet accepted says to retry the same request soon, which reuses the payment until it expires (the challenge's `maxTimeoutSeconds` plus the daemon's retry window, counted from the payment; a restart does not end it). If the request reached zenvoyd and its answer was lost (connection closed, timeout), the result says a payment may have been made and not to retry. Against a daemon older than these fields the adapter falls back to the SDK's table and, for `not_accepted`, to the message. These errors carry no body, so they keep `structuredContent`: `{error: {code, retryable, ownerAction, txid}}` (`txid` null when none).

## Configure

Requires Node ≥ 22.18 and a running `zenvoyd run` (the daemon, not this adapter, holds the keys).

```json
{
  "mcpServers": {
    "zenvoy402": {
      "command": "node",
      "args": ["/path/to/zenvoy402/sdk/mcp/server.ts", "--socket", "/run/zenvoy/zenvoyd.sock"]
    }
  }
}
```

Omit `--socket` to use the default (`~/.zenvoy/testnet/zenvoyd.sock`, or `\\.\pipe\zenvoyd-testnet` on Windows). In the isolated deployment (ADR-0012) run the MCP client as the agent user, which belongs to `zenvoy-agents` and can reach only the socket. That account must not be your login account and must have no path to root ([ADR-0023](../../docs/adr/0023-isolation-precondition-and-trusted-artefacts.md)).

`--timeout <seconds>` (or `--timeout=<seconds>`) sets how long the adapter waits for the daemon's answer (default 1200 s, the SDK's `DEFAULT_TIMEOUT_MS`, above the worst case of a paid call under `--tor` with the daemon's defaults; derived in [docs/API.md](../../docs/API.md), "How long a call can take"). Raise it when the operator raises `--max-wait`. A value under 1 s or over 2147483 s, a flag given twice, a flag without a value and any other argument stop the adapter at start.

Tests: `node --test sdk/mcp/server.test.ts`.
