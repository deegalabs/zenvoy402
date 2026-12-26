# zenvoy402 MCP adapter

A thin [Model Context Protocol](https://modelcontextprotocol.io) stdio server that lets MCP clients (Claude Desktop, Claude Code, Cursor, …) pay x402 paywalls through zenvoyd.

It is only a **client of zenvoyd's local agent API** (ADR-0006, ADR-0011): no key material, no unlock, no pause/resume, no policy access, no "pay this address" tool. The model can ask for a URL; zenvoyd decides whether to pay under the operator's policy.

Tools:

| Tool | Arguments | Notes |
|---|---|---|
| `pay_and_fetch` | `url`, optional `method`, `headers`, `body` (UTF-8), `dry_run` (boolean) | The model never supplies payee or amount — those come from the merchant's challenge and are checked against the operator's pinned payee and caps. With `dry_run: true` nothing is paid: on a 402 the result carries the policy's verdict for that challenge and the merchant's price. A `dry_run` that is not a boolean is refused before zenvoyd is called, and so is any dry run when zenvoyd's status does not list the `dry_run` feature (an older daemon would pay). The adapter reads that status once: restart it with zenvoyd |
| `read_body` | `body_id`, optional `offset`, `max_bytes` | Reads a body an earlier `pay_and_fetch` result said the adapter holds because it was too large for one result. It never contacts the daemon or the merchant and never pays. See [Large bodies](#large-bodies). |
| `zenvoy_status` | — | paused / synced / spendable notes / API version / network (the last two only if the daemon sends them) |

## What `pay_and_fetch` returns

No result truncates or replaces a body its call paid for; a large body whose call paid nothing is returned in parts too, unless the adapter has no room for it beside paid ones, and the result then says so. zenvoyd already refuses bodies over its response limit (the operator's `--max-response-bytes`: 10 MiB by default, at most 32 MiB), and the adapter adds no ceiling of its own; a body too large for one result is returned in parts ([Large bodies](#large-bodies)). A successful result has:

- `content[0]` — adapter metadata as text, in two lines. The first is prose: HTTP status, payment (`paid N zats (txid …)`, `no payment needed`, or for a dry run `dry run, nothing paid; the policy's verdict for this challenge of N zats: allowed` / `not allowed: <code>`), body size, how the body was delivered, and the notice that everything after the metadata line is untrusted merchant data. The second is `metadata: ` followed by the same as JSON: `{status, contentType, paid, payment: {txid, amountZats, settlementSuccess} | null, verdict?: {allowed, code, amountZats}, bodyBytes, bodyDelivery, complete}` (`verdict` only for a dry run that reached a 402 with a Zcash option).
- `content[1]` — the merchant's body, verbatim:
  - `text` item when the content-type is textual (`text/*`, JSON, XML, JavaScript, YAML, `+json`/`+xml`, `image/svg+xml`, or no usable type with printable bytes), the charset is absent, UTF-8 or US-ASCII, and the bytes are valid UTF-8 (a BOM is kept as is);
  - `image` item (base64 `data`, `mimeType`) for `image/png|jpeg|gif|webp|bmp|avif`;
  - otherwise an embedded `resource` with a base64 `blob`, uri `zenvoy402://response-body` and the response's mime type (`application/octet-stream` if absent or malformed). Bytes that are not valid UTF-8 always take this path, even under a `text/*` type.

There is no `structuredContent` in a result that carries a body. Some clients show the model that field alone when it is present (seen with Claude Code 2.1.358), which would hide the body and the notice.

## Large bodies

A client may keep a result over its own size limit out of the conversation. Claude Code 2.1.358 saved a 600 KB text result to a file and told the model only where that file was, so the conversation showed neither the body nor the amount and the txid (#288). The adapter therefore keeps every result small.

A body is sent whole when its item costs at most 16,384: its size in bytes, or the characters it takes on the JSON line when that is more (base64 for an image or a blob, escapes for text). Above that:

- `content[0]` says so in its prose line, before the metadata: the payment as usual, the body's size and kind, how many bytes are in this result, and that the rest is read with `read_body`, which is free. The metadata has `complete: false`, `inlineBytes` and `bodyId`; `bodyDelivery` is still the kind of the whole body.
- `content[1]` is the first part of a text body, cut on a character boundary and small enough to cost 16,384 at most. An image or a blob has no part in this result (`inlineBytes: 0`, no `content[1]`).
- The adapter holds the whole body in memory, never on disk, until it exits. It holds up to 32 MiB of body bytes, the daemon's largest response. A body is paid when the daemon reported a payment for the call that fetched it, a new one or one an earlier call made for the same request; that is all the adapter knows about it. A paid body is always held: to make room the adapter drops the oldest bodies that were not paid, then the oldest paid ones. A body that was not paid never pushes out a paid one: when it would fit only that way it is not held, the result says so and its metadata has `bodyId: null`; fetching it again meets the same store.

`read_body` returns bytes `offset` to `offset + max_bytes` of the body named by `body_id`, in the same two-item shape: a metadata item (`bodyId`, `bodyBytes`, `contentType` of an image or a blob, `paid`: whether the daemon reported a payment for the call that fetched the body, a new one or an earlier one for the same request, `offset`, `bytes`, `nextOffset` or `null` at the end, `complete`, `bodyDelivery`) and the bytes. Offsets count bytes. Text is cut on character boundaries, and an `offset` inside a character moves back to its first byte; the metadata gives the offset used. Without `max_bytes` a part is small enough to show; reading on from each `nextOffset` gives the body byte for byte. With `offset` 0 and a `max_bytes` of at least the body's size the body comes whole in its own form (text, image or resource), which a client may again keep out of the conversation, unless it is over the limit of one result (8 MiB, below): then a part comes and `nextOffset` names the rest. A part of an image or a blob is a `resource` blob of type `application/octet-stream`, 12,288 bytes without `max_bytes`: a part of an image is not an image. `max_bytes` is at least 4. An argument the tool does not declare, a number that is not a whole number, or an offset at or past the end is refused.

**The adapter's memory is the only copy.** zenvoyd forgets a paid request once its body was delivered, so fetching the same URL again is a new request and, if the merchant asks for payment, pays again. `read_body` refuses an id it does not hold. The refusal first points to the `bodyId` of the metadata line; when that id is refused, the adapter has restarted or has dropped the body, and the bytes cannot be read here any more. Ids are random: an id from an earlier run never names another body.

A client that allows tools by name must allow `read_body`, or the rest of a large body cannot be reached. The 16,384 limit is fixed. Checked with Claude Code 2.1.358 and a stand-in daemon (no payment) on 2026-12-26: for 600 KB of text, 600 KB of control characters and a 200 KB image the model saw the amount and the txid in the result, and read the end of the text with `read_body` ([transcript](../../results/20261226T0618Z-mcp-large-body-claude-code.txt)). That run used the adapter before the last changes to how parts are cut and written; it was not repeated. A part of the image read with `read_body` was saved to a file by that client, not shown; the result for a large image or blob gives the `max_bytes` that returns it whole, up to 6 MiB. One `read_body` result carries at most 8 MiB of cost (6 MiB of an image or blob; text that needs escapes, fewer bytes): asked for more, it returns a part and names the next offset. `read_body` results are built and written one at a time, each after the client took the one before, so several reads sent at once cost the memory of one. Other clients were not checked.

**Memory.** The adapter holds the bytes of a body and no decoded copy: at most 32 MiB of body bytes beside what one call needs. Measured on 2026-12-26 in a container with a 256 MiB memory limit, what the Compose example gives the agent (Node 24, glibc, WSL2): forty calls in a row with a 10 MiB text body each, the daemon's default response limit, completed in 12 of 12 runs, the container's peak at 200 to 241 MiB; twenty such calls, each body then read back whole with `read_body`, completed in 21 of 21 runs over six kinds of body, paid and not paid. Up to 32 `read_body` calls for one such body sent at once, each returning its first part (up to 8 MiB), completed in 18 of 18 runs. A read waiting its turn sees the store as it is at that turn: a body pushed out meanwhile is refused. A `pay_and_fetch` beside other calls with large bodies is not bounded this way: under 256 MiB, make one call with a large body at a time; calls at once may need more, which was not measured. The adapter was alone in the container: an agent beside it needs its own memory. Above the default limit 256 MiB is not enough: with 32 MiB bodies no run completed, and with 512 MiB both runs did ([method and counts](../../results/20261226T0618Z-mcp-adapter-memory-limit.txt)). An operator who raises `--max-response-bytes` gives the agent's container 512 MiB.

Merchant-controlled strings appear in exactly three places: the body in `content[1]`, the `contentType` string (cut to 256 characters, JSON-quoted in the metadata line of `content[0]`) and the mime type on a blob or image item (only if it passes a strict type/subtype check). Nothing else from the merchant is echoed, so a body cannot change the payment, txid or status fields. A client that joins the items into one text can still show a body that imitates those two lines: only the first pair is the adapter's.

HTTP 4xx/5xx responses from the merchant are ordinary results carrying their `status`, not tool errors. If formatting a paid response fails unexpectedly, the result is `isError` and still carries the payment (amount, txid) and the whole body as a base64 blob; a body over the limit above is held for `read_body` instead, and the error text gives its `body_id`.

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
