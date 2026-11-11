# zenvoy402 MCP adapter

A thin [Model Context Protocol](https://modelcontextprotocol.io) stdio server that lets MCP clients (Claude Desktop, Claude Code, Cursor, …) pay x402 paywalls through zenvoyd.

It is only a **client of zenvoyd's local agent API** (ADR-0006, ADR-0011): no key material, no unlock, no pause/resume, no policy access, no "pay this address" tool. The model can ask for a URL; zenvoyd decides whether to pay under the operator's policy.

Tools:

| Tool | Arguments | Notes |
|---|---|---|
| `pay_and_fetch` | `url`, optional `method`, `headers`, `body` (UTF-8) | The model never supplies payee or amount — those come from the merchant's challenge and are checked against the operator's pinned payee and caps |
| `check_payment` | `url`, `pay_to`, `amount_zats` | Dry run |
| `zenvoy_status` | — | paused / synced / spendable notes |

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

Omit `--socket` to use the default (`~/.zenvoy/testnet/zenvoyd.sock`, or `\\.\pipe\zenvoyd-testnet` on Windows). In the isolated deployment (ADR-0012) run the MCP client as the agent user, which belongs to `zenvoy-agents` and can reach only the socket.

Tests: `node --test sdk/mcp/server.test.ts`.
