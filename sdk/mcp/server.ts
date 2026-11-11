// Thin MCP (Model Context Protocol) stdio server for zenvoyd — ADR-0006 / issue #12.
//
// It is a CLIENT of the local agent API: it holds no key material, cannot unlock the wallet,
// cannot pause/resume, cannot read or change policy, and cannot pay an arbitrary address. It
// exposes exactly three tools: pay_and_fetch, check_payment, zenvoy_status.
//
// Protocol: JSON-RPC 2.0, one message per line on stdin/stdout. Logs go to stderr only.
// Usage: node sdk/mcp/server.ts [--socket <path-or-pipe>]

import { createInterface } from "node:readline";
import { Zenvoy, ZenvoyError, defaultEndpoint, type Transport } from "../typescript/src/index.ts";

const SUPPORTED_VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
const MAX_TEXT_BODY = 100_000;

type Json = Record<string, unknown>;

export const TOOLS = [
  {
    name: "pay_and_fetch",
    description:
      "Fetch an https URL. If the server requires an x402 payment (HTTP 402), zenvoyd pays it in shielded ZEC only if the operator's spending policy allows; you never handle keys or choose amounts. Returns status, payment info and the body.",
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "https URL to fetch" },
        method: { type: "string", enum: ["GET", "POST", "PUT", "DELETE", "HEAD"], default: "GET" },
        headers: { type: "object", additionalProperties: { type: "string" } },
        body: { type: "string", description: "Optional UTF-8 request body" },
      },
      required: ["url"],
      additionalProperties: false,
    },
  },
  {
    name: "check_payment",
    description: "Ask whether a payment of amount_zats to pay_to for url would be allowed right now. Pays and reserves nothing.",
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string" },
        pay_to: { type: "string" },
        amount_zats: { type: "integer", minimum: 1 },
      },
      required: ["url", "pay_to", "amount_zats"],
      additionalProperties: false,
    },
  },
  {
    name: "zenvoy_status",
    description: "Coarse payment daemon status: paused, synced, spendable notes.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
];

function textResult(text: string, isError = false): Json {
  return { content: [{ type: "text", text }], ...(isError ? { isError: true } : {}) };
}

export async function callTool(z: Zenvoy, name: string, args: Json): Promise<Json> {
  try {
    if (name === "pay_and_fetch") {
      if (typeof args.url !== "string") return textResult("url is required", true);
      const headers = (args.headers as Record<string, string> | undefined) ?? {};
      const body = typeof args.body === "string" ? Buffer.from(args.body, "utf8") : undefined;
      const r = await z.payAndFetch(args.url, { method: (args.method as string) ?? "GET", headers, body });
      const text = r.body.toString("utf8");
      const printable = !text.includes("�");
      const shown = printable ? (text.length > MAX_TEXT_BODY ? text.slice(0, MAX_TEXT_BODY) + "\n[truncated]" : text) : `[${r.body.length} bytes of binary content]`;
      const pay = r.payment ? `paid ${r.payment.amountZats} zats (txid ${r.payment.txid})` : "no payment needed";
      return textResult(`HTTP ${r.status} (${r.contentType ?? "unknown type"}) — ${pay}\n\n${shown}`);
    }
    if (name === "check_payment") {
      const code = await z.check(String(args.url), String(args.pay_to), Number(args.amount_zats));
      return textResult(code === null ? "allowed" : `not allowed: ${code}`);
    }
    if (name === "zenvoy_status") {
      return textResult(JSON.stringify(await z.status()));
    }
    return textResult(`unknown tool ${name}`, true);
  } catch (e) {
    if (e instanceof ZenvoyError) {
      const txid = e.txid ? ` (txid ${e.txid} — money moved; retrying the same request will not pay again)` : "";
      return textResult(`${e.code}: ${e.message}${txid}`, true);
    }
    return textResult("internal error in the MCP adapter", true);
  }
}

export async function handle(z: Zenvoy, msg: Json): Promise<Json | null> {
  const id = msg.id;
  const isRequest = id !== undefined && id !== null;
  const reply = (result: Json) => ({ jsonrpc: "2.0", id, result });
  const fail = (code: number, message: string) => ({ jsonrpc: "2.0", id: id ?? null, error: { code, message } });

  switch (msg.method) {
    case "initialize": {
      const requested = String((msg.params as Json | undefined)?.protocolVersion ?? "");
      const protocolVersion = SUPPORTED_VERSIONS.includes(requested) ? requested : SUPPORTED_VERSIONS[0];
      return reply({ protocolVersion, capabilities: { tools: {} }, serverInfo: { name: "zenvoy402", version: "0.1.0" } });
    }
    case "ping":
      return reply({});
    case "tools/list":
      return reply({ tools: TOOLS });
    case "tools/call": {
      const p = (msg.params as Json | undefined) ?? {};
      return reply(await callTool(z, String(p.name), (p.arguments as Json | undefined) ?? {}));
    }
    default:
      if (typeof msg.method === "string" && msg.method.startsWith("notifications/")) return null;
      return isRequest ? fail(-32601, `method not found: ${String(msg.method)}`) : null;
  }
}

export function serve(z: Zenvoy, input: NodeJS.ReadableStream, output: NodeJS.WritableStream): Promise<void> {
  const rl = createInterface({ input, crlfDelay: Infinity });
  rl.on("line", async (line) => {
    if (!line.trim()) return;
    let msg: Json;
    try {
      msg = JSON.parse(line) as Json;
    } catch {
      output.write(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "parse error" } }) + "\n");
      return;
    }
    const resp = await handle(z, msg);
    if (resp) output.write(JSON.stringify(resp) + "\n");
  });
  return new Promise((resolve) => rl.on("close", () => resolve()));
}

export function makeClient(endpoint?: string, transport?: Transport): Zenvoy {
  return new Zenvoy(endpoint ?? defaultEndpoint(), transport);
}

// Entry point when run directly.
if (import.meta.url === `file://${process.argv[1]}` || process.argv[1]?.endsWith("server.ts")) {
  const i = process.argv.indexOf("--socket");
  const endpoint = i >= 0 ? process.argv[i + 1] : undefined;
  process.stderr.write(`zenvoy402 MCP adapter: forwarding to ${endpoint ?? defaultEndpoint()}\n`);
  void serve(makeClient(endpoint), process.stdin, process.stdout);
}
