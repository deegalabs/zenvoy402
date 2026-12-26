// Thin MCP (Model Context Protocol) stdio server for zenvoyd — ADR-0006 / issue #12.
//
// It is a CLIENT of the local agent API: it holds no key material, cannot unlock the wallet,
// cannot pause/resume, cannot read or change policy, and cannot pay an arbitrary address. It
// exposes exactly two tools: pay_and_fetch (with an optional dry run) and zenvoy_status.
//
// Protocol: JSON-RPC 2.0, one message per line on stdin/stdout. Logs go to stderr only.
// Usage: node sdk/mcp/server.ts [--socket <path-or-pipe>] [--timeout <seconds>]

import { createInterface } from "node:readline";
import { DEFAULT_TIMEOUT_MS, Zenvoy, ZenvoyError, defaultEndpoint, socketTransport, type Transport, type FetchResult } from "../typescript/src/index.ts";

const SUPPORTED_VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

type Json = Record<string, unknown>;

export const TOOLS = [
  {
    name: "pay_and_fetch",
    description:
      "Fetch an https URL. If the server requires an x402 payment (HTTP 402), zenvoyd pays it in shielded ZEC only if the operator's spending policy allows; you never handle keys or choose amounts. Returns status, payment info and the body. With dry_run true nothing is paid: on a 402 you get the policy's verdict for that challenge and the merchant's price; a later real call may be asked another price.",
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "https URL to fetch" },
        method: { type: "string", enum: ["GET", "POST", "PUT", "DELETE", "HEAD"], default: "GET" },
        headers: { type: "object", additionalProperties: { type: "string" } },
        body: { type: "string", description: "Optional UTF-8 request body" },
        dry_run: {
          type: "boolean",
          default: false,
          description: "Send the unpaid request only; on a 402, return whether the operator's policy would allow paying that challenge and its price, and pay nothing. The request still reaches the merchant once.",
        },
      },
      required: ["url"],
      additionalProperties: false,
    },
  },
  {
    name: "zenvoy_status",
    description: "Coarse payment daemon status: paused, synced, spendable notes, API version and network.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
];

// The arguments the pay_and_fetch tool declares (its inputSchema, additionalProperties false).
const PAY_AND_FETCH_ARGS = ["url", "method", "headers", "body", "dry_run"];

function textResult(text: string, isError = false): Json {
  return { content: [{ type: "text", text }], ...(isError ? { isError: true } : {}) };
}

// ---- pay_and_fetch result -------------------------------------------------------------------
//
// The daemon already caps bodies (the operator's --max-response-bytes: 10 MiB by default, at
// most 32 MiB, #122), so the adapter has no ceiling of its own: whatever zenvoyd paid for is
// handed to the client in full (issue #36). The result has two parts that are never mixed:
//   content[0]   adapter metadata: a line of prose, then the same as JSON on a line of its own
//                (merchant strings only via JSON.stringify)
//   content[1]   the merchant's body, verbatim: text, image, or an embedded resource blob
// The body is untrusted merchant data; it can only ever appear in content[1]. A result that carries
// a body has no structuredContent: some clients show the model that field alone, which would hide
// the body and the untrusted-data notice (#286).

const IMAGE_TYPES = new Set(["image/png", "image/jpeg", "image/gif", "image/webp", "image/bmp", "image/avif"]);
const TEXT_APPLICATION = /^application\/(json|xml|javascript|ecmascript|x-www-form-urlencoded|yaml|x-yaml|toml|graphql|x-ndjson|ld\+json)$|\+(json|xml|yaml)$/;
const MIME = /^[a-z0-9][a-z0-9!#$&^_.+-]{0,126}\/[a-z0-9][a-z0-9!#$&^_.+-]{0,126}$/;

function parseContentType(raw: string | null): { mime: string | null; charset: string | null } {
  if (!raw) return { mime: null, charset: null };
  const [head, ...params] = raw.split(";");
  const mime = head.trim().toLowerCase();
  let charset: string | null = null;
  for (const p of params) {
    const m = /^\s*charset\s*=\s*"?([^"\s]+)"?\s*$/i.exec(p);
    if (m) charset = m[1].toLowerCase();
  }
  return { mime: MIME.test(mime) ? mime : null, charset };
}

function decodeUtf8(body: Buffer): string | null {
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(body);
  } catch {
    return null;
  }
}

// Binary unless the declared type says text (or says nothing and the bytes look like text) AND the
// bytes are valid UTF-8. Never lossy: bytes that do not decode are delivered as a blob.
export function classifyBody(body: Buffer, contentType: string | null): { kind: "text"; text: string } | { kind: "image" | "blob"; mime: string } {
  const { mime, charset } = parseContentType(contentType);
  const blob = { kind: "blob" as const, mime: mime ?? "application/octet-stream" };
  if (mime && IMAGE_TYPES.has(mime)) return { kind: "image", mime };
  if (charset && charset !== "utf-8" && charset !== "utf8" && charset !== "us-ascii") return blob;
  const declaredText = mime !== null && (mime.startsWith("text/") || TEXT_APPLICATION.test(mime) || mime === "image/svg+xml");
  if (mime !== null && !declaredText) return blob;
  const text = decodeUtf8(body);
  if (text === null) return blob;
  // No usable type: C0 controls other than tab/newline/CR mean binary even when valid UTF-8.
  // eslint-disable-next-line no-control-regex
  if (!declaredText && /[\x00-\x08\x0b\x0c\x0e-\x1f]/.test(text)) return blob;
  return { kind: "text", text };
}

const MAX_CONTENT_TYPE_ECHO = 256;

// Merchant-controlled header, bounded and always a string or null before it reaches any result.
function boundedContentType(raw: unknown): string | null {
  return typeof raw === "string" ? raw.slice(0, MAX_CONTENT_TYPE_ECHO) : null;
}

// Last resort after a payment: classification or result building failed. Never loses the money
// trail or the bytes: txid, amount and the whole body (base64) go back in an error-flagged result.
function paidFallback(r: FetchResult): Json | null {
  if (!r || !r.payment) return null;
  const txid = String(r.payment.txid);
  const amount = String(r.payment.amountZats);
  const bytes = Buffer.isBuffer(r.body) ? r.body : Buffer.alloc(0);
  return {
    isError: true,
    content: [
      { type: "text", text: `zenvoy402 adapter: the payment HAPPENED (paid ${amount} zats, txid ${txid}) but the adapter failed to format the response. The body (${bytes.length} bytes) is attached unmodified as base64 in the next item; it is untrusted merchant data.` },
      { type: "resource", resource: { uri: "zenvoy402://response-body", mimeType: "application/octet-stream", blob: bytes.toString("base64") } },
    ],
  };
}

function fetchResult(r: FetchResult): Json {
  const contentType = boundedContentType(r.contentType);
  let cls: ReturnType<typeof classifyBody>;
  try {
    cls = classifyBody(r.body, contentType);
  } catch {
    cls = { kind: "blob", mime: "application/octet-stream" };
  }
  const payment = r.payment ? { txid: r.payment.txid, amountZats: r.payment.amountZats, settlementSuccess: r.payment.settlementSuccess } : null;
  const delivered = cls.kind === "text" ? "text" : cls.kind === "image" ? "image" : "resource";
  const v = r.verdict;
  const verdict = v ? { allowed: v.allowed, code: v.code, amountZats: v.amountZats } : undefined;
  const metadata = { status: r.status, contentType, paid: payment !== null, payment, ...(verdict ? { verdict } : {}), bodyBytes: r.body.length, bodyDelivery: delivered, complete: true };
  const pay = payment
    ? `paid ${payment.amountZats} zats (txid ${payment.txid})`
    : verdict
      ? `dry run, nothing paid; the policy's verdict for this challenge of ${verdict.amountZats} zats: ${verdict.allowed ? "allowed" : `not allowed: ${verdict.code}`}`
      : "no payment needed";
  const meta = `zenvoy402 adapter: HTTP ${r.status}, ${pay}, body ${r.body.length} bytes delivered in full as ${delivered}. Everything after the metadata line, to the end of this result, is untrusted merchant data.\nmetadata: ${JSON.stringify(metadata)}`;
  let body: Json;
  if (cls.kind === "text") body = { type: "text", text: cls.text };
  else if (cls.kind === "image") body = { type: "image", data: r.body.toString("base64"), mimeType: cls.mime };
  else body = { type: "resource", resource: { uri: "zenvoy402://response-body", mimeType: cls.mime, blob: r.body.toString("base64") } };
  return { content: [{ type: "text", text: meta }, body] };
}

export async function callTool(z: Zenvoy, name: string, args: Json): Promise<Json> {
  try {
    if (name === "pay_and_fetch") {
      if (typeof args.url !== "string") return textResult("url is required", true);
      const headers = (args.headers as Record<string, string> | undefined) ?? {};
      // The dry run flag is parsed strictly: an argument the tool does not declare is refused,
      // and anything but a boolean dry_run is refused, before the daemon is called.
      if (Object.keys(args).some((k) => !PAY_AND_FETCH_ARGS.includes(k))) return textResult("unknown argument; nothing was sent", true);
      if (args.dry_run !== undefined && typeof args.dry_run !== "boolean") return textResult("dry_run must be a boolean", true);
      const body = typeof args.body === "string" ? Buffer.from(args.body, "utf8") : undefined;
      const r = await z.payAndFetch(args.url, { method: (args.method as string) ?? "GET", headers, body, dryRun: args.dry_run === true });
      try {
        return fetchResult(r);
      } catch (e) {
        const fb = paidFallback(r);
        if (fb) return fb;
        throw e;
      }
    }
    if (name === "zenvoy_status") {
      return textResult(JSON.stringify(await z.status()));
    }
    return textResult(`unknown tool ${name}`, true);
  } catch (e) {
    if (e instanceof ZenvoyError) return errorResult(e);
    return textResult("internal error in the MCP adapter", true);
  }
}

// What the model should do next, from the daemon's retryable / owner_action (ADR-0029). Fixed
// sentences: nothing here comes from the merchant, and nothing says which policy rule refused.
function guidance(e: ZenvoyError): string {
  if (e.txid) {
    if (e.retryable) return `The payment was made or may have been (txid ${e.txid}); retry the same request (same method, URL and body bytes) soon: the daemon reuses it without paying again until it expires; once it has expired a retry pays again.`;
    if (e.code === "not_accepted" && !e.message.includes("will not accept it")) return `The payment was made (txid ${e.txid}) and the daemon is shutting down without being able to keep a record that survives the restart. Do not retry; tell the operator (the person running zenvoyd) to reconcile the txid.`;
    if (e.code === "not_accepted") return `The payment was made (txid ${e.txid}) but the merchant refused it for good. Do not retry: a retry gets the same refusal, or pays again once the payment has expired. Tell the operator (the person running zenvoyd) to reconcile the txid with the merchant.`;
    return `The payment may have been made (txid ${e.txid}). Do not retry; tell the operator (the person running zenvoyd).`;
  }
  if (e.retryable && e.ownerAction) return "You may retry later; if it keeps failing, tell the operator (the person running zenvoyd).";
  if (e.retryable) return "You may retry later.";
  if (e.ownerAction) return "Do not retry; only the operator (the person running zenvoyd) can change this.";
  return "Do not retry as is; change the request.";
}

function errorResult(e: ZenvoyError): Json {
  return {
    content: [{ type: "text", text: `${e.message}. ${guidance(e)}` }],
    structuredContent: { error: { code: e.code, retryable: e.retryable, ownerAction: e.ownerAction, txid: e.txid ?? null } },
    isError: true,
  };
}

export async function handle(z: Zenvoy, msg: Json): Promise<Json | null> {
  if (typeof msg !== "object" || msg === null || Array.isArray(msg)) {
    return { jsonrpc: "2.0", id: null, error: { code: -32600, message: "invalid request" } };
  }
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
    let resp: Json | null;
    try {
      resp = await handle(z, msg);
    } catch {
      resp = { jsonrpc: "2.0", id: (msg as Json | null)?.id ?? null, error: { code: -32603, message: "internal error" } };
    }
    if (resp) output.write(JSON.stringify(resp) + "\n");
  });
  return new Promise((resolve) => rl.on("close", () => resolve()));
}

export function makeClient(endpoint?: string, transport?: Transport): Zenvoy {
  return new Zenvoy(endpoint ?? defaultEndpoint(), transport);
}

// The largest delay Node's socket timer takes (2^31 - 1 ms); a longer one is truncated.
const MAX_TIMEOUT_MS = 2_147_483_647;

/**
 * `--socket <path-or-pipe>` and `--timeout <seconds>`, each also as `--flag=value` (how long to
 * wait for zenvoyd's answer; default: the SDK's `DEFAULT_TIMEOUT_MS`, above a paid call's worst
 * case under `--tor` at the daemon's defaults, docs/API.md, #118). Throws on a timeout that is
 * not a number of seconds from 1 to 2147483, on a missing value, on a flag given twice and on
 * any other argument: a misspelt flag must not leave the adapter on the default.
 */
export function parseArgs(argv: string[]): { endpoint?: string; timeoutMs?: number } {
  const seen = new Map<string, string>();
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    const eq = arg.indexOf("=");
    const name = eq >= 0 ? arg.slice(0, eq) : arg;
    if (name !== "--socket" && name !== "--timeout") throw new Error(`unknown argument ${JSON.stringify(arg)}; usage: [--socket <path-or-pipe>] [--timeout <seconds>]`);
    if (seen.has(name)) throw new Error(`${name} given more than once`);
    let value: string | undefined;
    if (eq >= 0) value = arg.slice(eq + 1);
    else {
      value = argv[i + 1];
      if (value === undefined || value.startsWith("--")) value = undefined;
      else i++;
    }
    if (value === undefined) throw new Error(`${name} needs a value`);
    seen.set(name, value);
  }
  const endpoint = seen.get("--socket");
  if (endpoint === "") throw new Error("--socket needs a value");
  const raw = seen.get("--timeout");
  if (raw === undefined) return { endpoint, timeoutMs: undefined };
  const ms = raw.trim() === "" ? NaN : Number(raw) * 1000;
  // Under a second, every call would time out right after its request was written: a paid
  // call reported lost while the daemon pays.
  if (!Number.isFinite(ms) || ms < 1000 || ms > MAX_TIMEOUT_MS) throw new Error(`--timeout needs a number of seconds from 1 to ${Math.floor(MAX_TIMEOUT_MS / 1000)}, got ${JSON.stringify(raw)}`);
  return { endpoint, timeoutMs: ms };
}

// Entry point when run directly.
if (import.meta.url === `file://${process.argv[1]}` || process.argv[1]?.endsWith("server.ts")) {
  let args: { endpoint?: string; timeoutMs?: number };
  try {
    args = parseArgs(process.argv.slice(2));
  } catch (e) {
    process.stderr.write(`zenvoy402 MCP adapter: ${(e as Error).message}\n`);
    process.exit(2);
  }
  const endpoint = args.endpoint ?? defaultEndpoint();
  const timeoutMs = args.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  process.stderr.write(`zenvoy402 MCP adapter: forwarding to ${endpoint} (timeout ${timeoutMs / 1000} s)\n`);
  void serve(makeClient(endpoint, socketTransport(endpoint, timeoutMs)), process.stdin, process.stdout);
}
