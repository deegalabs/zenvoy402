// Thin client for the zenvoyd agent API (docs/API.md). Holds no secrets and makes no payment
// decisions: it forwards a URL to zenvoyd over the local Unix socket or Windows named pipe.
// Node standard library only. Uses only erasable TypeScript syntax (runs under Node's type
// stripping without a build step).

import { createConnection } from "node:net";
import { homedir } from "node:os";
import { join } from "node:path";

const MAX_RESPONSE_BYTES = 16 * 1024 * 1024;

export class ZenvoyError extends Error {
  readonly code: string;
  readonly txid?: string;
  constructor(code: string, message: string, txid?: string) {
    super(`${code}: ${message}`);
    this.name = "ZenvoyError";
    this.code = code;
    this.txid = txid;
  }
}
/** The operator's spending policy refused the payment. No money moved. */
export class PolicyDenied extends ZenvoyError {}
/** Paid, merchant has not accepted yet. Retry the same request (same method, URL and body bytes) later; the daemon reuses the payment while it remembers it (in memory, until its timeout or a restart). */
export class NotAccepted extends ZenvoyError {}
/** The wallet could not make the payment. No money moved, unless `txid` is set: then the payment may have been sent, and retrying the same request (same method, URL and body bytes) reuses it. */
export class PaymentFailed extends ZenvoyError {}
/** The merchant was unreachable or its challenge unusable. */
export class MerchantError extends ZenvoyError {}
/** zenvoyd is unreachable or its state is unavailable. */
export class Unavailable extends ZenvoyError {}

const POLICY = new Set(["merchant_not_allowed", "payee_mismatch", "price_not_allowed", "rate_limited", "budget_exhausted", "paused", "internal_limit"]);
const MERCHANT = new Set(["fetch_failed", "unsupported_challenge", "no_compatible_option"]);
// zenvoyd refused the connection or request under load (agent API limits); retry later.
const UNAVAILABLE = new Set(["unavailable", "busy", "too_many_requests"]);

export function errorFor(code: string, message: string, txid?: string): ZenvoyError {
  if (POLICY.has(code)) return new PolicyDenied(code, message, txid);
  if (code === "not_accepted") return new NotAccepted(code, message, txid);
  if (code === "payment_failed") return new PaymentFailed(code, message, txid);
  if (MERCHANT.has(code)) return new MerchantError(code, message, txid);
  if (UNAVAILABLE.has(code)) return new Unavailable(code, message, txid);
  return new ZenvoyError(code, message, txid);
}

export interface Payment {
  txid: string;
  amountZats: number;
  settlementSuccess: boolean | null;
}

export interface FetchResult {
  status: number;
  contentType: string | null;
  body: Buffer;
  payment: Payment | null;
}

export interface Status {
  /** Agent API version; absent when talking to a daemon older than API version "1". */
  api_version?: string;
  /** "testnet" or "mainnet"; absent on an older daemon. */
  network?: string;
  paused: boolean;
  synced: boolean;
  chain_tip: number;
  spendable_notes: number;
}

type Json = Record<string, unknown>;
export type Transport = (request: Json) => Promise<Json>;

export function defaultEndpoint(network = "testnet"): string {
  return process.platform === "win32"
    ? `\\\\.\\pipe\\zenvoyd-${network}`
    : join(homedir(), ".zenvoy", network, "zenvoyd.sock");
}

/** One request/response over the socket or named pipe (newline-delimited JSON). */
export function socketTransport(endpoint: string, timeoutMs = 300_000): Transport {
  return (request) =>
    new Promise((resolve, reject) => {
      const conn = createConnection({ path: endpoint });
      let buf = Buffer.alloc(0);
      let done = false;
      const finish = (fn: () => void) => {
        if (!done) {
          done = true;
          conn.destroy();
          fn();
        }
      };
      conn.setTimeout(timeoutMs, () => finish(() => reject(new Unavailable("unavailable", "timed out waiting for zenvoyd"))));
      conn.on("connect", () => conn.write(JSON.stringify(request) + "\n"));
      conn.on("data", (chunk: Buffer) => {
        buf = Buffer.concat([buf, chunk]);
        if (buf.length > MAX_RESPONSE_BYTES) return finish(() => reject(new Unavailable("unavailable", "response too large")));
        const nl = buf.indexOf(0x0a);
        if (nl >= 0) {
          const line = buf.subarray(0, nl).toString("utf8");
          finish(() => {
            try {
              resolve(JSON.parse(line) as Json);
            } catch {
              reject(new Unavailable("unavailable", "invalid response from zenvoyd"));
            }
          });
        }
      });
      conn.on("error", (e: Error) => finish(() => reject(new Unavailable("unavailable", `cannot reach zenvoyd at ${endpoint}: ${e.message}`))));
      conn.on("end", () => finish(() => reject(new Unavailable("unavailable", "zenvoyd closed the connection without answering"))));
    });
}

export class Zenvoy {
  private readonly send: Transport;
  private nextId = 1;

  constructor(endpoint: string = defaultEndpoint(), transport?: Transport) {
    this.send = transport ?? socketTransport(endpoint);
  }

  private async call(method: string, params?: Json): Promise<Json> {
    const request: Json = { id: this.nextId++, method };
    if (params) request.params = params;
    const response = await this.send(request);
    if (response.ok === true) return (response.result as Json) ?? {};
    const err = (response.error as Json) ?? {};
    throw errorFor(String(err.code ?? "unknown"), String(err.message ?? ""), err.txid as string | undefined);
  }

  /** Fetch an https URL, paying its x402 challenge if the operator's policy allows it. */
  async payAndFetch(url: string, opts: { method?: string; headers?: Record<string, string>; body?: Buffer } = {}): Promise<FetchResult> {
    const params: Json = { url, method: opts.method ?? "GET", headers: opts.headers ?? {} };
    if (opts.body) params.body_base64 = opts.body.toString("base64");
    const r = await this.call("pay_and_fetch", params);
    const p = r.payment as Json | null;
    return {
      status: Number(r.status),
      contentType: (r.content_type as string | null) ?? null,
      body: Buffer.from(String(r.body_base64 ?? ""), "base64"),
      payment: p ? { txid: String(p.txid), amountZats: Number(p.amount_zats), settlementSuccess: (p.settlement_success as boolean | null) ?? null } : null,
    };
  }

  /** Dry run for a payment a merchant just asked for: null if allowed now, else the denial code. `no_challenge` for a host, payee and amount no recent challenge contained. Reserves nothing. */
  async check(url: string, payTo: string, amountZats: number): Promise<string | null> {
    const r = await this.call("check", { url, pay_to: payTo, amount_zats: amountZats });
    return r.allowed === true ? null : String(r.code);
  }

  /** Coarse daemon status. */
  async status(): Promise<Status> {
    const r = (await this.call("status")) as unknown as Status;
    const out: Status = { ...r };
    if (typeof r.api_version !== "string") delete out.api_version;
    if (typeof r.network !== "string") delete out.network;
    return out;
  }
}
