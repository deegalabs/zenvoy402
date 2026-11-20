// Thin client for the zenvoyd agent API (docs/API.md). Holds no secrets and makes no payment
// decisions: it forwards a URL to zenvoyd over the local Unix socket or Windows named pipe.
// Node standard library only. Uses only erasable TypeScript syntax (runs under Node's type
// stripping without a build step).

import { createConnection } from "node:net";
import { homedir } from "node:os";
import { join } from "node:path";

const MAX_RESPONSE_BYTES = 16 * 1024 * 1024;

/**
 * The agent API's error codes (docs/API.md, ADR-0029): code -> [error class, retryable,
 * owner_action]. The booleans are the fallback for a daemon that predates them; a newer daemon
 * sends its own. Kept equal to crates/zenvoyd/agent-error-codes.json by the tests.
 */
export const ERROR_CODES: Record<string, [string, boolean, boolean]> = {
  invalid_request: ["ZenvoyError", false, false],
  unsupported_challenge: ["MerchantError", false, false],
  no_compatible_option: ["MerchantError", false, false],
  merchant_not_allowed: ["PolicyDenied", false, true],
  no_challenge: ["check_only", false, false],
  payee_mismatch: ["PolicyDenied", false, true],
  price_not_allowed: ["PolicyDenied", false, true],
  rate_limited: ["PolicyDenied", true, false],
  budget_exhausted: ["PolicyDenied", true, false],
  paused: ["PolicyDenied", false, true],
  payment_failed: ["PaymentFailed", false, true],
  not_accepted: ["NotAccepted", true, false],
  fetch_failed: ["MerchantError", true, false],
  response_too_large: ["MerchantError", false, true],
  unavailable: ["Unavailable", true, true],
  busy: ["Unavailable", true, false],
  too_many_requests: ["Unavailable", true, false],
};

// Both fixed messages of a not_accepted refused for good say this (daemon #112).
const REFUSED_FOR_GOOD = "will not accept it";

function fallback(code: string, message: string): [boolean, boolean] {
  if (code === "not_accepted" && message.includes(REFUSED_FOR_GOOD)) return [false, true];
  const entry = Object.hasOwn(ERROR_CODES, code) ? ERROR_CODES[code] : undefined;
  return entry ? [entry[1], entry[2]] : [false, true];
}

/** What the daemon says the agent may do about an error; either may be absent (older daemon). */
export interface ErrorContract {
  retryable?: unknown;
  owner_action?: unknown;
}

/**
 * Base error. `code` is the stable API error code; `txid` is set when money moved or may have
 * moved. `retryable`: retrying the same request later can succeed with nobody changing anything.
 * With a `txid`, a retry reuses the payment only while the daemon remembers it (the challenge's
 * timeout plus its retry window, a few minutes; forgotten on a restart); after that a retry pays
 * again, within the operator's budgets. Retry soon, not on a long backoff.
 * `ownerAction`: the operator has to act (or at least look) before it can succeed. Both come from
 * the daemon; from an older daemon that omits them, from the code's entry in `ERROR_CODES` (an
 * unknown code: not retryable, needs the owner). Neither says which policy rule refused.
 */
export class ZenvoyError extends Error {
  readonly code: string;
  readonly txid?: string;
  readonly retryable: boolean;
  readonly ownerAction: boolean;
  constructor(code: string, message: string, txid?: string, contract: ErrorContract = {}) {
    super(`${code}: ${message}`);
    this.name = "ZenvoyError";
    this.code = code;
    this.txid = txid;
    const [r, o] = fallback(code, message);
    this.retryable = typeof contract.retryable === "boolean" ? contract.retryable : r;
    this.ownerAction = typeof contract.owner_action === "boolean" ? contract.owner_action : o;
  }
}
/** The operator's spending policy refused the payment. No money moved. */
export class PolicyDenied extends ZenvoyError {}
/**
 * Paid (`txid` set), but the merchant has not delivered the content. Two cases:
 * - not yet (`retryable` true): retry the same request (same method, URL and body bytes) later;
 *   the daemon reuses the payment while it remembers it (in memory, until its timeout or a restart).
 * - refused for good (`refusedForGood` true, `retryable` false, `ownerAction` true): the merchant
 *   refused the proof as replayed or invalid and will not accept it. Do not retry: while the daemon
 *   remembers the payment a retry gets the same refusal, and after that a retry pays again. Ask the
 *   operator to reconcile the txid with the merchant.
 */
export class NotAccepted extends ZenvoyError {
  get refusedForGood(): boolean {
    return !this.retryable;
  }
}
/**
 * The wallet could not make the payment. No money moved, unless `txid` is set: then the payment
 * may have been sent, and retrying the same request (same method, URL and body bytes) reuses it.
 * `retryable` false with no `txid`: the outcome is unknown and a retry may pay again; leave it to
 * the operator.
 */
export class PaymentFailed extends ZenvoyError {}
/** The merchant was unreachable or its challenge unusable. */
export class MerchantError extends ZenvoyError {}
/**
 * zenvoyd is unreachable or its state is unavailable (`retryable` true). Raised by the SDK with
 * `retryable` false, `ownerAction` true and `LOST_ANSWER_MESSAGE` when a pay_and_fetch request was
 * written but its answer was lost: a payment may have been made, and a retry may pay again.
 */
export class Unavailable extends ZenvoyError {}

const CLASSES: Record<string, typeof ZenvoyError> = { ZenvoyError, PolicyDenied, NotAccepted, PaymentFailed, MerchantError, Unavailable };

export function errorFor(code: string, message: string, txid?: string, contract: ErrorContract = {}): ZenvoyError {
  const entry = Object.hasOwn(ERROR_CODES, code) ? ERROR_CODES[code] : undefined;
  const cls = entry && Object.hasOwn(CLASSES, entry[0]) ? CLASSES[entry[0]] : ZenvoyError;
  return new cls(code, message, txid, contract);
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

/**
 * A pay_and_fetch request reached zenvoyd but its answer was lost (connection closed, timeout,
 * unreadable answer). The daemon may have paid, and after a restart it no longer remembers the
 * payment, so a retry may pay again: not retryable, the operator checks (ZV-36-1, ADR-0029).
 */
export const LOST_ANSWER_MESSAGE =
  "the request reached zenvoyd but its answer was lost; a payment may have been made; do not retry, ask the operator to check the daemon's log and ledger";

/**
 * How long the socket may stay silent while waiting for zenvoyd's answer (#118). A paid call
 * under `--tor` with the daemon's defaults, each step at its own limit: the first merchant fetch
 * 150 s (Tor connect + TLS 30 s, headers 60 s, body 60 s, no retries), the wallet step 152 s
 * (lightwalletd connect 30 s, one sync call 60 s, proving ~2 s, broadcast 60 s), then the paid
 * retries up to `--max-wait` 120 s + one 5 s interval + one more fetch 150 s: 577 s. The wallet
 * step has no overall bound in the daemon (a long sync, a queue behind a sync round or another
 * payment), so this keeps a 1.5x margin; pass `socketTransport(endpoint, ms)` to change it, and
 * raise it when the operator raises `--max-wait`. A wait that runs out after the request was
 * written is the lost-answer case (`LOST_ANSWER_MESSAGE`).
 */
export const DEFAULT_TIMEOUT_MS = 900_000;

/** One request/response over the socket or named pipe (newline-delimited JSON). */
export function socketTransport(endpoint: string, timeoutMs: number = DEFAULT_TIMEOUT_MS): Transport {
  return (request) =>
    new Promise((resolve, reject) => {
      const conn = createConnection({ path: endpoint });
      let buf = Buffer.alloc(0);
      let done = false;
      let written = false;
      const lost = (detail: string) =>
        written && request.method === "pay_and_fetch"
          ? new Unavailable("unavailable", LOST_ANSWER_MESSAGE, undefined, { retryable: false, owner_action: true })
          : new Unavailable("unavailable", detail);
      const finish = (fn: () => void) => {
        if (!done) {
          done = true;
          conn.destroy();
          fn();
        }
      };
      conn.setTimeout(timeoutMs, () => finish(() => reject(lost("timed out waiting for zenvoyd"))));
      conn.on("connect", () => {
        // zenvoyd answers and closes without reading when it refuses a connection (`busy`), and
        // Node discards what is unread once a write fails. Letting the event loop poll the
        // socket once before the first write reads such an answer first; after that, libuv
        // reads before it writes on each event, so an answer to an oversized request is read
        // too (#118). Left: a refusal that lands between that poll and the write.
        setImmediate(() =>
          setImmediate(() => {
            if (done) return;
            // Before the write, not in its callback: the SDK cannot tell how much of a failed
            // or timed-out write the daemon read, so a write cut short with no answer stays the
            // cautious lost-answer case (tested, #118).
            written = true;
            conn.write(JSON.stringify(request) + "\n");
          }),
        );
      });
      conn.on("data", (chunk: Buffer) => {
        buf = Buffer.concat([buf, chunk]);
        if (buf.length > MAX_RESPONSE_BYTES) return finish(() => reject(lost("response too large")));
        const nl = buf.indexOf(0x0a);
        if (nl >= 0) {
          const line = buf.subarray(0, nl).toString("utf8");
          finish(() => {
            let parsed: unknown;
            try {
              parsed = JSON.parse(line);
            } catch {
              return reject(lost("invalid response from zenvoyd"));
            }
            if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return reject(lost("invalid response from zenvoyd"));
            resolve(parsed as Json);
          });
        }
      });
      conn.on("error", (e: Error) => finish(() => reject(lost(`cannot reach zenvoyd at ${endpoint}: ${e.message}`))));
      conn.on("end", () => finish(() => reject(lost("zenvoyd closed the connection without answering"))));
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
    throw errorFor(String(err.code ?? "unknown"), String(err.message ?? ""), err.txid as string | undefined, { retryable: err.retryable, owner_action: err.owner_action });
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
