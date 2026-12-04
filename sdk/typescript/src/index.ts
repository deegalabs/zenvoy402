// Thin client for the zenvoyd agent API (docs/API.md). Holds no secrets and makes no payment
// decisions: it forwards a URL to zenvoyd over the local Unix socket or Windows named pipe.
// Node standard library only. Uses only erasable TypeScript syntax (runs under Node's type
// stripping without a build step).

import { createConnection } from "node:net";
import { homedir } from "node:os";
import { join } from "node:path";

// Longest answer line read from zenvoyd: the daemon's `ipc::MAX_ANSWER_BYTES` (64 MiB), which fits
// the base64 of a body at the largest response limit an operator can set (32 MiB, #122).
const MAX_RESPONSE_BYTES = 64 * 1024 * 1024;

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
  payee_mismatch: ["PolicyDenied", false, true],
  price_not_allowed: ["PolicyDenied", false, true],
  rate_limited: ["PolicyDenied", true, false],
  budget_exhausted: ["PolicyDenied", true, false],
  paused: ["PolicyDenied", false, true],
  policy_expired: ["PolicyDenied", false, true],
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
 * With a `txid`, a retry reuses the payment until it expires (the challenge's `maxTimeoutSeconds`
 * plus the daemon's `--max-wait`, counted from the payment: as little as about 1 s with
 * `--max-wait 0`, 121 s or more at the default; a daemon restart does not end it); after that a
 * retry pays again, within the operator's budgets. Retry soon, not on a long backoff.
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
 *   the daemon reuses the payment until it expires (its timeout plus the retry window, restarts
 *   included).
 * - refused for good (`refusedForGood` true, `retryable` false, `ownerAction` true): the merchant
 *   refused the proof as replayed or invalid and will not accept it. Do not retry: until the
 *   payment expires a retry gets the same refusal, and after that a retry pays again. Ask the
 *   operator to reconcile the txid with the merchant.
 */
export class NotAccepted extends ZenvoyError {
  get refusedForGood(): boolean {
    // Not just "not retryable": a payment kept while the daemon shuts down that is not on disk
    // is also (false, true) and is not a refusal by the merchant.
    return !this.retryable && this.message.includes(REFUSED_FOR_GOOD);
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

/** The policy's answer for the challenge a dry run received (#79): `code` is the coarse denial code when not allowed; `amountZats` is the merchant's price. Nothing was paid or reserved; the answer can change before a real payment. */
export interface Verdict {
  allowed: boolean;
  code: string | null;
  amountZats: number;
}

export interface FetchResult {
  status: number;
  contentType: string | null;
  body: Buffer;
  payment: Payment | null;
  /** Set only by a dry run that reached a 402 with a Zcash option. */
  verdict?: Verdict;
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
 * unreadable answer). The daemon may have paid, and a payment it could not record (a crash right
 * after paying, or an uncertain outcome without a txid) is not reused, so a retry may pay again: not retryable, the operator checks (ADR-0029).
 */
export const LOST_ANSWER_MESSAGE =
  "the request reached zenvoyd but its answer was lost; a payment may have been made; do not retry, ask the operator to check the daemon's log and ledger";

/**
 * How long the socket may stay silent while waiting for zenvoyd's answer (#118): 1200 s, above
 * the worst case of a paid call under `--tor` with the daemon's defaults (derived in
 * docs/API.md, "How long a call can take"). Pass `socketTransport(endpoint, ms)` to change it,
 * and raise it when the operator raises `--max-wait`. A wait that runs out after the request
 * was written is the lost-answer case (`LOST_ANSWER_MESSAGE`).
 */
export const DEFAULT_TIMEOUT_MS = 1_200_000;

/** The largest timeout Node's socket timer takes (2^31 - 1 ms); a longer one is truncated. */
const MAX_TIMEOUT_MS = 2_147_483_647;

/**
 * How long the client waits after connecting before it writes the request, so that an answer
 * zenvoyd sends without reading the request (`busy` when its connections are in use) is read
 * first (#118): Node discards unread input once a write fails, and a refused connection makes
 * the write fail. Measured on an i7-8750H (WSL2) against a refusing server in another process,
 * 2026-11-20: with 25 ms, 0 lost of 3 x 1000 calls (1 B, 100 KiB, 4 MiB bodies, load average
 * about 20) and 0 of 2 x 1000 large calls with 16 CPU spinners added; with 10 ms, up to 9 of 500
 * 4 MiB calls lost under that load; with no wait, 33 % of 100 KiB and 40 % of 4 MiB calls lost.
 * Every call pays this delay once (a paid call takes seconds).
 */
const EARLY_ANSWER_WAIT_MS = 25;

/** Raised by the SDK, before anything is sent, when a dry run is asked of a daemon whose status does not list the `dry_run` feature: an older daemon ignores the flag and pays (#79). */
export const DRY_RUN_UNSUPPORTED_MESSAGE =
  "the daemon does not offer dry runs; nothing was sent; ask the operator to upgrade zenvoyd (its status lists no dry_run feature); this client reads the status once, so restart it after an upgrade";

/** One request/response over the socket or named pipe (newline-delimited JSON). */
export function socketTransport(endpoint: string, timeoutMs: number = DEFAULT_TIMEOUT_MS): Transport {
  // 0 means "never" to Node, and NaN or a negative value would throw once the socket exists.
  if (typeof timeoutMs !== "number" || !Number.isFinite(timeoutMs) || timeoutMs <= 0 || timeoutMs > MAX_TIMEOUT_MS) {
    throw new RangeError(`timeoutMs must be a number of milliseconds above 0 and at most ${MAX_TIMEOUT_MS}, got ${String(timeoutMs)}`);
  }
  return (request) =>
    new Promise((resolve, reject) => {
      // Encoded before connecting: for a large body this takes milliseconds, during which an
      // early answer would otherwise go unread.
      const payload = Buffer.from(JSON.stringify(request) + "\n", "utf8");
      const conn = createConnection({ path: endpoint });
      // The answer's chunks so far, joined once its newline arrives: copying the line on every
      // chunk would be quadratic in its length (an answer can be 43 MiB of base64, #122).
      const chunks: Buffer[] = [];
      let received = 0;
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
        // zenvoyd answers before reading the request when it refuses a connection (`busy`),
        // and Node discards what is unread once a write fails, so the client waits
        // EARLY_ANSWER_WAIT_MS for such an answer before writing (#118). Since #133 the daemon
        // reads and discards a refused request (up to the end of its line, 8 MiB or 1 s)
        // before it closes, so the write no longer fails; the wait stays as defence in depth
        // for a daemon without that drain, a refused request over 8 MiB or still being
        // written after 1 s, and a `busy` sent while every drain slot is in use. There a
        // refusal can still be reported as a lost answer: the cautious side.
        setTimeout(() => {
          if (done) return;
          // Before the write, not in its callback: the SDK cannot tell how much of a failed
          // or timed-out write the daemon read, so a write cut short with no answer stays the
          // cautious lost-answer case (tested, #118).
          written = true;
          conn.write(payload);
        }, EARLY_ANSWER_WAIT_MS);
      });
      conn.on("data", (chunk: Buffer) => {
        if (done) return;
        const inChunk = chunk.indexOf(0x0a);
        const nl = inChunk >= 0 ? received + inChunk : -1;
        chunks.push(chunk);
        received += chunk.length;
        if ((nl >= 0 ? nl : received) > MAX_RESPONSE_BYTES) return finish(() => reject(lost("response too large")));
        if (nl >= 0) {
          const line = Buffer.concat(chunks, received).subarray(0, nl).toString("utf8");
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

/** The options `payAndFetch` reads; any other is refused. */
const PAY_AND_FETCH_OPTIONS = ["method", "headers", "body", "dryRun"];

export class Zenvoy {
  private readonly send: Transport;
  private nextId = 1;
  /** The daemon's status `features`, read once on the first dry run. */
  private features?: Set<string>;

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

  /**
   * Fetch an https URL, paying its x402 challenge if the operator's policy allows it. With
   * `dryRun: true` zenvoyd sends the same unpaid request and, on a 402 with a Zcash option,
   * returns the policy's `verdict` for that challenge and stops: nothing is paid or reserved.
   */
  async payAndFetch(url: string, opts: { method?: string; headers?: Record<string, string>; body?: Buffer; dryRun?: boolean } = {}): Promise<FetchResult> {
    // The dry run flag is parsed strictly on every route.
    if (Object.keys(opts).some((k) => !PAY_AND_FETCH_OPTIONS.includes(k)) || (opts.dryRun !== undefined && typeof opts.dryRun !== "boolean")) {
      throw new ZenvoyError("invalid_request", "unknown option, or dryRun is not a boolean; nothing was sent", undefined, { retryable: false, owner_action: false });
    }
    const params: Json = { url, method: opts.method ?? "GET", headers: opts.headers ?? {} };
    if (opts.body) params.body_base64 = opts.body.toString("base64");
    if (opts.dryRun) {
      // Only a daemon that lists the feature is sent the flag; an older one would pay.
      if (!(await this.daemonFeatures()).has("dry_run")) {
        throw new ZenvoyError("invalid_request", DRY_RUN_UNSUPPORTED_MESSAGE, undefined, { retryable: false, owner_action: true });
      }
      params.dry_run = true;
    }
    const r = await this.call("pay_and_fetch", params);
    const p = r.payment as Json | null;
    const v = r.verdict as Json | undefined;
    const out: FetchResult = {
      status: Number(r.status),
      contentType: (r.content_type as string | null) ?? null,
      body: Buffer.from(String(r.body_base64 ?? ""), "base64"),
      payment: p ? { txid: String(p.txid), amountZats: Number(p.amount_zats), settlementSuccess: (p.settlement_success as boolean | null) ?? null } : null,
    };
    if (v && typeof v === "object") out.verdict = { allowed: v.allowed === true, code: typeof v.code === "string" ? v.code : null, amountZats: Number(v.amount_zats) };
    return out;
  }

  /** The daemon's `features`, asked once per client. A failed status call throws and is not cached; anything but a list of strings counts as no features. */
  private async daemonFeatures(): Promise<Set<string>> {
    if (!this.features) {
      const f = (await this.call("status")).features;
      this.features = new Set(Array.isArray(f) ? f.filter((x): x is string => typeof x === "string") : []);
    }
    return this.features;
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
