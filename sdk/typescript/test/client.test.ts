import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:net";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { readFileSync } from "node:fs";

import * as SDK from "../src/index.ts";
import { ERROR_CODES, LOST_ANSWER_MESSAGE, MerchantError, NotAccepted, PaymentFailed, PolicyDenied, Unavailable, Zenvoy, ZenvoyError, socketTransport } from "../src/index.ts";

type Json = Record<string, unknown>;
const ok = (result: Json) => async (req: Json) => ({ id: req.id, ok: true, result });
const err = (code: string, txid?: string, message = "m", extra: Json = {}) => async (req: Json) => ({ id: req.id, ok: false, error: { code, message, ...extra, ...(txid ? { txid } : {}) } });

// #36 / #113: one list of codes shared with the daemon, retryable and owner_action.
const SHARED = JSON.parse(readFileSync(new URL("../../../crates/zenvoyd/agent-error-codes.json", import.meta.url), "utf8")) as { codes: { code: string; sdk_class: string; fallback: { retryable: boolean; owner_action: boolean }; cases: { when: string; sdk_only?: boolean; retryable: boolean; owner_action: boolean }[] }[] };
const NOT_YET = "payment broadcast but not yet accepted by the merchant; retry the same request (same method, URL and body bytes) later; the daemon reuses the payment while it remembers it";
const REPLAYED = "payment broadcast but the merchant refused its proof as already used (replayed) and will not accept it again; the daemon does not pay the same request (same method, URL and body bytes) again while it remembers the payment; ask the operator to reconcile the transaction id with the merchant";
const INVALID = "payment broadcast but the merchant rejected its proof as invalid or unsupported and will not accept it as sent; the daemon does not pay the same request (same method, URL and body bytes) again while it remembers the payment; ask the operator to reconcile the transaction id with the merchant";

async function raised(t: (req: Json) => Promise<Json>): Promise<ZenvoyError> {
  try {
    await new Zenvoy("x", t).payAndFetch("https://x/");
  } catch (e) {
    if (e instanceof ZenvoyError) return e;
    throw e;
  }
  throw new Error("no error raised");
}

test("the SDK table is the shared list of error codes", async () => {
  assert.deepEqual(Object.keys(ERROR_CODES).sort(), SHARED.codes.map((c) => c.code).sort());
  for (const c of SHARED.codes) {
    const [cls, retryable, ownerAction] = ERROR_CODES[c.code];
    assert.equal(cls, c.sdk_class, c.code);
    assert.deepEqual([retryable, ownerAction], [c.fallback.retryable, c.fallback.owner_action], c.code);
    const e = await raised(err(c.code));
    assert.equal(e.constructor.name, cls, c.code);
    assert.deepEqual([e.retryable, e.ownerAction], [retryable, ownerAction], `${c.code}: fallback when the daemon omits the fields`);
  }
});

test("the SDK's lost-answer case is listed in the shared file", () => {
  const cases = SHARED.codes.find((c) => c.code === "unavailable")!.cases.filter((c) => c.sdk_only);
  assert.deepEqual(cases.map((c) => [c.retryable, c.owner_action]), [[false, true]]);
  assert.ok(cases[0].when.includes(LOST_ANSWER_MESSAGE.split(";")[0]));
});

test("the SDK's dry-run refusal is listed in the shared file", () => {
  const cases = SHARED.codes.find((c) => c.code === "invalid_request")!.cases.filter((c) => c.sdk_only);
  assert.deepEqual(cases.map((c) => [c.retryable, c.owner_action]), [[false, true]]);
  assert.ok(cases[0].when.includes(String(SDK.DRY_RUN_UNSUPPORTED_MESSAGE).split(";")[0]));
});

test("the daemon's retryable and owner_action win over the fallback; wrong types fall back", async () => {
  for (const [r, o] of [[true, false], [false, true], [true, true], [false, false]]) {
    const e = await raised(err("payment_failed", undefined, "m", { retryable: r, owner_action: o }));
    assert.deepEqual([e.retryable, e.ownerAction], [r, o]);
  }
  const w = await raised(err("rate_limited", undefined, "m", { retryable: "yes", owner_action: null }));
  assert.deepEqual([w.retryable, w.ownerAction], [true, false]);
});

test("not_accepted tells not yet from refused for good, with and without the daemon's fields", async () => {
  const txid = "cd".repeat(32);
  for (const fields of [true, false]) {
    const yet = (await raised(err("not_accepted", txid, NOT_YET, fields ? { retryable: true, owner_action: false } : {}))) as NotAccepted;
    assert.ok(yet instanceof NotAccepted);
    assert.deepEqual([yet.retryable, yet.ownerAction, yet.refusedForGood], [true, false, false]);
    for (const m of [REPLAYED, INVALID]) {
      const fin = (await raised(err("not_accepted", txid, m, fields ? { retryable: false, owner_action: true } : {}))) as NotAccepted;
      assert.ok(fin instanceof NotAccepted);
      assert.equal(fin.txid, txid);
      assert.deepEqual([fin.retryable, fin.ownerAction, fin.refusedForGood], [false, true, true], `${fields} ${m.slice(40, 70)}`);
    }
  }
});

test("an unknown code is not retryable and needs the owner", async () => {
  const e = await raised(err("something_new"));
  assert.equal(e.constructor, ZenvoyError);
  assert.deepEqual([e.retryable, e.ownerAction], [false, true]);
});

test("payAndFetch decodes body and payment", async () => {
  let seen: Json = {};
  const z = new Zenvoy("x", async (req) => {
    seen = req;
    return ok({ status: 200, content_type: "application/json", body_base64: Buffer.from('{"data":42}').toString("base64"), payment: { txid: "ab".repeat(32), amount_zats: 50000, settlement_success: true } })(req);
  });
  const r = await z.payAndFetch("https://api.example.com/r", { headers: { Accept: "application/json" }, body: Buffer.from("hi") });
  assert.equal(seen.method, "pay_and_fetch");
  assert.equal(Buffer.from(String((seen.params as Json).body_base64), "base64").toString(), "hi");
  assert.equal(r.status, 200);
  assert.deepEqual(JSON.parse(r.body.toString()), { data: 42 });
  assert.equal(r.payment?.amountZats, 50000);
});

test("error codes map to typed errors", async () => {
  const cases: [string, Function][] = [
    ["payee_mismatch", PolicyDenied],
    ["budget_exhausted", PolicyDenied],
    ["paused", PolicyDenied],
    ["payment_failed", PaymentFailed],
    ["fetch_failed", MerchantError],
    ["response_too_large", MerchantError],
    ["unavailable", Unavailable],
    ["busy", Unavailable],
    ["too_many_requests", Unavailable],
  ];
  for (const [code, cls] of cases) {
    await assert.rejects(new Zenvoy("x", err(code)).payAndFetch("https://x/"), (e: unknown) => e instanceof cls && (e as PolicyDenied).code === code);
  }
});

test("not_accepted carries the txid", async () => {
  await assert.rejects(new Zenvoy("x", err("not_accepted", "cd".repeat(32))).payAndFetch("https://x/"), (e: unknown) => e instanceof NotAccepted && e.txid === "cd".repeat(32));
});

// A fake daemon: `status` answers the status call (default: lists dry_run), every other call
// gets `result`. Returns the client and the requests it received.
function daemon(result: Json, status: Json | Error = { api_version: "1", features: ["dry_run"] }): [Zenvoy, Json[]] {
  const sent: Json[] = [];
  const z = new Zenvoy("x", async (req: Json) => {
    sent.push(req);
    if (req.method === "status") {
      if (status instanceof Error) throw status;
      return { id: req.id, ok: true, result: status };
    }
    return { id: req.id, ok: true, result };
  });
  return [z, sent];
}

test("a dry run sends the flag and returns the verdict; check() is gone (#79)", async () => {
  assert.equal("check" in Zenvoy.prototype, false);
  const challenge = { status: 402, content_type: null, body_base64: "", payment: null };
  let [z, sent] = daemon({ ...challenge, verdict: { allowed: false, code: "payee_mismatch", amount_zats: 50000 } });
  let r = await z.payAndFetch("https://x/", { dryRun: true });
  assert.equal((sent.at(-1)!.params as Json).dry_run, true);
  assert.deepEqual([r.status, r.payment], [402, null]);
  assert.deepEqual(r.verdict, { allowed: false, code: "payee_mismatch", amountZats: 50000 });
  [z] = daemon({ ...challenge, verdict: { allowed: true, amount_zats: 7 } });
  r = await z.payAndFetch("https://x/", { dryRun: true });
  assert.deepEqual(r.verdict, { allowed: true, code: null, amountZats: 7 });
  [z, sent] = daemon({ ...challenge, status: 200 });
  r = await z.payAndFetch("https://x/");
  assert.deepEqual(sent.map((q) => q.method), ["pay_and_fetch"], "a real call asks no status");
  assert.equal("dry_run" in (sent.at(-1)!.params as Json), false, "a real call sends no flag");
  assert.equal(r.verdict, undefined);
});

test("an old daemon without the feature never receives a dry_run call", async () => {
  // An older daemon ignores dry_run and pays, so the SDK refuses locally (#79).
  const paid = { status: 200, content_type: null, body_base64: "", payment: { txid: "ab".repeat(32), amount_zats: 1 } };
  for (const status of [{ api_version: "1" }, { features: "dry_run" }, { features: ["other"] }, { features: [null] }] as Json[]) {
    const [z, sent] = daemon(paid, status);
    await assert.rejects(z.payAndFetch("https://x/", { dryRun: true }), (e: unknown) =>
      e instanceof ZenvoyError && e.code === "invalid_request" && e.retryable === false && e.ownerAction === true && e.txid === undefined && e.message === `invalid_request: ${SDK.DRY_RUN_UNSUPPORTED_MESSAGE}`);
    assert.deepEqual(sent.map((q) => q.method), ["status"], `nothing but status was sent: ${JSON.stringify(status)}`);
  }
});

test("the dry run flag is parsed strictly: unknown options and non-boolean values are refused, nothing sent", async () => {
  const paid = { status: 200, content_type: null, body_base64: "", payment: { txid: "ab".repeat(32), amount_zats: 1 } };
  const bad: Json[] = [{ dry_run: true }, { dryrun: true }, { dryRun: null }, { dryRun: 0 }, { dryRun: 1 }, { dryRun: "false" }, { method: "GET", extra: 1 }];
  for (const opts of bad) {
    const [z, sent] = daemon(paid);
    await assert.rejects(z.payAndFetch("https://x/", opts as never), (e: unknown) => e instanceof ZenvoyError && e.code === "invalid_request", JSON.stringify(opts));
    assert.deepEqual(sent, [], `nothing sent for ${JSON.stringify(opts)}`);
  }
  const [z, sent] = daemon(paid);
  await z.payAndFetch("https://x/", { method: "GET", headers: {}, dryRun: false });
  assert.deepEqual(sent.map((q) => q.method), ["pay_and_fetch"], "the known options with dryRun false are a plain call");
});

test("a status failure refuses the dry run and is not cached", async () => {
  const [z, sent] = daemon({}, new Unavailable("unavailable", "down"));
  await assert.rejects(z.payAndFetch("https://x/", { dryRun: true }), Unavailable);
  await assert.rejects(z.payAndFetch("https://x/", { dryRun: true }), Unavailable);
  assert.deepEqual(sent.map((q) => q.method), ["status", "status"]);
});

test("the feature list is fetched once per client", async () => {
  const [z, sent] = daemon({ status: 402, content_type: null, body_base64: "", payment: null, verdict: { allowed: true, amount_zats: 1 } });
  await z.payAndFetch("https://x/", { dryRun: true });
  await z.payAndFetch("https://x/", { dryRun: true });
  assert.deepEqual(sent.map((q) => q.method), ["status", "pay_and_fetch", "pay_and_fetch"]);
});

test("end to end over a real socket / named pipe", async () => {
  const endpoint = process.platform === "win32" ? `\\\\.\\pipe\\zenvoy-sdk-test-${process.pid}` : join(mkdtempSync(join(tmpdir(), "zv-")), "zenvoyd.sock");
  const server = createServer((conn) => {
    let buf = "";
    conn.on("data", (d) => {
      buf += d.toString();
      const nl = buf.indexOf("\n");
      if (nl >= 0) {
        const req = JSON.parse(buf.slice(0, nl));
        conn.end(JSON.stringify({ id: req.id, ok: true, result: { paused: false, synced: true, chain_tip: 1, spendable_notes: 4 } }) + "\n");
      }
    });
  });
  await new Promise<void>((r) => server.listen(endpoint, r));
  try {
    const s = await new Zenvoy(endpoint).status();
    assert.equal(s.spendable_notes, 4);
  } finally {
    server.close();
  }
});

// ZV-36-1: once a pay_and_fetch request is written the daemon may have paid; a lost answer is
// not "retry later". A connect failure, or a lost answer to status, stays retryable.
async function withServer(behaviour: "close" | "garbage" | "stall", fn: (endpoint: string) => Promise<void>) {
  const endpoint = process.platform === "win32" ? `\\\\.\\pipe\\zenvoy-sdk-lost-${process.pid}-${behaviour}` : join(mkdtempSync(join(tmpdir(), "zv-")), "zenvoyd.sock");
  const conns: import("node:net").Socket[] = [];
  const server = createServer((conn) => {
    conns.push(conn);
    conn.on("error", () => {});
    conn.on("data", (d) => {
      if (!d.includes(0x0a)) return;
      if (behaviour === "close") conn.end();
      else if (behaviour === "garbage") conn.end("not json\n");
    });
  });
  await new Promise<void>((r) => server.listen(endpoint, r));
  try {
    await fn(endpoint);
  } finally {
    for (const c of conns) c.destroy();
    server.close();
  }
}

test("a lost answer to pay_and_fetch is not retryable and says a payment may have been made", async () => {
  for (const behaviour of ["close", "garbage", "stall"] as const) {
    await withServer(behaviour, async (endpoint) => {
      const z = new Zenvoy(endpoint, socketTransport(endpoint, 300));
      const pay = await raisedFrom(() => z.payAndFetch("https://x/"));
      assert.ok(pay instanceof Unavailable, behaviour);
      assert.deepEqual([pay.retryable, pay.ownerAction], [false, true], behaviour);
      assert.match(pay.message, /a payment may have been made/, behaviour);
      const st = await raisedFrom(() => z.status());
      assert.deepEqual([st.retryable, st.ownerAction], [true, true], `${behaviour} status`);
    });
  }
  const missing = join(mkdtempSync(join(tmpdir(), "zv-")), "missing.sock");
  const e = await raisedFrom(() => new Zenvoy(missing).payAndFetch("https://x/"));
  assert.deepEqual([e.retryable, e.ownerAction], [true, true], "nothing was written");
});

async function raisedFrom(f: () => Promise<unknown>): Promise<ZenvoyError> {
  try {
    await f();
  } catch (e) {
    if (e instanceof ZenvoyError) return e;
    throw e;
  }
  throw new Error("no error raised");
}

test("an older daemon's payment_failed is not retryable; non-boolean fields fall back", async () => {
  // ZV-36-3: the cautious fallback, with and without a txid; "yes" is not read as true.
  for (const txid of [undefined, "cd".repeat(32)]) {
    const e = await raised(err("payment_failed", txid, "the wallet could not confirm the payment"));
    assert.deepEqual([e.retryable, e.ownerAction], [false, true], String(txid));
  }
  const y = await raised(err("payment_failed", undefined, "m", { retryable: "yes", owner_action: "no" }));
  assert.deepEqual([y.retryable, y.ownerAction], [false, true]);
  const f = await raised(err("rate_limited", undefined, "m", { retryable: "false", owner_action: "true" }));
  assert.deepEqual([f.retryable, f.ownerAction], [true, false]);
});

test("status exposes api_version and network, and works against an older daemon without them", async () => {
  const modern = await new Zenvoy("x", ok({ api_version: "1", network: "testnet", paused: false, synced: true, chain_tip: 1, spendable_notes: 4 })).status();
  assert.equal(modern.api_version, "1");
  assert.equal(modern.network, "testnet");
  const old = await new Zenvoy("x", ok({ paused: false, synced: true, chain_tip: 1, spendable_notes: 4 })).status();
  assert.equal(old.api_version, undefined);
  assert.equal(old.network, undefined);
  assert.equal(old.spendable_notes, 4);
});

test("status ignores api_version and network of the wrong type", async () => {
  const s = await new Zenvoy("x", ok({ api_version: 1, network: null, paused: false, synced: true, chain_tip: 1, spendable_notes: 4 })).status();
  assert.equal(s.api_version, undefined);
  assert.equal(s.network, undefined);
});

test("unreachable daemon rejects with Unavailable", async () => {
  const missing = process.platform === "win32" ? "\\\\.\\pipe\\zenvoy-definitely-missing" : join(tmpdir(), "definitely-missing.sock");
  await assert.rejects(socketTransport(missing, 2000)({ id: 1, method: "status" }), Unavailable);
});
