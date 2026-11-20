import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:net";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { readFileSync } from "node:fs";

import { ERROR_CODES, MerchantError, NotAccepted, PaymentFailed, PolicyDenied, Unavailable, Zenvoy, ZenvoyError, socketTransport } from "../src/index.ts";

type Json = Record<string, unknown>;
const ok = (result: Json) => async (req: Json) => ({ id: req.id, ok: true, result });
const err = (code: string, txid?: string, message = "m", extra: Json = {}) => async (req: Json) => ({ id: req.id, ok: false, error: { code, message, ...extra, ...(txid ? { txid } : {}) } });

// #36 / #113: one list of codes shared with the daemon, retryable and owner_action.
const SHARED = JSON.parse(readFileSync(new URL("../../../crates/zenvoyd/agent-error-codes.json", import.meta.url), "utf8")) as { codes: { code: string; sdk_class: string; fallback: { retryable: boolean; owner_action: boolean } }[] };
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
    if (cls === "check_only") continue;
    const e = await raised(err(c.code));
    assert.equal(e.constructor.name, cls, c.code);
    assert.deepEqual([e.retryable, e.ownerAction], [retryable, ownerAction], `${c.code}: fallback when the daemon omits the fields`);
  }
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

test("check returns null or the denial code", async () => {
  assert.equal(await new Zenvoy("x", ok({ allowed: true })).check("https://x/", "utest1a", 1), null);
  assert.equal(await new Zenvoy("x", ok({ allowed: false, code: "payee_mismatch" })).check("https://x/", "utest1a", 1), "payee_mismatch");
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
