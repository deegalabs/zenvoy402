import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:net";
import { spawn } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { readFileSync } from "node:fs";

import * as SDK from "../src/index.ts";
import { ERROR_CODES, LOST_ANSWER_MESSAGE, MerchantError, NotAccepted, PaymentFailed, PolicyDenied, Unavailable, Zenvoy, ZenvoyError, socketTransport } from "../src/index.ts";
import * as sdk from "../src/index.ts";

type Json = Record<string, unknown>;
const ok = (result: Json) => async (req: Json) => ({ id: req.id, ok: true, result });
const err = (code: string, txid?: string, message = "m", extra: Json = {}) => async (req: Json) => ({ id: req.id, ok: false, error: { code, message, ...extra, ...(txid ? { txid } : {}) } });

// #36 / #113: one list of codes shared with the daemon, retryable and owner_action.
const SHARED = JSON.parse(readFileSync(new URL("../../../crates/zenvoyd/agent-error-codes.json", import.meta.url), "utf8")) as { codes: { code: string; sdk_class: string; fallback: { retryable: boolean; owner_action: boolean }; cases: { when: string; sdk_only?: boolean; retryable: boolean; owner_action: boolean }[] }[] };
const NOT_YET = "payment broadcast but not yet accepted by the merchant; retry the same request (same method, URL and body bytes) later; the daemon reuses the payment until it expires";
const REPLAYED = "payment broadcast but the merchant refused its proof as already used (replayed) and will not accept it again; the daemon does not pay the same request (same method, URL and body bytes) again until the payment expires; ask the operator to reconcile the transaction id with the merchant";
const INVALID = "payment broadcast but the merchant rejected its proof as invalid or unsupported and will not accept it as sent; the daemon does not pay the same request (same method, URL and body bytes) again until the payment expires; ask the operator to reconcile the transaction id with the merchant";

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

test("a shutdown not_accepted is never a refusal for good", async () => {
  const txid = "cd".repeat(32);
  const shutdown = "the daemon is shutting down; the payment is kept until it expires, and the time the daemon is stopped counts; retry the same request (same method, URL and body bytes) after it restarts and the daemon reuses it; a retry after the expiry is a new purchase";
  const kept = (await raised(err("not_accepted", txid, shutdown, { retryable: true, owner_action: false }))) as NotAccepted;
  assert.deepEqual([kept.retryable, kept.ownerAction, kept.refusedForGood], [true, false, false]);
  const lost = (await raised(err("not_accepted", txid, shutdown, { retryable: false, owner_action: true }))) as NotAccepted;
  assert.deepEqual([lost.retryable, lost.ownerAction, lost.refusedForGood], [false, true, false]);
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
    ["policy_expired", PolicyDenied],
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

// I-143: once a pay_and_fetch request is written the daemon may have paid; a lost answer is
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

// #118: the test's own limit makes a missing client timeout a failure, not a hung run.
test("a lost answer to pay_and_fetch is not retryable and says a payment may have been made", { timeout: 20_000 }, async () => {
  for (const behaviour of ["close", "garbage", "stall"] as const) {
    await withServer(behaviour, async (endpoint) => {
      const z = new Zenvoy(endpoint, socketTransport(endpoint, 300));
      const started = Date.now();
      const pay = await raisedFrom(() => within(3000, z.payAndFetch("https://x/")));
      assert.ok(Date.now() - started < 3000, `${behaviour}: gave up after ${Date.now() - started} ms with a 300 ms timeout`);
      assert.ok(pay instanceof Unavailable, behaviour);
      assert.deepEqual([pay.retryable, pay.ownerAction], [false, true], behaviour);
      assert.match(pay.message, /a payment may have been made/, behaviour);
      const st = await raisedFrom(() => within(3000, z.status()));
      assert.deepEqual([st.retryable, st.ownerAction], [true, true], `${behaviour} status`);
    });
  }
  const missing = join(mkdtempSync(join(tmpdir(), "zv-")), "missing.sock");
  const e = await raisedFrom(() => new Zenvoy(missing).payAndFetch("https://x/"));
  assert.deepEqual([e.retryable, e.ownerAction], [true, true], "nothing was written");
});

// #118: a daemon that reads at most `readBytes` of a large pay_and_fetch request, writes `answer`
// (or nothing) and closes with the rest unread, as zenvoyd does for an oversized request
// (`invalid_request`) or a connection over its cap (`busy`, nothing read).
// Each call gets its own pipe name: on Windows the previous one can still be in use.
let earlyPipes = 0;
async function earlyClose(answer: Json | string | null, readBytes: number, transport: (endpoint: string) => Zenvoy = (e) => new Zenvoy(e, socketTransport(e, 5000))): Promise<ZenvoyError> {
  const endpoint = process.platform === "win32" ? `\\\\.\\pipe\\zenvoy-sdk-early-${process.pid}-${++earlyPipes}` : join(mkdtempSync(join(tmpdir(), "zv-")), "zenvoyd.sock");
  const server = createServer((conn) => {
    conn.on("error", () => {});
    let got = 0;
    const reply = () => {
      conn.pause();
      conn.removeAllListeners("data");
      if (answer !== null) conn.write(typeof answer === "string" ? answer : JSON.stringify(answer) + "\n", () => conn.destroy());
      else conn.destroy();
    };
    if (readBytes === 0) return reply();
    conn.on("data", (d: Buffer) => {
      got += d.length;
      if (got >= readBytes) reply();
    });
  });
  await new Promise<void>((r) => server.listen(endpoint, r));
  try {
    return await raisedFrom(() => transport(endpoint).payAndFetch("https://x/", { method: "POST", body: Buffer.alloc(4 * 1024 * 1024) }));
  } finally {
    server.close();
  }
}

// #122: the same 64 MiB as the daemon's `ipc::MAX_ANSWER_BYTES`, derived from its largest
// response limit (32 MiB of body is 44,739,244 bytes of base64).
const LINE_LIMIT = 64 * 1024 * 1024;
test("the answer line limit is the daemon's (#122)", () => {
  const rust = readFileSync(new URL("../../../crates/zenvoyd/src/ipc.rs", import.meta.url), "utf8");
  assert.match(rust, /pub const MAX_ANSWER_BYTES: usize = 64 \* 1024 \* 1024;/);
  const src = readFileSync(new URL("../src/index.ts", import.meta.url), "utf8");
  assert.match(src, /const MAX_RESPONSE_BYTES = 64 \* 1024 \* 1024;/);
});

// A stub daemon that answers the first bytes of a request with `answer` and keeps the
// connection open.
async function answering(answer: Buffer): Promise<{ endpoint: string; close: () => void }> {
  const endpoint = join(mkdtempSync(join(tmpdir(), "zv-")), "zenvoyd.sock");
  const server = createServer((conn) => {
    conn.on("error", () => {});
    conn.once("data", () => conn.write(answer));
  });
  await new Promise<void>((r) => server.listen(endpoint, r));
  return { endpoint, close: () => server.close() };
}

// #122: with the operator's largest response limit (32 MiB) the answer carries 42.7 MiB of
// base64 on one line, which the client reads whole, in one pass (no copy per chunk).
test("an answer with a body at the daemon's largest limit is returned whole (#122)", { skip: process.platform === "win32" }, async () => {
  const body = Buffer.alloc(32 * 1024 * 1024, 0xa5);
  const answer = Buffer.from(JSON.stringify({ id: 1, ok: true, result: {
    status: 200,
    content_type: `text/plain; x="${"\\".repeat(200 * 1024)}"`,
    body_base64: body.toString("base64"),
    payment: { txid: "ab".repeat(32), amount_zats: 50000, settlement_success: true },
  } }) + "\n");
  const { endpoint, close } = await answering(answer);
  try {
    const started = Date.now();
    const r = await new Zenvoy(endpoint, socketTransport(endpoint, 60_000)).payAndFetch("https://x/");
    assert.equal(r.body.length, body.length);
    assert.ok(r.body.equals(body));
    assert.equal(r.payment?.txid, "ab".repeat(32));
    assert.ok(Date.now() - started < 30_000, `took ${Date.now() - started} ms`);
  } finally {
    close();
  }
});

// #122: a peer that sends more than the line limit without a newline gets no more
// read. A status call says why; a pay_and_fetch is the lost-answer case. Red without the check:
// the client reads on until its timeout.
test("the client stops reading an answer over its line limit (#122)", { skip: process.platform === "win32" }, async () => {
  const over = Buffer.alloc(LINE_LIMIT + 1024 * 1024, 0x61);
  for (const method of ["status", "pay_and_fetch"]) {
    const { endpoint, close } = await answering(over);
    try {
      const z = new Zenvoy(endpoint, socketTransport(endpoint, 30_000));
      const e = await raisedFrom(() => (method === "status" ? z.status() : z.payAndFetch("https://x/")));
      assert.ok(e instanceof Unavailable, `${method}: ${e.message}`);
      if (method === "status") assert.match(e.message, /response too large/);
      else {
        assert.equal(e.message, `unavailable: ${LOST_ANSWER_MESSAGE}`);
        assert.deepEqual([e.retryable, e.ownerAction], [false, true]);
      }
    } finally {
      close();
    }
  }
});

test("an answer sent before the request was read is returned, not called lost (#118)", async () => {
  const tooLarge = { id: null, ok: false, error: { code: "invalid_request", message: "request too large or not UTF-8", retryable: false, owner_action: false } };
  const busy = { id: null, ok: false, error: { code: "busy", message: "too many agent connections; retry shortly", retryable: true, owner_action: false } };
  for (const [answer, readBytes] of [[tooLarge, 1024 * 1024], [busy, 0]] as const) {
    for (let i = 0; i < 5; i++) {
      const e = await earlyClose(answer, readBytes);
      assert.equal(e.code, answer.error.code);
      assert.doesNotMatch(e.message, /a payment may have been made/);
      assert.deepEqual([e.retryable, e.ownerAction], [answer.error.retryable, answer.error.owner_action]);
    }
  }
});

test("a write cut short with no answer is a lost answer: the written mark is set before the write (#118)", async () => {
  // The daemon read part of the request, so it was written.
  for (let i = 0; i < 5; i++) {
    const e = await earlyClose(null, 64 * 1024);
    assert.ok(e instanceof Unavailable);
    assert.deepEqual([e.retryable, e.ownerAction], [false, true]);
    assert.match(e.message, /a payment may have been made/);
  }
});

// I-143: a partial or garbled answer after a write the daemon cut short is not an answer:
// the request may have reached it, so it stays the lost-answer case.
test("a partial or garbled answer after a failed write stays a lost answer (#118)", { timeout: 60_000 }, async () => {
  const busyLine = JSON.stringify({ id: null, ok: false, error: { code: "busy", message: "too many agent connections; retry shortly", retryable: true, owner_action: false } });
  for (const answer of [busyLine.slice(0, busyLine.length >> 1), "not json\n", "[]\n", "null\n"]) {
    for (let i = 0; i < 3; i++) {
      const e = await earlyClose(answer, 64 * 1024);
      assert.ok(e instanceof Unavailable, `${answer}: ${e.code}`);
      assert.deepEqual([e.retryable, e.ownerAction], [false, true], answer);
      assert.match(e.message, /a payment may have been made/, answer);
    }
  }
  // With nothing read, a half line is not mistaken for the refusal either.
  const e = await earlyClose(busyLine.slice(0, busyLine.length >> 1), 0);
  assert.ok(e instanceof Unavailable);
  assert.notEqual(e.code, "busy");
});

// I-143: zenvoyd's `busy` comes from another process, a few milliseconds after the client's
// connect completes, and a large request takes milliseconds to encode. The server here runs in
// a child process, as the daemon does: it writes `busy` and closes, reading nothing.
const BUSY_SERVER = `
const line = JSON.stringify({ id: null, ok: false, error: { code: "busy", message: "too many agent connections; retry shortly", retryable: true, owner_action: false } }) + "\\n";
const srv = require("node:net").createServer((c) => { c.on("error", () => {}); c.write(line, () => c.destroy()); });
srv.listen(process.argv[1], () => process.stdout.write("ready\\n"));
`;
// Runs per body size, and how many must come back as `busy`. Measured on an i7-8750H (WSL2),
// 2026-11-20, with this server: with the SDK's 25 ms wait, 0 lost of 2 x 1000 large calls, also
// with 16 CPU spinners on 16 cores (load average 30); without the wait (the code before the
// fix), 33 % of 100 KiB and 40 % of 4 MiB calls lost idle and about 6 % under that load. 97 of
// 100 fails the code without the wait in both conditions and leaves a CI runner that is slow to
// schedule the child three misses per size before the test flakes.
const BUSY_RUNS = 100;
const BUSY_MIN = 97;

test("a busy refusal from another process reaches a large request as busy, not as a lost answer (#118)", { timeout: 120_000 }, async () => {
  const endpoint = process.platform === "win32" ? `\\\\.\\pipe\\zenvoy-sdk-busy-${process.pid}` : join(mkdtempSync(join(tmpdir(), "zv-")), "zenvoyd.sock");
  const child = spawn(process.execPath, ["-e", BUSY_SERVER, endpoint], { stdio: ["ignore", "pipe", "inherit"] });
  try {
    await new Promise<void>((resolve, reject) => {
      child.once("error", reject);
      child.once("exit", (code) => reject(new Error(`busy server exited with ${code}`)));
      child.stdout.once("data", () => resolve());
    });
    for (const size of [100 * 1024, 4 * 1024 * 1024]) {
      const tally: Record<string, number> = {};
      for (let i = 0; i < BUSY_RUNS; i++) {
        const e = await raisedFrom(() => new Zenvoy(endpoint, socketTransport(endpoint, 5000)).payAndFetch("https://x/", { method: "POST", body: Buffer.alloc(size) }));
        const k = /a payment may have been made/.test(e.message) ? "lost" : e.code;
        tally[k] = (tally[k] ?? 0) + 1;
      }
      assert.ok((tally.busy ?? 0) >= BUSY_MIN, `${size} bytes: ${JSON.stringify(tally)}`);
      assert.deepEqual(Object.keys(tally).filter((k) => k !== "busy" && k !== "lost"), [], JSON.stringify(tally));
    }
  } finally {
    child.removeAllListeners("exit");
    child.kill();
  }
});

// #118: 0 means "never" to Node, and NaN or a negative value made the call reject with a
// non-ZenvoyError after the socket existed. Refused when the transport is made.
test("socketTransport refuses a timeout that is not a finite number of milliseconds above 0", () => {
  for (const bad of [0, -1, NaN, Infinity, -Infinity, 2_147_483_648, "5" as unknown as number]) {
    assert.throws(() => socketTransport("/nonexistent/zenvoyd.sock", bad), RangeError, String(bad));
  }
  assert.equal(typeof socketTransport("/nonexistent/zenvoyd.sock", 1), "function");
  assert.equal(typeof socketTransport("/nonexistent/zenvoyd.sock", 2_147_483_647), "function");
});

/** Rejects (with a plain Error, not a ZenvoyError) when `p` has not settled within `ms`. */
async function within<T>(ms: number, p: Promise<T>): Promise<T> {
  let t: NodeJS.Timeout | undefined;
  const limit = new Promise<never>((_, reject) => {
    t = setTimeout(() => reject(new Error(`not settled within ${ms} ms`)), ms);
  });
  try {
    return await Promise.race([p, limit]);
  } finally {
    clearTimeout(t);
  }
}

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
  // I-143: the cautious fallback, with and without a txid; "yes" is not read as true.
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

// #118: the default wait is 1200 s, above the paid-call worst case under --tor derived
// once in docs/API.md ("How long a call can take"). Pinned here; the derivation is not re-added.
test("the default timeout is 1200 s", () => {
  assert.equal((sdk as Record<string, unknown>).DEFAULT_TIMEOUT_MS, 1_200_000);
});
