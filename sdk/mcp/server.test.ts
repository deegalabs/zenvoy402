import { test } from "node:test";
import assert from "node:assert/strict";
import { PassThrough } from "node:stream";

import { TOOLS, handle, makeClient, serve } from "./server.ts";

type Json = Record<string, unknown>;
const stub = (result: Json) => makeClient("x", async (req) => ({ id: req.id, ok: true, result }));
const stubErr = (code: string, txid?: string) =>
  makeClient("x", async (req) => ({ id: req.id, ok: false, error: { code, message: "m", ...(txid ? { txid } : {}) } }));

test("initialize negotiates a supported protocol version", async () => {
  const r = (await handle(stub({}), { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18" } })) as Json;
  assert.equal((r.result as Json).protocolVersion, "2025-06-18");
  const r2 = (await handle(stub({}), { jsonrpc: "2.0", id: 2, method: "initialize", params: { protocolVersion: "1999-01-01" } })) as Json;
  assert.equal((r2.result as Json).protocolVersion, "2025-11-25");
});

test("exposes exactly the three allowed tools and nothing that controls the wallet", () => {
  assert.deepEqual(TOOLS.map((t) => t.name).sort(), ["check_payment", "pay_and_fetch", "zenvoy_status"]);
  const forbidden = /unlock|pause|resume|policy|ledger|key|seed|send|transfer|address|export|backup/i;
  for (const t of TOOLS) assert.ok(!forbidden.test(t.name), `forbidden tool ${t.name}`);
  const payProps = Object.keys((TOOLS[0].inputSchema as Json).properties as Json);
  assert.ok(!payProps.includes("pay_to") && !payProps.includes("amount"), "the agent must not choose payee or amount");
});

test("pay_and_fetch returns status, payment and body as text", async () => {
  const z = stub({ status: 200, content_type: "application/json", body_base64: Buffer.from('{"data":42}').toString("base64"), payment: { txid: "ab".repeat(32), amount_zats: 50000, settlement_success: true } });
  const r = (await handle(z, { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "pay_and_fetch", arguments: { url: "https://api.example.com/r" } } })) as Json;
  const text = (((r.result as Json).content as Json[])[0].text as string);
  assert.match(text, /HTTP 200/);
  assert.match(text, /paid 50000 zats/);
  assert.match(text, /"data":42/);
});

test("policy denials become tool errors with the code, and txid when money moved", async () => {
  const denied = (await handle(stubErr("payee_mismatch"), { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "pay_and_fetch", arguments: { url: "https://x/" } } })) as Json;
  assert.equal((denied.result as Json).isError, true);
  assert.match((((denied.result as Json).content as Json[])[0].text as string), /payee_mismatch/);
  const pending = (await handle(stubErr("not_accepted", "cd".repeat(32)), { jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "pay_and_fetch", arguments: { url: "https://x/" } } })) as Json;
  assert.match((((pending.result as Json).content as Json[])[0].text as string), /cdcd.*will not pay again/);
});

test("unknown methods error, notifications get no reply", async () => {
  const r = (await handle(stub({}), { jsonrpc: "2.0", id: 6, method: "wallet/unlock" })) as Json;
  assert.equal((r.error as Json).code, -32601);
  assert.equal(await handle(stub({}), { jsonrpc: "2.0", method: "notifications/initialized" }), null);
});

test("stdio framing: one JSON-RPC message per line", async () => {
  const input = new PassThrough();
  const output = new PassThrough();
  const done = serve(stub({ paused: false, synced: true, chain_tip: 1, spendable_notes: 4 }), input, output);
  const lines: string[] = [];
  output.on("data", (d) => lines.push(...d.toString().split("\n").filter(Boolean)));
  input.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }) + "\n");
  input.write("not json\n");
  input.write(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "zenvoy_status", arguments: {} } }) + "\n");
  await new Promise((r) => setTimeout(r, 50));
  input.end();
  await done;
  const parsed = lines.map((l) => JSON.parse(l));
  assert.equal(parsed.find((m) => m.id === 1).result.tools.length, 3);
  assert.equal(parsed.find((m) => m.id === null).error.code, -32700);
  assert.match(parsed.find((m) => m.id === 2).result.content[0].text, /spendable_notes/);
});
