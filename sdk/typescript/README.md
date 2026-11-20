# zenvoy402 (TypeScript / Node)

Thin, dependency-free client for the zenvoyd agent API ([docs/API.md](../../docs/API.md)). Holds no keys; zenvoyd pays only within the operator's policy. Runs directly on Node ≥ 22.18 (type stripping, no build step).

```ts
import { Zenvoy, PolicyDenied, NotAccepted } from "./src/index.ts";

const z = new Zenvoy(); // default: ~/.zenvoy/testnet/zenvoyd.sock (Windows: \\.\pipe\zenvoyd-testnet)
try {
  const r = await z.payAndFetch("https://api.example.com/premium/report");
  console.log(r.status, r.body.toString(), r.payment);
} catch (e) {
  if (e instanceof PolicyDenied) console.log("refused by policy:", e.code); // no money moved
  else if (e instanceof NotAccepted && e.refusedForGood) console.log("paid, refused for good; ask the operator:", e.txid); // replayed or invalid proof: do not retry
  else if (e instanceof NotAccepted) console.log("paid, retry later:", e.txid); // the daemon reuses the payment while it remembers it
  else throw e;
}
```

Every `ZenvoyError` has `code`, `txid` (when money moved or may have), `retryable` (retrying the same request later can succeed with nobody changing anything) and `ownerAction` (the operator has to act first). With a `txid`, a retry reuses the payment only while the daemon remembers it (a few minutes; not after a restart). A `pay_and_fetch` whose request reached zenvoyd but whose answer was lost raises `Unavailable` with `retryable` false: a payment may have been made. Against a daemon older than these fields the SDK fills them from `ERROR_CODES`, the copy of [crates/zenvoyd/agent-error-codes.json](../../crates/zenvoyd/agent-error-codes.json) the tests keep in step. They say what to do next, never which policy rule refused.

Timeout: the SDK waits up to `DEFAULT_TIMEOUT_MS` (1200 s) for the daemon's answer, above the worst case of a paid call under `--tor` with the daemon's defaults (derived in [docs/API.md](../../docs/API.md), "How long a call can take"). Change it with `new Zenvoy(endpoint, socketTransport(endpoint, 1_800_000))` (milliseconds; `socketTransport` throws a `RangeError` for 0, negative, NaN or infinite values), and raise it when the operator raises `--max-wait`. A wait that runs out after a `payAndFetch` request was written is the lost answer above.

Tests: `npm test` (or `node --test test/client.test.ts`).
