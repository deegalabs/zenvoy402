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
  else if (e instanceof NotAccepted) console.log("paid, retry later:", e.txid); // the daemon reuses the payment until it expires
  else throw e;
}
```

Every `ZenvoyError` has `code`, `txid` (when money moved or may have), `retryable` (retrying the same request later can succeed with nobody changing anything) and `ownerAction` (the operator has to act first). With a `txid`, a retry reuses the payment until it expires (the challenge's `maxTimeoutSeconds` plus the daemon's `--max-wait` after the payment, as little as about 1 s with `--max-wait 0`; a daemon restart does not end it). A `pay_and_fetch` whose request reached zenvoyd but whose answer was lost raises `Unavailable` with `retryable` false: a payment may have been made. Against a daemon older than these fields the SDK fills them from `ERROR_CODES`, the copy of [crates/zenvoyd/agent-error-codes.json](../../crates/zenvoyd/agent-error-codes.json) the tests keep in step. They say what to do next, never which policy rule refused.

Timeout: the SDK waits up to `DEFAULT_TIMEOUT_MS` (1200 s) for the daemon's answer, above the worst case of a paid call under `--tor` with the daemon's defaults (derived in [docs/API.md](../../docs/API.md), "How long a call can take"). Change it with `new Zenvoy(endpoint, socketTransport(endpoint, 1_800_000))` (milliseconds; `socketTransport` throws a `RangeError` for 0, negative, NaN or infinite values), and raise it when the operator raises `--max-wait`. A wait that runs out after a `payAndFetch` request was written is the lost answer above.

Price preview without paying: `await z.payAndFetch(url, { dryRun: true })` sends the same unpaid request; on a 402 with a Zcash option, `r.verdict` is `{ allowed, code, amountZats }`, the policy's answer for that challenge (`code` is the denial code when not allowed, else `null`). Nothing is paid or reserved, and the answer can change before a real call. A free resource comes back as usual with no `verdict`. Before its first dry run the client reads the daemon's `status` once; a daemon that does not list the `dry_run` feature (an older one would ignore the flag and pay) gets nothing: the SDK throws `ZenvoyError` `invalid_request` with `ownerAction` true and `DRY_RUN_UNSUPPORTED_MESSAGE`. The answer is kept for the life of the client, in both directions (recreate it after the daemon is upgraded or downgraded). `dryRun` must be a boolean; `dryRun: undefined` counts as absent, as an optional property does in TypeScript. (`check()` was removed, #79.)

Tests: `npm test` (or `node --test test/client.test.ts`).
