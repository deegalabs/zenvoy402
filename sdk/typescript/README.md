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
  else if (e instanceof NotAccepted) console.log("paid, retry later:", e.txid); // the daemon reuses the payment while it remembers it
  else throw e;
}
```

Tests: `npm test` (or `node --test test/client.test.ts`).
