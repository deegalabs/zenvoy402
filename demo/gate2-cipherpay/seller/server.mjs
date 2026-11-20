// DEMO ONLY (gate 2). An Express wrapper around CipherPay's own x402 middleware
// (@cipherpay/x402, built from git at a pinned commit into /opt/x402). The challenge, the call
// to the facilitator and the decision to serve come from CipherPay's code; this file only picks
// the settings and the routes, and logs when each facilitator answer arrived (a pass-through
// wrapper around fetch). Never imported by product code.
//
// Routes (all on https://seller.gate2.test, port 443):
//   /premium/report  50,000 zats to the merchant's address (the paid run)
//   /pricey/report   500,000 zats to the same address (above the buyer's caps: price_not_allowed)
//   /rogue/report    50,000 zats to ANOTHER address (the buyer's payee pin must refuse it)
//   /short/report    50,000 zats, maxTimeoutSeconds 30 (deadline/reuse check)
//
// Non-default settings, on purpose: network zcash:testnet, facilitatorUrl on loopback (the
// facilitator shares this network namespace), maxTimeoutSeconds 600 (1 confirmation at ~25 s
// blocks plus proving and propagation). Everything else is the middleware's default.

import { readFileSync } from 'node:fs';
import https from 'node:https';
import express from 'express';
import { zcashPaywall } from '/opt/x402/dist/express.js';

const DIR = process.env.SELLER_DIR ?? '/run/seller';
const read = (name) => readFileSync(`${DIR}/${name}`, 'utf8').trim();

const address = read('address.txt');
const rogueAddress = read('rogue-address.txt');
const apiKey = read('api-key');
const common = {
  apiKey,
  network: 'zcash:testnet',
  facilitatorUrl: 'http://127.0.0.1:3080',
  maxTimeoutSeconds: 600,
};

// One line per facilitator answer to the middleware's settle/verify calls, for the payment time
// baseline (run.sh latency): when the answer arrived (UTC ms), how long the call took, the path,
// the txid it was about, the HTTP status, the decision (settle: success, verify: isValid) and the
// facilitator's reason string (first 120 characters). Request headers (the API key) and request
// bodies are not logged; the request and the response pass through unchanged.
const FACILITATOR_PATHS = ['/api/x402/v2/settle', '/api/x402/v2/verify', '/api/x402/verify'];
const realFetch = globalThis.fetch;
globalThis.fetch = async (input, init) => {
  const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input?.url;
  let path = '';
  try { path = new URL(url).pathname; } catch { /* not a URL we log */ }
  if (!FACILITATOR_PATHS.includes(path)) return realFetch(input, init);
  let txid = null;
  try {
    const b = JSON.parse(typeof init?.body === 'string' ? init.body : '');
    txid = b?.paymentPayload?.payload?.txid ?? b?.txid ?? null;
  } catch { /* body not JSON: txid stays null */ }
  const sent = Date.now();
  const response = await realFetch(input, init);
  const answered = Date.now();
  const line = { t: new Date(answered).toISOString(), t_ms: answered, event: 'facilitator', path, txid, http: response.status, ms: answered - sent };
  response.clone().text()
    .then((s) => {
      let v = {};
      try { v = JSON.parse(s); } catch { /* not JSON */ }
      if (typeof v.success === 'boolean') line.success = v.success;
      if (typeof v.isValid === 'boolean') line.success = v.isValid;
      if (typeof v.valid === 'boolean') line.success = v.valid;
      for (const k of ['errorReason', 'invalidReason', 'reason']) if (typeof v[k] === 'string') line[k] = v[k].slice(0, 120);
    })
    .catch(() => { line.read_error = true; })
    .finally(() => console.log(JSON.stringify(line)));
  return response;
};

const app = express();
app.disable('x-powered-by');

// One line per request: method, path, whether a payment proof was sent, final status.
// Header values are never logged.
app.use((req, res, next) => {
  const start = Date.now();
  res.on('finish', () => {
    console.log(JSON.stringify({
      t: new Date().toISOString(),
      method: req.method,
      path: req.path,
      proof: Boolean(req.headers['payment-signature']),
      status: res.statusCode,
      ms: Date.now() - start,
    }));
  });
  next();
});

const deliver = (name) => (req, res) => {
  res.json({ report: `gate 2 ${name} report (DEMO ONLY)`, served_at: new Date().toISOString() });
};

app.get('/premium/report', zcashPaywall({ ...common, amount: 0.0005, address }), deliver('premium'));
app.get('/pricey/report', zcashPaywall({ ...common, amount: 0.005, address }), deliver('pricey'));
app.get('/rogue/report', zcashPaywall({ ...common, amount: 0.0005, address: rogueAddress }), deliver('rogue'));
app.get('/short/report', zcashPaywall({ ...common, amount: 0.0005, address, maxTimeoutSeconds: 30 }), deliver('short'));

const server = https.createServer(
  { key: readFileSync(`${DIR}/key.pem`), cert: readFileSync(`${DIR}/cert.pem`) },
  app,
);
server.listen(443, '0.0.0.0', () => {
  console.log(JSON.stringify({ t: new Date().toISOString(), msg: 'gate 2 seller listening on :443', pay_to: address }));
});
