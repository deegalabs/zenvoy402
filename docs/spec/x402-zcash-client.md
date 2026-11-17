# Zenvoy402 x402 client profile (buyer side) and memo-binding extension

Status: draft, implemented in `crates/zenvoy-x402`. Sources (read 2026-11-11): x402 v2 HTTP transport (`x402-foundation/x402/specs/transports-v2/http.md`), CipherPay `exact` scheme on Zcash (`atmospherelabs-dev/cipherpay-x402/docs/scheme_exact_zcash.md`; upstream PR x402-foundation/x402#1634).

## 1. Wire format (unchanged from the CipherPay `exact` scheme)

- 402 responses carry `PAYMENT-REQUIRED: base64(PaymentRequired)` with `x402Version: 2`.
- A Zcash option in `accepts[]`:

```json
{ "scheme": "exact", "network": "zcash:testnet", "asset": "ZEC", "amount": "100000",
  "payTo": "utest1...", "maxTimeoutSeconds": 120, "extra": {} }
```

- The client broadcasts a shielded payment to `payTo` for `amount` zatoshis, then retries the request with `PAYMENT-SIGNATURE: base64(PaymentPayload)`:

```json
{ "x402Version": 2, "resource": { ...as received... }, "accepted": { ...the option, echoed verbatim... },
  "payload": { "txid": "<64 hex chars>" } }
```

- The server may answer with `PAYMENT-RESPONSE: base64({ "success": bool, "txid"?, "network"?, "errorReason"? })`.

## 2. Client validation (Zenvoy402 is stricter than the wire format requires)

A Zcash option is usable only if **all** hold; otherwise it is ignored, and if no option is usable the payment is refused:

| Field | Rule |
|---|---|
| `x402Version` | exactly `2` (v1 is not supported) |
| `scheme` | `"exact"` |
| `network` | equals the daemon's network: `zcash:testnet` or `zcash:mainnet` |
| `asset` | `"ZEC"` |
| `amount` | decimal digits only, no sign/leading `+`, 1 ≤ value ≤ 2⁶³−1 |
| `payTo` | Unified Address with the network's prefix (`utest1` / `u1`); transparent and Sapling-only addresses are rejected |
| `maxTimeoutSeconds` | 1 ≤ value ≤ 3600 |
| header size | ≤ 16 KiB after decoding |
| payment proof size | the encoded `PAYMENT-SIGNATURE` value (built with a placeholder txid of the real length, before paying) is ≤ 4 KiB (4096 bytes) |

The client refuses an option whose payment proof would exceed 4096 bytes, before anything is paid. Common server defaults limit one header line, name included, to about 8 KiB, and some limit all request headers together to 8 KiB; 4 KiB leaves room for the header name and the other request headers (server defaults UNVERIFIED against vendor documentation as of 2026-11-13). If no other option is usable, the payment is refused with `no_compatible_option`.

The `payTo` and `amount` from the challenge are **never trusted on their own**: the guard (ADR-0010) checks `payTo` against the payee pinned for the request's domain and the amount against the per-call / price caps before anything is built.

## 3. Memo-binding extension (optional, backward compatible)

Problem: in the base scheme any confirmed payment of the right amount to `payTo` satisfies verification, so a txid is not bound to the challenge that requested it.

Extension: the server MAY include in `extra`:

```json
"extra": { "memoBinding": { "version": 1, "nonce": "<1–64 chars of [A-Za-z0-9_-]>" } }
```

When present and valid, the client MUST write this exact UTF-8 text memo on the payment output:

```
x402:v1:nonce=<nonce>
```

A server that understands the extension verifies, after trial decryption, that the payment output's memo (trailing zero padding removed) equals that string and that the nonce was issued by it and not used before. Servers that don't know the extension ignore the memo; clients that don't know it send no memo — both sides stay interoperable with the base scheme.

Rules:
- An invalid `memoBinding` (unknown version, bad charset, too long) makes the client **refuse** the option rather than pay without binding.
- The memo never contains the URL or other request data — only the nonce.
- The client echoes `accepted` verbatim, so the server sees the nonce it issued.

## 4. Retry and idempotency

- After broadcast the client retries with `PAYMENT-SIGNATURE` until it gets a non-402 response or `maxTimeoutSeconds` elapses (servers requiring confirmations answer 402 until mined; NU7 blocks ≈ 25 s).
- A single challenge is paid at most once: retries reuse the same txid, never a new payment.
- Redirects are not followed; only `https` URLs are fetched.
