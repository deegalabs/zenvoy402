# Zenvoy402 x402 client profile (buyer side) and memo-binding extension

Status: draft. The client profile (sections 1, 2, 3.1 and 4) is implemented in `crates/zenvoy-x402` and `crates/zenvoyd`. The server rules (3.2, 3.3) have no product implementation: Zenvoy402 ships no seller, and only the demo merchant (`demo/merchant`, DEMO ONLY) follows them. Sources (read 2026-11-11): x402 v2 HTTP transport (`x402-foundation/x402/specs/transports-v2/http.md`), CipherPay `exact` scheme on Zcash (`atmospherelabs-dev/cipherpay-x402/docs/scheme_exact_zcash.md`; upstream PR x402-foundation/x402#1634).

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

**For sellers:** serve one stable `payTo` per domain. The operator pins that address in the policy, and a 402 that carries any other address, a fresh one per payment included, is refused. A pinned address is public by design; what that exposes, and why per-payment addresses are not adopted, is in the ADR-0010 amendment of 2026-12-23.

## 3. Memo-binding extension (optional)

Purpose: in the base scheme a payment is checked by amount and payee only. With this extension a payment is accepted for exactly one challenge, and a challenge belongs to exactly one request.

Status: the client rules (3.1) are implemented in `crates/zenvoy-x402` and `crates/zenvoyd`. Zenvoy402 ships no seller. The server rules (3.2, 3.3) are what the client relies on; the demo merchant (`demo/merchant`, DEMO ONLY) follows them, and the vectors in 3.4 are its offline tests.

The server MAY include in `extra`:

```json
"extra": { "memoBinding": { "version": 1, "nonce": "<1–64 chars of [A-Za-z0-9_-]>" } }
```

### 3.1 Client rules

- C1. When `memoBinding` is present and valid, the client MUST write exactly this UTF-8 text memo on the payment output: `x402:v1:nonce=<nonce>`.
- C2. An invalid `memoBinding` (unknown version, characters outside the set, empty, longer than 64) MUST make the client refuse the option rather than pay without binding.
- C3. The memo MUST NOT contain the URL or any other request data: only the nonce.
- C4. The client MUST echo the selected option in `accepted` exactly as received.
- C5. The client MUST send a payment proof only with the request that received the challenge it paid: the same method, the same URL, the same payee and the same body. It MUST NOT send it to another URL and MUST NOT follow a redirect with it.

### 3.2 Server rules: issuing

A server that offers the extension:

- S1. MUST generate each nonce with a cryptographically secure random generator, with at least 128 bits of entropy, and MUST NOT issue the same nonce twice.
- S2. MUST be able to recover, from a nonce alone, the challenge it issued it with (the challenge record): the request the challenge answered (method and URL, and a digest of any other part of the request that the price or the response depends on, such as the body), the `amount`, the `payTo`, the `network` and the time the nonce expires. It either stores the record or encodes or authenticates the record in the nonce with a key only the server holds. Where verification is delegated to another party, the issuer gives that party the record; the verifier never takes it from the payment proof.
- S3. MUST keep a nonce valid for at least `maxTimeoutSeconds` after it was issued, plus the time its own confirmation rule needs.
- S4. MUST keep earlier nonces valid when it issues a new challenge for the same request: a nonce ends only by being used or by expiring. (A client that already paid answers a new challenge for the same request with the proof of the payment it made.)
- S5. MUST require the binding for every payment to a `payTo` on which it offers the extension: it MUST NOT accept a proof without a nonce for that `payTo`, or for any address that shares a receiver with it.

Informative: a client remembers a pending payment for `maxTimeoutSeconds` plus its own retry window (section 4; 120 s by default in `zenvoyd`), so a server that keeps a nonce for exactly the S3 minimum may refuse the client's last presentation of a proof. A server SHOULD keep a nonce valid for at least `maxTimeoutSeconds` plus the client's retry window plus its own confirmation time. The demo merchant issues `maxTimeoutSeconds: 120`, keeps a nonce for 600 s and accepts at most 18 required confirmations, which meets S3 (120 s + 18 × 25 s = 570 s < 600 s); the SHOULD above (120 s + 120 s + n × 25 s < 600 s) holds up to 14 confirmations.

### 3.3 Server rules: verifying

Everything in the payment proof (`resource`, `accepted`, `payload`) is supplied by the payer.

- V0. The server MUST use the nonce in `accepted` only to find its challenge record, and MUST take every value it checks from that record, never from the proof.

The server MUST serve the resource only if all of the following hold:

- V1. The nonce is one it issued, has not expired and has not been used.
- V2. The request carrying the proof is the request in the challenge record: same method, same URL, and the same digest where one was recorded.
- V3. The transaction named by `payload.txid`, on the record's `network`, has outputs the server can decrypt that are addressed to the record's `payTo` and whose memo (trailing zero padding removed) is exactly `x402:v1:nonce=<nonce>`.
- V4. The values of those outputs, and of no other output, add up to at least the record's `amount`. An output counts for one nonce only.
- V5. The server's own confirmation rule is met.

Then:

- V6. The server MUST mark the nonce as used in the same step in which it decides to serve, so that two requests carrying the same nonce are never both served, and MUST keep it marked for as long as it could still recognize the nonce as issued (a restart does not forget a used nonce that is still recognizable).
- V7. A check that fails MUST NOT mark the nonce as used.
- V8. The server SHOULD mark the nonce as used only together with a successful (2xx) response.

Informative:

- A server SHOULD NOT let its answer to a proof depend on whether it has seen the transaction before, unless the proof carries a nonce it issued for that request.
- When the nonce check (V0–V2) passes and a later check fails (the transaction is not found yet, too few confirmations, too little paid), the nonce is still valid. A server SHOULD answer with the challenge of that nonce (same nonce, `amount` and `payTo`) rather than issue a new one, so that a limit on outstanding challenges does not refuse a request that carries a proof whose nonce still holds. This covers the requests of a call after it paid; a client that starts each call with the request alone (section 4) presents a pending proof again only after that request receives a 402, so a server that refuses it while its table is full also delays that presentation.

A client that does not implement the extension writes no memo, so a server applying S5 refuses its payment; the base scheme cannot mark an extension as required. A server that does not implement the extension ignores the memo.

### 3.4 Server conformance vectors

Each vector is a case a server that follows 3.2 and 3.3 must answer as stated; vectors marked SHOULD follow the informative notes of 3.3, and vectors marked demo are choices of the demo merchant, not protocol rules. "Refused" means the resource is not served and the nonce stays unused (V7). SV1, SV2 and SV4–SV8 are decided before any access to the chain; SV3 and SV9 are about the outputs of the transaction; SV10–SV14 are about what the server issues, records and answers. The demo merchant's offline tests (`cargo test -p zenvoy-demo-merchant`) implement them; the test name is given for each. Finding and decrypting the transaction on the chain (V3 lookup, V5) needs a lightwalletd and is not covered offline.

| # | Case | Expected | Rules | Demo test |
|---|---|---|---|---|
| SV1 | Nonce issued for one URL, proof presented with a request for another URL of the same server | Refused | V0, V2 | `a_nonce_issued_for_another_route_is_refused_before_any_network_access` |
| SV2 | Nonce issued for `GET` of a URL with a query, proof presented with another method, without the query or with another query | Refused; the exact method and URL are accepted | V2 | `a_nonce_is_refused_when_the_method_or_the_query_differs` |
| SV3 | Nonce issued with an `amount` other than the server's usual price | The amount checked is the issued one | V0, V4 | `the_amount_checked_is_the_one_issued_with_the_nonce` |
| SV4 | Proof whose `accepted.amount`, `accepted.payTo` or `resource.url` differs from what was issued with the nonce | Checked against the record, as if the echoed fields were absent | V0 | `echoed_fields_do_not_change_what_is_checked` |
| SV5 | Nonce issued with another `payTo` than the one the server receives on | Refused | V0, V3 | `a_nonce_issued_for_another_payee_is_refused` |
| SV6 | Two challenges for the same request, proof with the earlier nonce | Accepted by the nonce check | S4 | `an_earlier_nonce_stays_valid_after_a_newer_challenge_for_the_same_request` |
| SV7 | Proof without `extra.memoBinding` | Refused | S5 | `a_proof_without_a_nonce_is_refused` |
| SV8 | Nonce past its lifetime; nonce already used | Refused | V1, V6 | `an_expired_or_used_nonce_is_refused` |
| SV9 | One transaction with an output carrying the memo of nonce A and another carrying the memo of nonce B; outputs without a memo or to another receiver | Only the outputs to the record's `payTo` with the memo of the nonce being checked count toward its amount | V3, V4 | `only_outputs_with_the_bound_memo_count_towards_the_amount` |
| SV10 | Outstanding challenges at the server's limit (demo) | No new nonce is issued (503) until older ones expire | — | `issued_nonces_are_bounded` |
| SV11 | Marking: first use, the same nonce again, the same txid with another nonce (demo: a txid is used once, stricter than V4), and a check that fails after the nonce check | The first marking succeeds; the repeats are refused; a refusal or a later failure marks nothing | V6, V7 | `consuming_marks_a_nonce_and_a_txid_once_and_a_refusal_marks_nothing`, `a_failure_after_the_nonce_check_leaves_the_nonce_unused` |
| SV12 | Two proofs whose nonce was never issued, one naming a txid the server already accepted and one naming another txid (SHOULD) | The same answer | — | `without_a_valid_nonce_the_answer_does_not_depend_on_the_txid` |
| SV13 | A proof whose nonce still holds for the request, refused by a later check while the challenge table is full (SHOULD) | 402 with the challenge of that nonce; nothing new is recorded | — | `a_refused_proof_whose_nonce_still_holds_gets_its_own_challenge_back` |
| SV14 | A request target (path and query) longer than 2,048 bytes (demo) | 414; nothing is recorded | — | `a_target_longer_than_the_limit_creates_no_record` |

## 4. Retry and idempotency

- After broadcast the client sends the same request again with `PAYMENT-SIGNATURE`. Only a 2xx answer completes the call. While the answer is 402 a GET or HEAD is repeated until `maxTimeoutSeconds` (or the client's own shorter limit) elapses; servers requiring confirmations answer 402 until mined (NU7 blocks ≈ 25 s). Any other request is sent with the payment at most twice. Any other status ends the call and keeps the payment pending.
- A 402 to the request that carries the proof means "not yet" unless it names a terminal refusal. It is terminal when the `error` of its `PAYMENT-REQUIRED`, or the last path segment of the `type` of a JSON body (an RFC 9457 problem, as CipherPay sends; a body over 16 KiB is not parsed), is one of the codes below. A code matches as the whole text or as the text before its first `:` (so `payment-replayed: txid already used` matches), trimmed, without regard to case, with `_` and `-` read alike, at most 64 bytes. Only a 402 is examined; any other status is handled by the bullet above whatever it carries. On a terminal refusal the client stops at once and ends the call with `not_accepted`, the txid and a fixed message for the category; the merchant's text is never passed on (it is untrusted). The payment stays pending, so while the client remembers it (bullet on memory below) the same request presents the same proof again and is not paid again; after that, the request is a new purchase like any other. Every other 402, with an unknown code, a lookalike (`payment-replayed-ish`, `the payment-replayed check`) or no code at all, keeps the retries going until the deadline: the client errs toward retrying, never toward paying again.

| Category | Codes | Meaning | Source (read 2026-11-20) |
|---|---|---|---|
| replayed | `payment-replayed`, `payment_replayed` | The proof (its txid or its nonce) was already used | CipherPay x402 middleware: problem `type` `https://cipherpay.app/errors/payment-replayed`, from the facilitator's `errorReason` `payment_replayed` (`atmospherelabs-dev/cipherpay-x402` `src/middleware.ts` at `f9b944a`); the demo merchant's `payment-replayed: nonce already used` / `txid already used` (`demo/merchant`) |
| invalid | `invalid_payload`, `invalid_network`, `invalid_scheme`, `unsupported_scheme`, `invalid_x402_version`, `invalid_payment_requirements` | The proof is malformed, or for a network, scheme or version the server does not take; the same bytes are refused again | x402 v2 specification §9 (`x402-foundation/x402` `specs/x402-specification-v2.md` at `971e64f`) |

Not terminal, on purpose: CipherPay's `payment-invalid` (its middleware sends it for every failed settlement, including a transaction that is not confirmed yet), `payment_not_confirmed`, x402's `settlement_pending` (non-terminal by definition), `insufficient_funds` and `invalid_transaction_state` (defined for EVM payers; on Zcash they do not tell an unconfirmed payment from a wrong one), `unexpected_verify_error`, `unexpected_settle_error`, and the demo merchant's free-text reasons other than a replay (`needs N confirmations`, `payment not found yet`, `unknown or expired nonce`). x402 v2 defines `error` as human-readable text and asks clients to match codes, not messages; a server that puts one of the codes above in `error` is read by its code. The client does not read an `errorReason` carried by a `PAYMENT-RESPONSE` on a 402 (the x402 v2 HTTP transport's carrier for a failed settlement); a code sent only there is treated as "not yet", which errs toward retrying. No Zcash-specific "recipient or amount mismatch" code is defined anywhere the client could rely on (x402-foundation/x402#1634 at `06acc90` defines none), so a wrong payment reported without one of these codes is retried until the deadline.
- While a payment is pending the client does not pay the same request again. It finds the pending payment by the request (method, URL and body) and the payee, not by the challenge: a new challenge for the same request, with another nonce or another amount, is answered with the proof of the payment already made, unchanged. A request with another body is another request: it gets its own payment decision and never the pending proof. The client keeps a SHA-256 digest of the body, not the body; no body and an empty body are the same request (both send zero body bytes, framed alike on every transport: a POST, PUT or PATCH says `content-length: 0`, a GET or HEAD sends no `content-length`), whatever the method. A GET or HEAD with a non-empty body is refused before anything is sent or paid (zenvoyd: `invalid_request`), so the body in the key is always the body sent, on every transport. Bodies are compared byte for byte. Request headers are not part of what identifies a request: a retry with the same method, URL, payee and body and other headers reuses the pending payment.
- The URL is compared after one normalisation (#109). The host is normalised as the payment policy normalises it (lower case; one trailing dot removed), so `API.Example.com.` and `api.example.com` are the same merchant for the payment and for the pending key. The path and the query are compared byte for byte: no percent-decoding, no case folding, no reordering of parameters, no removal of a trailing `/` or an empty `?`. An empty path is `/` (`https://a.example?x` and `https://a.example/?x` send the same request line). The fragment is left out: it is never sent. A URL with a port, `:443` included, never reaches the comparison: the client refuses it before any request (zenvoyd's guard pins hosts without ports). zenvoyd labels its key format (`zenvoy-pending-v2`); its stored pending payments carry their own file format (ADR-0030), and pending payments were kept in memory only before that store existed, so no entry written under an earlier key format survives into a daemon that reads this one.
- Each call starts with the request alone, without a proof. A pending proof is sent again only after that request receives a 402; any other answer is returned to the agent and the payment stays pending.
- When a broadcast fails after the transaction exists and its id is known, the outcome is uncertain: the client keeps that transaction as the pending payment for the request and does not pay it again (a later presentation of its proof is never accepted if the network did not receive it). When the id is not known, nothing is kept.
- The client remembers a pending payment for `maxTimeoutSeconds` plus its retry window, counted from the payment (zenvoyd keeps it in an authenticated store, so a restart does not end it and downtime counts; ADR-0030). After that the same request is a new purchase, decided by the guard like any other.
- A pending proof sent again moves no money, so it is checked against the current policy's host rule only (zenvoyd: a host no longer allowed, or a paused daemon, gets no request), not against the payee pin or the price caps: a merchant whose pinned payee changed while the payment is pending receives the proof of the payment already made, as long as its challenge still names the payee that was paid; a challenge for the new payee is a new purchase. Once the payment expires, a challenge for a payee that is no longer pinned is refused like any other.
- A response whose body is over the client's size limit (zenvoyd: the operator's `--max-response-bytes`, 10 MiB by default, 64 KiB to 32 MiB) ends the call. After payment the payment stays pending and the client reports the txid with an error that is not retryable (zenvoyd: `response_too_large`), because the same request meets the same limit; it is never reported as an unreachable merchant.
- Redirects are not followed; only `https` URLs are fetched.
