# ADR-0026: Numbered server rules for memo binding, and what the demo merchant keeps per nonce

- **Status:** Proposed
- **Date:** 2026-11-19

## Context

ADR-0002 (decision 2) adopted the optional memo-binding extension. Its text ([docs/spec/x402-zcash-client.md](../spec/x402-zcash-client.md) §3) was written from the client's side: what the client writes in the memo and when it refuses an option. The server side was one sentence. Since the 2026-11-18 amendment of ADR-0011 the client answers a new challenge for a request it already paid with the proof of the original payment, unchanged (I-053). Whether that proof is accepted depends on what the server does with the nonce, which the text did not state. Zenvoy402 ships no seller; the demo merchant (`demo/merchant`, DEMO ONLY) is the only server code, and the one a third party would read first.

## Decision

1. **The spec states numbered rules.** Client rules C1–C5, server issuing rules S1–S5, server verifying rules V0–V8 with two informative SHOULDs, and server conformance vectors SV1–SV14 (§3.4), some marked as SHOULD or as demo choices. Section 4 describes the retry behaviour on main since ADR-0011's 2026-11-18 amendment.
2. **A nonce identifies a challenge record kept by the server** (S2): the request it answered, `amount`, `payTo`, `network` and expiry. Every value the server checks comes from that record (V0); the payment proof is used only to find it.
3. **Earlier nonces stay valid after a newer challenge for the same request (S4, MUST).** This is the rule the client's reuse of the original proof needs.
4. **Marking a nonce used only together with a 2xx response is a SHOULD (V8),** not a MUST: it is a delivery choice of the seller.
5. **C5 names method, URL and payee,** which is what the client enforces today (ADR-0011, I-053).
6. **The demo merchant stores the record** (method, path with query, `payTo`, `amount`, issue time) in memory with each nonce. The nonce check, the output sum and the marking of a nonce and txid as used are pure functions with offline tests; the nonce check runs before any network access and does not look at the txid. It holds at most 10,000 outstanding challenges (503 beyond that), records no request target over 2,048 bytes (414), answers a proof whose nonce still holds but fails a later check with that nonce's own challenge instead of a new one, and accepts at most 18 required confirmations so a nonce (600 s) outlives `maxTimeoutSeconds` plus the confirmations.

## Alternatives rejected

- **Leave the server side to the base scheme.** The base scheme checks amount and payee only; the extension's purpose (one payment, one challenge) needs the server to say what a nonce stands for.
- **Derive the nonce from the record with a server key in the demo** (allowed by S2). No table of issued nonces is needed, but the used set must then outlive restarts (V6), which needs storage the demo does not have. Storing the record keeps issued and used state in the same memory, so both are lost together on restart.
- **Reading checked values from the echoed `accepted` or `resource`.** Those fields are supplied by the payer (§3.3); V0 forbids it.
- **No cap on outstanding challenges.** Every unpaid request creates an entry that lives 600 s; a fixed cap on the count, with a fixed limit on the target each entry stores, bounds memory at the cost of refusing new challenges while it is full.
- **Issuing a new challenge when a proof fails a later check.** It spends an entry for every retry, and while the table is full it would answer a client that already paid with 503 instead of a challenge it can answer.

## Security and privacy trade-offs

- The rules bind payment to challenge and challenge to request on the server side. The buyer cannot check what a server records: the memo carries only the nonce, so a buyer still depends on the server following 3.2 and 3.3.
- A full challenge table makes the demo answer 503 to new requests without a valid proof until entries expire; that is an availability cost accepted for a demo. A request that carries a proof whose nonce still holds is answered with that nonce's challenge, so the table being full does not refuse that request. A request without a proof still gets 503 while the table is full.
- Records live in memory. A demo restart forgets issued and used nonces together, so an old nonce is then unknown rather than reusable.

## Consequences

- The demo merchant has offline tests for the rules (I-140). Checking a decrypted transaction still needs a live lightwalletd and is not covered offline.
- A server that derives nonces from a key must persist its used set (V6); a future hosted seller should revisit this ADR.

## Amendment 2026-11-20

The second point of "Security and privacy trade-offs" covers a request that carries a proof. `zenvoyd` starts each call with the request alone and sends a pending proof again only after that request receives a 402 (spec section 4), so while the demo's table is full a later call of a client that already paid gets the 503 and its payment stays pending; the requests of a call after it paid get the nonce's challenge. Point 5 of the decision: C5 now names method, URL, payee and body, which is what the client enforces since ADR-0011's 2026-11-20 amendment (I-053, I-141).
