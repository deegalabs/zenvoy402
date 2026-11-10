# ADR-0005: Confirmation requirement is the merchant's choice

- **Status:** Accepted
- **Date:** 2026-11-10

## Context

Zcash blocks average ~75 s; HTTP clients time out around 60 s. Waiting for a mined block inside a request is not viable. Double-spend risk from accepting mempool (0-conf) payments falls on the merchant, not the payer. CipherPay code requires ≥1 confirmation; Kage defaults to 1 with 0-conf optional.

## Decision

The payer follows the merchant's stated requirement (`min_confirmations`, or the equivalent field once the upstream scheme defines one). Zenvoy402 returns the response once the merchant accepts; for confirmation-requiring merchants it surfaces a pending/settlement state to the agent instead of blocking past timeouts. The POC mock merchant uses 0-conf with a low value cap.

## Alternatives rejected

- Always wait for confirmation: breaks UX and HTTP timeouts.
- Payer forces 0-conf: not the payer's risk to decide.

## Security and privacy trade-offs

0-conf merchants accept double-spend risk on small amounts. Prepaid sessions / blind tokens (as in Kage "Tabs") would remove latency and improve unlinkability — tracked for post-POC.

## Consequences

Need idempotent retry logic so a pending payment is never paid twice.
