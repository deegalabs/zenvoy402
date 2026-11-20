# End-to-end payment time on testnet: baseline (2026-11-20)

Internal, testnet only. DEMO ONLY measurement on the gate 2 Docker setup (zenvoyd -> CipherPay's
@cipherpay/x402 middleware -> self-hosted cipherpay-api facilitator -> our explorer shim over
lightwalletd), plus a mempool/block watcher on the same endpoint. Per-run timestamps: `20261120T1032Z-e2e-payment-time.json`
(joined from the container logs, which are not in the repository).

- Runs: 20 paid requests of 20 requested, sequential, a random 0-25 s pause before each
- Network: testnet; lightwalletd: https://testnet.zec.rocks:443 (zenvoyd, shim and watcher)
- Machine: AMD Ryzen 7 5700X3D 8-Core Processor, 16 logical CPUs on the host, Docker 29.9.3 on Docker Desktop (6.18.40.1-microsoft-standard-WSL2), 16 CPUs and 20974227456 bytes for containers
- zenvoyd commit b341b82442252d0edc7020ee90224b2044bee7d2; tools commit 096b3c91103afd2eb13488d17d6f850ba08325f8 (watcher, shim and seller images); JSON and tables written after the run by latency_report.py and run.sh as committed in 49a6504; cipherpay-api 0f2f1fa28728, cipherpay-x402 f9b944af37cd
- Window: 2026-11-20T10:32:42Z to 2026-11-20T10:48:03Z; block context until 2026-11-20T10:49:03.000Z (60 s after the last run), heights 4642536 to 4642624 (4642617 and above first seen after the last run)

Clock: one clock, the Docker VM's (container log timestamps and docker's StartedAt). t0 is the
agent container's start, t1/t3/t7 zenvoyd log lines (taken from the run's time window, container
start to finish; t3 and t7 carry the same txid tag; payment detail off),
t2 = t3 - broadcast_ms, t4/t5 the watcher, t6 the seller's log of the facilitator's first
settle answer with success=true for that txid.

## Headline (seconds after broadcast accepted, t3)

| Interval | n | median | p90 | min | max |
|---|---|---|---|---|---|
| t3 -> t6: facilitator decides the payment is good (seller sees it) | 20 | 22.4 | 44.3 | 6.2 | 92.9 |
| t3 -> t4: seen in the mempool (watcher) | 20 | 1.2 | 1.5 | 0.0 | 2.0 |
| t3 -> t5: first block with the tx seen (watcher) | 20 | 20.5 | 43.2 | 5.7 | 89.0 |

## Intervals (seconds; p90 is nearest rank)

| Interval | What | n | median | p90 | min | max |
|---|---|---|---|---|---|---|
| t0 -> t1 | agent call to guard approved (402 fetched, parsed, guard) | 20 | 0.1 | 0.2 | 0.1 | 0.3 |
| t1 -> t2 | guard approved to tx built (wallet sync, prove, sign) | 20 | 2.9 | 3.5 | 2.5 | 4.8 |
| t2 -> t3 | broadcast call (lightwalletd SendTransaction) | 20 | 0.4 | 0.4 | 0.3 | 0.4 |
| t0 -> t3 | agent call to broadcast accepted | 20 | 3.5 | 4.0 | 3.0 | 5.4 |
| t3 -> t4 | broadcast to seen in mempool (watcher) | 20 | 1.2 | 1.5 | 0.0 | 2.0 |
| t3 -> t5 | broadcast to first block containing the tx seen (watcher) | 20 | 20.5 | 43.2 | 5.7 | 89.0 |
| t3 -> t6 | broadcast to facilitator decision (first settle success) | 20 | 22.4 | 44.3 | 6.2 | 92.9 |
| t5 -> t6 | block seen to facilitator decision | 20 | 2.2 | 4.5 | 0.3 | 5.3 |
| t6 -> t7 | facilitator decision to 200 at zenvoyd | 20 | 0.0 | 0.0 | 0.0 | 0.0 |
| t3 -> t7 | broadcast to 200 at zenvoyd (what the agent waits after paying) | 20 | 22.4 | 44.3 | 6.2 | 92.9 |
| t0 -> t7 | end to end: agent call to 200 at zenvoyd | 20 | 25.9 | 48.2 | 9.7 | 96.1 |

Prove + sign (zenvoyd's prove_sign_ms): median 1.5 s, p90 2.0 s (n=20).
Block context (stage window plus 60 s): 89 blocks seen; header-time spacing median 8.0 s, p90 23 s; watcher-seen spacing median 11.0 s. Paid txs landed in 20 distinct blocks (20 with a block seen). Tip went back 0 times; watcher errors 0.

## Per run (seconds from t3, except t0 -> t3 and t0 -> t7)

| run | height | t0->t3 | t3->t4 mempool | t3->t5 block | t3->t6 facilitator | t3->t7 | t0->t7 |
|---|---|---|---|---|---|---|---|
| 1 | 4642540 | 3.0 | 1.1 | 24.4 | 28.1 | 28.1 | 31.2 |
| 2 | 4642546 | 3.1 | 0.8 | 9.3 | 11.7 | 11.7 | 14.8 |
| 3 | 4642547 | 3.5 | 1.3 | 10.5 | 11.6 | 11.6 | 15.1 |
| 4 | 4642551 | 3.9 | 1.1 | 43.2 | 44.3 | 44.3 | 48.2 |
| 5 | 4642554 | 5.1 | 0.6 | 21.6 | 22.5 | 22.5 | 27.5 |
| 6 | 4642556 | 3.6 | 1.2 | 42.0 | 44.0 | 44.0 | 47.6 |
| 7 | 4642559 | 3.4 | 0.0 | 27.4 | 27.7 | 27.7 | 31.2 |
| 8 | 4642561 | 3.5 | 0.4 | 5.7 | 6.2 | 6.2 | 9.7 |
| 9 | 4642564 | 3.4 | 1.4 | 16.5 | 17.1 | 17.1 | 20.6 |
| 10 | 4642571 | 3.1 | 0.9 | 12.8 | 17.1 | 17.1 | 20.1 |
| 11 | 4642577 | 3.3 | 1.2 | 62.9 | 65.5 | 65.5 | 68.8 |
| 12 | 4642581 | 5.4 | 1.6 | 12.2 | 17.0 | 17.0 | 22.4 |
| 13 | 4642586 | 4.0 | 1.5 | 20.8 | 22.4 | 22.4 | 26.4 |
| 14 | 4642590 | 3.5 | 1.2 | 23.3 | 27.8 | 27.8 | 31.3 |
| 15 | 4642593 | 4.0 | 0.0 | 14.9 | 17.1 | 17.1 | 21.1 |
| 16 | 4642596 | 3.2 | 1.4 | 89.0 | 92.9 | 92.9 | 96.1 |
| 17 | 4642597 | 3.1 | 1.1 | 33.4 | 38.7 | 38.7 | 41.8 |
| 18 | 4642603 | 3.0 | 1.5 | 20.1 | 22.3 | 22.3 | 25.4 |
| 19 | 4642611 | 3.7 | 1.0 | 16.4 | 17.1 | 17.1 | 20.9 |
| 20 | 4642613 | 3.1 | 2.0 | 13.2 | 17.1 | 17.1 | 20.2 |

## Observations (written after the run, from the JSON)

The generated parts of this file and the JSON's meta text (does_not_show, report_sha) were
rewritten after a text audit, with latency_report.py and run.sh as committed in the commit that
adds this sentence; the per-run data and every number are unchanged from the 49a6504 output.

- In these 20 runs most of the time came after the broadcast: median t0 -> t3 3.5 s (buyer
  side), median t3 -> t7 22.4 s, median t0 -> t7 25.9 s (medians of separate intervals, not a
  sum). The time after the broadcast is not block production alone: it also holds this
  endpoint's tip lag (in t5), our shim's confirmation rule and zenvoyd's 5 s retry interval
  (t5 -> t6, median 2.2 s). These were not measured apart.
- The 200 followed the facilitator's success answer within 0-7 ms (t6 -> t7), so for the agent
  t3 -> t7 equalled t3 -> t6.
- The facilitator decided a median 2.2 s (max 5.3 s) after the watcher saw the block (t5 -> t6).
  It learned about the block only when zenvoyd sent its next retry (median 5.4 s between settle
  calls for one txid).
- The transaction showed up in the mempool a median 1.2 s after t3 (max 2.0 s). A facilitator
  that watched the mempool could have known a median 20.9 s sooner (per-run t4 -> t6) than this
  1-confirmation pipeline did. Whether accepting at that point is safe is a separate risk
  decision.
- t1 -> t2 (median 2.9 s) is more than prove + sign (median 1.5 s). From reading
  crates/zenvoyd/src/service.rs, the payment path connects to lightwalletd, syncs the wallet and
  builds the proposal before it proves; that time was not measured on its own.
- Blocks during the window: header-time spacing median 8 s, p90 23 s, max 81 s. That is testnet
  block production, not the 25 s target. The endpoint tip moved in steps at least 9.9 s apart
  (watcher-seen spacing median 11.0 s). Of the 57 tip steps, 35 were 9.9 to 11.0 s apart and 16
  were 19.9 to 21.2 s (rounded to 0.1 s; blocks[].t_ms), which reads as this endpoint refreshing
  its tip about every 10 s. All 20 paid transactions landed in different blocks.
- The shim's GetTransaction lookup for the txid returned a height before the watcher's tip poll
  reached it in 15 of 20 runs, by up to 8.5 s (extra.t3_to_shim_first_mined_seen, median 16.7 s
  after t3). On this endpoint GetTransaction heights and GetLatestBlock disagreed for a few
  seconds. In this setup the facilitator waited on the tip either way, because our shim answers
  0 confirmations for a block above the tip it reads (the gate 2 rule): in those 15 runs the
  shim had the height one settle call (about 5.4 s, 10 runs) or two (about 10.8 s, 5 runs)
  before it answered 1 confirmation (runs[].shim). That part of t3 -> t6 came from our shim's
  rule and this endpoint's tip; what CipherPay's own explorer would have answered was not
  observed.
- Against the gate 2 single sample (2026-11-20, zenvoyd 6282929, n=1): t0 -> t3 was 5.1 s there,
  counted from the seller's 402 log line (here median 3.5 s from the container start), and
  t3 -> 200 was 34 s (here median 22.4 s, p90 44.3 s). Gate 2's "first seen mined", 22 s after
  t3, was the shim's first GetTransaction answer with a height, not a tip poll: the same measure
  here is extra.t3_to_shim_first_mined_seen, median 16.7 s. t3 -> t5 has no gate 2 counterpart
  (gate 2 had no watcher).

## What this does not show

- One machine, one lightwalletd endpoint (testnet.zec.rocks) and one time window on testnet. Mainnet block production, mempool load and propagation differ; nothing here is a mainnet number.
- t4 and t5 are one watcher on one lightwalletd endpoint. When other servers, nodes or a real seller saw the transaction is not measured. The endpoint tip can advance in steps of several blocks (context.block_seen_interval_ms; its minimum is the shortest step seen), so t5 includes that endpoint lag on top of the 1 s poll.
- The shim, which asks GetTransaction for the txid, can learn of the block before the tip poll of the watcher does (compare runs[].shim.first_mined_seen_ms with t5), but the facilitator still counted 0 confirmations until the tip caught up (the gate 2 rule: no confirmation for a block above the tip).
- t6 is not the earliest moment a facilitator could decide: cipherpay-api decides only when the middleware asks (each zenvoyd retry, about every 5 s) and requires 1 confirmation through our shim, so t6 measures this request-driven, 1-confirmation pipeline.
- Accepting a payment at mempool sight (0 confirmations) was not tested. t3 -> t4 shows what a mempool-watching facilitator could see, not that accepting it is safe (double-spend window).
- Runs were sequential, one payment at a time: no concurrent payments and no note contention.
- t0 is the agent container start, so it includes the agent CLI start but no agent-side (LLM) time.
- All timestamps use the Docker VM clock under Docker Desktop on WSL2. Intervals are on one clock; the absolute UTC values may be offset from true time.
- The facilitator trusts our shim for the chain view (the gate 2 caveat): this is not CipherPay hosted infrastructure, and the facilitator does not check that served bytes hash to the txid.
- Clearnet only: zenvoyd ran without --tor. Payment time over Tor (lightwalletd and the merchant through Arti) was not measured.
- Buyer, seller and facilitator were containers on one host, with the facilitator on the loopback of the seller: there is no network distance between zenvoyd and the seller or between the seller and the facilitator. A real seller adds that, and a hosted facilitator has its own chain source and delays; neither is in these numbers.
- zenvoyd broadcast to the same endpoint the watcher reads, so t3 -> t4 is that endpoint showing its own mempool. Propagation to another node or server is not in it.
- Block spacing in this window was a median 8 s by header time (mean about 11 s over 88 gaps), under the 25 s target. The wait for a block at target spacing, or in a slower window, is expected to be longer and was not measured. One window of about 16 minutes does not show how block times vary across hours or days.
- Small sample: n is at most 20, and the p90 of 20 values is the 18th.
