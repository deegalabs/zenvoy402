# ADR-0015: Coarse wallet birthday (10,000-block buckets)

- **Status:** Accepted
- **Date:** 2026-11-11

## Context

Issue #7: `Wallet::create_account` asked lightwalletd for the tree state at `tip − 101` and used `tip − 100` as the birthday. That told the server, to the minute, when this wallet was created.

Randomizing only the tree-state request does not fix this. The first sync then requests compact blocks starting at the birthday, which reveals it anyway. Tor (ADR-0013) hides *who* is asking, but the exact birthday is still a fingerprint. It can link the creation request, the first sync, and a later re-sync from scratch of the same wallet.

## Decision

Round the birthday down to a multiple of `BIRTHDAY_BUCKET_BLOCKS = 10,000`: `coarse_birthday(tip) = floor((tip − 100) / 10,000) × 10,000`, never below 1.

- With 25 s blocks (NU7), a bucket is about 2.9 days.
- Every zenvoyd wallet created in the same window requests the same tree state and starts its first sync at the same height. The server learns only the window.

Measured first-sync cost (release build, i7-8750H, WSL2, testnet, 2026-11-11, one run each; `results/20261111T1945Z-birthday-bucket-sync.txt`):

| Path | Extra blocks scanned | First sync | Wall time incl. startup |
|---|---|---|---|
| clearnet | 9,086 | 25.3 s | 33.1 s |
| Tor | 9,088 | 62.0 s | 84.5 s (12.3 s bootstrap) |

The exact-birthday baseline was about 100 blocks, roughly 4–5 s (Tor transcript, results/). The cost is paid once, at account creation. Later syncs start from the last scanned height.

## Alternatives rejected

- **A random offset within a range:** each wallet gets a unique birthday, which is itself a fingerprint. Bucketing gives every wallet in the window an identical value.
- **Fetching tree states for several heights:** the decoy requests are distinguishable from the one the first sync then follows, and they cost more requests for no gain.
- **Smaller buckets (1,000 blocks ≈ 7 h):** a smaller anonymity set for little saving. **Larger buckets (100,000 ≈ 29 days):** a first sync of minutes on clearnet and longer over Tor, and on mainnet blocks are heavier. 10,000 is a judgment call; revisit it once we have mainnet measurements.
- **Doing nothing because Tor exists:** Tor is opt-in, and even over Tor the exact birthday links sessions.

## Security and privacy trade-offs

- **Protects:** the wallet's creation time, to within about 2.9 days. Beyond the bucket, it also cannot be linked to other zenvoyd wallets.
- **Anonymity set:** the set is only the wallets created in the same bucket by software that buckets identically. For a niche tool that may be small. It is still never worse than an exact birthday.
- **Does not protect:** sync timing and cadence. The daemon syncs every 15 s while running, which reveals uptime to lightwalletd.
- **Cost:** a longer first sync, as measured above. Mainnet cost is UNVERIFIED, because Ironwood blocks with more actions take longer to scan.
- **Restoring from seed** (not implemented yet) must not ask for or use an exact birthday either.

## Consequences

- `coarse_birthday` is a pure function with a unit test covering the reorg margin, bucket boundaries and low heights.
- Revisit the bucket size with mainnet scan measurements (tracked in #19 together with the Tor latency benchmark).
