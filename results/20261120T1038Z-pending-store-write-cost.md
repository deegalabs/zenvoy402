# Pending-payment store: whole-file rewrite cost (issue #74, plan v2 PR 1)

Date: 2026-11-20 (10:38 UTC). Host: AMD Ryzen 7 5700X3D (8 cores, 16 threads), 19 GiB RAM, WSL2
Ubuntu (kernel 6.18.40.1-microsoft-standard-WSL2), ext4 on the WSL virtual disk (the same file system
as `$HOME`, where the default data directory lives). Toolchain: rustc 1.99.1, release profile. Code:
the `pending.rs` committed on branch `zv/core-pending-store` (commit `ec6a587`; the
measurement test is `pending::tests::measure_the_whole_file_rewrite`).

**This is not the reference machine.** The plan asks for the i7-8750H that the proving baseline uses
([1794400688-prove-i7-8750H-wsl2.json](1794400688-prove-i7-8750H-wsl2.json)); that run is still open.
Read these numbers as one machine's, not as the reference.

## What was measured, and how

One call of the store's whole-file write (`PendingStore::retry_write`), which is the same path every
change takes (`Slot::fill`, `remove_if`, `sweep`):

1. build the body from the in-memory map (hex ids, base64 of every sealed blob);
2. run the load's own validation over it (`validate_body`, which also base64-decodes every blob);
3. serialize to compact JSON, HMAC-SHA256 the bytes;
4. write `pending.json.new` (`create_new`, 0600), `fsync` it, `rename` it over `pending.json`,
   `fsync` the directory.

Each entry carries a 1,200-byte proof (sealed content always has the same length, 4,139 bytes, so the
proof size does not change the file size) and a 64-character txid. Samples per size: 200 (1 entry),
100 (100 entries), 50 (1,024 entries, the candidate cap). One warm-up write before each size. Wall time
per call with `Instant`. Three runs, back to back.

```sh
export CARGO_TARGET_DIR=$HOME/.cache/zenvoy-target-pending
cargo test --release -q -p zenvoyd --locked --bin zenvoyd measure_the_whole_file_rewrite -- --ignored --nocapture
```

## Raw output

```
run 1
entries=1 samples=200 file_bytes=5960 p50_ms=9.434 p95_ms=9.860 max_ms=11.182
entries=100 samples=100 file_bytes=577685 p50_ms=11.264 p95_ms=12.006 max_ms=13.006
entries=1024 samples=50 file_bytes=5913785 p50_ms=30.236 p95_ms=38.024 max_ms=42.444
run 2
entries=1 samples=200 file_bytes=5960 p50_ms=9.521 p95_ms=9.876 max_ms=11.940
entries=100 samples=100 file_bytes=577685 p50_ms=11.257 p95_ms=12.330 max_ms=18.341
entries=1024 samples=50 file_bytes=5913785 p50_ms=30.297 p95_ms=35.255 max_ms=55.905
run 3
entries=1 samples=200 file_bytes=5960 p50_ms=8.928 p95_ms=9.421 max_ms=11.045
entries=100 samples=100 file_bytes=577685 p50_ms=10.842 p95_ms=16.446 max_ms=17.676
entries=1024 samples=50 file_bytes=5913785 p50_ms=30.987 p95_ms=37.684 max_ms=38.429
```

## Summary

| Entries | File size | p50 (3 runs) | p95 (3 runs) |
|---|---|---|---|
| 1 | 5.8 KiB | 8.9 to 9.5 ms | 9.4 to 9.9 ms |
| 100 | 564 KiB | 10.8 to 11.3 ms | 12.0 to 16.4 ms |
| 1,024 | 5.6 MiB | 30.2 to 31.0 ms | 35.3 to 38.0 ms |

- At small sizes the two `fsync` calls dominate (about 9 ms with one entry).
- At the candidate cap of 1,024 a rewrite costs about 30 ms at the median and under 40 ms at the 95th
  percentile here, against a payment that already takes about 1.8 s to prove and sign
  ([docs/PROOF.md](../docs/PROOF.md), reference machine) and about 36 s to be mined.
- A full store writes 5.6 MiB per change. With the plan's ordering the write runs under the request's
  key lock and the payment gate, so concurrent payments queue behind it for that time.

## What these numbers do not show

- The reference i7-8750H, a native Linux disk, a slow or networked disk, or Windows (where durability is
  not claimed).
- Contention: one thread, no other payments, no other disk activity.
- The cost of the wiring (in-memory sealing on insert, the IPC round trip); only the write path.
- Whether the latency budget is met: the plan leaves the budget to decision 5. These numbers are the
  input to that decision, not the decision.
