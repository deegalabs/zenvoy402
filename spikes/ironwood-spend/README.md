# Phase 0 spike: Ironwood spend on testnet

Throwaway code that proved librustzcash can receive, spend and decrypt Ironwood notes after NU7. Results: [docs/research/2026-11-10-phase0-results.md](../../docs/research/2026-11-10-phase0-results.md).

> **Not production code.** Testnet only. The mnemonic is stored in plaintext in the data directory (default `~/.zenvoy-spike-testnet`, outside the repo). This deliberately ignores the project's key-handling invariants; nothing here ships.

API usage adapted from [zcash/zcash-devtool](https://github.com/zcash/zcash-devtool) (MIT OR Apache-2.0).

## Run (WSL2 / Linux)

```sh
export CARGO_TARGET_DIR=~/zenvoy-target/spike
cargo build --release
S=$CARGO_TARGET_DIR/release/ironwood-spend-spike

$S init                                   # new wallet, birthday = tip - 100
$S address                                # Orchard-receiver UA (receives land in Ironwood)
$S sync                                   # scan + balances
$S send --to <utest1...> --zats 100000 --memo "x402:v1:nonce=..."   # prints txid + timings JSON
$S tx-status --txid <txid>
$S enhance --txid <txid>                  # recipient-side trial decryption; prints memos
```

Fund by pasting the `utest1...` address into <https://faucet.testnet.valargroup.dev> (no account; last tried 2026-12-24).
