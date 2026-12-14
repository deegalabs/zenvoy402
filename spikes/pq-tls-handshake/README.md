# Spike: TLS key-exchange group, ring vs aws-lc-rs (issue #210)

Throwaway code. It records which key-exchange group a rustls client negotiates with the provider
zenvoyd uses today (`ring`) and with the candidate (`aws-lc-rs` with `prefer-post-quantum`).
Results: [results/20261208T1137Z-pq-tls-handshake-transcript.txt](../../results/20261208T1137Z-pq-tls-handshake-transcript.txt).

> **Not production code.** Nothing here ships or is imported by the product.

```sh
export CARGO_TARGET_DIR=$HOME/.cache/zenvoy-target-pq-hardening/spike
cargo build --release --features aws          # both providers
S=$CARGO_TARGET_DIR/release/pq-tls-handshake-spike
$S remote testnet.zec.rocks 443 h2            # one JSON line per provider
$S local                                      # client x server provider matrix on 127.0.0.1
```
