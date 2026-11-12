# Proof

On-chain evidence for claims made in this repository. All transactions are on **Zcash testnet** (post-NU7). Verify at `https://testnet.zcashexplorer.app/transactions/<txid>`.

| Date | Claim | txid | Mined at | Source |
|---|---|---|---|---|
| 2026-11-10 | Faucet payment to an Orchard-receiver UA lands in the **Ironwood** pool | `e3272f26b6ee50aae1578214efc465471a577b19c25c1594892f67e12f2ec534` | 4,606,165 | Phase 0 |
| 2026-11-10 | First Ironwood→Ironwood spend with memo (librustzcash 0.25/0.23) | `2c5c8bd0768f11973ba22595fb8bdd6fe7769956f5bf12d8d8fb1f46c5737666` | 4,606,176 | Phase 0 |
| 2026-11-10 | Proving samples 1–3 (memo payments) | `2a0a38c192ede36132c4faac79d909356dde00552774ca0c5c0b6220324161b4`, `58c411451563c100feae48d859cec69ac8999c2f868b00234975026859a93e8d`, `06872cd028b1e12c0374633696e81ed560fce01408b69f6445178e45c7529fc0` | 4,606,183 / 187 / 188 | Phase 0 |
| 2026-11-10 | Payment between two **separate** wallets (spike → zenvoyd) | `7d53e16a40a6da6053ce67dcb4e7ca4ab27a694fb93a94ca2d944a2686392795` | — | Phase 1 |
| 2026-11-10 | Daemon automatically split its balance into 4 notes | `f67ef445f53e78ae6397944e6316a8098f4b09112091900592559e545e2e6ba1` | — | Phase 1 |
| 2026-11-10 | 4 back-to-back payments in 31 s (5th rejected: insufficient balance) | `6afff179bb1d07bae7fe3d2090cb49d12f627492fc489bb0ec5b26e1598fe1d3`, `5fae205d33deea55906a3a2a57dc3ebd67c49996b7032df0ed992c238d66c08c`, `4578694af2bc47c2d0728dfc4d97d7a5797384cc5af8c02336fa1c43850d5a0a`, `e0547366fcc126a6b7e981d5f77546fc4052739e29217bc513c77bc6a9cc9c55` | 4,606,331–333 | Phase 1 |
| 2026-11-10 | Recipient (separate wallet) decrypted memo `x402:v1:nonce=c0ffee04 concurrency test` in 60 ms | `e0547366fcc126a6b7e981d5f77546fc4052739e29217bc513c77bc6a9cc9c55` | 4,606,333 | Phase 1 |
| 2026-11-10 | Guard-approved payments to an allowlisted, payee-pinned domain (payee swap, unlisted domain and budget overrun were denied in the same run) | `5ed13c9de57ef0f30923fb71d27aa93304cd6c1d63ec8a0cc34a96ce634da866`, `84feef0bc6de8029dff61565b5eabb358138f29e2ccf34fa05cc8bc3f0f45a40` | — | Phase 2 |
| 2026-11-11 | Split proved+signed in 1,842 ms with a pre-warmed proving key (vs 8,830 ms cold in Phase 1) | `0f9832bdffd08d9115194b5fabf044d9749a009eac870003f7ece3a6e4532f94` | — | Phase 2.5 |
| 2026-11-11 | **Paid end-to-end x402 on testnet**: agent (separate OS user) → zenvoyd → demo merchant, verified by trial decryption with a memo-bound nonce; the agent's forged `PAYMENT-SIGNATURE` header was ignored | `b8350d4f7b29b114cf10e016c19d7dbd78c8b1430d5f63fd6bc4ade381f849f2` | — | Phase 4, [transcript](../results/20261111T1407Z-phase4-demo-transcript.txt) |
| 2026-11-11 | Same txid replayed with a fresh challenge → merchant answered `402 payment-replayed: txid already used` | `b8350d4f…49f2` | — | Phase 4 transcript (A6) |
| 2026-11-11 | Earlier demo runs, merchant-verified payments (runs aborted later by script/environment issues, see commit history) | `9db5a617226e2666faedc6b922fdc0cdf757c2dcd0402995810b885c283ebd73`, `25142bbd736e14c2647fe633662d521230c681ca5a79598683ab0db017cfb57c`, `1ba1175c56584e99e31cd0c2404f0a9bd06341bd8f8002faa6e56ddfaf8c8d8d` | — | Phase 4 |
| 2026-11-11 | Faucet funding of the dedicated automated-test wallet | `736966dcabb0774519c0d720f6d888f19d363afc4fe5cd4bd3101e077457970b` | — | Phase 5 |
| 2026-11-11 | **Paid x402 with zenvoyd under the hardened systemd unit** (MemoryDenyWriteExecute, syscall filter, no capabilities; passphrase via `unlock-service`); prove+sign 1,821 ms; agent as a separate OS user; 10× price refused in the same run | `7fc85684c139c5a4ece149767d4b2f047ce39922fc73fb6ef162e10940f57038` | — | Phase 5, [transcript](../results/20261111T1940Z-paid-under-systemd-transcript.txt) |
| 2026-11-12 | **Quickstart / local playground**: paid fetch by the `try` script and by the MCP adapter (called through `wsl.exe` as Claude Code on Windows does); payee swap, 10× price, unlisted domain and http refused in the same run. Faucet funding `9120b158…5242`, daemon split `fb557952…0214` | `5d6c572b07f1d712062bacffa08e102168385d171c2b2503385968fbb61b41af`, `6a0c0d870b6b09cad8977576d55db0015246fda77198548384c8d533d921227b` | — | Phase 5, [transcript](../results/20261112T1119Z-local-playground-transcript.txt) |

Benchmarks (not on-chain) live in [../results/](../results/).
