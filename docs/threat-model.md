# Threat Model

Status column: **Design** = intended, no test yet · **Tested** = adversarial test exists and passes · **Demo** = shown end-to-end.

## Assets

- Spending key / seed
- Operator funds
- Spend policy and spend ledger
- Payment metadata (which merchants, when, how much, from which IP)

## Actors

| Actor | Capability assumed |
|---|---|
| Hijacked agent (prompt injection / hallucination) | Arbitrary API calls to zenvoyd; **shell access as the agent's OS user** |
| Malicious or compromised merchant | Controls the 402 challenge (amount, `payTo`, nonce), response timing |
| Network observer / lightwalletd operator | Sees IPs, timing, broadcast origin |
| Malicious dependency | Code execution inside the process that loads it |

## Attacks and mitigations

| # | Attack | Mitigation | Status |
|---|---|---|---|
| A1 | Agent reads seed from env/file/process memory | Daemon runs as separate OS user/container; key encrypted at rest, human unlock, zeroized; never in env/args | **Tested (partial)**: encrypted at rest, 0600/0700, env ignored, no leak to output/files (`no_secret_leak.rs`). OS-user separation: Phase 4 |
| A2 | Agent raises limits / edits policy | No policy-mutation command on agent API; policy owned by service user, read-only | Design |
| A3 | Agent deletes/corrupts ledger to reset daily cap | Append-only tamper-evident ledger; missing/corrupt → fail closed | Design |
| A4 | Payment loop drains budget | Per-call cap, daily budget, rate limit; all spend paths through guard | Design |
| A5 | Rogue 402 redirects payment (`payTo` swap, inflated amount) | Per-domain `payTo` pinning, per-resource price cap, HTTPS only, no redirects | Design |
| A6 | Leaked txid redeemed by a third party | Memo-bound nonce (extension); merchant-side single-use | Design |
| A7 | IP / timing correlation by merchant or lightwalletd | Tor (Arti) on both paths | Design (Phase 5) |
| A8 | Silent fallback to mock wallet or transparent address | Explicit errors; no fallback code paths | Design |
| A9 | Secrets leaked via logs/errors/IPC | Secret types with redacting `Debug`; tests grep logs for key material | **Tested** for init/backup paths (redacted `Debug`, output scan). IPC: Phase 3 |
| A10 | Supply-chain compromise | Minimal deps, `cargo deny`/`cargo audit` in CI, lockfile committed | Design |

## Out of scope (stated, not hidden)

- Agent running as **root/Administrator** on the same host: OS isolation cannot hold. Documentation must tell operators to run agents unprivileged.
- Compromise of the host kernel or the daemon's service account.
- Merchant-side double-spend risk when the merchant accepts 0-conf (merchant's choice via `min_confirmations`).
