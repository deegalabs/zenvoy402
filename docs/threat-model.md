# Threat Model

Status column: **Design** = intended, no test yet · **Tested** = adversarial test exists and passes · **Demo** = shown end-to-end.

## Deployment precondition of the isolation claim

Every isolation result below holds only under the deployment requirement in [ADR-0023](adr/0023-isolation-precondition-and-trusted-artefacts.md): the agent runs under its own account, separate from the operator's login account, with no path to root (no sudo or doas rights, no control of a container runtime) and no access to the daemon's logs; the daemon, unit and scripts are installed from a tree only root can write; and the host is native Linux, not WSL. Ceremonies run from a login the agent cannot read or write. The demo scripts refuse the checkable parts; a full check of an installed system is `doctor` (#34), which is partly built ([ADR-0028](adr/0028-deployment-self-test-doctor.md)): platform, account and operator checks exist. Sudo rules, the installed files, the unit, memory, logs and every check run as the agent account are not built yet. It has not been run on a native host.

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
| Operator (trusted human, not an adversary; ADR-0018, proposed) | Holds the passphrase and writes the policy; acts as root or the service user today. Listed because the operator's account and whatever the operator is shown are targets: where the operator and the agent share an OS account there is no boundary between them, and anything an agent or merchant caused that reaches an operator view is untrusted input |

## Attacks and mitigations

| # | Attack | Mitigation | Status |
|---|---|---|---|
| A1 | Agent reads seed from env/file/process memory | Daemon runs as separate OS user/container; key encrypted at rest, human unlock, zeroized; never in env/args | **Demo (live, testnet)**: agent user denied listing the data dir, reading keystore/wallet DB, and reading the daemon's `/proc/<pid>/environ`, `mem`, `fd`; daemon argv carries no secret ([transcript](../results/20261111T1407Z-phase4-demo-transcript.txt)). Plus unit/process tests (`no_secret_leak.rs`). **systemd unit (live)**: passphrase only via a one-shot root-only socket on stdin, absent from environ/argv, no core dumps, no capabilities, exposure 1.2 ([transcript](../results/20261111T1903Z-systemd-unit-transcript.txt), ADR-0014) |
| A2 | Agent raises limits / edits policy | No policy-mutation command on agent API; policy owned by service user, read-only | **Demo (live)**: agent user denied reading or appending to `policy.toml`; no API method mutates policy; insecure/unknown-field policies refused (tests) |
| A3 | Agent deletes/corrupts ledger to reset daily cap | Append-only HMAC-chained ledger (seed-derived key); missing/corrupt → fail closed (ADR-0010) | **Demo (live)**: agent user denied deleting or truncating the ledger. **Tested**: deletion, edit, reorder, forged ledger all refuse to pay; concurrent writers locked out (I-059). **Tested**: tail truncation no longer under-counts, because budgets use max(ledger, wallet-observed outgoing payments in the last 24 h, each counted with its fee) plus the reservations made after the wallet view was taken (I-034, I-097, I-100, #8). Residual risk: an attacker running *as the daemon user* can edit both the ledger and `wallet.sqlite`; OS isolation (I-070) is the control for that |
| A4 | Payment loop drains budget | Per-call cap, daily budget, rate limit; budgets count the price plus a per-transaction fee ceiling (I-095) and note splits count their fee ceiling too (I-098); the wallet refuses a transaction above the ceiling (I-096); all spend paths through guard | **Demo (live)**: agent loop got 1 more paid response, then `budget_exhausted` ×3; operator SIGUSR1 kill switch → `paused`. **Tested**: rate limit, splits bounded and counted in the budget, fee ceiling enforced by guard and wallet (I-095 to I-098), restart and clock rollback. The demo figure above predates the fee ceiling; with the demo policy now at 150000 and a 75000 reservation per payment the shape is the same (two paid responses, then `budget_exhausted`) but the transcript has not been regenerated |
| A5 | Rogue 402 redirects payment (`payTo` swap, inflated amount) | Per-domain `payTo` pinning, per-resource price cap, HTTPS only, no redirects | **Demo (live)**: hostile merchant routes refused with `payee_mismatch` and `price_not_allowed` before any payment. **Tested**: plain http, userinfo URL, homograph host |
| A6 | Leaked txid redeemed by a third party | Memo-bound nonce (extension); merchant-side single-use | **Demo (live)**: demo merchant verified the memo-bound nonce by trial decryption and rejected the same txid replayed under a fresh challenge (`payment-replayed`). Client side: I-051 |
| A7 | IP / timing correlation by merchant or lightwalletd | Tor (Arti, in-process) on both paths with `--tor`, separate circuits for lightwalletd and each merchant, no clearnet fallback (ADR-0013) | **Live**: sync over Tor and merchant fetch with `IsTor=true` (results/20261111T1759Z-tor-live-transcript.txt). **Tested**: fail closed when Tor cannot start, request validation, per-host circuit map (I-090–I-092). Wallet birthday bucketed to 10,000 blocks (~2.9 days, ADR-0015, `birthdays_are_bucketed_below_the_reorg_margin`). **Gaps**: Tor is opt-in, not default; sync cadence reveals uptime; request fingerprinting is reduced, not removed (generic User-Agent, forwarded request headers are an allowlist, same header names on both paths, the request target form still differs: ADR-0013 amendment; TLS fingerprint remains) |
| A8 | Silent fallback to mock wallet or transparent address | Explicit errors; no fallback code paths | **Tested** (I-041): transparent and Sapling-only recipients are refused before key derivation; no mock wallet exists in non-test code |
| A9 | Secrets leaked via logs/errors/IPC | Secret types with redacting `Debug`; tests grep logs for key material | **Tested** for init/backup paths (redacted `Debug`, output scan); IPC returns coarse codes only (I-056) |
| A10 | Supply-chain compromise | Minimal deps, `cargo deny` in CI, lockfile committed (`--locked`) | **In CI**: cargo-deny gate passing with 6 reviewed exceptions (`deny.toml`; issues #1–#3, #17, #18, #66) |
| A11 | Agent abuses the API (forged payment headers, huge requests, probing caps, paying arbitrary addresses) | Socket-only API with three methods; payment headers stripped; no request leaves for a host outside the allowlist or while paused (I-108; a listed name that resolves to a private address is not checked); 1 MiB request cap; connection cap, per-connection and global request rate, idle timeout (#21, ADR-0017); coarse error codes; `check` answers only for a challenge a merchant made (I-113); recorded denials and stored resources are bounded (I-112); no "pay address X" method | **Tested** (I-054, I-056, I-057, I-061) + **Demo (live)**: socket `srw-rw---- zenvoy:zenvoy-agents`; agent's forged `PAYMENT-SIGNATURE` ignored during a real paid fetch |
| A12 | Agent reaches an operator channel (shared account, socket in a directory the agent can enter, wrong mode, forged client or server) | No operator channel exists. Any future one must meet ADR-0018 (proposed) section 3: separate Unix socket in a private directory, kernel peer check against a protected uid list, closed outside the initial user namespace and in a shape with no boundary, observe/pause/tighten only | Design (no channel, no code, no test) |

## Accepted residuals of the payment flow (2026-11-18)

Each is stated with its bound; each has a follow-up issue (#73 and #74).

- **Network-level refusal of listed hosts (ADR-0011 amendment, I-108).** The daemon contacts only names the operator listed, and refuses address literals, but it does not check where a listed name resolves, and the reference unit sets no `IPAddressDeny=`. Bound: only names in `policy.toml`, which the agent cannot change, are ever contacted; a listed name that resolves to a loopback, private or link-local address is reached. Follow-up issue: refuse such resolutions in the fetcher and restrict addresses in the unit. Follow-up: #73.
- **Pending payments are kept in memory only (ADR-0011 amendment, I-053).** A daemon restart, or the expiry of the entry (`maxTimeoutSeconds` plus the retry window), forgets a payment the merchant has not yet honored, and the next identical request pays again. Bound: every such payment is a new guard decision and counts against the per-call cap, the rate limit and the global and per-domain budgets (price plus the fee ceiling); nothing is paid outside them. Follow-up issue: persist pending payments. The expiry window comes from the merchant's `maxTimeoutSeconds`, bounded by the daemon's retry window. Follow-up: #74.
- **What `check` still shows (I-113, #79).** The allowlist is visible through `pay_and_fetch` (`merchant_not_allowed` before any request, I-108). A listed merchant that colludes with the agent learns the cap at the amounts it asks for, and the agent can follow the remaining budget over time for an amount already asked. Bound: only listed merchants and only amounts they ask; the same verdicts `pay_and_fetch` returns.
- **The ledger still grows at a bounded rate (I-112, #80).** At most 20 `denied` lines a minute plus one `payee_mismatch` line per listed domain (about (20 + number of listed domains) × 1,440 a day; the operator sets the number of domains) plus reservations at the payment rate, all held in memory and verified at open, until checkpoint and rotation exist.
- **Forward clock jump (ZV-SEC-L7, #78).** Only a backward clock is clamped; a jump forward of 24 hours or more reopens a daily budget, and expires remembered challenges and the denial window. Needs a manipulated clock (unauthenticated NTP, a wrong RTC) and an agent that spends; the payment limits per minute still apply. Listed in MAINNET-READINESS as a blocker.

## Out of scope (stated, not hidden)

- Agent running as **root/Administrator** on the same host: OS isolation cannot hold. Documentation must tell operators to run agents unprivileged.
- Agent whose OS user can control the Docker daemon (`docker` group, rootless Docker of the same user, Docker Desktop login, a mounted Docker socket): Compose isolation cannot hold ([docs/DEPLOY-docker.md](DEPLOY-docker.md), ADR-0020). The `init`, `backup`, `resume`, `ledger` and `policy-check` prompts run through a service with log driver `none`; the daemon's unlock prompt runs in the `zenvoyd` service (rotated `local` log), where only the passphrase's echo being off during the read keeps it out of the log. The in-code refusal of `backup` in a container and TTY echo after unlock are still open.
- **macOS and Windows isolation** (not yet tested): every "Demo (live)" result above is Linux-only. On macOS and Windows the daemon builds and its tests pass, but no separate-account deployment has been built or attacked (#16, ADR-0007: guarantees are labelled per platform).
- Compromise of the host kernel or the daemon's service account.
- Merchant-side double-spend risk when the merchant accepts 0-conf (merchant's choice via `min_confirmations`).
