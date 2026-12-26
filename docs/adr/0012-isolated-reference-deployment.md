# ADR-0012: Isolated reference deployment and demo merchant

- **Status:** Accepted. ADR-0018 (accepted 2026-11-23) supersedes it in part: the operator principal and the rejected control socket. ADR-0018 and ADR-0035 were both accepted on 2026-11-23; read the 2026-11-21 pointer under the rejected remote control socket accordingly.
- **Date:** 2026-11-11

**Amendment 2026-11-18 (ADR-0023):** the isolation described here holds only under a deployment requirement: the agent runs under its own account, separate from the operator's login account, with no path to root (no sudo or doas rights, no control of a container runtime) and no access to the daemon's logs; the daemon, unit and scripts are installed from a tree only root can write; and the host is native Linux, not WSL; see [ADR-0023](0023-isolation-precondition-and-trusted-artefacts.md). The decision above is otherwise unchanged.

## Context

ADR-0003 promised that a hijacked agent with shell access cannot reach the key, the policy or the ledger, because they sit behind an OS boundary. Until Phase 4 that was a design goal. ADR-0007 planned a Docker demo, but Docker is not installed on the development machine, and the property being demonstrated is OS-user separation, which a plain Linux host shows directly. A paid end-to-end test also needs a seller that issues x402 v2 challenges over HTTPS and verifies payments (moved from Phase 3).

## Decision

**Reference deployment (one Linux host, `demo/setup-isolation.sh`):**

| Principal | Owns / can reach |
|---|---|
| `zenvoy` (system user, nologin) | `/var/lib/zenvoy/<network>` 0700: keystore, policy, ledger (+ lock), wallet DB |
| `agent` (member of `zenvoy-agents`) | nothing of zenvoyd's except the socket |
| `/run/zenvoy` 2750 `zenvoy:zenvoy-agents` (setgid) | holds `zenvoyd.sock` 0660 — the only shared object |
| root / operator | starts the daemon, pipes the passphrase on stdin, edits policy, sends SIGUSR1 |

**Daemon options for this deployment (operator-only, not reachable from the agent API):** `--socket <path>`, `--socket-mode 660` (world bits refused), `--extra-root-ca <pem>` (one additional trusted root for private merchants; public roots stay trusted).

**Running-daemon controls:** the ledger is protected by an exclusive lock (`ledger.lock`), so a second process cannot fork the HMAC chain; a running daemon engages the kill switch on **SIGUSR1** (only its user or root can signal it). Resume requires stopping the daemon and `zenvoyd resume` with the passphrase.

**Demo merchant (`demo/merchant`, DEMO ONLY):** HTTPS (local demo CA), x402 v2 Zcash `exact` challenges with a fresh `memoBinding` nonce each time; verifies by fetching the tx from lightwalletd and trial-decrypting with its **viewing key only** (Ironwood or Orchard output to its external receiver, value ≥ price, memo exactly `x402:v1:nonce=<issued>`); single-use nonces and txids. Hostile routes `/rogue/report` (attacker `payTo`) and `/pricey/report` (10× price) exist to exercise the buyer's guard.

**Demo script (`demo/run-demo.sh`):** runs the paid flow and the threat-model attacks *as the agent user* and prints PASS/FAIL per check into `results/*-phase4-demo-transcript.txt`.

## Alternatives rejected

- Docker Compose as the only demo: same property, extra moving parts, and not runnable on the dev machine today. Kept as a packaging follow-up (issue).
- Running the agent as the same user as the wallet: the default arrangement in the Zcash agent wallets reviewed on 2026-11-10 (docs/research/2026-11-10-competitive-analysis.md), which this project is designed to avoid. (Wording corrected 2026-12-26; the decision is unchanged.)
- A remote control socket for pause/resume: more attack surface than a signal for one bit of state. Pointer added 2026-11-21: ADR-0018 (Proposed) would narrow this rejection to remote channels; [ADR-0035](0035-no-remote-operator-access-before-mvp.md) (Proposed) would record that no remote operator channel exists before MVP and when one could be considered.

## Security and privacy trade-offs

- Holds against an agent running as an unprivileged, separate user. It does not hold against root, or an agent in the `zenvoy` group, or a kernel compromise (documented out of scope).
- The socket's group grants exactly "may request payments within policy" — that is the agent's whole authority.
- `--extra-root-ca` widens TLS trust for that daemon; operators should use it only for merchants they control.
- The demo merchant keeps its mnemonic in plaintext for fund recovery; it is not a template for production sellers.

## Consequences

Threat-model attacks A1–A6 and A11 now have live evidence on testnet (see the transcript and docs/PROOF.md). macOS/Windows equivalents of the user split, a systemd unit and Docker packaging are tracked as issues.
