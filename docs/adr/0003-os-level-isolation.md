# ADR-0003: OS-level isolation between agent and payment engine

- **Status:** Accepted. ADR-0018 (accepted 2026-11-23) scopes the "only channel" and "operator CLI" lines of the decision to the agent-facing channel. [ADR-0035](0035-no-remote-operator-access-before-mvp.md) (accepted 2026-11-23) reads "No TCP listener by default" as no network listener at all before MVP.
- **Date:** 2026-11-10

**Amendment 2026-11-13:** the reference deployment is a Linux host with a separate service user (ADR-0012), not a Docker demo; Docker Compose arrived later as a second deployment (ADR-0016). The plan that platform-specific code lives behind traits was only partly carried out: `Fetcher` and `Payer` in `crates/zenvoyd/src/flow.rs` are traits, while IPC transport, key store and service install use `#[cfg(...)]` blocks. The decision above is otherwise unchanged.

**Amendment 2026-11-18:** the claim holds only under the deployment requirement in [ADR-0023](0023-isolation-precondition-and-trusted-artefacts.md).

## Context

Agents that matter most (Claude Code, Cursor, autonomous bots) have shell access. The two Zcash agent wallets with x402 support reviewed on 2026-11-10 (Zipher and Kage, both unversioned; [research note](../research/2026-11-10-competitive-analysis.md)) run by default under the agent's OS user. An agent with shell access as the same user as a wallet can reach what that wallet can reach, its key and its limits included. Separating them is this project's design goal.

Note (2026-12-26): the description of other projects in this section was shortened and corrected; the decision is unchanged.

## Decision

- `zenvoyd` runs as a **dedicated OS user** (Linux/macOS service account, Windows service account) or in a **separate container**; the agent runs unprivileged in its own user/container.
- The only channel is a local IPC endpoint (Unix domain socket with filesystem permissions / Windows named pipe with ACL). No TCP listener by default.
- The agent-facing API exposes payment and status operations only. Policy changes, unlock and key operations exist only on the operator CLI, which requires the service account or a human-held credential.
- Key material: encrypted at rest, unlocked by a human at daemon start (never via env var), held in zeroizing types.
- Spend ledger: append-only and tamper-evident; missing or corrupt → refuse to pay.

## Alternatives rejected

- Same-user process with "careful code": defeated by shell access (the arrangement in the wallets reviewed on 2026-11-10).
- OS keyring alone: on most platforms readable by any process of the same user.
- Hardware wallet / HSM: strong but out of POC scope; revisit post-POC.

## Security and privacy trade-offs

Does not hold if the agent runs as root/Administrator (documented out of scope). Adds install complexity; the Docker demo is the reference deployment.

## Consequences

Every claim here must be backed by an attack scenario in the Phase 4 suite. Platform-specific code lives behind traits (IPC, key store, service install).
