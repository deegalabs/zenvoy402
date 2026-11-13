# ADR-0003: OS-level isolation between agent and payment engine

- **Status:** Accepted. ADR-0018 (Proposed) would scope the "only channel" and "operator CLI" lines of the decision to the agent-facing channel.
- **Date:** 2026-11-10

## Context

Agents that matter most (Claude Code, Cursor, autonomous bots) have shell access. Every working competitor (Zipher, Kage) keeps the seed/passphrase and spend policy under the agent's OS user (env vars, editable files, deletable ledgers), so a prompt-injected agent can steal funds or lift limits. This is the product's differentiator.

## Decision

- `zenvoyd` runs as a **dedicated OS user** (Linux/macOS service account, Windows service account) or in a **separate container**; the agent runs unprivileged in its own user/container.
- The only channel is a local IPC endpoint (Unix domain socket with filesystem permissions / Windows named pipe with ACL). No TCP listener by default.
- The agent-facing API exposes payment and status operations only. Policy changes, unlock and key operations exist only on the operator CLI, which requires the service account or a human-held credential.
- Key material: encrypted at rest, unlocked by a human at daemon start (never via env var), held in zeroizing types.
- Spend ledger: append-only and tamper-evident; missing or corrupt → refuse to pay.

## Alternatives rejected

- Same-user process with "careful code": defeated by shell access (observed in competitors).
- OS keyring alone: on most platforms readable by any process of the same user.
- Hardware wallet / HSM: strong but out of POC scope; revisit post-POC.

## Security and privacy trade-offs

Does not hold if the agent runs as root/Administrator (documented out of scope). Adds install complexity; the Docker demo is the reference deployment.

## Consequences

Every claim here must be backed by an attack scenario in the Phase 4 suite. Platform-specific code lives behind traits (IPC, key store, service install).
