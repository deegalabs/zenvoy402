# Zenvoy402

A local-first Rust daemon that lets AI agents pay HTTP 402 (x402) paywalls with shielded Zcash (Ironwood pool) — designed so that a hijacked agent, even with shell access, cannot read the spending key, raise spend limits, reset the spend ledger, or redirect payments.

> **Status:** pre-alpha. Paid x402 works end to end on testnet, and the isolation attack demo passes on Linux. Nothing here is audited or ready for real funds; mainnet needs an explicit `--allow-mainnet` ([readiness](docs/MAINNET-READINESS.md)).

## Platform support

| Platform | Builds and tests (CI) | OS-level isolation |
|---|---|---|
| Linux | yes | **Demonstrated**: attack demo against a separate service user (20 checks, WSL2 Ubuntu, [transcript](results/20261111T1407Z-phase4-demo-transcript.txt)); hardened systemd unit (17 checks, [ADR-0014](docs/adr/0014-systemd-unlock.md)); Docker Compose (container hardening checks in CI, no attack demo yet; holds only if the agent cannot reach Docker, [guide](docs/DEPLOY-docker.md), [ADR-0020](docs/adr/0020-compose-hardening.md)) |
| macOS | yes | **Not yet tested.** Running the agent and zenvoyd as the same user gives no isolation. Tracked in #16 |
| Windows | yes | **Not yet tested.** The named-pipe API works, but a separate service account is not set up or verified. Tracked in #16 |

The isolation holds only under a deployment precondition ([ADR-0023](docs/adr/0023-isolation-precondition-and-trusted-artefacts.md)): the agent runs under its own account that is not root, not the account the operator uses for `sudo` and ceremonies, and in none of the groups `sudo`, `wheel`, `docker`, `lxd`, `disk`, `adm`, `systemd-journal`; the daemon and unit are installed from a tree only root can write; and the host is native Linux (the demo transcript was recorded on WSL2, which the claim does not cover, #32).

Until #16 lands, use Linux (bare metal, VM or container) wherever the agent could be hostile.

## Try it

[Quickstart (testnet)](docs/QUICKSTART-testnet.md): about 30 minutes, mostly waiting for testnet blocks. You set up a wallet and a spend policy, start a demo paywall, and have an agent (a script or Claude Code over MCP) pay it with shielded testnet ZEC. Then you watch zenvoyd refuse a swapped payee, an inflated price and an unlisted domain.

## Why

AI agents are untrusted actors: prompt injection and hallucination can turn them against their operator. The Zcash agent wallets we reviewed on 2026-11-10 keep keys and spend policy under the same OS user as the agent ([research note](docs/research/2026-11-10-competitive-analysis.md)). Zenvoy402 puts them behind an OS-level boundary and demonstrates it with attack scenarios (see the Linux row above for scope).

## Design

- [Threat model](docs/threat-model.md)
- [Architecture decisions](docs/adr/)
- [Roadmap](docs/roadmap.md)
- [Invariants and their tests](docs/INVARIANTS.md) · [On-chain proof](docs/PROOF.md) · [Agent API](docs/API.md)
- [Ecosystem research](docs/research/2026-11-10-competitive-analysis.md)

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
