# Zenvoy402

A local-first Rust daemon that lets AI agents pay HTTP 402 (x402) paywalls with shielded Zcash (Ironwood pool) — designed so that a hijacked agent, even with shell access, cannot read the spending key, raise spend limits, or redirect payments.

> **Status:** pre-alpha. Paid x402 works end to end on testnet, and the isolation attack demo passes on Linux. Nothing here is audited or ready for real funds; mainnet needs an explicit `--allow-mainnet` ([readiness](docs/MAINNET-READINESS.md)).

## Platform support

| Platform | Builds and tests (CI) | OS-level isolation |
|---|---|---|
| Linux | yes | **Proven**: separate service user ([demo transcript](results/20261111T1407Z-phase4-demo-transcript.txt)), hardened systemd unit ([ADR-0014](docs/adr/0014-systemd-unlock.md)), Docker Compose ([deploy/docker](deploy/docker)) |
| macOS | yes | **Not yet tested.** Running the agent and zenvoyd as the same user gives no isolation. Tracked in #16 |
| Windows | yes | **Not yet tested.** The named-pipe API works, but a separate service account is not set up or verified. Tracked in #16 |

Until #16 lands, use Linux (bare metal, VM or container) wherever the agent could be hostile.

## Try it

[Quickstart (testnet)](docs/QUICKSTART-testnet.md): about 30 minutes, mostly waiting for testnet blocks. You set up a wallet and a spend policy, start a demo paywall, and have an agent (a script or Claude Code over MCP) pay it with shielded testnet ZEC. Then you watch zenvoyd refuse a swapped payee, an inflated price and an unlisted domain.

## Why

AI agents are untrusted actors: prompt injection and hallucination can turn them against their operator. Existing Zcash agent wallets keep keys and spend policy under the same OS user as the agent. Zenvoy402 puts them behind an OS-level boundary and proves it with attack scenarios.

## Design

- [Threat model](docs/threat-model.md)
- [Architecture decisions](docs/adr/)
- [Roadmap](docs/roadmap.md)
- [Invariants and their tests](docs/INVARIANTS.md) · [On-chain proof](docs/PROOF.md) · [Agent API](docs/API.md)
- [Ecosystem research](docs/research/2026-11-10-competitive-analysis.md)

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
