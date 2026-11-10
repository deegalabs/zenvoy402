# Zenvoy402

A local-first Rust daemon that lets AI agents pay HTTP 402 (x402) paywalls with shielded Zcash (Ironwood pool) — designed so that a hijacked agent, even with shell access, cannot read the spending key, raise spend limits, or redirect payments.

> **Status:** pre-alpha, design phase. Nothing here is audited or ready for real funds. Testnet only.

## Why

AI agents are untrusted actors: prompt injection and hallucination can turn them against their operator. Existing Zcash agent wallets keep keys and spend policy under the same OS user as the agent. Zenvoy402 puts them behind an OS-level boundary and proves it with attack scenarios.

## Design

- [Threat model](docs/threat-model.md)
- [Architecture decisions](docs/adr/)
- [Roadmap](docs/roadmap.md)
- [Ecosystem research](docs/research/2026-11-10-competitive-analysis.md)

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
