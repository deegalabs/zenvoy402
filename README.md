# Zenvoy402

A local-first Rust daemon that lets AI agents pay HTTP 402 (x402) paywalls with shielded Zcash (Ironwood pool) — designed so that a hijacked agent, even with shell access, cannot read the spending key, raise spend limits, reset the spend ledger, or redirect payments.

> **Status:** pre-alpha. Paid x402 works end to end on testnet, and the isolation attack demo passed on native Linux (20/20 checks, recorded on a Vercel Sandbox microVM (Ubuntu 26.04.1, kernel 6.18.56, own kernel, not WSL), built from cc80b33, #32; [transcript](results/20261124T1326Z-native-linux-demo-transcript.txt); in the maintainers' assessment, not tested by the demo, root on that host is reachable by the sandbox provider's control plane and not by the agent account; the repeated-payment loop check (A4) got `budget_exhausted` from attempt 1, because the fresh wallet's note split counted in the same 24 h budget); an earlier run on WSL2 is outside the claim. Nothing here is audited or ready for real funds; mainnet needs an explicit `--allow-mainnet` ([readiness](docs/MAINNET-READINESS.md)).

## Platform support

| Platform | Builds and tests (CI) | OS-level isolation |
|---|---|---|
| Linux | yes | Attack demo against a separate service user on native Linux (20 checks, [transcript](results/20261124T1326Z-native-linux-demo-transcript.txt), recorded on a Vercel Sandbox microVM (Ubuntu 26.04.1, kernel 6.18.56, own kernel, not WSL), built from cc80b33; in the maintainers' assessment, not tested by the demo, root on that host is reachable by the sandbox provider's control plane and not by the agent account; the repeated-payment loop check (A4) got `budget_exhausted` from attempt 1, because the fresh wallet's note split counted in the same 24 h budget; an earlier WSL2 run, outside the claim: [transcript](results/20261111T1407Z-phase4-demo-transcript.txt)). **Demonstrated on WSL2 only** (not covered by the claim): hardened systemd unit (17 checks, [ADR-0014](docs/adr/0014-systemd-unlock.md)); Docker Compose (container hardening checks in CI, no attack demo yet; holds only if the agent cannot reach Docker, [guide](docs/DEPLOY-docker.md), [ADR-0020](docs/adr/0020-compose-hardening.md)) |
| macOS | yes | **Not yet tested.** Running the agent and zenvoyd as the same user gives no isolation. Tracked in #16 |
| Windows | yes | **Not yet tested.** The named-pipe API works, but a separate service account is not set up or verified. Tracked in #16 |

The isolation holds only under a deployment requirement ([ADR-0023](docs/adr/0023-isolation-precondition-and-trusted-artefacts.md)): the agent runs under its own account, separate from the operator's login account, with no path to root (no sudo or doas rights, no control of a container runtime) and no access to the daemon's logs; the daemon, unit and scripts are installed from a tree only root can write; and the host is native Linux, not WSL. The attack demo passed on native Linux on 2026-11-24 (#32, [transcript](results/20261124T1326Z-native-linux-demo-transcript.txt)), recorded on a Vercel Sandbox microVM (own kernel, not WSL); in the maintainers' assessment, not tested by the demo, root on that host is reachable by the sandbox provider's control plane and not by the agent account; the repeated-payment loop check (A4) got `budget_exhausted` from attempt 1, because the fresh wallet's note split counted in the same 24 h budget. The earlier WSL2 run is outside the claim. The claim covers the systemd reference deployment; the Docker Compose shapes are outside it until they are reviewed again ([guide](docs/DEPLOY-docker.md)).

Until #16 lands, use Linux (bare metal, VM or container) wherever the agent could be hostile.

## Try it

[Quickstart (testnet)](docs/QUICKSTART-testnet.md): about 30 minutes, mostly waiting for testnet blocks. You set up a wallet and a spend policy, start a demo paywall, and have an agent (a script or Claude Code over MCP) pay it with shielded testnet ZEC. Then you watch zenvoyd refuse a swapped payee, an inflated price and an unlisted domain.

## Why

AI agents are untrusted actors: prompt injection and hallucination can turn them against their operator. Of the Zcash agent wallets we read on 2026-11-10 (two with working payment code), both keep keys and spend policy under the same OS user as the agent ([research note](docs/research/2026-11-10-competitive-analysis.md); the code was read, not executed, at commits we did not record). Zenvoy402 puts them behind an OS-level boundary and demonstrates it with attack scenarios (see the Linux row above for scope).

## Design

- [Threat model](docs/threat-model.md)
- [Security policy and private reporting](SECURITY.md)
- [Architecture decisions](docs/adr/)
- [Roadmap](docs/roadmap.md)
- [Invariants and their tests](docs/INVARIANTS.md) · [On-chain proof](docs/PROOF.md) · [Agent API](docs/API.md)
- [Ecosystem research](docs/research/2026-11-10-competitive-analysis.md)
- [PCZT remote signer feasibility](docs/research/2026-11-23-pczt-remote-signer.md)

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
