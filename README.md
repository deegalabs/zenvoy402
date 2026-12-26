# Zenvoy402

A local-first Rust daemon that lets AI agents pay HTTP 402 (x402) paywalls with shielded Zcash (Ironwood pool) — designed so that a hijacked agent, even with shell access, cannot read the spending key, raise spend limits, reset the spend ledger, or redirect payments.

Zenvoy402 is buyer side only: it holds the spending key and decides whether to pay. The agent talks to it over a local socket and never sees keys, policy internals or raw transactions. Payments use the x402 v2 headers with the CipherPay-compatible Zcash `exact` format, and, with merchants that support it, a memo-bound nonce against replay ([client profile](docs/spec/x402-zcash-client.md)).

**Status:** pre-alpha. Supported on testnet only; mainnet runs behind explicit flags and is not ready, no release yet (build from source). Paid x402 works end to end on testnet ([on-chain proof](docs/PROOF.md)). Nothing here is audited or ready for real funds ([mainnet readiness](docs/MAINNET-READINESS.md)).

## What it claims, and what it does not

- **Claimed, with evidence:** the isolation property above, under the deployment requirement in [Isolation claim](#isolation-claim). Each guarantee and its test: [INVARIANTS.md](docs/INVARIANTS.md).
- **Not claimed:** isolation on macOS, Windows or WSL; the Docker Compose shapes; readiness for mainnet. Mainnet needs an explicit `--allow-mainnet`, and `run` on mainnet also refuses to start without a boundary hint unless `--allow-unisolated-mainnet` is passed ([readiness](docs/MAINNET-READINESS.md)).
- **Funds:** payments and note splits spend Ironwood notes only; Orchard and Sapling notes stay in the wallet ([MIGRATIONS.md](docs/MIGRATIONS.md)).
- **TLS:** zenvoyd's TLS connections to lightwalletd and merchants offer the hybrid group X25519MLKEM768 first and X25519 second; a server without it gets X25519, so post-quantum protection is not required or guaranteed. Tor circuit encryption stays classical, and the Tor paths were checked by reading code, not by measurement ([ADR-0040](docs/adr/0040-hybrid-post-quantum-tls.md)).

## Isolation claim

The isolation holds only under a deployment requirement ([ADR-0023](docs/adr/0023-isolation-precondition-and-trusted-artefacts.md)): the agent runs under its own account, separate from the operator's login account, with no path to root (no sudo or doas rights, no control of a container runtime) and no access to the daemon's logs; the daemon, unit and scripts are installed from a tree only root can write; and the host is native Linux, not WSL. The attack demo passed on native Linux on 2026-11-24 (#32, [transcript](results/20261124T1326Z-native-linux-demo-transcript.txt)), recorded on a Vercel Sandbox microVM (own kernel, not WSL), built from commit cc80b33 (2026-11-23): the run does not cover later builds; in the maintainers' assessment, not tested by the demo, root on that host is reachable by the sandbox provider's control plane and not by the agent account; the repeated-payment loop check (A4) got `budget_exhausted` from attempt 1, because the fresh wallet's note split counted in the same 24 h budget. The earlier WSL2 run is outside the claim. What the native run exercised is the boundary of a separate service user, set up by [demo/setup-isolation.sh](demo/setup-isolation.sh) ([ADR-0012](docs/adr/0012-isolated-reference-deployment.md)); the claim is made for that boundary. The hardened systemd unit ([ADR-0014](docs/adr/0014-systemd-unlock.md)) has run on WSL2 only ([transcript](results/20261111T1903Z-systemd-unit-transcript.txt)), so its hardening has no native-Linux evidence yet; the Docker Compose shapes are outside the claim until they are reviewed again ([guide](docs/DEPLOY-docker.md)).

## Start here

| You are | Read |
|---|---|
| An operator (runs zenvoyd, holds the key) | [Quickstart (testnet)](docs/QUICKSTART-testnet.md), then [Docker deployment](docs/DEPLOY-docker.md) and [operator migrations](docs/MIGRATIONS.md) |
| An agent developer (calls zenvoyd) | [Agent API and error codes](docs/API.md), SDKs for [Python](sdk/python/README.md), [TypeScript](sdk/typescript/README.md) and [MCP](sdk/mcp/README.md) |
| A developer of a seller, a wallet or another tool that should be compatible | [Specifications](docs/spec/README.md) |
| A reviewer or auditor | [Audit guide](docs/AUDIT.md), [threat model](docs/threat-model.md), [security policy and how to report a vulnerability](SECURITY.md) |

The quickstart takes about 30 minutes, mostly waiting for testnet blocks. You set up a wallet and a spend policy, start a demo paywall, and have an agent (a script or Claude Code over MCP) pay it with shielded testnet ZEC. Then you watch zenvoyd refuse a swapped payee, an inflated price and an unlisted domain.

An agent call, from the Python SDK:

```python
from zenvoy402 import Zenvoy
r = Zenvoy().pay_and_fetch("https://api.example.com/premium/report")
```

## Build

Linux is the reference platform; on Windows, build inside WSL2. You need the Rust toolchain (rustup installs the version pinned in [rust-toolchain.toml](rust-toolchain.toml)) and a C compiler (aws-lc is compiled from source). The quickstart installs `pkg-config`, `libssl-dev` and `protobuf-compiler` as well; we have not checked on a clean machine that the build still needs them. The MCP adapter and the TypeScript SDK need Node.js 22.18 or newer. The exact package list is in the [quickstart](docs/QUICKSTART-testnet.md#1-prerequisites).

```sh
cargo build --release -p zenvoyd
cargo test --workspace
```

How to contribute, the commit rules and how AI use is disclosed: [CONTRIBUTING.md](CONTRIBUTING.md).

## Platform support

| Platform | Builds and tests (CI) | OS-level isolation |
|---|---|---|
| Linux | configured on every pull request; GitHub did not start the jobs of the runs of 2026-12-22 (checked 2026-12-23; the last run with results is of 2026-12-19), so later changes were checked by hand | Attack demo against a separate service user passed on native Linux (20 checks, one run, built from cc80b33); scope and limits in [Isolation claim](#isolation-claim). Demonstrated on WSL2 only, outside the claim: the hardened systemd unit ([ADR-0014](docs/adr/0014-systemd-unlock.md)) and Docker Compose ([guide](docs/DEPLOY-docker.md), [ADR-0020](docs/adr/0020-compose-hardening.md)) |
| macOS | no CI on pull requests; the workflow runs it only when started by hand (no manually started run exists, checked 2026-12-23) | **Not yet tested.** Running the agent and zenvoyd as the same user gives no isolation. Tracked in #16 |
| Windows | no CI on pull requests; the workflow runs it only when started by hand (no manually started run exists, checked 2026-12-23) | **Not yet tested.** The named-pipe API works, but a separate service account is not set up or verified. Tracked in #16 |

Until #16 lands, use Linux (bare metal or a VM) with the agent under its own account, as the [Isolation claim](#isolation-claim) requires, wherever the agent could be hostile; a container deployment (the Docker Compose shapes) is outside the claim.

## Why

AI agents are untrusted actors: prompt injection and hallucination can turn them against their operator. Zenvoy402 puts the spending key and the spend policy behind an OS-level boundary, not behind code the agent can bypass, and demonstrates it with attack scenarios (see [Isolation claim](#isolation-claim) for scope).

## Design

- [Architecture decisions](docs/adr/)
- [Roadmap](docs/roadmap.md)
- [Invariants and their tests](docs/INVARIANTS.md) · [On-chain proof](docs/PROOF.md) · [Glossary](docs/GLOSSARY.md)
- [Ecosystem research](docs/research/2026-11-10-competitive-analysis.md) (read 2026-11-10 at commits that were not recorded; the Zipher and Kage entries re-read 2026-12-26)
- [PCZT remote signer feasibility](docs/research/2026-11-23-pczt-remote-signer.md)

News: [@Zenvoy402 on X](https://x.com/Zenvoy402).

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
