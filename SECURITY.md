# Security policy

## Reporting a vulnerability

Report vulnerabilities privately through GitHub private vulnerability reporting on `deegalabs/zenvoy402`: open the repository's **Security** tab and choose **Report a vulnerability**. Once the repository is public, this is the only reporting channel.

While the repository is private, report through the repository's maintainers directly; the GitHub private reporting form is enabled when the repository is opened.

Please do not open public issues, pull requests or discussions for unfixed vulnerabilities.

## Status

Zenvoy402 is pre-alpha and unaudited. The default network is testnet. Mainnet is opt-in: `zenvoyd` refuses to run on mainnet unless `--allow-mainnet` is passed. Mainnet use is not recommended; [docs/MAINNET-READINESS.md](docs/MAINNET-READINESS.md) lists the open blockers.

## Supported versions

There is no release yet. Only the `main` branch is supported.

## Scope

In scope:

- the daemon, `zenvoyd` ([crates/zenvoyd](crates/zenvoyd));
- the other crates in [crates/](crates/) (keystore, guard, wallet, x402 client);
- the SDKs and the MCP adapter ([sdk/](sdk/));
- the deployment files ([deploy/systemd](deploy/systemd), [deploy/docker](deploy/docker));
- the demo isolation scripts ([demo/setup-isolation.sh](demo/setup-isolation.sh), [demo/run-demo.sh](demo/run-demo.sh) and the check scripts they use, [demo/lib-isolation-checks.sh](demo/lib-isolation-checks.sh) and [demo/test-isolation-checks.sh](demo/test-isolation-checks.sh)).

Out of scope:

- the demo merchant ([demo/merchant](demo/merchant)) and [demo/gate2-cipherpay](demo/gate2-cipherpay), which are demo-only code;
- throwaway code in [spikes/](spikes/);
- third-party services, such as lightwalletd servers and merchants;
- deployments that do not meet the isolation precondition of [ADR-0023](docs/adr/0023-isolation-precondition-and-trusted-artefacts.md), stated in [docs/AUDIT.md, section 1](docs/AUDIT.md#1-what-the-system-promises). The isolation claim does not cover them.

## Known weaknesses

Before you report, please check the known weaknesses and open questions in [docs/AUDIT.md, section 6](docs/AUDIT.md#6-known-weaknesses-and-open-questions) and the mitigation status in [docs/threat-model.md](docs/threat-model.md). Items listed there are already known. A report that shows one of them is worse than stated is welcome.

## What to include

- the affected component, and the commit of `main` you tested;
- the network (testnet or mainnet) and the deployment (systemd unit, Docker Compose, playground or other);
- steps to reproduce, or a proof of concept;
- the impact you expect, in terms of the assets in [docs/threat-model.md](docs/threat-model.md) (the spending key or seed, operator funds, the spend policy and spend ledger, payment metadata);
- whether you believe the issue is already public.

Do not put real spending keys or seeds in a report.

## What we do

We acknowledge the report, assess it, work on a fix, and coordinate disclosure with you. Timelines are agreed with the reporter for each report.
