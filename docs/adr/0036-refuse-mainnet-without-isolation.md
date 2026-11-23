# ADR-0036: Refuse mainnet when the deployment is not shown to be isolated

- **Status:** Accepted (founders' decision relayed by the coordinator, 2026-11-23)
- **Date:** 2026-11-23
- **Refs:** ADR-0023 (isolation precondition), ADR-0028 decision 14 (start-up warning), ADR-0016 (Docker Compose), I-042, invariant 2; research note "ecosystem code reading" items 3-4

## Context

`--network mainnet` needs `--allow-mainnet`, which acknowledges that the software is pre-alpha. It says nothing about the property the project exists for: an agent that cannot reach the keys, limits or ledger because an OS boundary stands between it and the daemon. `zenvoyd run` already computes start-up facts and logs a warning for each condition with no boundary (ADR-0028 decision 14), and ADR-0023 and ADR-0028 said the daemon never refuses because of them. On testnet that is still right. On mainnet a warning in a log nobody reads is a weak control for real funds.

## Decision

1. **One function decides both.** `doctor::warnings::assess` evaluates the start-up facts once. `startup_warnings` (the log lines) and `mainnet_gate::mainnet_gate` (the refusal; in its own module because the doctor files may not use verdict words and the flag name does) both read its result, so a refusal reason is always a line the warnings print, and the two cannot drift apart. No new detector: the facts are the ones `run` already gathered, read without root (`/proc`, `geteuid`), plus one flag, `container`, from the existing `in_container()`.
2. **Refusal on mainnet.** `zenvoyd run --network mainnet --allow-mainnet` refuses to start, before the passphrase is read, when a finding is "not isolated":
   - `--socket-mode 600`: only the daemon's account can use the agent API, so an agent would run under the daemon's account. This is the default mode, so a mainnet `run` must pass `--socket-mode 660`, as the bundled unit and the Compose image do.
   - the login uid equals the daemon's uid: the daemon runs under a login account, where the agent may also run.
3. **Unknown fails closed.** The login-account rule needs the daemon's own user id. If it cannot be read (`euid` is `None`: a non-Unix platform), mainnet is refused with "cannot tell whether the agent runs under another account". This reason is not a warning, so testnet output does not change. A missing login uid is not unknown: it is what a service without a login session looks like (the isolated case).
4. **Warnings that do not refuse:** not Linux, WSL, root, and the new container line ("inside a container: the host was not checked"). They say the claim is not made or the tested deployment is not matched, not that there is no boundary. A container warns and starts: Docker Compose is a supported isolated deployment (ADR-0016, `deploy/docker/Dockerfile` runs `run --socket-mode 660`), and from inside a container the host cannot be judged (the doctor says the same: "inside a container; host not checked"). The operator of a container deployment is still responsible for the requirements in ADR-0016 (an agent that controls the Docker daemon defeats it).
5. **Override.** `--allow-unisolated-mainnet`, an option of `zenvoyd run` only. No environment variable, no IPC method, no file: the agent API has two methods and neither reads it (I-188). With the flag the daemon starts and logs one warning per overridden reason. On testnet the flag does nothing.
6. **Message.** The refusal names each reason, points to docs/DEPLOY-docker.md and ADR-0012/ADR-0014, and names the flag.

## Alternatives rejected

- **Warning only (status quo).** Leaves the strongest claim of the project to a log line on the one network where it costs money.
- **Hard refusal with no override.** An operator who accepts the risk (a single-user host, a first mainnet trial with a trivial amount, a deployment this code cannot recognise) would patch the check out or run an unreleased build. An explicit flag that is logged is better than a fork. It is the same shape as `--allow-mainnet`.
- **Run the full doctor in `run`.** It needs root for its probes and is a point-in-time report, not a start-up gate; a second detector would also disagree with the warnings.
- **Refuse in a container.** Would block Compose, the deployment ADR-0016 recommends for mainnet.
- **Refuse on root, WSL and non-Linux.** Those are "claim not made" findings; the boundary may exist (an agent under another account while the daemon runs as root). Kept as warnings to keep the change minimal; revisit with the doctor's results.

## Security and privacy trade-offs

- The gate sees only what `run` can read about itself. It cannot know which account the agent uses: a daemon under a service account with mode 660 passes even if the agent shares that account. It removes the two cases in which the facts say there is no boundary, and it is not a proof of isolation (`zenvoyd doctor` and ADR-0023 still apply).
- A container passes without a check of the host: an agent with control of the container runtime defeats it, and this gate does not see that.
- The flag lets an operator knowingly run without a boundary. The cost of that choice is theirs and is logged; an agent cannot set it because it is a command-line option of a process the agent does not start, and no API reads it. An agent that can restart the daemon with other arguments is already outside the isolation requirement (ADR-0023).
- On mainnet the logged reasons contain only the fixed warning texts, no paths, ids or amounts.

## Consequences

- `zenvoyd run --network mainnet` without `--socket-mode 660` now refuses. Docs and the Compose and systemd references already use 660.
- ADR-0023 and ADR-0028 decision 14 stay as written for testnet; on mainnet this ADR amends "never refuses". I-151 is updated accordingly and I-189 records the gate.
- Tests: `mainnet_gate::tests` (gate at the decision level with faked facts) and `guard_fail_closed::mainnet_run_with_socket_mode_600_is_refused_without_the_unisolated_flag`.
