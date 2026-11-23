# ADR-0036: Refuse mainnet when the start-up facts show no boundary

- **Status:** Accepted (founders' decision relayed by the coordinator, 2026-11-23)
- **Date:** 2026-11-23
- **Refs:** ADR-0023 (isolation precondition), ADR-0028 decision 14 (start-up warning), ADR-0016 (Docker Compose), I-042, invariant 2; research note "ecosystem code reading" items 3-4

## Context

`--network mainnet` needs `--allow-mainnet`, which acknowledges that the software is pre-alpha. It says nothing about the property the project exists for: an agent that cannot reach the keys, limits or ledger because an OS boundary stands between it and the daemon. `zenvoyd run` already computes start-up facts and logs a warning for each condition with no boundary (ADR-0028 decision 14), and ADR-0023 and ADR-0028 said the daemon never refuses because of them. On testnet that is still right. On mainnet a warning in a log nobody reads is a weak control for real funds.

## Decision

1. **One function decides both.** `doctor::warnings::assess` evaluates the start-up facts once. `startup_warnings` (the log lines) and `mainnet_gate::mainnet_gate` (the refusal; in its own module because the doctor files may not use verdict words and the flag name does) both read its result, so a refusal reason is always a line the warnings print, and the two cannot drift apart. No new detector: the facts are the ones `run` already gathered, read without root (`/proc`, `geteuid`), plus one flag, `container`, from the existing `in_container()`.
2. **Positive evidence, or refusal.** Following ADR-0023, the absence of evidence of a boundary is "not checked", never a pass. `zenvoyd run --network mainnet --allow-mainnet` starts, without the flag, only when the facts show one of two things, and refuses otherwise (before the passphrase is read):
   - **a container**, shown by a marker file in `/` or `/run`, a container runtime in PID 1's cgroup, or an overlay root filesystem, read in the host's own user namespace. These markers are created by the runtime or by root of that namespace, not by an unprivileged account; the same marker made inside a user namespace an unprivileged account created for itself proves nothing, which is why the namespace condition below applies. The `container` environment variable is a hint only: any account can set it, so it adds the container warning and nothing more. Docker Compose, ADR-0016 (rootful Docker; its image runs `run --socket-mode 660` as uid 10499), is shown by the marker files and the cgroup;
   - **a service account**: the daemon's uid is in the system range 1 to 999 (`useradd --system`, as the bundled unit's `User=zenvoy` and `demo/setup-isolation.sh` create it) and the login uid is either unset (a unit started by PID 1, ADR-0014) or set (the daemon started from a human login with `runuser -u zenvoy`, the reference deployment of ADR-0012; a login uid equal to the daemon's uid is the "no boundary" case of decision 3 and refuses first).

   **Both kinds of evidence count only when the daemon runs in the host's own user namespace** (`/proc/self/uid_map` is the identity map `0 0 4294967295`). Uids and markers are read in the daemon's namespaces, and an unprivileged account can create a user namespace in which it appears as any uid it chooses, so evidence read elsewhere shows nothing about the host. The bundled systemd unit, rootful Compose and the `runuser` launch all run in the host's namespace and keep starting. Rootless containers, user-namespace-remapped Docker and toolbox-style containers need the flag; that fails closed.

   Tests start these shapes (a system uid with an unset login uid; a system uid launched from a human login; uid 10499 with a container marker) and refuse the others, including a container shown only by the environment variable and every one of these shapes read outside the host's user namespace.
3. **Findings that refuse even with that evidence ("no boundary").**
   - The agent socket is owner-only: any mode whose group-write bit is clear (600, 700, 640, 200, 400, with setuid or sticky bits or without), because then only the daemon's account can connect. Mode 660 and other modes that let the group connect pass. The default mode is 600, so a mainnet `run` needs `--socket-mode 660` (or the flag). Not applied on Windows, where the endpoint is a named pipe and the mode has no effect.
   - The login uid equals the daemon's uid: the daemon runs under a login account where the agent may also run.
4. **Unknown fails closed.** These are refusals that are not warnings, so testnet output does not change: the daemon's own uid cannot be read (a non-Unix platform; the message says no boundary check exists for it, and mainnet there needs the flag), and "no evidence of a boundary" when neither piece of positive evidence in decision 2 is present. That covers a login uid that is absent, unreadable or not a number (no audit support, macOS, a masked `/proc`): an unreadable value and an unset one both leave no uid, and the first version of this code treated them alike. They are told apart now: only an explicit "unset" value counts as evidence, an unreadable one does not. It also covers an ordinary account (uid 1000 or more) or root without a container, even without a login session: a shell in the operator's own account and a unit with `User=` set to that account look the same.
5. **Warnings that do not refuse:** not Linux, WSL, root and the container line ("inside a container: the host was not checked"). Alone they do not decide; the evidence rule above does. A container warns and starts because the host cannot be judged from inside it (the doctor says the same) and the operator remains responsible for ADR-0016's requirements (an agent that controls the Docker daemon defeats it). **Testnet output changes in a container:** one extra warning line, which `origin/main` did not print.
6. **Override.** `--allow-unisolated-mainnet`, an option of `zenvoyd run` only. No environment variable, no IPC method, no file: the agent API has two methods and neither reads it (I-188). With the flag the daemon starts and logs one warning per overridden reason. On testnet the flag does nothing.
7. **Message.** The refusal names each reason, points to docs/DEPLOY-docker.md and ADR-0012/ADR-0014, and names the flag.

## Alternatives rejected

- **Warning only (status quo).** Leaves the strongest claim of the project to a log line on the one network where it costs money.
- **Hard refusal with no override.** An operator who accepts the risk (a single-user host, a first mainnet trial with a trivial amount, a deployment this code cannot recognise) would patch the check out or run an unreleased build. An explicit flag that is logged is better than a fork. It is the same shape as `--allow-mainnet`.
- **Run the full doctor in `run`.** It needs root for its probes and is a point-in-time report, not a start-up gate; a second detector would also disagree with the warnings.
- **Refuse in a container.** Would block Compose, the deployment ADR-0016 recommends for mainnet.
- **Refuse on a named list of bad conditions only (the first version of this ADR).** It let a daemon start whenever none was observed, so a missing or unreadable fact passed silently. Replaced by the evidence rule.

## Security and privacy trade-offs

- The gate shows a boundary hint; it does not prove isolation. It sees only what `run` can read about itself: a system uid with no login session, or a container, is what the supported deployments look like, not proof that the agent uses another account. A daemon under a service account with mode 660 passes even if the agent shares that account. `zenvoyd doctor` and ADR-0023 still apply.
- A system uid is a convention, not a boundary: an operator who creates a system account for the daemon and runs the agent under it gets a pass. The agent's account is not visible to the daemon.
- An unreadable `/proc` value and an unset one both leave no uid; the code tells them apart, and only the unset one counts as evidence (decision 4). A container whose `/proc/self/loginuid` is unreadable still passes through the container evidence.
- A container that shares the operator's account and home directory and runs in the host's user namespace (a rootful container started under the human's uid) is treated as container evidence. That is a limit of the rule: from inside it the daemon cannot tell it from a deployment container, and the agent may run under the same uid. Rootless and toolbox-style containers, which use a user namespace of their own, are refused without the flag, so most of this limit is closed.
- A container passes without a check of the host: an agent with control of the container runtime defeats it, and this gate does not see that.
- The flag lets an operator knowingly run without a boundary. The cost of that choice is theirs and is logged; an agent cannot set it because it is a command-line option of a process the agent does not start, and no API reads it. An agent that can restart the daemon with other arguments is already outside the isolation requirement (ADR-0023).
- On mainnet the logged reasons contain only the fixed warning texts, no paths, ids or amounts.

## Consequences

- `zenvoyd run --network mainnet` now refuses without `--socket-mode 660` (or another mode the group can write), and refuses a daemon that is neither in a container nor a service account without a login session. The bundled unit and the Compose image already start. A first mainnet run from a human shell needs the flag.
- The flag logs one warning whenever it is given on mainnet, with the number of findings it overrode, even when none.
- ADR-0023 and ADR-0028 decision 14 stay as written for testnet; on mainnet this ADR amends "never refuses". I-151 is updated accordingly and I-189 records the gate.
- Tests: `mainnet_gate::tests` (the gate at the decision level with faked facts, including the two bundled deployments), `doctor::warnings::tests`, and in `guard_fail_closed` the refusal, the flag getting past the gate and the flag being rejected outside `run`.
