# ADR-0020: Docker Compose hardening and the Docker trust boundary

- **Status:** Accepted
- **Date:** 2026-11-18
- **Amends:** [ADR-0016](0016-docker-deployment.md) (ADR-0016 stays as written; this ADR changes what it describes, as listed under Decision)

**Amendment 2026-11-18 (ADR-0023):** the isolation described here holds only under a deployment requirement: the agent runs under its own account, separate from the operator's login account, with no path to root (no sudo or doas rights, no control of a container runtime) and no access to the daemon's logs; the daemon, unit and scripts are installed from a tree only root can write; and the host is native Linux, not WSL; see [ADR-0023](0023-isolation-precondition-and-trusted-artefacts.md). Control of the Docker daemon remains the condition stated in the Docker guide. The decision above is otherwise unchanged.

**Amendment 2026-12-23 (#40):** where this ADR says the isolation claim covers the systemd reference deployment, read: the claim is made for the boundary of a separate service user (ADR-0012), which the native-Linux run exercised (one run, built from cc80b33); the hardened systemd unit (ADR-0014) has run on WSL2 only. The sentence in the 2026-12-07 amendment below stays as written.

**Amendment 2026-12-07 (#204):** two statements below are out of date and stay as written. (1) Under "Alternatives rejected" and "Open", this ADR says the daemon does not turn TTY echo off after unlock. It does now: `zenvoyd run` turns terminal echo off on its stdin terminal once the passphrase is read and restores the saved settings on exit while it is in the terminal's foreground process group (I-123, test `run_turns_terminal_echo_off_and_restores_it_on_exit`); a container attach end to end is still not tested. The `backup` refusal inside a container listed under "Open" is also done (I-122). (2) The isolation claim (ADR-0023) covers the systemd reference deployment. The Compose shapes this ADR hardens are outside that claim until they are reviewed again; the hardening stays in force.

## Context

A review of the Compose deployment (issue #65, #46) found that the file tested what it configured but that the path an operator actually follows had gaps: the Docker daemon boundary was not stated where operators read, the image name could resolve in a public registry, mnemonic and passphrase prompts went through a TTY whose output reaches the container log driver, logs were not rotated, the agent shared a network with the daemon, the daemon's primary group was the agents' group, the build context excluded secrets only at its root, base images were not pinned and no memory limits existed.

## Decision

- **The Docker boundary is stated.** Whoever controls the Docker daemon is root on the host. Compose isolation holds only if the agent's OS user cannot reach the daemon: not in the `docker` group, not the owner of a rootless daemon, not the Docker Desktop user, and no `/var/run/docker.sock` in any agent container. Two agent shapes are supported: an agent container that mounts only the `zenvoy-sock` volume, and an agent on the host as a dedicated OS user without Docker access, using `compose.host-agent.yaml`, which bind-mounts only the socket directory. The `agent` service in `compose.yaml` is an operator check, not the agent's path. Docker Desktop and same-user rootless Docker give no isolation.
- **Image name.** `zenvoyd-local:dev` (no registry namespace); `pull_policy: build` on the building service and `never` on the others. Compose never fetches the name from a registry.
- **Secret prompts go through a service with no log driver.** A new `operator` service (profile `operator`) carries `init`, `backup`, `resume`, `ledger` and `policy-check` with `logging: driver: none`. The `zenvoyd` and `agent` services use the `local` driver with `max-size: 10m`, `max-file: 3`. The image passes `--log-json`.
- **Network.** The daemon sits on its own `zenvoyd-net`; the example agent has `network_mode: none`.
- **Identity.** The daemon runs as uid and gid 10499. Group 10500 (agents) owns only `/run/zenvoy`, which is setgid (2750), so the socket inherits the group. No file in the data volume belongs to group 10500.
- **Pins.** `rust:1-bookworm`, `distroless/cc-debian12:nonroot` and the smoke test's busybox are pinned by digest (read from the registries on 2026-11-18). Updating a digest is a deliberate commit.
- **Build context.** `.dockerignore` excludes keystores, wallet databases, `*pass*` files and `.env*` at any depth.
- **Limits.** `mem_limit: 2g`, `pids_limit: 256` for the daemon, `256m` and 64 for the example agent. The 2 GiB figure is an upper bound from ADR-0017's estimate, not a measurement (UNVERIFIED); lower it after a live flood (#46).
- **Checks.** `deploy/docker/lint.sh` (static, no running daemon, run first by the smoke test and by CI) fails on any of: a registry-namespaced image, a `pull_policy` outside `build`/`never`, a missing hardening option or limit, a log driver other than `local` with `max-size` or `none`, a bind mount or Docker socket in the base file, an operator service that is logged, an agent with a network or extra volumes, a wrong daemon user, a host-agent override that shares more than the socket directory, a `FROM` or smoke-test image without a digest, a missing `.dockerignore` pattern. The lint also rejects forbidden service keys (`privileged`, `cap_add`, `pid`, `ipc`, `volumes_from`, `devices`, `userns_mode`, shared or host networks), named volumes with `driver_opts`, services in any profile, a socket directory mode other than 2750, and a host-agent override whose services mount different socket sources. The smoke test adds runtime checks: the operator container's log driver, the daemon's log rotation, that a passphrase read from stdin is not logged (it does not exercise the TTY echo path of I-123), the socket directory mode, and no data file in group 10500.

## Alternatives rejected

- **Making the Docker socket protection a check inside the container.** A container cannot see whether the agent's host user is in the `docker` group. The doc states the condition; a future `doctor` command can check it on the host.
- **Using `logging: none` for the daemon too.** It would end the echo of a mistyped passphrase in a log, but also all diagnostics. Rotation plus the rule "type the passphrase once" is the compromise until the daemon turns TTY echo off after unlock (see Open).
- **Bind-mounting the data directory for backup.** It puts the keystore in a home directory. Backup uses the `operator` service or a one-off container on the named volume (docs/DEPLOY-docker.md).

## Security and privacy trade-offs

- This ADR does not change ADR-0016's statement that Docker control is root. It makes the condition visible and checks what a script can check.
- `logging: none` on the operator service means a failed `init` leaves no log. Errors still print on the operator's terminal.
- The host-agent shape puts a socket directory on the host: the agent group can talk to the daemon, nothing else.

## Status of the host-agent shape

Partly closed. Done: a documented and linted host-agent shape (`compose.host-agent.yaml`), the Docker socket and bind mounts rejected in the base file. Not done: the host variant has not been exercised at runtime (a host user connecting to the socket and failing to list the data), and the daemon does not check the mode of the socket directory (a future `bind_unix` check would cover all shapes).

## Migration

Volumes created by the earlier image hold files owned by 65532; the daemon now runs as 10499 and refuses them. docs/DEPLOY-docker.md has the one-time ownership fix.

## Open (code outside this change)

- `zenvoyd backup` still prints to a TTY inside a container; it should refuse in a container unless the operator acknowledges the log-driver risk (I-122). With the `operator` service the log driver is `none`, which removes the documented path, but the code does not enforce it.
- The daemon does not turn TTY echo off after unlock and does not reprint its prompt (I-123); until then the `docker attach` rule is documentation only.
- Payment metadata at `info` level in logs (I-120) is addressed by the log redaction work (#38), not here; rotation only bounds retention.
- The systemd unit still has no `MemoryMax=` (#46).
- A reproducible image build and a published image digest are not done (the remaining part of the image pinning).
