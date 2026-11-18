# ADR-0016: Docker Compose deployment with a TTY unlock

- **Status:** Accepted. Amended 2026-11-18 by [ADR-0020](0020-compose-hardening.md) (image name and pull policy, operator service with no logging, log rotation, own uid/gid, digests, limits, stated Docker boundary); the text below is the original decision.
- **Date:** 2026-11-11

**Amendment 2026-11-18 (ADR-0023):** the isolation described here holds only under a deployment requirement: the agent runs under its own account, separate from the operator's login account, with no path to root (no sudo or doas rights, no control of a container runtime) and no access to the daemon's logs; the daemon, unit and scripts are installed from a tree only root can write; and the host is native Linux, not WSL; see [ADR-0023](0023-isolation-precondition-and-trusted-artefacts.md). The decision above is otherwise unchanged.

## Context

Issue #14 asks for container packaging of the isolated deployment (ADR-0012). On Linux hosts with systemd, ADR-0014 covers the service. Many operators run agents in containers instead. Docker is not installed on the development machine, so the deployment is verified in CI.

The unlock must stay human (ADR-0008). Compose `environment:`, `secrets:`, and command-line arguments are all ruled out by invariant 1.

## Decision

- **Image** (`deploy/docker/Dockerfile`):
  - The build stage uses `rust:1-bookworm`, with the compiler pinned by `rust-toolchain.toml` and `--locked`.
  - The runtime is `gcr.io/distroless/cc-debian12:nonroot`: no shell, no package manager.
  - It runs as uid 65532 with gid 10500 (the "agents" group that may use the socket).
  - `/data` is 0700 and `/run/zenvoy` is 0750, both owned 65532:10500, so the named volumes inherit that on first use.
- **Compose** (`deploy/docker/compose.yaml`): both services get `read_only`, `cap_drop: [ALL]`, `no-new-privileges`, `core` ulimit 0, `restart: "no"`, and `init: true` (tini forwards SIGTERM and SIGUSR1).
  - The `zenvoyd` service mounts `zenvoy-data` (daemon only) and `zenvoy-sock`.
  - The example `agent` service runs as uid 10001 with gid 10500 and mounts only `zenvoy-sock`.
- **Unlock:**
  1. `docker compose up -d zenvoyd` starts the daemon, which waits on its TTY (`stdin_open` + `tty`).
  2. The operator runs `docker attach`, types the passphrase, and detaches with Ctrl-P Ctrl-Q.
  3. `init` runs the same way, with `docker compose run --rm zenvoyd init`.
- **Kill switch:** `docker kill --signal=SIGUSR1 <container>`.
- **CI** (`deploy/docker/smoke-test.sh`, job `docker`): builds the image and checks 9 properties (corrected 2026-11-13: the list was missing the keystore check): non-root user, keystore created in the data volume, socket reachability for the agent, read-only rootfs, dropped capabilities, no passphrase in env or args, an owner-only data volume, the agent uid unable to list the data dir even when it is mounted, and the SIGUSR1 kill switch.

## Alternatives rejected

- **Compose `secrets:` / env / bind-mounted passphrase file:** a file or variable holding the passphrase is exactly what invariant 1 forbids. It also means an unattended unlock.
- **Alpine / Debian slim runtime:** both carry a shell and a package manager, which are unnecessary attack surface. The daemon needs only libc and libgcc.
- **Running both processes in one container with two users:** this hides the boundary inside one container, and an escape from either process affects both. Separate containers make the shared object explicit: one volume holding one socket.
- **A root-only unlock socket, as in ADR-0014:** Docker has no equivalent of systemd's root-side `StandardInput=file:`. A sidecar would need the passphrase in transit, which needs more machinery for the same result as attaching to the TTY.

## Security and privacy trade-offs

- The container boundary adds namespaces, a read-only rootfs and no capabilities on top of the uid separation. Anyone who controls the Docker daemon (the `docker` group, root) controls everything. That is equivalent to root (out of scope).
- `docker attach` exposes the TTY to anyone who can talk to the Docker socket. That is the same trust level as above.
- No automatic restart: a crash or host reboot needs a human. This is fail-closed, as with systemd.
- The smoke test found that the wallet DB was created 0644 under the default umask. The fix (I-003) now creates it 0600 in code, whatever the umask.

## Consequences

- Image tags are not pinned by digest. Pin `rust` and `distroless` digests when we publish images (follow-up with release artifacts).
- A paid payment inside containers is not exercised in CI, because CI has no funded wallet. The payment path is the same binary as the systemd paid run (PROOF.md).
