# ADR-0014: systemd service with a one-shot human unlock over a root-only socket

- **Status:** Accepted
- **Date:** 2026-11-11

**Amendment 2026-11-18 (ADR-0023):** the isolation described here holds only under a deployment requirement: the agent runs under its own account, separate from the operator's login account, with no path to root (no sudo or doas rights, no control of a container runtime) and no access to the daemon's logs; the daemon, unit and scripts are installed from a tree only root can write; and the host is native Linux, not WSL; see [ADR-0023](0023-isolation-precondition-and-trusted-artefacts.md). For this unit, the ceremonies that need `sudo` run from a login the agent cannot read or write, and the binary, unit and drop-ins are root-owned with no group or other write bit. The decision above is otherwise unchanged.

**Amendment 2026-11-19 (ADR-0027):** the unit is `Type=notify` with `TimeoutStartSec=120`; the daemon sends `READY=1` after the keystore unlocked, the guard opened and the wallet was reconciled, and `unlock-service` adds a fifth step: it waits (bounded, `--ready-timeout`, default 180 s) until the unit is active or has failed, prints `<unit> unlocked` or exits non-zero with systemd's `Result=` and where to look (issue #89). See [ADR-0027](0027-unlock-service-readiness.md).

**Amendment 2026-11-20 (issue #111):** step 2 changes. Before the passphrase is read, `unlock-service` judges the unlock socket's directory with the rule the doctor's SOCK-04 applies, one function for both (`doctor::trust::unlock_dir`): the directory itself, by `lstat` without following a link, is owned by root with no group or other bits, and every directory above it, walked as consumed (ADR-0028), is owned by root with no group or other write. An absent directory is created (mode 0700, not recursively) only under such a chain, then judged again. Anything else is refused with the reason and the fix before the socket or its directory is created. This covers the socket side only: the data directory is created and its mode applied before this check, as before this amendment. The directory is then opened as a directory without following a link (`O_DIRECTORY | O_NOFOLLOW`), and the handle must show the device, inode, owner and mode that `lstat` judged, again just before the bind. The socket is bound, checked and removed through that handle (`/proc/self/fd/<n>/<name>`), so a path swapped after the check cannot move it; its mode is set to 0600 on the unbound socket descriptor (`fchmod`) before the bind, so it is created at most 0600 without touching the process umask and with no `chmod` by path afterwards, and it must then be a root-owned socket with no group or other bits; the bind itself runs that check and removes a socket that fails it. unix(7) documents only that a new socket file gets all permissions minus the umask; that the descriptor's mode is the starting point is Linux behaviour (`unix_bind_bsd` in `net/unix/af_unix.c`, Linux 6.18), observed as 0600 under umask 022, 000 and 077 on kernel 6.18, and the post-bind check, not this, is what refuses a wider socket. (A first version narrowed the process umask around the bind; overlapping binds in tests left it narrow and created a 0755 socket, ZV-111-6.) After the single accept, the peer's credentials (`SO_PEERCRED`, recorded by the kernel at connect) must show uid 0, what systemd connects as; any other uid, or unreadable credentials, is refused with a message before anything is written. Both use rustix's `net` feature (same crate, no new crate). This replaces "0700 and owned by the caller": in the reference deployment the caller is root, so the reference path is unchanged, and a run as another user is now refused. Residuals: root can swap or read anything (out of scope, ADR-0003); the passphrase goes only to a peer whose credentials show root, so any root process that connects first gets it (root is out of scope); the bind needs `/proc` mounted (without it, it fails closed); a directory created and then refused is left in place. The positive path, as root under systemd, has not been run with this code (the transcript of 2026-11-11 is of the earlier code). Evidence: `unlock_socket::tests`, `doctor::trust::tests::the_unlock_dir_rule_judges_the_directory_and_every_step_above_it`, `doctor::files::tests::sock04_pass_fail_and_not_checked` and `unlock_service_refuses_a_shared_socket_directory`.

**Amendment 2026-11-20 (issue #73):** the unit carries an opt-in kernel IP filter, off by default (commented): `IPAddressAllow=127.0.0.53/32` and `IPAddressDeny=` with the main non-public IPv4 and IPv6 ranges. It is opt-in because it breaks a lightwalletd or merchant on the host or on a private network. `zenvoyd doctor` UNIT-03 accepts the two properties empty or holding exactly the block's prefixes, and fails any other value. The live unit transcript with the filter on has not been run. See [ADR-0034](0034-merchant-address-policy.md).

## Context

ADR-0012 defined the isolated deployment: a `zenvoy` service user, an `agent` user, and a shared 0660 socket. The demo starts the daemon with `runuser` and a passphrase piped from a file. Issue #15 asks for a production-style systemd unit with hardening, plus a documented way to give the passphrase at start that never uses `Environment=`. ADR-0008 requires a human to unlock the keystore at daemon start. Passphrases never come from environment variables, arguments, or files readable by the agent.

What we checked on systemd 259 (Ubuntu 26.04, WSL2), 2026-11-11, with probe units:

- `systemd-ask-password --system`, run as an unprivileged `User=`, fails with `Permission denied`: it writes to `/run/systemd/ask-password`, which is owned by root. Adding `ReadWritePaths=` does not change that.
- The `io.systemd.AskPassword` varlink API (socket mode 0666) answers unprivileged callers with `io.systemd.InteractiveAuthenticationRequired`, because it is polkit-gated. This is good for the system, since it stops users from spoofing password prompts, but it closes that route for us.
- `StandardInput=file:<AF_UNIX socket>` works for an unprivileged, sandboxed unit. The service manager connects to a root-only socket (0600, in a 0700 root directory), and the process receives the stream as stdin. The unit itself cannot even list the socket's directory.
- `StandardInput=` also applies to `ExecStartPre=`. Any pre-start command would consume the connection meant for the daemon.

## Decision

- **`deploy/systemd/zenvoyd.service`**
  - Runs as `User=zenvoy` with `Group=zenvoy-agents`, so the agent socket gets its group, and `UMask=0077`.
  - `StandardInput=file:/run/zenvoy-unlock/socket`; `Restart=no`; no `ExecStartPre=`, and no `[Install]` section, so it never starts at boot.
  - `RuntimeDirectory=zenvoy` with mode 0750; `ReadWritePaths=/var/lib/zenvoy`; `LimitCORE=0`.
  - Hardening: `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `PrivateDevices`, `ProtectProc=invisible`, kernel and cgroup protections, `NoNewPrivileges`, an empty `CapabilityBoundingSet`, `MemoryDenyWriteExecute`, `RestrictNamespaces`, `RestrictSUIDSGID`, `SystemCallFilter=@system-service ~@privileged @resources`, and `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`.
- **`zenvoyd unlock-service`**, run by the operator as root on a TTY:
  1. Reads the passphrase and checks it against the keystore, which catches typos before anything starts.
  2. Creates `/run/zenvoy-unlock/`, refusing it unless the directory is 0700 and owned by the caller. It binds a 0600 socket there.
  3. Runs `systemctl start --no-block <unit>`.
  4. Accepts exactly one connection (90 s timeout), writes the passphrase and a newline from the zeroizing type without an intermediate copy, and removes the socket.
- **Kill switch:** `systemctl kill --kill-whom=main --signal=SIGUSR1 zenvoyd`. Only root can send it; the agent cannot signal the daemon.

## Alternatives rejected

- **`Environment=` or `EnvironmentFile=`:** forbidden by invariant 1. The value is visible to anything that can read the unit or the process environment.
- **`LoadCredentialEncrypted=` (TPM2 or host key):** an unattended unlock. Anyone who can restart the service, or the machine, gets a running wallet without a human. This could be a future opt-in for operators who accept it, recorded in a new ADR. It is not the default.
- **`LoadCredential=` from a socket:** works, but it leaves the passphrase in a ramfs file for the life of the service. The stdin hand-off leaves it only in the process.
- **`systemd-ask-password` or varlink with a polkit rule for `zenvoy`:** adds polkit configuration and lets the service user raise password prompts on the operator's console. The stdin hand-off needs neither.
- **`ExecStart=+` (root) with a wrapper that asks and then drops privileges:** the `+` prefix disables the sandbox for the whole command line.
- **`TTYPath=` / `StandardInput=tty`:** needs a human at a physical console. That is impractical on servers and containers.

## Security and privacy trade-offs

- The passphrase exists only in the operator's terminal, the `unlock-service` process (zeroized on drop), a kernel socket buffer for milliseconds, and the daemon. Root can intercept it, as root can anywhere (out of scope, ADR-0003).
- Primary group `zenvoy-agents` means files the daemon creates carry that group. `UMask=0077` keeps them owner-only, and the live check confirms it for every entry in the data dir. The group grants exactly the socket.
- `Restart=no` trades availability for "a human unlocks every start". A crash stops payments, which is fail-closed.
- `MemoryDenyWriteExecute` and the syscall filter held for the full daemon start: account creation, sync, proving-key warm-up and the agent API.

## Consequences

- Evidence: `results/20261111T1903Z-systemd-unit-transcript.txt` (17 PASS, `systemd-analyze security` exposure 1.2 "OK"), plus the offline test `unlock_service_refuses_a_shared_socket_directory`.
- The demo scripts (`demo/run-demo.sh`) still use `runuser` with a passphrase file, because they need unattended runs. They are demo-only, and that does not change.
- Docker (#14) and macOS/Windows (#16) need their own unlock designs. This ADR covers Linux with systemd only.
