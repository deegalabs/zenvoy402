# ADR-0027: unlock-service waits for the unit to report unlocked or failed

- **Status:** Accepted
- **Date:** 2026-11-19
- **Amends:** [ADR-0014](0014-systemd-unlock.md) (unit type and the last step of `unlock-service`)
- **Related:** ADR-0024 (deployment memory limits, open as PR #86 on this date), [ADR-0008](0008-keystore-and-unlock.md) (scrypt work factor)

## Context

Issue #89, found while measuring #46: under a memory limit below the keystore's scrypt need, the daemon is killed during the unlock with no output (exit 137). `zenvoyd unlock-service` (ADR-0014) hands the passphrase over and returns, so the operator sees success. ADR-0024 sets the limits above the need of the maximum accepted work factor, so this needs a misconfigured limit or a hand-edited unit, but the operator should still be told.

The unit was `Type=simple`. systemd marks such a unit `active` as soon as the process is forked, so its state cannot tell a daemon that unlocked from one still running scrypt, and by the time it dies `unlock-service` has already returned.

## Decision

- **The unit is `Type=notify`** with `NotifyAccess=main` and `TimeoutStartSec=120`. The daemon sends `READY=1` and `STATUS=unlocked` to `$NOTIFY_SOCKET` (`crates/zenvoyd/src/sd_notify.rs`, about 30 lines over `std::os::unix::net::UnixDatagram`, path and abstract addresses; no new crate) once, after the keystore unlocked and `open_guard` succeeded, before any network access. Without `NOTIFY_SOCKET` (playground, Docker, a terminal) it does nothing. A failed send is logged as a warning; systemd then stops the unit at `TimeoutStartSec`, which fails closed.
- **`unlock-service` waits** after the hand-over (`crates/zenvoyd/src/unlock_watch.rs`). It polls `systemctl show -p Type,ActiveState,SubState,Result,ExecMainCode,ExecMainStatus -- <unit>` twice a second, for at most `--ready-timeout` seconds (default 180, above the unit's 120 so systemd's own verdict is the one reported):
  - `active` (or `reloading`/`refreshing`): prints `<unit> unlocked`, exit 0.
  - `failed`, `inactive` or `deactivating`: exits non-zero with the state, `Result=` (for example `oom-kill`, `signal`, `exit-code`, `timeout`), the main process code and status, and the way out: `journalctl -u <unit>` (policy and ledger errors are logged there) and, for `oom-kill` or status 9, the unit's `MemoryMax` (ADR-0024).
  - A unit that is not `Type=notify`/`notify-reload` (an older unit file): exits non-zero, "cannot confirm that <unit> unlocked", because `active` would mean nothing there. The passphrase has already been handed over at that point; the message names the unit file to install.
  - Still `activating` at the bound: exits non-zero with the elapsed time.
- `systemctl show` is only queried after systemd connected to the unlock socket, which happens while it spawns the start; systemd sets the unit to `activating` and resets `Result=` in the same step, so a `failed` state left by an earlier start is not read as this start's result (read from systemd's service start logic, not observed in a live run: UNVERIFIED).
- The 120 s start bound: unlock at the maximum accepted work factor (21) took 5.3 s on an AMD Ryzen 7 5700X3D (ADR-0008); the reference i7-8750H is slower and was not measured at 21 (UNVERIFIED there). 120 s is more than 20 times that.

## Alternatives rejected

- **Polling `systemctl show` with `Type=simple`.** It sees a death, but not the end of the unlock: the unit is `active` throughout, so "unlocked" would mean "not dead yet after N seconds", a guess.
- **`NotifyAccess=main` with `STATUS=` under `Type=simple`.** Works without changing the unit type, but the start job would not wait for the unlock, units ordered `After=zenvoyd` would start before it, and the unit would never time out an unlock that hangs.
- **A status file or socket written by the daemon.** It needs a path both the sandboxed service user and the root operator agree on, a format, and cleanup after a crash; systemd already records the state and the exit result.
- **Parsing the journal.** Ties the result to log wording and reads a stream that carries payment metadata.
- **Signalling readiness only after the agent API listens.** On a first run that includes account creation and a lightwalletd round trip (network-bound, Tor bootstrap with `--tor`), so the start bound would have to cover network latency, and a slow network would kill a daemon that unlocked. The issue asks about the unlock.

## Security and privacy trade-offs

- No secret moves on the new channels: the notify datagram is a constant string, and `systemctl show` returns unit state only. The passphrase path of ADR-0014 is unchanged; `unlock-service` drops the passphrase before it starts waiting.
- No new privilege: the daemon writes to the notify socket systemd hands it (`AF_UNIX` was already allowed by `RestrictAddressFamilies`); `unlock-service` already runs as root to start the unit.
- A daemon that unlocks and then fails later (lightwalletd unreachable, Tor bootstrap) is reported as unlocked; it then stops on its own and shows `failed` in `systemctl status`. The message says "unlocked", not "ready to pay".
- `TimeoutStartSec=120` is a new way for the daemon to stop: an unlock slower than 120 s is stopped by systemd. Fail closed, and the timeout is reported as `Result=timeout`.

## Consequences

- Evidence: unit tests of the wait (`unlock_watch::tests`, fake observer and fake clock: killed during unlock, stopped, already inactive, active, not `Type=notify`, bounded wait, messages) and of the notify send (`sd_notify::tests`, path and abstract sockets). Red first: with the old behaviour (return success after the hand-over) seven of the eight wait tests failed, among them `a_unit_killed_during_unlock_is_reported_as_failed` (`left: Unlocked`, `right: Failed(... result: "oom-kill" ...)`).
- Not yet shown: a recorded run of the unit on a host with systemd and root, with a memory limit below the scrypt need (expect `Result=oom-kill`) and with a normal limit (expect `unlocked`). It needs root and a native Linux host; it was not run when this ADR was written.
- Operators with a copy of the old unit get "cannot confirm" until they install the new one.
