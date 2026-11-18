# ADR-0023: The deployment precondition of the isolation claim, and trusted artefacts

- **Status:** Accepted
- **Date:** 2026-11-18
- **Refs:** #31, #34 (a full `doctor` is not part of this ADR), #32

## Context

The isolation claim (ADR-0003, ADR-0012, ADR-0014, ADR-0016, ADR-0020) was written as "an agent with shell access cannot ...". The tests and the demo support it for one adversary: a separate, unprivileged account on a Linux host. The text did not say what makes that account separate. A reader could take the claim to cover an agent that runs in the operator's own login account, in an account that can become root, or an agent that influences the files the operator installs and runs as root. Those are deployment conditions, not properties of the code.

## Decision

1. **The claim carries its precondition wherever it appears.** The precondition, as a deployment requirement:
   - The agent runs under its own account. It is not root, not the account the operator uses for ceremonies (`init`, `backup`, `unlock-service`, policy edits, `sudo`), and not a member of a group that reaches root or the daemon's logs: `sudo`, `wheel`, `admin`, `docker`, `lxd`, `lxc`, `disk`, `adm`, `systemd-journal`.
   - Ceremonies run from a login the agent cannot read or write: its terminal and multiplexer sessions, shell startup files and `PATH` entries are outside the agent's reach.
   - The trusted artefacts (daemon and merchant binaries, the systemd unit and its drop-ins, the demo scripts) are built and installed from a tree that only root can write, not from a checkout, `target/` or `~/.cargo` the agent can write.
   - The host is a native Linux machine. The demo transcript was recorded on WSL2 and the claim is not made for WSL (#32).
2. **The demo scripts refuse what is checkably false.** `demo/lib-isolation-checks.sh`, used by `setup-isolation.sh` and `run-demo.sh`, refuses: a non-root caller; an agent account that is uid 0, shares the invoking operator's uid or is in a listed group; a binary source that is not root-owned and free of group/other write bits along its whole resolved path. It prints the SHA-256 of what it installs and warns on WSL. `run-demo.sh` also checks `/usr/local/bin/zenvoyd` the same way.
3. **Agent probes in the demo run from `/`,** in a new session without a controlling terminal, with an empty environment, stdin from `/dev/null` and Python in isolated mode, so nothing in the caller's directory, home or terminal is used. Demo logs go to a fresh 0700 directory under `/var/log`.

## Rejected

- Having `zenvoyd run` refuse to start when its peer accounts look wrong: the daemon does not know which account is the agent, and a check by the daemon would give a green light for an unknown account. The check belongs in the deployment tooling (`doctor`, #34).
- Treating the script checks as a `doctor`: they do not check an installed system (units, drop-ins, sudoers, running processes). They only keep the demo from being run in a way that makes its PASS lines meaningless.

## Security trade-off

The checks are a guard against honest mistakes, not against an agent that already controls the operator's session: such an agent can edit the scripts. They also cannot see network-level or kernel-level paths to root. The precondition stays the actual control; a PASS from the demo is evidence only for a deployment that meets it.

## Consequences

- Operators must build from a root-owned clone for the demo. The Quickstart says how.
- `docs/INVARIANTS.md` rows I-130 and I-131 cover the script checks (tested by `demo/test-isolation-checks.sh`).
- Open: `zenvoyd doctor` (#34) for installed-system checks; a native-Linux transcript (#32).
