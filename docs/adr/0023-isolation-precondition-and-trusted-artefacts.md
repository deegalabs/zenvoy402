# ADR-0023: The deployment precondition of the isolation claim, and trusted artefacts

- **Status:** Accepted
- **Date:** 2026-11-18
- **Refs:** #31, #34 (a full `doctor` is not part of this ADR), #32

## Context

The isolation claim (ADR-0003, ADR-0012, ADR-0014, ADR-0016, ADR-0020) was written as "an agent with shell access cannot ...". The tests and the demo support it for one adversary: a separate, unprivileged account on a Linux host. The text did not say what makes that account separate. A reader could take the claim to cover deployments that do not meet the conditions below. Those are deployment conditions, not properties of the code.

## Decision

1. **The claim carries its requirement wherever it appears.** The requirement:
   - The agent runs under its own account, separate from the account the operator uses for ceremonies, with no path to root (no sudo or doas rights, no control of a container runtime) and no access to the daemon's logs. A group-name list is a signal, not the definition: the scripts refuse the groups `sudo`, `wheel`, `admin`, `docker`, `dockerroot`, `lxd`, `lxc`, `incus`, `incus-admin`, `libvirt`, `disk`, `adm`, `systemd-journal`, `input`, `staff` and `root`, and also check sudo and doas rules and, in `run-demo.sh`, probe what the agent can reach.
   - Ceremonies run from a login the agent cannot read or write.
   - The daemon, unit and scripts are installed from a tree that only root can write.
   - The host is a native Linux machine. The demo transcript was recorded on WSL2 and the claim is not made for WSL (#32).
     *Note 2026-11-28:* the demo has since passed on native Linux too (2026-11-24, #32, [transcript](../../results/20261124T1326Z-native-linux-demo-transcript.txt)), recorded on a Vercel Sandbox microVM (own kernel, not WSL); in the maintainers' assessment, not tested by the demo, root on that host is reachable by the sandbox provider's control plane and not by the agent account; the repeated-payment loop check (A4) got `budget_exhausted` from attempt 1, because the fresh wallet's note split counted in the same 24 h budget. The requirement above is unchanged.
2. **The demo scripts refuse what is checkably false.** `demo/lib-isolation-checks.sh`, used by `setup-isolation.sh` and `run-demo.sh`, refuses: a non-root caller; scripts, library or binary sources that are not root-owned and free of group/other write bits along the whole resolved path (the scripts check their own location inline before sourcing the library); an agent account, or any member of `zenvoy-agents`, that is uid 0, has sudo or doas rules, or is in a listed group; the operator's account as agent or as a member of `zenvoy-agents`. The operator is identified by login uid, then by the variables sudo, pkexec and doas set. When the operator cannot be identified the item prints `NOT CHECKED`, never a pass. The hash printed and the file installed are the same resolved file. Warns on WSL.
3. **Precondition lines are not PASS lines.** They print `CHECK` or `NOT CHECKED`, so the PASS count of the attack demo stays the count of attack checks.
4. **Probes run in a clean environment.** Demo logs go to a fresh 0700 directory under `/var/log`.

## Rejected

- Having `zenvoyd run` refuse to start when its peer accounts look wrong: the daemon does not know which account is the agent, and a check by the daemon would give a green light for an unknown account. The check belongs in the deployment tooling (`doctor`, #34).
- Treating the script checks as a `doctor`: they do not check an installed system (units, drop-ins, sudoers, running processes). They only keep the demo from being run in a way that makes its PASS lines meaningless.

## Security trade-off

The checks are a guard against honest mistakes, not against an agent that already controls the operator's session: such an agent can edit the scripts. They also cannot see network-level or kernel-level paths to root. The precondition stays the actual control; a PASS from the demo is evidence only for a deployment that meets it. The checks consult sudo and doas rules and a few resources; they cannot enumerate every path to root.

## Consequences

- Operators must build from a root-owned clone for the demo. The Quickstart says how.
- `docs/INVARIANTS.md` rows I-130 and I-131 cover the script checks (tested by `demo/test-isolation-checks.sh`).
- Open: `zenvoyd doctor` (#34) for installed-system checks; a native-Linux transcript (#32).
  *Note 2026-11-28:* the native-Linux transcript exists: `results/20261124T1326Z-native-linux-demo-transcript.txt` (2026-11-24, #32), with the host trust boundary stated in the note under decision 1. `zenvoyd doctor` (#34) stays open.
  *Note 2026-12-23 (#218):* that run was built from commit cc80b33 (2026-11-23; the transcript's second line names the source and the binary's sha256). It is evidence for that build on that host and does not cover later builds; no later build has been run through the demo on a native host.
