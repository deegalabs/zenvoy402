# ADR-0028: Deployment self-test (`zenvoyd doctor`)

- **Status:** Accepted (first part: platform, accounts and operator sections; amended as the remaining sections land)
- **Date:** 2026-11-20
- **Refs:** #34, #31, #32; amends the "Open" item of ADR-0023 (ADR-0023 itself is not edited)

## Context

ADR-0023 made the isolation claim carry a deployment requirement: the agent runs under its own account, separate from the account the operator uses for ceremonies, with no path to root (no sudo or doas rights, no control of a container runtime) and no access to the daemon's logs; the daemon, unit and scripts come from a tree only root can write; the host is native Linux. The demo scripts refuse the checkable parts for the demo only. Nothing checked an installed system. ADR-0023 rejected having `zenvoyd run` refuse to start, because the daemon does not know which account is the agent.

A self-test is only useful if its PASS lines can be trusted. The worst failure is a PASS that was never observed: an unreadable file, a tool that was not run, or an answer the program did not understand, silently counted as fine.

## Decision

1. **A separate operator command, per check, with no overall verdict.** `zenvoyd doctor` prints one line per check: `PASS`, `FAIL` or `NOT CHECKED`, the check ID, a title that states the observation, and an escaped reason. No message template uses the words "secure", "insecure" or "isolated" (a test scans the templates; evidence such as a path is allowed to contain them). Where a deployment has no boundary at all, a `NO ISOLATION: <reason>` line prints: an agent that is the service account, running inside a container (host not checked), macOS, Windows.
2. **Never PASS by default.** Every check starts as NOT CHECKED. It becomes PASS only when an observation ran and positively showed the condition. Unreadable input, a failed or untrusted tool, output the doctor does not understand, an exceeded size bound, an unknown agent, an unknown operator or a missing privilege give NOT CHECKED with a stable `reason_code`. A check covering several agents is PASS only when every agent's observation is PASS. Tests run every check against a fake host where every call fails, and where every call fails with each error kind in turn (not found, denied, not regular, changed, too large, timeout, other): zero PASS in every case.
3. **PLAT-02 is the precondition for host-side checks.** PLAT-02 passes only on a positive observation: the same mount namespace as PID 1, the initial PID and user namespaces, no syscall filter, and an unconfined LSM label. Without it, any other PASS is withdrawn to NOT CHECKED (a FAIL stays: an observed failure is still a failure). With container evidence, every check is NOT CHECKED and `NO ISOLATION: inside a container; host not checked` prints. On WSL2 the distribution runs outside the initial PID namespace (seen on the development machine, 2026-11-19), so PLAT-02 is not observed there and PLAT-01 FAILs; the claim is not made for WSL (#32). The initial-namespace identifiers PLAT-02 compares against are inferred from the kernel source; a live CI run on a native host is what confirms them.
4. **Exit contract.** Only the selected sections count.

   | Code | Meaning |
   |---|---|
   | 0 | No FAIL, and every NOT CHECKED is in `--allowed-not-checked` |
   | 1 | Any FAIL |
   | 2 | Usage error (including a section not built yet, or an unknown ID in `--allowed-not-checked`) |
   | 3 | Some NOT CHECKED outside the allowed list, no FAIL |
   | 4 | Internal doctor error (a caught panic, a report that could not be built or written, or the run deadline) |

   Anything other than 0, including death by a signal, means "not proven". `--allowed-not-checked` changes only the exit code: each NOT CHECKED line still prints, and the list appears in the summary and the JSON. A "Not covered" block prints on every run and is never counted. The summary line ends with "point-in-time snapshot; a later change invalidates it".
5. **Who the agents and the operator are.** Agents are every `--agent-user` plus every member of `--agents-group`, both supplementary members and accounts whose primary group it is. AGNT-01 is PASS only when an agents group was given, its members could be listed, and `nsswitch.conf` names only local sources (`files`, `systemd`) for `passwd` and `group`; otherwise the agent set may be incomplete and AGNT-01 says so. The operator is `--operator-user`, then `/proc/self/loginuid`, then `SUDO_UID`, `PKEXEC_UID`, `DOAS_USER`; the source is recorded. A direct root login with no login uid leaves the operator unknown (OPER-01 NOT CHECKED). The service account is `--service-user`, or the owner of an explicit `--dir`. The doctor reads no environment variable other than the three that identify the operator. The daemon still does not refuse to start (ADR-0023).
6. **Account data and tools.** NSS answers come from `/usr/bin/getent` and `/usr/bin/id`, run by absolute path with a cleared environment (`LC_ALL=C` and a fixed PATH only), cwd `/`, stdin from `/dev/null`, a timeout, bounded output and `--` before every name. Before a tool runs, its path is walked as the kernel consumes it (decision 7); an untrusted tool is not run and the checks that need it fall back to the local files only when `nsswitch.conf` lists local sources alone, otherwise they are NOT CHECKED. NSS and `/etc/passwd` or `/etc/group` disagreeing about an account is NOT CHECKED.
7. **The consumed-path trust walk.** The doctor walks a path one component at a time without resolving it first: every directory passed through, and so the directory holding each symlink, must be root-owned with no group or other write, each symlink target is walked by the same rule, and the final object must be root-owned with no group or other write. The shell bootstrap rule (`check_trusted_path`) checks only the resolved path and its ancestors. Both rules exist on purpose: the shell rule has to run before any Rust binary is trusted; the doctor's rule also catches a link in a directory another account can write, which the shell rule passes when the link's current target is trusted. `crates/zenvoyd/tests/fixtures/isolation/paths.tsv` carries one expected column per rule, and both implementations are tested against it.
8. **ACCT-12 (running processes).** As root, the doctor reads every `/proc/<pid>/status`. For a process whose effective uid is an agent's: a supplementary group outside the account's groups is a divergence (fewer groups is not; the effective gid of a setgid program does not count), and a non-zero permitted, effective or ambient capability set is a divergence only when the process is in the initial user namespace (a sandbox's own user namespace grants nothing on the host; such processes are counted in the evidence). A process holding the agents group under a uid that is neither an agent nor the service account is a FAIL; the service account itself is excluded (the reference unit runs the daemon with the agents group as its primary group). A process that exits during the scan is skipped. Zero agent processes is a PASS whose reason says nothing was running to compare. Processes of a setuid program run by the agent are not examined (their effective uid is not the agent's); setuid binaries are in the "cannot see" list.
9. **ACCT-07 and the mention scan.** ACCT-07's PASS covers only file trust: sudoers, sudoers.d, doas configuration and polkit rule trees exist only as root-controlled files and directories (polkit paths may be owned by the distribution's polkit account). The polkit mention scan can only add a FAIL; finding no mention is recorded as evidence, never as part of a PASS. ACCT-06 parses doas configuration (comments, quoting, line continuations, `setenv { }` blocks) rather than matching lines; anything it does not understand is NOT CHECKED.
10. **Output.** The report is built in memory and written with one write at the end, so a doctor that dies mid-run prints nothing partial. Every string the doctor did not write itself goes through one escape function in human output (everything outside printable ASCII becomes `\xNN`, plus `\n`, `\r`, `\t`, `\\`); JSON (`--json`, schema `zenvoyd-doctor/1`) relies on its own escaping. Output carries paths, modes, uids, gids, account and group names and counts only: no policy domains, payees, amounts, balances, ledger contents or txids.
11. **The doctor writes nothing to the deployment.** Its observation interface has no operation that writes, creates, changes modes, locks, connects to a socket or talks IPC; it never takes the ledger lock and never creates a missing `--dir`. It runs before the data directory is resolved, so `data_dir()`'s create-and-chmod path is never reached.
12. **No passphrase, ever.** The ledger integrity chain is in the "Not covered" block and points to `zenvoyd ledger verify`.
13. **One implementation of the account rules, with shared vectors.** Rust is the implementation of the installed-system rules; the shell keeps the bootstrap subset until the scripts switch (a later change, after a recorded native-Linux run). Until then `demo/test-isolation-checks.sh` checks the shell side against the same vectors: `groups.txt` equals `ISOLATION_BAD_GROUPS`, the WSL markers and samples, the login-uid samples, and the shell column of `paths.tsv`.
14. **Start-up warning.** `zenvoyd run` logs, at `warn`, one line per condition under which there is no boundary: not Linux, WSL, running as root, `--socket-mode 600`, and a login uid equal to the daemon's uid (worded conditionally: "if the agent also runs under this account, there is no boundary"). When no condition matches nothing about isolation is logged; silence is not a claim. It never refuses to start.
15. **Who runs it and who reads it.** Run it by absolute path, from a login that is not the agent's, never through the agent.
16. **Platform scope.** Linux only. On macOS and Windows every check is NOT CHECKED with a `NO ISOLATION` line, and the exit code is 3.

### Not built in this first part (#34)

The files, trust (TRUST-01/02), unit, memory and logs sections, sudo rules (ACCT-05), the checks run as the agent account (ACCT-08 to 11, OPER-03, FILE-05, SOCK-02) and their design. Asking for those sections is a usage error, and the "Not covered" block names them. This ADR is amended as they land.

## Alternatives rejected

- **A single overall verdict.** One word cannot carry "observed" versus "could not observe", and it invites reading NOT CHECKED as fine.
- **Treating unreadable or unparseable input as a pass.** That is how a self-test becomes a false PASS generator.
- **Making `zenvoyd run` refuse on these conditions.** Rejected in ADR-0023 for the same reason as before: the daemon does not know which account is the agent.
- **The shell's resolved-path rule in the doctor.** It passes a symlink in a directory another account can write.
- **libc NSS calls instead of `getent` and `id`.** They need `unsafe` or a new crate; the tools run by absolute path after the trust walk.
- **Environment overrides in tests** (`AGENTS_GROUP`, `LOGINUID_FILE`). Every Rust check is tested through a fake host instead.

## Security and privacy trade-offs

- The doctor runs as root and reads attacker-influenced data: account names, file names, tool output, rule files. Mitigations: bounded reads, regular files only with the opened handle checked against `lstat`, trusted absolute tools with a cleared environment, `--` before names, escaped output printed once, and a run deadline that ends with exit 4.
- Residual: opening a file that is swapped for a FIFO between `lstat` and `open` blocks the read; only an account that can write the parent directory can do that, and the deadline ends the run with exit 4 and no report. Opening without following links and without blocking lands with the files section.
- What the doctor cannot see: kernel and network paths to root; container runtimes reached other than through known sockets; setuid and file-capability binaries; polkit beyond file ownership and mentions; LSM policy; library-loading configuration; binary provenance; changes after the run; an operator session that can edit the doctor.
- A PASS is evidence only about the moment of the run and only for what the check's title says.

## Consequences

- Operators get a per-check answer for the account part of ADR-0023's requirement; exit 0 needs an identified operator and, once the later sections land, a running daemon.
- `docs/INVARIANTS.md` gains rows for the never-PASS rule, the exit contract, escaping and single print, output privacy, writing nothing, and the start-up warning (numbers assigned at merge).
- Revisit when the remaining sections land, when the first live CI run confirms PLAT-02's namespace identifiers, and when the scripts switch to the doctor.
