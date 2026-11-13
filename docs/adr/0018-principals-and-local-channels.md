# ADR-0018: Principals and local channels (agent, operator, service user)

- **Status:** Proposed
- **Date:** 2026-11-13

## Context

ADR-0003 separates two OS identities: the agent and the daemon. Every ADR since then also uses the word "operator", but none says which OS account the operator is. Issue #45 asks for that definition before any operator socket, live view, policy reload or desktop client is designed.

What the repository says and does today (read at `origin/main` `69ba067`, 2026-11-13):

- **The operator has no account of its own.** ADR-0012 lists it as "root / operator" (`docs/adr/0012-isolated-reference-deployment.md:19`). The threat model has four actors and none is the operator (`docs/threat-model.md:14-19`). The glossary defines the operator as a human role, not an OS identity (`docs/GLOSSARY.md:7`).
- **Local authorization is file permission only.** The agent socket is bound and then given its mode (`crates/zenvoyd/src/ipc.rs:532-533`); world bits are refused (`ipc.rs:517-521`). The accept loop discards the peer address and never asks the kernel who connected (`ipc.rs:502-503`). No file under `crates/` calls `peer_cred`, `SO_PEERCRED` or `getpeereid` (grep, 2026-11-13).
- **The daemon has one listener.** `zenvoyd run` starts one server, the agent API (`crates/zenvoyd/src/main.rs:354-358`). It has three methods and everything else is "unknown method" (`ipc.rs:115-120`). No file under `crates/` uses `TcpListener`.
- **The operator acts in three ways today**, all outside the agent API:
  - CLI commands that read the passphrase and open the guard themselves: `pause` and `resume` (`main.rs:561-576`), `ledger reset` (`main.rs:540-560`), `split` (`main.rs:447-450`). They need the ledger's exclusive lock (`crates/zenvoy-guard/src/ledger.rs:164-178`), so they fail while a daemon runs.
  - A signal to a running daemon: SIGUSR1 engages the kill switch (`main.rs:635-657`). The kernel decides who may send it; the daemon does not check the sender.
  - The start itself: the passphrase is read at start (`main.rs:285-289`); under systemd it arrives through `unlock-service`, which refuses a socket directory that is not 0700 and owned by the caller (`main.rs:782-792`).
- **Policy is read once per process.** `open_guard` loads the file and records its hash in the ledger (`main.rs:701-712`). The loader refuses a group- or world-writable file but does not check who owns it (`crates/zenvoy-guard/src/policy.rs:82-89`). There is no reload: a policy change needs a restart, and a restart needs the passphrase.
- **Accounts per deployment shape:**

| Shape | Service user | Agent | Operator today |
|---|---|---|---|
| systemd unit | `zenvoy` (`deploy/systemd/zenvoyd.service:20`), primary group `zenvoy-agents` (`:24`), `UMask=0077` (`:37`) | any member of `zenvoy-agents`; socket 0660 (`:25`) in a 0750 directory (`:34-35`) | root (`:3`, `:9`) |
| Demo host | `zenvoy`, nologin (`demo/setup-isolation.sh:21`); data dir 0700 (`:28`, `:36`); policy `zenvoy:zenvoy` 0600 (`:59-60`) | `agent`, in `zenvoy-agents` (`:22-23`); socket dir 2750 (`:29`) | root, which runs commands as `zenvoy` |
| Docker Compose | uid 65532, gid 10500 (`deploy/docker/compose.yaml:32`); data volume not shared (`:37`) | uid 10001, gid 10500, socket volume only (`:44`, `:48`) | whoever controls the Docker daemon (ADR-0016) |
| Default, one account | the user who runs `zenvoyd run`; socket 0600 (`main.rs:94`) inside the 0700 data dir (`ipc.rs:98`, `main.rs:752-759`) | the same account | the same account |

A proposal for an operator interface (live view, pause from that view, later a policy reload and a list of refused requests) is under discussion. It needs a channel that carries what the agent must not read (payment history is an asset in the threat model, `docs/threat-model.md:11`) and that can change the daemon's state. ADR-0012 rejected a control socket (`0012:33`). This ADR settles who the parties are and what any such channel must satisfy. It adds no channel and no code.

External facts used below:

- Linux `SO_PEERCRED` returns the peer's pid, uid and gid as they were when the peer called `connect(2)` (unix(7) man page as installed on Ubuntu 26.04, read 2026-11-13).
- tokio exposes it as `UnixStream::peer_cred()` (`tokio-1.54.1/src/net/unix/stream.rs:981`; version from `Cargo.lock:5560`). Using it needs no new crate and no `unsafe` in this workspace, which forbids `unsafe` (`Cargo.toml:57`).

## Decision

### 1. Three principals

| Principal | What it is | OS identity | Trust |
|---|---|---|---|
| **Agent** | The LLM-driven process and everything it starts | An unprivileged account that is not the service user and not an operator account. Its whole authority is permission to connect to the agent socket | Untrusted. Assumed hijacked, with a shell |
| **Service user** | The account `zenvoyd` runs as. It owns the keystore, policy, ledger and wallet DB | A dedicated system account with no login (`zenvoy`, or uid 65532 in the image) | Trusted to run the daemon. Not a human; nobody works as this account interactively |
| **Operator** | The human who owns the funds, holds the passphrase and writes the policy | **Today:** root on the host (or control of the Docker daemon), acting directly or as the service user. **Target:** a distinct OS account or group, named in the daemon's start configuration, that is neither the agent's account nor a member of the agent socket's group | Trusted. The passphrase is the proof that a human is present; the OS account alone is not |

Two consequences are part of the decision:

- **The passphrase and the account are separate credentials.** An operator account authorizes observing and tightening. Anything that loosens what the daemon will pay needs the passphrase as well.
- **A deployment where two principals share an account has no boundary between them.** In the default single-account shape the agent can read the ledger, edit the policy file and signal the daemon. No ADR, document or tool output may describe that shape as separated, and no operator channel changes it.

### 2. Channels

| Channel | Who may use it | Carries | Status |
|---|---|---|---|
| Agent socket (ADR-0011, ADR-0017) | Agent | `pay_and_fetch`, `check`, `status` | Exists. Unchanged |
| Operator CLI on the daemon's files | Operator, as root or the service user | Everything that needs the passphrase: init, backup, run, resume, ledger reset, split, send | Exists. Unchanged |
| Signal to the daemon | Operator, as root or the service user | One bit: pause (SIGUSR1) | Exists. Unchanged |
| Unlock hand-off (ADR-0014 socket, ADR-0016 TTY) | Operator | The passphrase, once, at start | Exists. Unchanged |
| Operator socket | Operator | See section 3 | **Does not exist.** Needs its own ADR before any code |

The agent socket never gains an operator method. The statement in ADR-0011 that the agent API has no method to unlock, change policy, pause or resume stays in force.

### 3. Rules for any future operator channel

A later ADR may add an operator channel only if it meets all of these. Each rule needs a test, run as the agent user where that applies, before the channel is described as restricted to the operator.

1. **A separate socket.** Its own path, listener, and closed method table. It is never the agent socket, never in a directory or volume the agent's account or group can traverse, and it shares no handler with the agent API. The daemon refuses to start if the two paths are equal.
2. **Unix domain socket only.** No TCP listener, no HTTP page on loopback, no abstract-namespace socket. A loopback port can be opened by any local process, including the agent and a browser the agent drives; ADR-0011 rejected it for the same reason.
3. **Restrictive first.** Mode 0600, owned by the service user, inside a directory only the service user can enter. The mode must already hold at the moment the socket appears; the current agent-socket code binds first and sets the mode after (`ipc.rs:532-533`), and relies on the process umask and the directory to cover the gap. Group access (an operators group) is a later, explicit step with its own decision, and that group is never the agent socket's group.
4. **Kernel peer check on every connection.** After `accept`, the daemon reads the peer credentials (`SO_PEERCRED` on Linux) and compares the uid with a closed list fixed at start: the daemon's own uid, uid 0, and any operator uid named in the start configuration. A connection whose uid is not on the list is closed before any byte is read. File mode and peer check must both pass; neither replaces the other. If the credentials cannot be read, the connection is closed.
5. **Fail closed where there is no peer check.** On a platform or build without a kernel peer-credential call that this project has tested, the daemon does not open the operator channel at all. The first version is Linux only. macOS and Windows get no operator channel until they have their own decision and evidence (#16).
6. **Observe and pause only.** The channel may return operator-level state (status, usage against budgets, recent decisions) and may engage the kill switch. Pause uses a fixed reason string, not client text.
7. **Tighten at once, loosen with the passphrase.** A change that can only reduce what the daemon pays (pause, a lower cap, a removed domain) may take effect at once. A change that could let the daemon pay more, or pay someone else (resume, a higher cap, a new domain or payee pin), requires the passphrase. A change the daemon cannot prove to be tightening is treated as loosening.
8. **The passphrase never crosses the channel.** Invariant 1 forbids secrets in IPC payloads. This ADR does not decide how a human presents the passphrase to a running daemon. Until a later ADR does, loosening happens the way it does today: stop the daemon, change the file, start it again with the passphrase. A channel that receives a loosening request refuses it.
9. **No policy content over a socket.** A reload request carries no rules. The daemon re-reads the policy file from disk through the same loader as at start (`Policy::load_with_hash`), and the change is recorded in the ledger as today. Write authority stays where the attack demo already tests it: the file's permissions.
10. **No spend and no approval.** The channel has no method that pays, sends, splits, approves a pending payment, or turns a request into a policy entry. Every spend still enters through the agent API or the operator CLI and passes the guard (invariant 4).
11. **Anything the agent caused is untrusted input.** Hosts, URLs, amounts, addresses and error text that reach an operator view came from the agent or a merchant. They are bounded, escaped for the terminal (as ADR-0017 does for logs), never free text chosen by the agent, and never offered as a ready-made rule. A list of refused requests is a way for a hijacked agent to ask the operator to allowlist an attacker.
12. **No remote access.** The channel is reachable only from the same host and kernel. Remote operator access is the subject of a separate ADR.

### 4. What this supersedes in ADR-0012, and what stays

Superseded when this ADR is accepted:

- **The "root / operator" row of the principal table** (`0012:19`). The operator is the principal defined in section 1. Root remains how the operator acts in the systemd and demo deployments today.
- **The rejected alternative "A remote control socket for pause/resume: more attack surface than a signal for one bit of state"** (`0012:33`), as far as it rules out a *local* operator socket. A local operator socket is no longer rejected in principle; it is permitted only under the rules of section 3 and only after its own ADR. The rejection of a *remote* control channel stays.

Unchanged:

- The deployment layout, the daemon options, the demo merchant and the demo script.
- SIGUSR1 as the kill switch of a running daemon. It stays even if an operator socket is added, because it needs no listener.
- "Resume requires stopping the daemon and `zenvoyd resume` with the passphrase."
- The limits in its trade-offs section: nothing holds against root, an agent in the service user's group, or a kernel compromise.

Until an operator-channel ADR is accepted and its code lands, the signal is still the only control over a running daemon, and nothing in the product behaves differently because of this ADR.

## Alternatives rejected

- **Leave the operator undefined and add the socket with file permissions only.** This is the smallest change. A mode bit is one `chmod`, one umask or one packaging mistake away from wrong, and the daemon would not notice: it never learns who connected. The channel carries payment history and a state change, so an unnoticed mistake is a confidentiality and availability loss.
- **Operator methods on the agent socket, gated by peer uid.** One listener and one path to deploy. It puts the operator method table in the process path that parses agent input, and a single wrong branch hands operator methods to the agent. It also makes the agent socket's group the place where operator access is decided. Two sockets keep the method tables closed and separately testable.
- **An HTTP page or TCP port on loopback with a token.** Easiest for a desktop client and a browser. Any local process can connect, so the kernel's uid check is replaced by token handling, the token must live in a file the client reads (the agent's account, on a desktop), and a browser brings DNS rebinding and cross-site requests. Rejected in ADR-0011 for the agent API; the operator channel is the more valuable target.
- **The operator is always root; no separate account.** Matches the systemd deployment as it is. It makes every view of the daemon a root session, which pushes operators toward running viewers and clients as root. It also has no answer for Docker, where "root" is control of the Docker daemon. The model keeps root as today's practice and names a distinct account as the target.
- **The operator is the service user (log in as `zenvoy`).** No new account. Any program the operator runs for viewing would then hold the service user's authority: read the keystore file, write the policy, append to the ledger file. The service account stays without a login.
- **Passphrase on every operator call instead of an account check.** Strong proof of a human. It would send the passphrase over IPC (against invariant 1) or need an unlock design that does not exist yet, and it would make pause, the one action that must be fast, the slowest.
- **A full control channel (resume, policy content, approvals) behind the peer check.** Most convenient. It moves the authority to loosen from "a human typed the passphrase" to "a process ran under a uid", and on a desktop that uid is where the agent runs.

## Security and privacy trade-offs

- **What the peer check adds, and what it does not.** With a correct 0600 socket in a private directory, the file mode already keeps other accounts out. The peer check covers the case where the mode, the directory or the packaging is wrong, and gives the daemon a uid it can log. It is not evidence yet: no code exists, so nothing here is tested.
- **Limits of `SO_PEERCRED`.** The credentials are those at `connect(2)`. A process that connects as an operator and then hands the descriptor to another process passes its authority along; the check cannot see that. The pid is not used for decisions, because pids are reused. The returned gid is the peer's single effective gid, not its supplementary groups, so a group-based rule cannot be built on this call alone. That is one reason group access is deferred.
- **Containers.** Peer uids are numeric. Without user namespaces, uid 65532 in another container is the same uid to the kernel. In the Compose deployment the control is that the operator socket is not on a volume the agent container mounts; the peer check is the second line. How peer credentials appear across user namespaces has not been tested here (UNVERIFIED).
- **Root and the service user are always accepted.** Both can already read every file the channel would describe and signal the daemon, so excluding them protects nothing.
- **Pause is safe for funds and costly for availability.** Whoever reaches the channel can stop all payments until a human resumes with the passphrase. The agent can already cause a comparable stop for other clients of its own socket (ADR-0017), but not for the operator.
- **Observation is the sensitive part.** Usage, hosts and decisions are payment metadata. Every account added to the accepted list can read them.
- **The desktop case is not solved.** Where the human's login account is also the agent's account, an operator client running under that account is reachable by the agent, and rule 4 gives no protection. The honest statement for that shape is "no boundary" (section 1).
- **The service user can write its own policy.** The policy file is owned by the account the daemon runs as (`demo/setup-isolation.sh:59-60`), and the loader does not check ownership (`policy.rs:82-89`). A compromised daemon process could rewrite its rules and, once a reload exists, apply them without a restart. Compromise of the service account is out of scope in the threat model, but a reload shortens that attack; see the follow-ups.

## Consequences

- The operator-channel ADR (socket path, owner and mode per deployment, method table, reload semantics, pending requests, any desktop client) can now be written against fixed terms. It will amend ADR-0011 (one transport), ADR-0014 (unit) and ADR-0016 (Compose), and it must bring the tests named in section 3.
- `docs/threat-model.md` gains the operator as an actor. Attacks against the operator (a view fed by a hijacked agent, an operator account shared with the agent) get rows when the channel is designed.
- `docs/INVARIANTS.md`, `docs/AUDIT.md` and `docs/API.md` are not changed by this ADR: it adds no guarantee and no test.
- Follow-ups to file as issues if this ADR is accepted:
  - Whether the daemon should refuse to start, or warn at start and in `status`, when it can tell that operator and agent share an account or that a configured operator uid is in the agent socket's group.
  - Whether the policy file should be owned by an account other than the service user (readable, not writable, by the daemon), and whether the loader should check ownership. This touches invariant 2's wording.
  - How a human presents the passphrase to a running daemon for a loosening change (rule 8), or a decision that a restart remains the only way.
  - Peer credentials for macOS and Windows named pipes (#16), and behaviour across user namespaces.
  - A startup or `status` statement of which deployment shape is in use, so "no boundary" is visible to the operator.
- Revisit when the first operator-channel ADR is drafted, and again if a deployment needs more than one operator account.
