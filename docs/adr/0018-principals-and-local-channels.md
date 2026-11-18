# ADR-0018: Principals and local channels (agent, operator, service user)

- **Status:** Proposed
- **Update 2026-11-18:** the Compose daemon now runs as uid and gid 10499, with group 10500 owning only the setgid socket directory, and the compose.yaml line numbers changed ([ADR-0020](0020-compose-hardening.md)). Where this text says uid 65532 or cites `compose.yaml:32/37/44/48`, read the current file; the own-uid follow-up is done.
- **Date:** 2026-11-13

## Context

ADR-0003 separates two OS identities: the agent and the daemon. Every ADR since then also uses the word "operator", but none says which OS account the operator is. Issue #45 asks for that definition before any operator socket, live view, policy reload or desktop client is designed.

What the repository says and does today (read at `origin/main` `69ba067`, 2026-11-13):

- **The operator has no account of its own.** ADR-0012 lists it as "root / operator" (`docs/adr/0012-isolated-reference-deployment.md:19`). The threat model has four actors and none is the operator (`docs/threat-model.md:14-19`). The glossary defines the operator as a human role, not an OS identity (`docs/GLOSSARY.md:7`).
- **Local authorization is file permission only.** The agent socket is bound and then given its mode (`crates/zenvoyd/src/ipc.rs:532-533`); world bits are refused (`ipc.rs:517-521`). The accept loop discards the peer address and never asks the kernel who connected (`ipc.rs:502-503`). No file under `crates/` calls `peer_cred`, `SO_PEERCRED` or `getpeereid` (grep, 2026-11-13).
- **The daemon has one listener.** `zenvoyd run` starts one server, the agent API (`crates/zenvoyd/src/main.rs:354-358`). It has three methods and everything else is "unknown method" (`ipc.rs:115-120`). No non-test code under `crates/` uses `TcpListener` (the only use is a test fixture, `crates/zenvoyd/src/http.rs:296`).
- **The operator acts in three ways today**, all outside the agent API:
  - CLI commands that read the passphrase: `pause` and `resume` (`main.rs:561-576`), `ledger reset` (`main.rs:540-560`), `split` (`main.rs:447-450`). `pause`, `resume` and `split` open the guard, which takes the ledger's exclusive lock (`crates/zenvoy-guard/src/ledger.rs:164-178`), so they fail while a daemon runs. Operator commands are meant to run only with the daemon stopped.
  - A signal to a running daemon: SIGUSR1 engages the kill switch (`main.rs:635-657`). The kernel decides who may send it; the daemon does not check the sender.
  - The start itself: the passphrase is read at start (`main.rs:285-289`); under systemd it arrives through `unlock-service`, which creates its socket directory 0700, refuses it unless it is 0700 and owned by the caller, and only then binds (`main.rs:782-800`). That command takes the caller's uid from the owner of `/proc/self` (`main.rs:832-837`).
- **Policy is read once per process.** `open_guard` loads the file and records its hash in the ledger (`main.rs:701-712`). The loader refuses a group- or world-writable file (`crates/zenvoy-guard/src/policy.rs:82-89`). There is no reload: a policy change needs a restart, and a restart needs the passphrase.
- **Accounts per deployment shape:**

| Shape | Service user | Agent | Operator today |
|---|---|---|---|
| systemd unit | `zenvoy` (`deploy/systemd/zenvoyd.service:20`), primary group `zenvoy-agents` (`:24`), `UMask=0077` (`:37`) | any member of `zenvoy-agents`; socket 0660 (`:25`) in a 0750 directory (`:34-35`) | root (`:3`, `:9`) |
| Demo host | `zenvoy`, nologin (`demo/setup-isolation.sh:21`); data dir 0700 (`:28`, `:36`); policy `zenvoy:zenvoy` 0600 (`:59-60`) | `agent`, in `zenvoy-agents` (`:22-23`); socket dir 2750 (`:29`) | root, which runs commands as `zenvoy` |
| Docker Compose | uid 65532, gid 10500 (`deploy/docker/compose.yaml:32`); data volume not shared (`:37`) | uid 10001, gid 10500, socket volume only (`:44`, `:48`) | whoever controls the Docker daemon (ADR-0016) |
| Default, one account | the user who runs `zenvoyd run`; socket 0600 (`main.rs:94`) inside the 0700 data dir (`ipc.rs:98`, `main.rs:752-759`) | the same account | the same account |

A proposal for an operator interface (live view, pause from that view, later a policy reload and a list of refused requests) is under discussion. It needs a channel that carries what the agent must not read (payment history is an asset in the threat model, `docs/threat-model.md:10`) and that can change the daemon's state. ADR-0012 rejected a control socket (`0012:33`). This ADR settles who the parties are and what any such channel must satisfy. It adds no channel and no code.

External facts used below:

- Linux `SO_PEERCRED` returns the peer's pid, uid and gid as they were when the peer called `connect(2)` (unix(7) man page as installed on Ubuntu 26.04, read 2026-11-13).
- tokio exposes it as `UnixStream::peer_cred()` (`tokio-1.54.1/src/net/unix/stream.rs:981`; version from `Cargo.lock:5560`). Using it needs no new crate and no `unsafe` in this workspace, which forbids `unsafe` (`Cargo.toml:57`).
- The kernel translates the peer's uid into the user namespace of the process that reads it. Checked 2026-11-13 on Linux 6.18.40.1 (WSL2) with `unshare` from util-linux and `getsockopt(SO_PEERCRED)` from Python, host uid 1000:

| Server | Client | Server sees peer uid |
|---|---|---|
| initial namespace | root inside `unshare -r` | 1000 (the real host uid) |
| inside `unshare -r` (host uid 1000 mapped to 0) | host uid 1000 | 0 |
| inside `unshare -U` (no mapping; its own uid reads 65534) | host uid 1000 | 65534 |

  `/proc/sys/kernel/overflowuid` was 65534 and `/proc/self/uid_map` in the initial namespace was `0 0 4294967295`. This was not run through tokio's `peer_cred` nor with rootless Podman or Docker.

## Decision

### 1. Three principals

| Principal | What it is | OS identity | Trust |
|---|---|---|---|
| **Agent** | The LLM-driven process and everything it starts | An unprivileged account that is not the service user and not an operator account, and that has no path to root or to the service user: no sudo rights, and not a member of groups that grant root (such as `docker`, `lxd`, `disk`) or that read the service's logs (such as `adm`, `systemd-journal`). Its whole authority is permission to connect to the agent socket | Untrusted. Assumed hijacked, with a shell |
| **Service user** | The account `zenvoyd` runs as. It owns the keystore, policy, ledger and wallet DB | A dedicated system account with no login (`zenvoy`, or uid 65532 in the image) | Trusted to run the daemon. Not a human; nobody works as this account interactively |
| **Operator** | The human who owns the funds, holds the passphrase and writes the policy | **Today:** root on the host (or control of the Docker daemon), acting directly or as the service user. **Target:** a distinct OS account, named in the daemon's start configuration (section 3, rule 4), that is neither the agent's account nor a member of the agent socket's group | Trusted. The passphrase is the proof that a human is present; the OS account alone is not |

Three consequences are part of the decision:

- **The passphrase and the account are separate credentials.** An operator account authorizes observing and tightening. Anything that loosens what the daemon will pay needs the passphrase as well. The passphrase at restart proves a human started the daemon; it does not show or approve the policy contents. What keeps the agent from loosening policy is the file's permissions (tested in the attack demo); what keeps an operator account from loosening it is that the channel only applies tightenings.
- **A deployment where two principals share an account has no boundary between them.** In the default single-account shape the agent can read the ledger, edit the policy file and signal the daemon. No ADR, document or tool output may describe that shape as separated, and no operator channel changes it.
- **The operator channel does not open in a shape with no boundary.** The daemon refuses to open it, rather than opening it with a warning, when it can tell that the agent shares an account with the service user or the operator: the agent socket is owner-only (mode 600, the default, `main.rs:94`), so the only account that can use the agent API is the daemon's own; or a configured operator uid owns the agent socket or its directory, or has the agent socket's group as its primary or a supplementary group (resolved through the system's user database at start, not only `/etc/group`). While the channel is open, the daemon also reads the peer uid of every agent-socket connection; if one is on the operator list or is the daemon's own uid, it closes the operator channel, refuses to reopen it until restart, and reports why. The daemon cannot detect an agent that runs under an operator account and never uses the agent socket; section 1 forbids that shape and the deployment must prevent it. The desktop case, where the human's login account is also the agent's account, therefore gets no operator channel under this ADR. The signal and the operator CLI keep working there as today.

### 2. Channels

| Channel | Who may use it | Carries | Status |
|---|---|---|---|
| Agent socket (ADR-0011, ADR-0017) | Agent | `pay_and_fetch`, `check`, `status` | Exists. Unchanged |
| Operator CLI on the daemon's files | Operator, as root or the service user | Everything that needs the passphrase: init, backup, run, pause, resume, ledger verify, ledger reset, split, send | Exists. Unchanged |
| Signal to the daemon | Operator, as root or the service user | One bit: pause (SIGUSR1) | Exists. Unchanged |
| Unlock hand-off (ADR-0014 socket, ADR-0016 TTY) | Operator | The passphrase, once, at start | Exists. Unchanged |
| Operator socket | Operator | See section 3 | **Does not exist.** Needs its own ADR before any code |

The agent socket never gains an operator method. ADR-0011's list of methods the agent API does not have (unlock, change policy, pause/resume, export keys, pay an arbitrary address) stays in force for the agent socket. Its clause "those exist only as operator CLI commands requiring the passphrase" (`0011:19`) is amended when an operator channel is accepted: pause (already possible by SIGUSR1 without the passphrase) and a tightening reload may also come from the operator socket. Likewise ADR-0003's "the only channel" and "policy changes … exist only on the operator CLI" (`0003:13-14`) describe the agent-facing channel; a tightening reload applies a file written under file permissions and adds no new writer. Invariant 2's "IPC/API surface" means the agent's surface; the operator-channel ADR updates the wording in CLAUDE.md and docs/INVARIANTS.md together with its tests.

### 3. Rules for any future operator channel

A later ADR may add an operator channel only if it meets all of these. Each rule needs a test, run as the agent user where that applies, before the channel is described as restricted to the operator.

1. **A separate socket in a private directory.** Its own path, listener and closed method table. It is never the agent socket, and it shares no handler, connection slots, rate budget or accept loop with the agent API (ADR-0017); a flood on the agent socket must not delay an operator pause. The daemon refuses to open the channel if the operator socket's directory is the agent socket's directory, contains it or lies inside it (compared after resolving symlinks, by device and inode); if that directory is a symlink, is not owned by the daemon's own uid or has any group or other permission bits; or if any ancestor directory is writable by an account other than root or the service user.
2. **Unix domain socket only.** No TCP listener, no HTTP page on loopback, no abstract-namespace socket. A loopback port can be opened by any local process, including the agent and a browser the agent drives; ADR-0011 rejected it for the same reason.
3. **Restrictive first.** Mode 0600, owned by the service user. No other account can connect at any moment: the daemon verifies the directory of rule 1 before binding (as `unlock-service` does, `main.rs:782-800`), then binds inside it and sets mode 0600, so nothing else can reach the socket between `bind` and `chmod`. The daemon does not change its process umask to get there (the umask is process-wide and the daemon is multi-threaded). The current agent-socket code binds first and sets the mode after (`ipc.rs:532-533`) and relies on the umask and the directory to cover that moment. Group access (an operators group) is a later, explicit step with its own decision, and that group is never the agent socket's group.
4. **Kernel peer check on every connection.** After `accept`, the daemon reads the peer credentials (`SO_PEERCRED` on Linux) and compares the uid with a closed list fixed at start: the daemon's own uid and any operator uid named in the start configuration. uid 0 is not accepted by default; root connects as the service user. A connection whose uid is not on the list is closed before any byte is read. File mode and peer check must both pass; neither replaces the other. If the credentials cannot be read, the connection is closed.
   - The operator uids come only from the daemon's command line (written by root, as in the systemd unit) or from a file under the same protection as `policy.toml`: owned by the service user or root and not group- or world-writable, both checked before it is read. They never come from an environment variable, the agent socket, the operator socket itself, or any path the agent's account or group can write. The daemon logs the accepted list at start.
   - The daemon's own uid comes from the kernel, not from the owner of a `/proc` entry, which reads as root for a non-dumpable process (proc(5); not tested here): either the owner of the socket the daemon itself has just created, or a `getuid` call through a vetted crate (the workspace forbids `unsafe`).
5. **Fail closed where the peer check cannot be trusted.** On a platform or build without a kernel peer-credential call that this project has tested, the daemon does not open the operator channel at all. The first version is Linux only. macOS and Windows get no operator channel until they have their own decision and evidence (#16). The same holds for user namespaces. The daemon opens the operator channel only when it runs in the initial user namespace (`/proc/self/uid_map` is the identity map `0 0 4294967295`). Inside any other user namespace, uid 0 and the daemon's own uid can belong to an unprivileged account outside it, and every peer whose uid is not mapped appears as the overflow uid (`/proc/sys/kernel/overflowuid`, 65534 by default). The overflow uid is never accepted, and the daemon refuses to open the channel if its own uid or a configured operator uid equals it. A namespaced deployment (rootless containers) gets an operator channel only through its own decision and test.
6. **Observe, pause, and apply a tightening.** The channel may return operator-level state (status, usage against budgets, recent decisions), may engage the kill switch, and may ask the daemon to re-read the policy file under rules 7 and 9. Nothing else. Pause records a fixed reason string and the peer uid read from the kernel, never client text. Pause over the channel takes effect in the daemon's memory at once and holds even if it cannot be recorded; the reply says whether it was recorded. A pause request never waits behind agent requests or the wallet task.
7. **Tighten at once, loosen with the passphrase.** A change that can only reduce what the daemon pays (pause, a lower cap, a removed domain) may take effect at once. A change that could let the daemon pay more, or pay someone else (resume, a higher cap, a new domain or payee pin), requires the passphrase. Tightening is defined field by field: a new policy tightens only if no cap, budget or rate is higher, every domain it lists was already listed with the same payee, and `network` is unchanged. Everything else is loosening, including any change the daemon cannot prove to be tightening. The comparison is one function in `zenvoy-guard` (`Policy` vs `Policy`). It destructures every field, so a new policy field fails to compile until its ordering is decided. A refused reload leaves the running policy in force, and operator-level status reports that the file differs from the running policy until a restart.
8. **The passphrase never crosses the channel.** Invariant 1 forbids secrets in IPC payloads. This ADR does not decide how a human presents the passphrase to a running daemon. Until a later ADR does, loosening happens the way it does today: stop the daemon, change the file, start it again with the passphrase. A channel that receives a loosening request refuses it.
9. **No policy content over a socket.** A reload request carries no rules. The daemon re-reads the policy file from disk through the same loader as at start (`Policy::load_with_hash`), and the change is recorded in the ledger as today. A reload reads the file once, computes its SHA-256, classifies and applies exactly those bytes, and records that hash. A file that does not load leaves the current policy in force and is reported. Only an explicit operator request triggers a reload: never a signal or a file watch. Write authority stays where the attack demo already tests it: the file's permissions.
10. **No spend and no approval.** The channel has no method that pays, sends, splits, approves a pending payment, or turns a request into a policy entry. Every spend still enters through the agent API or the operator CLI and passes the guard (invariant 4).
11. **Anything the agent caused is untrusted input.** Hosts, URLs, amounts, addresses and error text that reach an operator view came from the agent or a merchant. They are bounded, escaped for the terminal (as ADR-0017 does for logs), never free text chosen by the agent, and never offered as a ready-made rule. A list of refused requests is a way for a hijacked agent to ask the operator to allowlist an attacker. A refusal for a host that is already pinned (a different payee, or another network) never appears as a candidate change; it is shown as a possible attack. Hosts are shown with the registrable domain marked, and a host one edit away from an allowlisted host is flagged. Any list of such requests has a fixed size, keeps the oldest entries and counts the ones it dropped.
12. **No remote access.** The channel is reachable only from the same host and kernel. Remote operator access is the subject of a separate ADR (#44). The peer check cannot tell a local client from one forwarded over the operator's own SSH session; that access is the operator's, and the deployment's SSH configuration governs it.
13. **The client checks the daemon too.** An operator client connects only to a fixed path set by root-owned configuration; no flag, environment variable or file in the operator's home chooses it. Before sending any byte it reads the server's peer credentials and refuses unless the uid is the service user's. A client that cannot read them does not connect.

### 4. What this supersedes or amends, and what stays

Superseded when this ADR is accepted:

- **ADR-0012, the "root / operator" row of the principal table** (`0012:19`). The operator is the principal defined in section 1. Root remains how the operator acts in the systemd and demo deployments today.
- **ADR-0012, the rejected alternative "A remote control socket for pause/resume: more attack surface than a signal for one bit of state"** (`0012:33`), as far as it rules out a *local* operator socket. A local operator socket is no longer rejected in principle; it is permitted only under the rules of section 3 and only after its own ADR. The rejection of a *remote* control channel stays (#44).

Scoped by this ADR, and amended in text by the operator-channel ADR when one is accepted (section 2):

- **ADR-0011:19, last clause** ("those exist only as operator CLI commands requiring the passphrase"). It holds for unlock, resume, key export and any loosening. Pause and a tightening reload may also come from an operator socket.
- **ADR-0003:13-14** ("The only channel is a local IPC endpoint"; "Policy changes, unlock and key operations exist only on the operator CLI"). Both describe the agent-facing channel.
- **Invariant 2** ("The IPC/API surface exposes no command that changes limits, allowlists, or pins"). The surface meant is the agent's. This ADR does not edit CLAUDE.md or docs/INVARIANTS.md; the operator-channel ADR changes that wording together with its tests.

Unchanged:

- The deployment layout, the daemon options, the demo merchant and the demo script.
- SIGUSR1 as the kill switch of a running daemon. It stays even if an operator socket is added, because it needs no listener.
- "Resume requires stopping the daemon and `zenvoyd resume` with the passphrase."
- The limits in ADR-0012's trade-offs section: it "does not hold against root, or an agent in the `zenvoy` group, or a kernel compromise" (`0012:37`).

Until an operator-channel ADR is accepted and its code lands, the signal is still the only control over a running daemon, and nothing in the product behaves differently because of this ADR.

## Alternatives rejected

- **Leave the operator undefined and add the socket with file permissions only.** This is the smallest change. A mode bit is one `chmod`, one umask or one packaging mistake away from wrong, and the daemon would not notice: it never learns who connected. The channel carries payment history and a state change, so an unnoticed mistake is a confidentiality and availability loss.
- **Operator methods on the agent socket, gated by peer uid.** One listener and one path to deploy. It puts the operator method table in the process path that parses agent input, and a single wrong branch hands operator methods to the agent. It also makes the agent socket's group the place where operator access is decided, and it puts the operator's pause behind the connection slots and rate budget a hostile agent can exhaust (ADR-0017). Two sockets keep the method tables closed and separately testable.
- **An HTTP page or TCP port on loopback with a token.** Easiest for a desktop client and a browser. Any local process can connect, so the kernel's uid check is replaced by token handling, the token must live in a file the client reads (the agent's account, on a desktop), and a browser brings DNS rebinding and cross-site requests. Rejected in ADR-0011 for the agent API; the operator channel is the more valuable target.
- **The operator is always root; no separate account.** Matches the systemd deployment as it is. It makes every view of the daemon a root session, which pushes operators toward running viewers and clients as root. It also has no answer for Docker, where "root" is control of the Docker daemon. The model keeps root as today's practice and names a distinct account as the target.
- **Accept uid 0 on the peer check by default.** Convenient: root is today's operator. A uid 0 peer is not always root-equivalent: Compose drops all capabilities (ADR-0016), so uid 0 in another container cannot read the daemon's 0700 data directory yet would pass a uid 0 check, and inside a user namespace uid 0 can be an unprivileged account outside it (Context). It would also admit any root-run service that can be steered into connecting to a path. Leaving it out costs root one command (`runuser -u zenvoy -- …`, the way the demo already runs the daemon).
- **Take the operator uid list from the environment, or from a file in the operator's home.** Simplest to configure. The list is the value the peer check trusts; a source the agent's account can write lets the agent add its own uid, and environment variables are already excluded for secrets (invariant 1).
- **The operator is the service user (log in as `zenvoy`).** No new account. Any program the operator runs for viewing would then hold the service user's authority: read the keystore file, write the policy, append to the ledger file. The service account stays without a login.
- **Open the operator channel in a shape with no boundary, with a warning.** It would give the single-account desktop a live view, and the agent would gain nothing it lacks there (it can already read the ledger and signal the daemon). A warning is text a client can drop, the channel's rules could not be tested in that shape, and an "operator" view the agent can equally reach or impersonate invites the operator to trust it. Refusing keeps the channel closed in every shape the daemon can recognize as having no boundary; the one it cannot recognize (an agent running under an operator account) is excluded by section 1, not by the daemon. The cost is real: the largest group of users gets no live view from this design.
- **Open the channel inside user namespaces and map uids.** Needed for rootless containers. The daemon would have to reason about a uid map it does not control; the three cases in Context show the same number meaning different accounts. Deferred to its own decision and test.
- **Passphrase on every operator call instead of an account check.** Strong proof of a human. It would send the passphrase over IPC (against invariant 1) or need an unlock design that does not exist yet, and it would make pause, the one action that must be fast, the slowest.
- **A full control channel (resume, policy content, approvals) behind the peer check.** Most convenient. It moves the authority to loosen from "a human typed the passphrase" to "a process ran under a uid", and on a desktop that uid is where the agent runs.

## Security and privacy trade-offs

- **What the peer check adds, and what it does not.** With a correct 0600 socket in a private directory, the file mode already keeps other accounts out. The peer check covers the case where the mode, the directory or the packaging is wrong, and gives the daemon a uid it can record with a pause. It is not evidence yet: no code exists, so nothing here is tested.
- **Limits of `SO_PEERCRED`.** The credentials are those at `connect(2)`. A process that connects as an operator and then hands the descriptor to another process passes its authority along; the check cannot see that. The pid is not used for decisions, because pids are reused. The returned gid is the peer's single effective gid, not its supplementary groups, so a group-based rule cannot be built on this call alone. That is one reason group access is deferred. Linux's `SO_PEERGROUPS` is said to return supplementary groups (UNVERIFIED: not in the man pages on the host used, kernel source not read); tokio 1.54.1 does not expose it, and calling it needs `unsafe` or a new crate. That is the other reason.
- **Containers.** Peer uids are numeric. Without user namespaces, uid 65532 in another container is the same uid to the kernel. In the Compose deployment the control is that the operator socket is not on a volume the agent container mounts; the peer check adds little here: 65532 is the default uid of every distroless `nonroot` image, so another container can share the daemon's uid. Giving the daemon image a uid of its own is a follow-up of the operator-channel ADR. Across user namespaces the kernel translates the peer's uid into the reader's namespace (Context); the channel's ADR must repeat that check as a test. Rule 5 therefore keeps the channel closed inside user namespaces.
- **Who is accepted.** The service user is always accepted: it can already read every file the channel would describe. Root is not listed: it can act as the service user, and in containers a uid 0 peer is not root-equivalent.
- **Pause is safe for funds and costly for availability.** Whoever reaches the channel can stop all payments until a human resumes with the passphrase. That is the price of a pause that needs no passphrase; it is accepted because a pause cannot move funds.
- **Observation is the sensitive part.** Usage, hosts and decisions are payment metadata. Every account added to the accepted list can read them.
- **The desktop case gets no channel.** Where the human's login account is also the agent's account, the shape has no boundary (section 1) and the operator channel stays closed. A live view for that shape needs a deployment in which the agent runs under another account or in a container, which is packaging of the agent, not a rule of this channel.
- **The service user can write its own policy.** The policy file is owned by the account the daemon runs as (`demo/setup-isolation.sh:59-60`). Another process running as the service user can rewrite the file. Under rule 7 a reload can only apply a tightening, so a loosened file still waits for a human restart. Compromise of the service account is out of scope in the threat model. Whether that restart should show the policy diff, and whether the file should be owned by another account, are follow-ups.

## Consequences

- The operator-channel ADR (socket path, owner and mode per deployment, method table, reload semantics, pending requests, any client) can now be written against fixed terms. It will amend ADR-0003 and ADR-0011 as section 4 says, ADR-0014 (unit: a 0700 operator directory, not the agents' `RuntimeDirectory`) and ADR-0016 (Compose), and it must bring the tests named in section 3.
- `docs/threat-model.md` gains the operator as an actor and one Design row for an agent reaching an operator channel. Further attacks against the operator (a view fed by a hijacked agent) get rows when the channel is designed.
- `docs/INVARIANTS.md`, `docs/AUDIT.md` and `docs/API.md` are not changed by this ADR: it adds no guarantee and no test.
- Follow-ups if this ADR is accepted (existing issues where one applies):
  - A statement at start and in `status` of which deployment shape is in use, and a check of the account preconditions of section 1 (#34, #31).
  - Whether the policy file should be owned by an account other than the service user (readable, not writable, by the daemon), and what the loader should require of its owner. This touches invariant 2's wording.
  - When the policy hash at start differs from the last one recorded in the ledger, the daemon shows what changed and does not pay until the operator confirms that hash (for example, by typing its first 8 characters or passing it as an argument).
  - How a human presents the passphrase to a running daemon for a loosening change (rule 8), or a decision that a restart remains the only way.
  - Peer credentials for macOS and Windows named pipes (#16).
  - A uid of its own for the daemon image, and an operator channel for namespaced (rootless) deployments.
  - Remote operator access (#44).
- Revisit when the first operator-channel ADR is drafted, and again if a deployment needs more than one operator account.
