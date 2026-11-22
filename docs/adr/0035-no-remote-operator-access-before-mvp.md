# ADR-0035: No remote operator access before MVP

- **Status:** Proposed (the founders accept)
- **Date:** 2026-11-21

## Context

Issue #44 asks whether the operator may reach a running `zenvoyd` from another machine: to watch it, pause it or change it. ADR-0018 left that question open. Its rule 12 says remote operator access "is the subject of a separate ADR (#44)" (`docs/adr/0018-principals-and-local-channels.md:92`), and its list of follow-ups names it again (`0018:154`). This ADR answers it for the period before MVP.

The repository does not define MVP (grep for "MVP" in `docs/`, `README.md` and `CLAUDE.md`, 2026-11-21: no match). The roadmap lists the first release tag as waiting for the maintainer (`docs/roadmap.md:92`). In this ADR, "before MVP" lasts at least until that tag, and until the founders record that MVP is reached. It does not end by itself: only a later ADR that supersedes this one can allow a remote channel.

What the repository says and does today (read at `origin/main` `33ea803`, 2026-11-21):

- **The daemon has one listener, and it is local.** `zenvoyd run` starts one server, the agent API (`crates/zenvoyd/src/main.rs:512-517`). On Unix it is a Unix domain socket (`crates/zenvoyd/src/ipc.rs:590`), and a mode with world bits is refused (`ipc.rs:575`). On Windows it is a named pipe created with `reject_remote_clients(true)` (`ipc.rs:602`, `ipc.rs:613`). The agent API has two methods, `pay_and_fetch` and `status` (ADR-0011, amendment of 2026-11-20 for issue #79, `0011:119-126`).
- **No product code listens on the network.** Under `crates/`, `TcpListener` appears only in tests: the test module of `crates/zenvoyd/src/http.rs` (which starts at line 568; uses at `http.rs:694` and `http.rs:2051`), `crates/zenvoyd/tests/no_secret_leak.rs:321` and `:437`, and `crates/zenvoyd/tests/unlock_readiness.rs:156` (grep, 2026-11-21).
- **Every network connection the daemon makes is outbound**: to lightwalletd and to merchants (`docs/adr/0013-tor-transport.md:10-14`).
- **Tor is client only.** The `tor` feature of `zcash_client_backend` 0.25.0 enables `arti-client/onion-service-client` (`0013:20`; line 117 of that crate's `Cargo.toml` in the local cargo registry, read 2026-11-21). `Cargo.lock` holds `tor-hsclient` (`Cargo.lock:6305`) and no `tor-hsservice` package (grep, 2026-11-21). The daemon may connect to a `.onion` lightwalletd (`0013:34`). It cannot host an onion service with the current dependency features.
- **No OHTTP code or crate.** No file under `crates/` and no package in `Cargo.lock` matches `ohttp` (grep, 2026-11-21).
- **The operator acts locally, in four ways** (`0018:68-71`):
  - The operator CLI on the daemon's files. Commands that loosen or unlock read the passphrase.
  - SIGUSR1 to a running daemon engages the kill switch (`main.rs:849-870`; `docs/adr/0012-isolated-reference-deployment.md:25`). Under systemd it is sent with `systemctl kill` as root (`docs/adr/0014-systemd-unlock.md:41`).
  - The unlock hand-off at start: a root-only socket under systemd (`0014:36-40`), or `docker attach` to the daemon's TTY under Compose (`docs/adr/0016-docker-deployment.md:25-26`).
  - Resume requires stopping the daemon and running `zenvoyd resume` with the passphrase (`0012:25`).
- **Compose publishes no port.** `deploy/docker/compose.yaml` has no `ports:` key (grep, 2026-11-21). The example agent container has no network at all (`compose.yaml:108`).
- **The systemd unit does not forbid a listener.** It allows `AF_INET` and `AF_INET6` (`deploy/systemd/zenvoyd.service:91`), because the daemon must reach lightwalletd and merchants. The absence of a network listener is a property of the code today, not of the unit.
- **Earlier decisions already point this way.** ADR-0003: "No TCP listener by default" (`docs/adr/0003-os-level-isolation.md:17`). ADR-0011: "No TCP listener" for the agent API (`0011:20`), and loopback TCP rejected because any local user, process or browser can reach it (`0011:40`). ADR-0012 rejected "A remote control socket for pause/resume" (`0012:35`). ADR-0018 requires any operator channel to be a Unix socket with no TCP listener (rule 2, `0018:80`) and reachable only from the same host and kernel (rule 12, `0018:92`). ADR-0018 keeps the rejection of a remote control channel in force (`0018:100`).
- **The threat model has no remote party.** Its actors are the hijacked agent, the merchant, the network observer, the malicious dependency and the operator (`docs/threat-model.md:16-24`). Attack A12, an agent reaching an operator channel, is at Design with no channel and no code (`threat-model.md:41`).

## Decision

### 1. No remote operator channel before MVP

Before MVP, `zenvoyd` exposes no channel through which a party that is not on the same host and kernel can observe, control, unlock or configure it. In particular, the daemon has none of these:

- **A network listener.** No TCP or UDP socket in the listening state, on any address, loopback included. This applies to the agent API and to any operator channel.
- **An onion service.** The daemon hosts no Tor onion service, with or without client authorization.
- **An OHTTP endpoint.** The daemon is neither an Oblivious HTTP gateway nor a client that receives commands through an OHTTP relay.
- **A command-carrying push or poll.** No outbound connection whose answer the daemon treats as a command or as configuration: no webhook it polls, no push or notification service it subscribes to, no message queue, chat bot or relay it reads from. Answers from lightwalletd and from merchants stay data for the wallet and for the payment flow. They never change policy, the kill switch, the keystore or the daemon's options.
- **A remote unlock.** The passphrase reaches the daemon only through the local hand-offs of ADR-0008, ADR-0014 and ADR-0016. ADR-0018 rule 8 already keeps it off any socket channel (`0018:88`).

"Remote" means reaching the daemon over a network. A process on the same host, in another container on the same Docker host, or in a shell the operator opened over SSH reaches it through the local kernel. Rule 12 of ADR-0018 already covers that case (`0018:92`), and section 2 below says what it may do.

### 2. What stays allowed

- **The operator CLI** on the daemon's files, as root or as the service user (`0018:68`).
- **Signals** from root or the service user: SIGUSR1 engages the kill switch (`main.rs:849-870`).
- **The unlock hand-offs** of ADR-0014 and ADR-0016.
- **A future local operator socket**, only under the rules of ADR-0018 section 3 and only after its own ADR (`0018:71`, `0018:77`).
- **The operator's own SSH session** to the host. `zenvoyd` neither ships nor configures SSH. The deployment's SSH configuration governs it. The daemon cannot tell a command typed in an SSH session from one typed at the console, and this ADR does not ask it to (`0018:92`). A shell reached over SSH has exactly the authority of the account it logs in to.
- **Outbound connections** to lightwalletd and to merchants, over clearnet or Tor (ADR-0013), as today.

### 3. The order in which a remote channel could be considered later

A remote operator channel may be proposed only after all of these hold, in this order:

1. **MVP is reached**, as section "Context" defines it.
2. **The local operator channel exists.** Its ADR is accepted and its code has landed. Each rule of ADR-0018 section 3 has a test, including the kernel peer check (rule 4) and the refusal to open where that check cannot be trusted (rule 5). A remote channel builds on the local channel. It never comes first.
3. **The threat model has a remote actor.** `docs/threat-model.md` gains an actor for a party that reaches the daemon over the network, with its assumed capability and rows for its attacks, before any design is written.
4. **A separate ADR supersedes this one.** It must state at least:
   - the transport, and what it reveals to a network observer and to any relay or third party in the path;
   - how the client authenticates, where its credential is stored, and why the agent's account cannot read that credential;
   - that a remote request reaches only the local operator channel's method table, so it can do nothing a local operator-channel request cannot: observe, pause, and apply a tightening. It never resumes, loosens policy, unlocks, spends or carries the passphrase (ADR-0018 rules 6 to 10, `0018:86-90`);
   - replay protection, rate limits, and what happens when authentication fails (the channel stays closed; payments are not affected);
   - that it is off by default and enabled only by an explicit operator choice, the way mainnet is (CLAUDE.md, invariant 6).
5. **The channel is audited.** An external review covers it before any document describes it as restricted to the operator (`docs/AUDIT.md` gains it in scope).

## Alternatives rejected

- **A TCP listener with TLS and a token or a client certificate.** It is the simplest way to reach the daemon from a phone or a laptop. It also makes the daemon reachable by every host that can route to it, so any bug in the TLS, HTTP or parsing code runs before authentication, from the network. The credential lives in a file on the client device, outside the boundary ADR-0003 draws. An open port also shows a scanner that a wallet daemon runs there. On loopback, any local process can connect, including the agent (`0011:40`).
- **A Tor onion service with client authorization.** It needs no open port and hides the host's IP address. It makes the daemon reachable from anywhere on the Tor network by anyone who holds the address and a client key, and that key is a file on the operator's device. It also needs the onion-service crates of Arti, which the tree does not contain today (`Cargo.lock`, no `tor-hsservice`); their size is not measured (UNVERIFIED). The Tor transport of ADR-0013 was chosen to hide the daemon's own traffic, not to accept connections.
- **Oblivious HTTP (RFC 9458).** It hides the client's address from the gateway through a relay. The daemon would either act as a gateway, which is a listener reached through the relay, or poll a relay, which is a command source. Either way a relay operator joins the control path, and the gateway's key configuration has to be distributed and rotated. No OHTTP crate has been reviewed for this project (UNVERIFIED which ones are maintained).
- **A command-carrying push** (a webhook the daemon polls, a push service, a chat bot, a message queue). It works behind NAT and opens no port. It moves command authority to whoever controls that service or the account on it. It turns an outbound connection into an inbound command path, parsed by the trusted process. And where the agent's host can reach the same service, the agent can try to send commands through it.
- **Operator commands through the agent API, relayed by the agent.** One channel instead of two. ADR-0011 (`0011:27`) and ADR-0018 (`0018:73`) keep operator methods off the agent socket. A hijacked agent would then hold the relay.
- **A remote channel built now, behind a flag that is off.** It would be ready when needed. A flag that is off is still code in the trusted process, shipped and not exercised by default. Nothing before MVP needs it, and section 3 shows that its preconditions are not met.
- **Remote unlock.** It would allow restarts without a person at the host. It puts the passphrase on a network path, which invariant 1 and ADR-0018 rule 8 forbid. ADR-0014 also rejected an unattended unlock (`0014:46`).

## Security and privacy trade-offs

- **What this protects.** With no remote channel, an attacker on the network has no way into the daemon's control surface. The daemon's inbound surface stays the agent socket (local, file permissions, ADR-0011 and ADR-0017) and signals from root or the service user. A parsing bug in that surface is reachable only from the host.
- **What it costs.** The operator needs a shell on the host to pause, read status or resume. Away from the host, that means SSH. An operator who sees an attack from a phone with no SSH client cannot stop it. Pause is as fast as the operator's path to a shell. Budgets, caps and the rate limit still bound what a hijacked agent can spend in the meantime (`threat-model.md`, A4).
- **SSH is outside this project.** Its configuration, keys and hardening belong to the deployment. A compromised SSH login is a local compromise of the account it reaches. If that account is root or the service user, it is out of scope, like root (`0003:30`, `0012:39`). An agent that holds an SSH key to such an account has a path to root, which the deployment requirement forbids (`0012:6`, `0018:53`).
- **The rule is enforced by the code, not by the kernel.** No listener exists, but the unit allows `AF_INET` and `AF_INET6` (`zenvoyd.service:91`), and no test checks that a running daemon holds no listening network socket. A dependency that opened a listener would not be stopped by the unit. A kernel-level guard, such as systemd's `SocketBindDeny=` (UNVERIFIED: not tested on systemd 259 here), and a test are follow-ups. Until both exist, this ADR is a design rule, not a tested claim.
- **No new metadata leaves the host.** The daemon talks only to lightwalletd and merchants, as ADR-0013 describes. A remote channel would have added a third destination and a link between the daemon and the operator's device.

## Consequences

- No code changes. `docs/INVARIANTS.md` is not changed: this ADR adds no test. `docs/threat-model.md` is not changed: it lists no remote operator access as open, and A12 (`threat-model.md:41`) stays about the local channel.
- ADR-0018 rule 12 and its follow-up list now point here, and so does ADR-0012's rejected remote control socket.
- Follow-ups if this ADR is accepted:
  - A test that a running daemon holds no listening TCP or UDP socket.
  - Evaluate a kernel-level bind restriction in `deploy/systemd/zenvoyd.service` and a matching `zenvoyd doctor` check.
  - Outbound operator notifications that carry no command (an alert when the kill switch engages, for example) are not decided here. They send payment metadata off the host and need their own decision.
- Revisit when MVP is reached and the local operator channel of ADR-0018 has landed, or earlier if a deployment cannot be operated without remote pause.
