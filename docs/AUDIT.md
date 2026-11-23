# Audit guide

For external security reviewers. It covers what to review, where the risk concentrates, what we already claim with evidence, and what we know is weak. Status as of 2026-11-11, `main`.

## 1. What the system promises

zenvoyd pays HTTP 402 (x402 v2) paywalls with shielded Zcash (Ironwood pool) on behalf of an AI agent. The agent is assumed hostile: prompt-injected, or hijacked with shell access. The central claim is in [threat-model.md](threat-model.md) and [ADR-0003](adr/0003-os-level-isolation.md):

> An agent running as a different OS user, with shell access, cannot read the spending key, change the spend policy, reset the spend ledger, or redirect payments.

The claim holds under a deployment requirement ([ADR-0023](adr/0023-isolation-precondition-and-trusted-artefacts.md)): the agent runs under its own account, separate from the operator's login account, with no path to root (no sudo or doas rights, no control of a container runtime) and no access to the daemon's logs; the daemon, unit and scripts are installed from a tree only root can write; and the host is native Linux, not WSL. Treat a deployment that fails any part as outside the claim. `zenvoyd doctor` (#34, [ADR-0028](adr/0028-deployment-self-test-doctor.md)) is partly built. It reports per check on the platform, on the account part of the requirement (sudo rules included; the sudo answer texts it compares against are not yet verified against a real sudo) and on part of the operator part (the operator's home directory; OPER-04 is registered and not built). It also has checks observed as the agent account in a separate, checked child process. That probe engine starts a child only as root and where `fs.suid_dumpable` is 0 or 2. It has not been run as root on any host: its root-only test is not run yet. It also checks the installed files and socket, who controls the daemon's binary and unit files, the effective unit against the reference unit, and the running daemon against its unit (ADR-0028, decisions 32 to 43); the `systemctl show` formats it reads are partly as recalled. None of these checks has run against a loaded unit. The memory and logs checks are registered and not built (the memory checks are not built yet; LOG-01 waits for PR #85). What it cannot see is listed in ADR-0028 (its trade-offs and residuals) and in the doctor's own "Not covered" block. The doctor has not been run on a native host. The demo scripts refuse the checkable parts: an agent account that is root, has sudo or doas rules, is in a group that reaches root or the logs, or is the operator's account (they print NOT CHECKED when the operator cannot be identified); a binary source, or the scripts themselves, not root-owned or writable by group or other along the path. They do not check where the operator typed the ceremonies.

The six security invariants are in the repository's CLAUDE.md. [INVARIANTS.md](INVARIANTS.md) maps every numbered guarantee (I-xxx) to the tests or live transcripts behind it. Anything marked UNTESTED there is a design goal, not a claim.

## 2. Scope

| Component | Path | Rust LOC (incl. tests) | In scope | Why it matters |
|---|---|---|---|---|
| Keystore | `crates/zenvoy-keystore` | ~300 | **Yes** | age/scrypt encryption of the mnemonic, zeroizing secret types |
| Guard | `crates/zenvoy-guard` | ~1,800 | **Yes** | Every spend decision: policy, payee pinning, budgets, HMAC-chained ledger, kill switch |
| Wallet | `crates/zenvoy-wallet` | ~1,000 | **Yes** | librustzcash integration: recipient checks, transaction building, wallet-DB permissions, Tor transport |
| x402 client | `crates/zenvoy-x402` | ~480 | **Yes** | Strict parsing of untrusted merchant headers, memo binding |
| Daemon | `crates/zenvoyd` | ~20,200 (of which `doctor` ~13,900, tests included) | **Yes** | Agent API (socket), payment flow, merchant fetchers, wallet-owner task, CLI, `unlock-service`, `doctor` (deployment self-test; runs as root and reads account data, rule files, unit files, `systemctl show` and `/proc`; its probe child is the only code that changes privilege; ADR-0028) |
| Deployment | `deploy/systemd`, `deploy/docker` | config | **Yes** | The isolation boundary in practice |
| SDKs / MCP adapter | `sdk/` | ~800 (Py/TS) | Light | Thin clients of the socket API. They hold no secrets and are part of the untrusted side |
| Benchmarks, demo merchant, spikes | `crates/zenvoy-bench`, `demo/`, `spikes/` | — | **No** | Demo or measurement code; it is never on the payment path of a real deployment |

Upstream crates (librustzcash, orchard, Arti, age, rustls, tokio) are out of scope, except for *how we use them*. The pinned versions and the six reviewed advisory exceptions are in `Cargo.toml` and `deny.toml`.

## 3. Trust boundaries

```
 agent (OS user A / container A)        zenvoyd (OS user B / container B)
 untrusted ──── JSON lines over a ────▶ ipc::Api::handle ─▶ flow::Flow::pay_and_fetch
                0600/0660 Unix socket                        │ guard (decide → reserve)
                (never TCP)                                  │ wallet (build, prove, sign)
                                                             ▼
                              merchant (HTTPS, untrusted) + lightwalletd (untrusted), optionally over Tor
 operator (human, root/service user): passphrase on TTY or via unlock-service; edits policy.toml
```

Inputs an attacker controls:
- every byte on the socket (the agent);
- every HTTP response header and body from a merchant, including `PAYMENT-REQUIRED`;
- every response from lightwalletd;
- files in the data dir, but only if the attacker already runs as the daemon user (out of scope; see §6).

## 4. Where to look first (highest risk first)

1. **Spend authorization: no transaction without a guard decision.**
   - In `crates/zenvoyd/src/flow.rs`, `reserve_pay_settle` is the only reserve → pay → settle path: it calls `Guard::evaluate` before `Payer::pay` and settles the `Reservation` token at most once (one left open, e.g. after an uncertain broadcast or a failed ledger write, keeps counting until startup reconciliation). If the commit cannot be written after a payment, `send` prints the txid and exits non-zero. The agent flow (`Flow::pay_and_fetch`) and the `send` CLI in `main.rs` (through `service::OneShotPayer`) both use it. Check that no path reaches `service::pay_once` or `Wallet::build_payment` without it; note splits go through `authorize_build_and_send_split` (which `authorize_internal`s the ceiling before anything is built), and `broadcast` has three call sites only (I-107).
   - In `crates/zenvoy-guard/src/lib.rs`, `Guard::decide` checks, in order: kill switch, HTTPS, host normalization, allowlist, payee pin, non-zero amount, per-call cap, per-resource cap, the wallet cross-check gate (I-034) with the clock floor (`Guard::decision_time` and `Guard::clock_state`: the chain view loaded and `max(clock, ledger's last entry)` within 2 h of it on both sides, ADR-0031, I-161; every other use of the time goes through `Guard::time`, and the chain view reaches the guard only through `service::wallet_view`, which also cuts the wallet window at the guard's clock), rate limit, then the domain and global budgets. `Guard::usage` takes max(ledger, wallet-observed spends plus the reservations written after the view was taken) (I-034, I-100, I-102, I-103; one definition of an open reservation, I-106). Budgets count the price plus the policy's `max_fee_zats` (`Guard::outflow`, I-095); `authorize_internal` counts a split's ceiling the same way (I-098); a split that fails to build is released (I-104). Reserve/internal entries keep the ceiling in an optional field and older entries are read with the current ceiling (`stored_outflow`, I-099, ADR-0019). Startup reconciliation commits an interrupted reservation when a wallet payment has its value and payee, whatever the fee (I-105), and releases one only when the ledger recorded the wallet database it reads before the reservation (`wallet_database` entries, `Guard::reconcile_stale`, I-162, ADR-0032); the wallet record reaches the guard only through `service::observed_spend`.
2. **Untrusted merchant input.**
   - `zenvoy_x402::parse_payment_required` and `select_option`: strict network, asset, amount and address validation, plus the memo-binding rules.
   - `flow.rs` must ignore agent-supplied payment headers (I-054), ask the guard whether the host may be contacted before the first request (I-108), reuse a pending payment instead of paying again until it expires, across restarts (I-053, I-170; the pending-payment store, I-171 to I-174, ADR-0030: its integrity checks and the startup check against the ledger, which removes nothing, are I-171; the sweep task is watched while the agent API serves and its end stops the daemon), record every payment it makes before anything can suspend the paying task (I-174) and treat only a 2xx answer to the paid request as completion (I-109).
3. **Secrets.**
   - `zenvoy-keystore` (`create`, `unlock`, the `Passphrase` and `UnlockedSeed` types).
   - `read_passphrase` and `unlock_service` in `zenvoyd/src/main.rs`.
   - The seed's lifetime inside the `service` task.
   - `Passphrase::write_line_to`, the only path that writes a passphrase out, over a root-only socket (ADR-0014).
   - The adversarial tests are in `crates/zenvoyd/tests/no_secret_leak.rs`.
4. **Ledger integrity.**
   - `crates/zenvoy-guard/src/ledger.rs`: HMAC chain keyed from the seed (`LedgerKey::derive`), `Ledger::open` verification, the exclusive lock, and the fail-closed behaviour when the ledger is missing or corrupt.
   - Format and recovery (ADR-0021, I-114 to I-119): the genesis carries a format number (format 1 ledgers still open; a newer one is refused); an incomplete last line is `TornTail`, a complete bad line is `Tampered`; a failed append poisons the in-process ledger. Operator path: `zenvoyd ledger verify` to check; after a crash that left an incomplete last line, stop the daemon and run `zenvoyd ledger repair` (it keeps a whole entry that only lacks its newline and truncates anything else); `zenvoyd ledger reset --confirm-budget-reset` only to start over, with the daemon stopped. A reset refuses while the daemon holds the lock, never overwrites a backup, and starts paused unless the old ledger was provably not paused (release it with `zenvoyd resume`). After a downgrade, `integrity check failed at line 1: unparseable entry` means a newer format, and the same message on a later line that holds a `wallet_database` entry means a ledger written by a newer zenvoyd (ADR-0032): in both cases upgrade, never reset. Operator commands must run as the data directory's owner (`sudo -u zenvoy zenvoyd ...`) and refuse otherwise. Checkpoint and rotation are not built (#80).
   - Files moved aside (ADR-0021 amendment of 2026-11-20, #83, I-163): no payment, budget or kill-switch decision reads a reset backup `ledger.jsonl.<unix-ts>.bak` or a pending-payment backup `pending.json.<unix-ts>.bak` (made by `pending discard` and `ledger reset`), and zenvoyd never deletes either (today no code path opens the first, and the second is read only once, for its entry count, before the move; an existing one is never overwritten, also when another process creates it between the check and the move: `pending_discard_never_overwrites_a_bak`, `a_backup_that_appears_after_the_check_is_not_replaced`, `ledger_reset_refuses_before_resetting_when_the_pending_backup_name_is_taken`); the operator removes it. `ledger reset` prints the backup's full path and the removal command (systemd: `sudo -u zenvoy rm -- <path>`; Compose: the one-off busybox container in `docs/DEPLOY-docker.md`), or says that no backup was made. Removal works with the daemon running; never remove `ledger.jsonl` or `ledger.lock`. Backups of ledgers written before I-121 may hold resource query strings: remove them once their records are not needed. `rm` only unlinks, and `shred` gives no guarantee on journalling or copy-on-write filesystems, SSDs or where snapshots exist; full-disk encryption is the recommended control. To drop old query-bearing entries from the live ledger, `ledger reset` today (budget history starts over; wallet-observed spends of the last 24 h still count, #8), `ledger checkpoint` once #80 lands. Reviewed: `reset_backup_notice` in `crates/zenvoyd/src/main.rs`.
   - The cross-check against wallet-observed spends is `Wallet::outgoing_since` (its SQL is in `OUTGOING_SQL`; it returns the recorded fee next to each output) mapped by `service::observed_spend` (a missing fee counts the policy ceiling, I-097).
5. **Recipient and pool rules.** `Wallet::ensure_ironwood_recipient` (Unified Address with an Orchard receiver only) and `build_payment` / `build_split`. Both end in `Wallet::build_proposal`, which compares the proposal's fee with the ceiling before the key is derived (`FeeAboveCeiling`, I-096).
6. **Local attack surface of the daemon.**
   - `ipc::bind_unix`: mode enforcement, and stale-socket replacement only.
   - The bounded line reader (1 MiB) and the resource limits in `ipc::Gate` / `serve_connection` (#21): connection cap, per-connection and global token buckets, idle and write timeouts, bounded `busy` replies, log throttle (ADR-0017, I-061).
   - The Windows named pipe (`ipc::serve` on Windows): remote clients are rejected. It has not been reviewed for ACLs (see §6).
7. **Network fetchers.**
   - `http::HttpsFetcher` (reqwest: https only, no redirects, the operator's response limit, 10 MiB by default, at most 32 MiB, #122; the limit is held once in `http::MerchantFetcher` and handed to either transport).
   - `http::TorFetcher` (GET/POST only, a per-host isolated circuit map).
   - `Transport::connect` must never fall back to clearnet under `--tor`.
8. **Deployment.**
   - `deploy/systemd/zenvoyd.service` and `zenvoyd unlock-service`: data directory and socket directory checks, a single accept, timeout.
   - `deploy/docker/*`.

## 5. Evidence already collected

| Kind | Where |
|---|---|
| Unit, integration and adversarial tests (288 Rust test functions in `crates/`, plus 43 SDK/MCP test cases: 13 Python, 30 TypeScript; counted with grep for `#[test]`, `#[tokio::test]`, `def test_` and `it(`/`test(` at commit aaf77c7, not a run count) | `cargo test --workspace`; SDK commands in `.github/workflows/ci.yml` |
| Invariant ↔ test map | [INVARIANTS.md](INVARIANTS.md) |
| Live isolation attack demo (20/20 PASS lines, "ALL CHECKS PASSED"; `grep -cE '^\s*PASS '` on the transcript; recorded on WSL2 before the precondition checks existed, so the transcript has no native-Linux run, #32; the precondition lines of newer runs print CHECK or NOT CHECKED, so the PASS count stays the attack-check count) | `results/20261111T1407Z-phase4-demo-transcript.txt` |
| systemd unit (17 checks, exposure 1.2) and a paid payment under it | `results/20261111T1903Z-systemd-unit-transcript.txt`, `results/20261111T1940Z-paid-under-systemd-transcript.txt` |
| Container hardening checks (static lint + runtime smoke test, CI; not an attack demo, see ADR-0020) | `deploy/docker/lint.sh`, `deploy/docker/smoke-test.sh`, CI job `docker` |
| Tor (sync over Tor, `IsTor=true` from a merchant fetch) | `results/20261111T1759Z-tor-live-transcript.txt` |
| Reproducible release build (two checkouts, identical SHA-256) | `.github/workflows/release.yml`, `results/20261111T2130Z-reproducible-build.txt` |
| On-chain txids | [PROOF.md](PROOF.md) |
| Benchmarks with method and limits | `results/README.md` |

## 6. Known weaknesses and open questions

These are stated so reviewers can confirm, refute, or rate them.

- **The daemon user is fully trusted.** Code running as the service user can read the keystore ciphertext and the unlocked process memory, and can rewrite both the ledger and `wallet.sqlite`. That defeats the I-034 cross-check. OS isolation is the only control here (ADR-0003, I-070).
- **Reservations interrupted by shutdown or crash** (#22, I-024, I-062). Shutdown (ADR-0030, I-175) sets one level-triggered signal that closes the payment gate, stops the accept and connection loops and ends the retry sleeps; it waits up to `--shutdown-wait` (30 s) for the pay steps, which the signal never interrupts, then drains for at most 5 s until every answer is written and answers the calls still running (a call in the pay step gets `payment_failed` with `false`, `true`, never a retryable pair); the next start reconciles what is still open against `wallet.sqlite`. Residual limits: (1) a release relies on the wallet having stored every transaction it built before broadcast; a database without an account, missing a payment the ledger committed in the last 24 h, or not recorded in the ledger before the reservation was made (a database recreated from the seed after it, ADR-0032, I-162) releases nothing, but a copy of the same database restored from a backup taken before the reservation carries the same identity and can still release a payment it does not hold; such a payment is not counted again by the I-034 cross-check once mined either, because the wallet's sync does not recover an outgoing payment the database did not build (reviewed, not tested); (2) a built but expired-unmined transaction, or one the node rejected at broadcast, still commits and over-counts for at most 24 h, because the expiry check depends on the scanned height; (3) a matching spend dated more than 2 h before its reservation (clock skew) is not matched; (4) the Compose file sets `stop_grace_period: 45s` so `docker stop` does not SIGKILL during the 30 s wait and the 5 s drain (a larger `--shutdown-wait` needs a larger value); under other supervisors a kill before the wait ends leaves the payment to the next start, and a kill mid-append would leave a ledger that refuses to open (fail closed). Not covered by tests (reviewed only): the commit path through a real wallet database (expired transactions included), the broadcast-error classification in `pay_once`, and the gate's enter/close ordering under concurrency.
- **IPC denial of service** is bounded but not eliminated (#21, ADR-0017, I-061). The agent API serves at most 16 connections at once, caps each request line at 1 MiB, limits requests per connection (20/s) and across all connections (50/s), and closes a connection 30 s after its last real request. Because the agent's OS user is one trust domain, a hostile agent can still keep every slot occupied. It can send any non-empty line just under every 30 s, keep reconnecting, start slow `pay_and_fetch` calls (each bounded by the guard), or spend the global request budget. Every other client allowed on the socket (the same user, or the whole socket group when it is 0660) then waits for `busy` to clear. The daemon itself (sync, an in-flight payment) stays responsive. Memory across 16 connections grows with the operator's response limit (#122): a connection holds up to 11/3 of the body while it answers; 16 unread answers measured 0.8 to 0.9 GiB at the 10 MiB default, and the bound at the 32 MiB maximum is 1,877 MiB. The bundled systemd unit and Compose file cap the daemon at 3 GiB (ADR-0024), and a compile-time check keeps the maximum, the 16 connections and a 1 GiB reserve inside that limit. This is an availability issue, not a confidentiality or integrity one. The limits are tested in-process; no live flood against a deployed daemon has been run, and the Windows pipe loop is only compiled.
- **Fee accounting limits** (ADR-0019). The ceiling is reserved and never trued up to the real fee, so each payment uses `ceiling - real fee` more budget than it spends. A transaction with several external outputs repeats its fee in the cross-check (the daemon builds one). Note-split fees are counted from the ledger only (the cross-check reads external outputs), so a ledger with its tail removed forgets them. The fee rule is height-independent in the pinned crates; whether the network changes it near block 3,590,000 is UNVERIFIED. The operator `send` path passes the ceiling to the wallet without a test of its own.
- **Windows named pipe ACLs** and **macOS** deployment are untested for isolation (#16). Only Linux is claimed.
- **Tor fingerprinting:** a constant generic User-Agent (`http-client`), a new TLS connection per request, and the daemon's 15 s sync cadence reveals its uptime (ADR-0013, #19).
- **The anonymity set of the birthday bucket** is limited to wallets that bucket identically (ADR-0015).
- **Merchant trust:** a merchant can take the payment and refuse to serve. x402 has no escrow. The memo nonce binds a payment to one challenge; it does not force delivery.
- **Advisory exceptions** (crypto-bigint via age, bundled SQLite CVE, basic-toml, rsa Marvin via Arti, paste, humantime via Arti): the reasoning is in `deny.toml`, tracked in #1–#3, #17, #18, #66.
- **Single account; no seed-restore flow** yet. When one is added, it must not ask for an exact birthday (ADR-0015).
- `unlock-service` checks the data directory before it creates or opens anything and before the passphrase prompt (`doctor::trust::unlock_data_dir`, the doctor's FILE-01 and FILE-02 rule with the directory's owner as the service account): an existing directory, not a link, with no group or other bits, every directory above it owned by root or that owner with no group or other write. It never creates the data directory or changes its mode, and reads the keystore through a handle of the checked directory, without following a link (ADR-0014, amendment 2026-11-21; I-180). Residual: the keystore file's owner and mode are left to the doctor's FILE-03.
- The other operator commands take `--dir` as the directory itself: a link in its last component is refused for every uid, the owner is checked before anything changes, and the mode is set through a handle of the checked directory. Run as root, they also apply `unlock-service`'s data-directory rule, refuse a directory that fails it without changing it, and create its missing levels one at a time only under root-controlled directories (`data_dir::prepare`; ADR-0021, amendment 2026-11-21; I-181). The playground runs as root and obeys this rule. Residual: files in the directory are opened by path after the check, and the root path is tested with a fake view, not as root; the suite has not been run as root.
- `unlock-service` checks the unlock socket's directory before the passphrase prompt, with the same trust walk as the doctor's SOCK-04 (`doctor::trust::unlock_dir`): the directory is owned by root with no group or other bits, and every directory above it, walked as consumed, is owned by root with no group or other write. It then holds the directory open (no link followed, matched against what was checked) and binds a root-owned 0600 socket through that handle (mode set on the descriptor before the bind) (ADR-0014, amendment 2026-11-20; I-176). The passphrase is written only to a peer whose `SO_PEERCRED` uid is 0 (systemd). Residual: any root process that connects first gets it; root is out of scope (ADR-0003).

## 7. Reproducing

- **Build and test:** see "Commands" in the repository's CLAUDE.md. The reference platform is Linux. WSL2 Ubuntu builds and runs the daemon, but the isolation claim is not made for it (#32). The toolchain is pinned by `rust-toolchain.toml`.
- **Live isolation demo:** `demo/setup-isolation.sh` + `demo/run-demo.sh` (root, testnet, from a root-owned clone and a login that is not the agent's; the scripts refuse to run from a location that is not root-owned and refuse what they can check, ADR-0023). They need a funded wallet (`npx zcash-faucet@1.2.1 <utest1…>`, run on another machine).
- **systemd:** `deploy/systemd/zenvoyd.service`. **Containers:** `deploy/docker/` (the smoke test runs unattended).
- **Testnet only.** Mainnet requires `--allow-mainnet`, and [MAINNET-READINESS.md](MAINNET-READINESS.md) lists why it is not ready.

## 8. Contact and reporting

Report findings privately to the maintainers through the GitHub repository (`deegalabs/zenvoy402`, private during pre-alpha). Please do not open public issues for unfixed vulnerabilities.
