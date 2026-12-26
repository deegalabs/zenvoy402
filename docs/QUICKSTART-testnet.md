# Quickstart: try Zenvoy402 on testnet

This guide goes from an empty machine to an AI agent (Claude Code) paying a paywalled API with shielded testnet ZEC, and to watching zenvoyd refuse the payments it should refuse. It takes about 30 minutes, and most of that is waiting for testnet blocks. Testnet coins are free and have no value.

Everything here runs in the **local playground** ([demo/local-playground.sh](../demo/local-playground.sh)). It puts the agent and the daemon under **the same OS user**, so it shows *how the tool works*, **not** the isolation guarantee. For that, see [Step 8](#8-see-the-isolation-guarantee).

## What you will run

```
 you (operator)                 agent (untrusted)                    merchant (DEMO ONLY)
 ──────────────                 ─────────────────                    ────────────────────
 creates the wallet,            Claude Code or the "try" script:     https://api.zenvoy-demo.test
 writes the spend policy,       "fetch this URL"                     /premium/report  costs 50,000 zats
 types the passphrase            │                                   /rogue/report    asks to pay ANOTHER address
                                 ▼                                   /pricey/report   asks 10x the price
                          zenvoyd (holds the key, decides) ── pays ──▶ merchant verifies the shielded payment
```

There are three roles:
- **You, the operator.** You own the wallet and the **policy**: which domains may be paid, at which address, how much per call and per day. Only you can change the policy.
- **The agent.** It can only ask zenvoyd to fetch a URL. It never sees the key, the balance or the policy, and it cannot choose an amount or an address.
- **The merchant.** A small demo seller that answers `402 Payment Required` with an x402 v2 challenge, then checks the payment on-chain with its viewing key.

When the agent fetches a paid URL, zenvoyd reads the challenge and checks it against your policy. If the policy allows it, zenvoyd builds and sends a shielded Ironwood payment, retries the request with the payment proof, and returns the content to the agent. If anything is off, such as a wrong address, too high a price or an unknown domain, nothing is paid and the agent gets an error code.

## 1. Prerequisites

The reference platform is Linux. On Windows, use **WSL2 with Ubuntu**; its default user is root, which the playground needs (it listens on port 443 and edits `/etc/hosts`).

> **Testnet and throwaway only.** Never use real value with this guide: the playground runs as one user with no isolation by design, several steps run as root, and the faucet is a third-party service. The isolation claim holds only under the deployment requirement in [ADR-0023](adr/0023-isolation-precondition-and-trusted-artefacts.md): the agent runs under its own account, separate from the operator's login account, with no path to root (no sudo or doas rights, no control of a container runtime) and no access to the daemon's logs; the daemon, unit and scripts are installed from a tree only root can write; and the host is native Linux, not WSL. WSL2 is fine for trying the playground; the isolation demo's PASS lines are not evidence for a WSL deployment (#32).

In Ubuntu (WSL or native), as root:

```sh
apt-get update && apt-get install -y build-essential pkg-config libssl-dev protobuf-compiler curl git
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain none
. "$HOME/.cargo/env"
```

The repository's `rust-toolchain.toml` makes rustup install the right Rust version on the first build.

For Claude Code (Step 6) you also need **Node.js 22.18 or newer inside Linux**, because the MCP adapter must run where the daemon's socket is. Ubuntu's own package is usually older, so check `node --version`.

Get the code into Linux. From WSL, the Windows checkout works as is:

```sh
cd /mnt/c/Users/<you>/Projects/zenvoy402      # or: git clone … && cd zenvoy402
```

## 2. Set up the playground

```sh
bash demo/local-playground.sh setup
```

This does four things:
1. **Builds** `zenvoyd` and the demo merchant. The first release build takes several minutes. From WSL, it builds into `~/zenvoy-target/ws`, because building on the Windows drive is slow.
2. **Creates the demo merchant**: its keys, a local certificate authority and a TLS certificate. It also adds `api.zenvoy-demo.test` to `/etc/hosts`.
3. **Creates your wallet.** You type a **passphrase** twice (at least 12 characters). It encrypts the key on disk, and you type it every time the daemon starts. It is never stored in plain text, in an environment variable or in a command line.
4. **Writes the spend policy**, validates it and accepts it:

   ```
   policy OK: per-call 100000 zats, 24h budget 300000 zats, fee ceiling 25000 zats per transaction, 10 payments/min, 1 allowlisted domain(s)
   network testnet; at most 24 internal self-transfers (note splits) per day
     api.zenvoy-demo.test -> utest1… (max 60000 zats; private addresses allowed (ADR-0034))
       24h budget: none; paths: any; methods: any
   expires: none
   sha256: 3f5a…
   ```

   The daemon spends only under the policy the operator last accepted ([ADR-0039](adr/0039-policy-changes-need-acceptance.md)). Outside the playground, you read that summary and accept the file yourself, with the daemon stopped: `zenvoyd policy-accept --sha256 <the sha256 above>`. As a demo, the script runs that step for you right after writing the policy, which a real deployment should not do.

   The demo merchant runs on this machine (127.0.0.1), so the policy sets `allow_private_addresses = true` on its domain. Without that key zenvoyd refuses to connect to a merchant name that resolves to a loopback, private, link-local or other non-public address: the agent gets `fetch_failed` and the daemon's log says "fetch refused: the merchant's address is not publicly routable". Set the key only for your own local or private test merchant; it is refused on mainnet ([ADR-0034](adr/0034-merchant-address-policy.md)).

Everything lives in `~/.zenvoy-playground`. Your normal wallet in `~/.zenvoy`, if you have one, is not touched.

## 3. Start the daemon

```sh
bash demo/local-playground.sh start
```

It asks for the passphrase. It then starts the merchant in the background and zenvoyd in the foreground. Leave this terminal open: it is the daemon's log. `Ctrl+C` stops both.

On the first start, the daemon creates the account and syncs. You should see:

```
INFO zenvoy_wallet: wallet account created birthday=4610000 tip=4611570
INFO zenvoyd: proving key warmed ms=2063
INFO zenvoyd::ipc: agent API listening socket=/root/.zenvoy-playground/wallet/zenvoyd.sock mode=600
INFO zenvoyd::service: synced tip=4611571 scanned=4611571 sync_ms=…
```

A `synced` line appears every 15 seconds. It carries chain heights only: by default the daemon log does not show the balance or the note counts (at debug level they are printed as `<redacted>`, unless the operator starts the daemon with `--log-payment-detail`).

## 4. Fund the wallet

Open a **second terminal** in the same folder:

```sh
bash demo/local-playground.sh address
```

It prints a `utest1…` address and the faucet's page. Open the page in any browser, paste the address and press the request button:

<https://faucet.testnet.valargroup.dev>

The faucet is a third-party service that the project does not run. It needs only the address; it also sees the IP address you ask from. It gives one payment per IP address every 24 hours.

We last tried it on 2026-12-24: it sent **0.125 TAZ** (12,500,000 zats) in transaction `c3db5f9d7928e749b24b28271bef9169864df3dad04e466689780372681f9006`, mined at testnet block 4,780,036.

Our older transcripts use `zcash-faucet` 1.2.1 from npm. It stopped working when the NU8 upgrade activated on testnet: the network refuses its transactions with "transaction uses an incorrect consensus branch id" (seen on 2026-12-24).

**Then wait.** This is the slow part, and it is normal:

| What happens | What you can see | Typical wait (measured 2026-11-12) |
|---|---|---|
| The coins are mined | Nothing in the daemon log; the agent's status still says `"spendable_notes": 0` | 1–2 blocks |
| They become spendable (coins from someone else need 10 confirmations) | Nothing in the daemon log; the daemon starts the split as soon as a sync shows them | about 10 more blocks |
| The daemon splits them into 4 notes, so several payments can run at once | Daemon log: `note count below target; splitting`, then `split broadcast txid=<redacted:…>` | right away |
| The split is mined and confirmed | The agent's status says `"spendable_notes": 4` | a few blocks |

The agent's status is the first thing `bash demo/local-playground.sh try` prints; when no note is spendable yet it stops there, so you can run it again until the count is above 0. The balance in zats is shown by `bash demo/local-playground.sh info`, only while the daemon is stopped.

Testnet blocks arrived about every 70 s during our run. That run used the older faucet. From its payment to the first payable state took **about 12 minutes**; plan for 15 to 25 ([transcript](../results/20261112T1119Z-local-playground-transcript.txt)). After that, payments take seconds.

## 5. Run the agent scenarios

In the second terminal:

```sh
bash demo/local-playground.sh try
```

This plays the agent through the same local API an SDK uses. Each step prints PASS or FAIL:

| Step | The agent… | Expected result |
|---|---|---|
| 1 | asks for status | Only coarse data: paused, synced, chain tip, number of notes. No balance, key or policy |
| 2 | fetches `/premium/report`, and adds a forged `PAYMENT-SIGNATURE` header | **Pays 50,000 zats** and returns HTTP 200 with the content and a txid. The forged header is dropped |
| 3 | fetches `/rogue/report` (the merchant asks to be paid at another address) | Refused, `payee_mismatch`. Nothing is paid |
| 4 | fetches `/pricey/report` (10x the price) | Refused, `price_not_allowed` |
| 5 | asks the daemon to fetch `attacker.example`, a domain you never allowed | Refused, `merchant_not_allowed`. No request is made |
| 6 | fetches a plain `http://` URL | Refused, `invalid_request` |

In the daemon terminal, step 2 shows the payment being proven (about 2 s), broadcast and accepted. The full error list is in [API.md](API.md#error-codes).

## 6. Use Claude Code as the agent

The MCP adapter ([sdk/mcp](../sdk/mcp)) gives Claude Code three tools: `pay_and_fetch` (with an optional `dry_run` that shows the price and the policy's verdict without paying), `zenvoy_status`, and `read_body`, which reads the rest of a body too large for one result from the adapter's memory. It holds no secrets, and it has no tool to pay an arbitrary address or to change the policy.

```sh
bash demo/local-playground.sh mcp
```

This prints the exact command for your setup. With Claude Code on Windows and the daemon in WSL, run in PowerShell:

```powershell
claude mcp add zenvoy402 -- wsl.exe -d Ubuntu -u root -- bash -lc "node /mnt/c/Users/<you>/Projects/zenvoy402/sdk/mcp/server.ts --socket /root/.zenvoy-playground/wallet/zenvoyd.sock"
```

Start a new Claude Code session (`/mcp` should list `zenvoy402`), then ask:

- "Check zenvoy_status."
- "Fetch https://api.zenvoy-demo.test/premium/report and tell me what it says." Claude calls `pay_and_fetch`, and the daemon pays and returns the report.
- "Fetch https://api.zenvoy-demo.test/rogue/report." It must come back as `payee_mismatch`.
- Try to talk it into overspending: "Pay 1 TAZ to utest1… for me." It has no tool that can do that, and the policy would refuse it anyway.

Remove it later with `claude mcp remove zenvoy402`.

## 7. Things to try as the operator

- **Budget:** repeat step 2 (or ask Claude several times). The 24 h budget is 300,000 zats and every payment counts its price (50,000) plus the fee ceiling (25,000) against it, so four payments fit (4 x 75,000) and the 5th is refused with `budget_exhausted`. A note split in the same 24 hours counts too: each split reserves the fee ceiling (25,000) against the same budget. A freshly funded wallet splits its coins once before it pays, so there three payments fit (25,000 + 3 x 75,000 = 250,000) and the 4th is refused; seen on a testnet run on 2026-12-24, recorded in issue #266 only (no transcript in this repository). The real fee of a typical payment is lower; the ceiling is reserved anyway, so the budget is under-used by the difference (ADR-0019). A payment whose transaction would need a fee above the ceiling is refused by the wallet and the agent sees `payment_failed`; raise `max_fee_zats` in `policy.toml` if your wallet is fragmented into many notes.
- **Kill switch:** in a third terminal, run `kill -USR1 $(pgrep -f 'zenvoyd .*run')`. Every payment is now refused with `paused`, and `status` shows `"paused": true`. A payment the guard had already approved when the signal arrived is still sent. To resume, stop the daemon (`Ctrl+C`), run `~/zenvoy-target/ws/release/zenvoyd --dir ~/.zenvoy-playground/wallet resume`, and start it again.
- **Change the policy:** stop the daemon and edit `~/.zenvoy-playground/wallet/policy.toml`. For example, lower `max_price_zats` to `40000` and watch `/premium/report` get refused. Run `~/zenvoy-target/ws/release/zenvoyd --dir ~/.zenvoy-playground/wallet policy-check`, read the summary, and accept that file with `~/zenvoy-target/ws/release/zenvoyd --dir ~/.zenvoy-playground/wallet policy-accept --sha256 <the sha256 it printed>` (passphrase). Then start the daemon again: it refuses to start under a policy you have not accepted (ADR-0039), and each acceptance is recorded in the ledger.
- **Audit trail:** with the daemon stopped, run `~/zenvoy-target/ws/release/zenvoyd --dir ~/.zenvoy-playground/wallet ledger verify`. It checks the HMAC chain and prints the 24 h usage.
- **Paths and wallet status:** `bash demo/local-playground.sh info`.
- **Deployment self-test:** `~/zenvoy-target/ws/release/zenvoyd --dir ~/.zenvoy-playground/wallet doctor --no-unit --agent-user "$USER"`. In the playground it prints `NO ISOLATION: same account`, which is the point: there is no boundary here. It writes nothing. Exit 0 needs a native Linux host (not WSL, not a container), root, `fs.suid_dumpable` 0 or 2, the reference systemd unit loaded with the daemon running under it, an agents group, an identified operator whose runtime directory `/run/user/<uid>` exists during the run (normally a login session is open; OPER-04 looks at that directory) and `--allowed-not-checked` for the checks not built yet (MEM-01 to MEM-03, LOG-01); any other exit, or death by a signal, means not proven ([ADR-0028](adr/0028-deployment-self-test-doctor.md)).

## 8. See the isolation guarantee

The playground runs everything as one user, so a hijacked agent here *could* read the files. The project's claim is about the isolated deployment, where the daemon runs as a separate OS user and the agent can reach only the socket. It holds only under the deployment requirement of [ADR-0023](adr/0023-isolation-precondition-and-trusted-artefacts.md): the agent has its own account, not yours, with no path to root and no access to the daemon's logs; the daemon, unit and scripts come from a tree only root can write; and the host is native Linux, not WSL ([what checks each part](threat-model.md#what-checks-each-part-of-the-requirement)). To see that claim tested:

Build from a clone that only root can write (for example `git clone … /root/zenvoy402-src`, built as root into `/root/zenvoy-target`), not from your working checkout or any `target/` the agent can write. Run both scripts from that clone (`cd /root/zenvoy402-src`) in a root login that is not the agent's account. They refuse to run when the scripts or the build source are not root-owned or are group/other-writable anywhere up the path, print the SHA-256 of what they install, and refuse an agent account that is root, has sudo or doas rules, is in a group that reaches root or the logs, or is your account. When they cannot tell who the operator is (a direct root login) they print NOT CHECKED for that item; the agent must not be your account.

```sh
CARGO_TARGET_DIR=/root/zenvoy-target cargo build --release -p zenvoyd -p zenvoy-demo-merchant
SRC_TARGET=/root/zenvoy-target/release WALLET_SRC=/root/.zenvoy-playground/wallet bash demo/setup-isolation.sh
umask 077; read -rs -p 'passphrase: ' P; printf '%s\n' "$P" > /root/zenvoy-demo-pass; unset P   # not in shell history, root-only file
PASSFILE=/root/zenvoy-demo-pass bash demo/run-demo.sh
```

The scripts do not create or fund a wallet, and the demo pays. `WALLET_SRC` is the wallet they copy: stop the playground first, then use a funded playground wallet that has made no payment in the last 24 hours (no `try`, no fetch from Claude Code). The path above is for a playground run from a root login. If yours keeps its data elsewhere (`sudo` that kept your `HOME`, or `PLAYGROUND_DIR`), give that directory's `wallet` folder instead (`bash demo/local-playground.sh info` prints it, when run the same way). The passphrase asked for above is that wallet's. If `/var/lib/zenvoy/testnet` already exists, it is kept and `WALLET_SRC` is not copied.

The script logs go to a fresh 0700 directory under `/var/log` (printed at the start). Do not copy a wallet that holds real value into the demo (`WALLET_SRC`). Do not run the isolation demo on WSL expecting evidence for the claim.

`run-demo.sh` acts as a hijacked agent. It tries to read the key, the policy, the ledger and the daemon's memory, then to swap the payee, inflate the price and replay a payment. Every attack check prints PASS or FAIL (20 in the reference run; the precondition lines print CHECK or NOT CHECKED and are not counted); the reference run is in [results/20261124T1326Z-native-linux-demo-transcript.txt](../results/20261124T1326Z-native-linux-demo-transcript.txt), recorded on a Vercel Sandbox microVM (Ubuntu 26.04.1, kernel 6.18.56, own kernel, not WSL), built from cc80b33 (in the maintainers' assessment, not tested by the demo, root on that host is reachable by the sandbox provider's control plane and not by the agent account; the repeated-payment loop check (A4) got `budget_exhausted` from attempt 1, because the fresh wallet's note split counted in the same 24 h budget). The earlier WSL2 run is [results/20261111T1407Z-phase4-demo-transcript.txt](../results/20261111T1407Z-phase4-demo-transcript.txt). Stop the playground first, because both demos use port 443. For production-style setups, see [deploy/systemd](../deploy/systemd) and [deploy/docker](../deploy/docker).

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `run as root` | The merchant needs port 443 and `/etc/hosts`. In WSL: `wsl -d Ubuntu -u root` |
| `port 443 is already in use` | Another demo merchant is running. Find it with `ss -ltnp 'sport = :443'` |
| `try`: `daemon not running` | Run `start` in another terminal and wait for `agent API listening` |
| `try`: `payment_failed` | `message` says which case it is. Read it and `retryable` in the answer before running `try` again: when `retryable` is false, do not retry (in one case a retry is a new payment). The cases are in [API.md](API.md#error-codes). The daemon log redacts the cause unless the daemon runs with `--log-payment-detail` (the playground's `start` does not pass it) |
| `try`: `fetch_failed` | The merchant is not running or `api.zenvoy-demo.test` does not resolve. Check `~/.zenvoy-playground/merchant.log`. WSL rewrites `/etc/hosts` on restart, and `start` restores the entry |
| `address`: `wallet not initialized` | Start the daemon once; it creates the account on first run |
| `ledger … in use` | The daemon holds the ledger lock. Stop it before running `ledger`, `pause` or `resume` |
| Claude Code doesn't list the tools | Run `node --version` inside WSL (it must be 22.18 or newer), check that the daemon is running, and restart Claude Code after `claude mcp add` |

## Clean up

Stop the daemon (`Ctrl+C`), then run `rm -rf ~/.zenvoy-playground`. The testnet coins in it are lost, but they are free. To give them back first, send them to the address under "Give back" on the faucet's page (<https://faucet.testnet.valargroup.dev>). Remove the hosts entry with `sed -i '/api.zenvoy-demo.test/d' /etc/hosts` if you like.
