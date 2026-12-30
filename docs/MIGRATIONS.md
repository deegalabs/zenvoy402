# Migration notes

What an operator must do, or must know, when a change refuses a configuration that loaded before, or changes what a file means. Newest first. Each note names its issue and its ADR.

## 2026-12-29: `zenvoyd doctor` judges every account of the operator's uid in OPER-02

**What changed.** OPER-02 judges the agents group membership of every account that carries the operator's uid, not of one. It judges the account the lookup by uid answers and every listed one, and one of them whose groups, as read, contain the agents group is FAIL. When the accounts cannot be listed (it then judges only the first), the list does not carry the account the lookup answers, or the groups of one of them cannot be read, OPER-02 does not pass: it is NOT CHECKED unless one of its other findings is FAIL (ADR-0028, decision 71).

**What to do.** `{ getent passwd; getent passwd <operator uid>; cat /etc/passwd; } | awk -F: '$3 == <operator uid>' | sort -u` shows the accounts, and `id -G -- <name>` the groups of each. Remove the extra account, or take it out of the agents group. When neither `getent passwd` nor `/etc/passwd` lists the account that `getent passwd <operator uid>` prints (a directory service with enumeration turned off), OPER-02 does not pass.

**Configurations that reached exit 0 before and may now give exit 1 or 3:** a host with a second account for the operator's uid that is in the agents group or whose groups `id` cannot read; with the checks that were already NOT CHECKED there in `--allowed-not-checked` (OPER-03 and AGNT-01 among them), a host where neither `getent passwd` nor `/etc/passwd` lists the account that `getent passwd <operator uid>` prints.

## 2026-12-26: `zenvoyd doctor` judges every account that carries an agent's uid

**What changed.** The agent set of the account checks holds, beside the accounts named with `--agent-user` and the members of the agents group, every other account that the account database gives the same uid. Each is judged by its own groups and its own sudo and doas rules. When the accounts of an agent's uid cannot be listed, or the list does not carry the agent's own account, ACCT-01 to ACCT-04, ACCT-06, ACCT-12 and OPER-02 do not pass, nor ACCT-05 where sudo is installed. ACCT-12 is NOT CHECKED, where it was FAIL, for a process that holds a group only the added account has. The members of a second group entry with the agents group's gid are agents too, and ACCT-03 counts a second gid of a listed group name. An account or group name made only of digits that is also another account's uid, or another group's gid, is not resolved, and the checks that would use it are NOT CHECKED. ACCT-07 fails on a polkit rule path owned by polkit's account when an agent account carries that uid (ADR-0028, decision 70).

**What to do.** `getent passwd | awk -F: '$3 == <agent uid>'` shows the accounts; the doctor also reads `/etc/passwd`. Remove the extra account, or take it out of the groups and rules the checks name. `getent group | awk -F: '$3 == <agents gid>'` shows the group entries. Rename an account or group whose name is another one's id in digits. When neither `getent passwd` nor `/etc/passwd` lists the agent's account (a directory service with enumeration turned off), the account checks named above do not pass.

**Configurations that reached exit 0 before and may now give exit 1 or 3:** a host with a second account for an agent's uid; a host where `getent passwd` fails; a host where `getent group` fails; a host whose agent account `getent passwd <name>` finds and neither `getent passwd` nor `/etc/passwd` lists; a host with a second group entry for the agents group's gid, or a second gid for a group name the checks list; a host where an account or group name in digits is another one's id and a check reads that word; a host where an agent account carries the uid of polkit's account and that account owns a polkit rule path; with `ACCT-01` or `AGNT-01` in `--allowed-not-checked`, a host where polkit's account owns a polkit rule path and an agent account is not resolved or the agents group's members cannot be listed.

## 2026-12-26: `zenvoyd doctor` needs one home directory for the operator's uid

**What changed.** OPER-03 is NOT CHECKED (`operator_uid_shared`) when the account database gives the operator's uid to more than one account and their home directories differ, and (`lookup_failed`) when the accounts cannot be listed or the list does not carry the operator's own account (ADR-0028, amendment 2026-12-26).

**What to do.** `getent passwd | awk -F: '$3 == <operator uid>'` shows the accounts. Remove the extra account, or give it the operator's home directory. When the command does not print the operator's account at all (a directory service with enumeration turned off), OPER-03 stays NOT CHECKED; no other check stands in for it.

**Configurations that reached exit 0 before and may now give exit 3:** a host with two or more accounts for the operator's uid and different home directories; a host where `getent passwd` fails; a host whose operator account `getent passwd <name>` finds and `getent passwd` does not list.

## 2026-12-25: a note split waiting for its block no longer pauses the daemon (#267)

**What changed.** The wallet database listed the daemon's own note split as a payment to someone else until the split was mined, and the check of #186 paused the daemon on the second sync round after a split (I-211; seen on testnet on 2026-12-24 with `zcash_client_sqlite` 0.24.0, and read in its code; binaries between 2026-12-15 and the 2026-12-19 crate bump UNVERIFIED). The wallet's outgoing view now leaves out an output to an address the wallet derived itself, before and after mining (ADR-0037 amendment 2026-12-25). A spend to any other address that no guard decision accounts for still pauses, also while a split waits.

**A daemon this paused stays paused.** The `pause` row is in the ledger and the upgrade does not remove it. With the daemon stopped, run `zenvoyd ledger export --out <new-file>`: with the new binary the split is no longer listed. If no row is classed `unauthorised`, run `zenvoyd resume`. If one is, it is not this defect: follow the 2026-12-15 note below.

**Rollback.** An older binary pauses again on its next split.

## 2026-12-19: Zcash crates bumped for NU8 (#243)

**What changed.** The Zcash crates move to the NU8 set (`zcash_client_backend` 0.26.0, `zcash_client_sqlite` 0.24.0, `zcash_protocol` 0.12.1, `zcash_address` 0.15.1, `orchard` 0.17.0; MSRV 1.91). Testnet NU8 is known to the wallet, so it can build testnet payments again (a guard-checked payment mined at 4,763,158 on 2026-12-19, [PROOF.md](PROOF.md)). The fee is upstream's ZIP 317 with the ZIP 2009 schedule (ADR-0038 amendment 2026-12-19): the same values as before. Notes of 1,001 to 5,000 zats become spendable above the fee reduction height.

**The wallet database is migrated.** The first command that opens `wallet.db` with the new binary applies `zcash_client_sqlite` 0.24's schema migrations. Back up the data directory before the upgrade; an older binary is not expected to open the migrated database (UNVERIFIED: not tried), so a rollback means restoring that backup and re-syncing.

**Configurations that paid before and may now stop paying:** a ledger with an open reservation whose `pay_to` was written with nonzero Bech32m padding bits (possible only before the #186 loader check of 2026-12-15). `zcash_address` 0.15 no longer reads such a string as an address, so that reservation's spend is classed `unauthorised` and the daemon pauses itself (ADR-0010 amendment 2026-12-19). If that reservation was left open by a crash, startup reconciliation leaves it open (it can no longer match the wallet's record, so it is never released), and it counts against the 24 h budget until you act. In order, with the daemon stopped: read `zenvoyd ledger export`; if you recognise the spend, run `zenvoyd ledger reset --confirm-budget-reset` to free the reservation (it carries the pause, ADR-0021); then `zenvoyd resume`.

**The first start may pause.** `zcash_client_sqlite` 0.24 re-attributes some spends that 0.23 listed as receipts from an unknown sender, so they now appear as outgoing in the wallet's 24 h view. If one is in the window and no guard decision accounts for it, the daemon pauses on its second sync round, as for any unauthorised spend (I-211); read the export and resume as above (UNVERIFIED: read in upstream code, not seen in a run).

**Configurations that loaded before and are now refused:** a pin that carries a ZIP 273 post-quantum P2SH receiver, and any Revision 2 Unified Address (prefix `utest1` / `u1` is required; #211). The error says what to pin instead (for a Revision 2 address, its Revision 0 form). A pin with nonzero padding bits was already refused (not the recorded string); it is now refused as "not an address for this network". An all-uppercase pin decodes now but is still refused, with the lowercase string to use.

**Rollback.** Restore the data directory backup taken before the upgrade.

## 2026-12-15: the daemon pauses itself on a wallet spend the guard did not authorise (#186)

**What changed.** `zenvoyd run` now checks the wallet's outgoing view after each successful sync round and pauses itself when a spend no guard decision accounts for, dated after the ledger's latest `resume`, is seen on two consecutive rounds (ADR-0010 amendment 2026-12-15, I-211). The ledger gets a `pause` row with the reason `wallet spend not authorised by the guard`, the log one `warn` line, and the agent `paused`.

**Configurations that paid before and may now stop paying:** a data directory whose wallet lists such a spend in its last 24 h, dated after the latest `resume` (or with no `resume` row at all): for example a payment made with another tool over the same wallet database. The second round after the upgrade pauses the daemon. A spend older than 24 h when the daemon first sees it does not pause it; `zenvoyd ledger export` still shows it.

**Configurations that loaded before and are now refused:** a `pay_to` that decodes to a payable address but is not the string the wallet records for it. Every command that reads the policy refuses it with "pay_to is not written in the encoding the wallet records for this address; use <address>"; put that address in `policy.toml`, then `zenvoyd policy-check` and `zenvoyd policy-accept`.

**What to do.** Stop the daemon, run `zenvoyd ledger export --out <new-file>` and look at the rows classed `unauthorised`. If you recognise them, run `zenvoyd resume`: it acknowledges every spend dated at or before it, so they never pause the daemon again. If you do not, treat the wallet as compromised and keep the daemon paused.

**Rollback.** An older binary does not run the check; the `pause` row it wrote stays in force until `zenvoyd resume`.

## 2026-12-15: a lightwalletd URL must use https (#238)

**What changed.** `--server` is refused unless its URL starts with `https://`, direct or over Tor (`--tor`), before any connection is opened (I-207, ADR-0040). Before, an `http://` URL, or one with no scheme, reached lightwalletd without TLS even though the TLS settings were set.

**Configurations that connected before and are now refused:** a `--server` with `http://`, another scheme or none on a direct connection; with `--tor`, a `--server` with `http://`, including a `.onion` one (ADR-0013 allows `.onion` servers; one at an `https://` URL still connects). The error reads "the lightwalletd server URL must start with https:// (a plaintext connection is refused); check --server", and every command that contacts lightwalletd gets it instead of a connection.

**What to do.** Point `--server` at the lightwalletd's `https://` URL. A local lightwalletd without TLS needs a TLS front end; there is no setting to allow plaintext.

**Rollback.** An older binary connects to an `http://` URL in plaintext.

## 2026-12-14: `zenvoyd doctor` builds OPER-04 (#34)

**What changed.** OPER-04 is built: it observes the operator's runtime directory `/run/user/<uid>` as each agent (ADR-0028, amendment 2026-12-14). Before, it was always NOT CHECKED (`not_built`) and exit 0 needed it in `--allowed-not-checked`.

**What to do.** Remove `OPER-04` from any `--allowed-not-checked` list you already use. The id is still accepted, and left there it now hides a real NOT CHECKED (no runtime directory at the time of the run, a directory not owned by the operator, an operator that cannot be identified). A FAIL is never hidden. Allow it only for a run where no operator login is expected, such as a scheduled run.

**Configurations that reached exit 0 before and may now give exit 3:** a run with `OPER-04` no longer allowed where the operator's runtime directory does not exist, is not a directory owned by the operator, or sits below a directory, any from `/` down, that is not owned by root, has group or other write, or is not a directory. OPER-03 gives NOT CHECKED in the same cases for the operator's home, and when the home is not a directory (a link included) or is not owned by the operator. A link on the way, such as `/home` linked to a directory on another disk, is followed: its target and the directories above the target are judged by the same rule, and the reason names the link. A host where such a link, or a directory it leads to, is not root-controlled gets NOT CHECKED (`untrusted_parent`). Either check gives FAIL (exit 1) when an agent is allowed to write a directory on the way to its path.

**Rollback.** An older binary reports OPER-04 as `not_built`.

## 2026-12-08: hybrid post-quantum key exchange in every TLS connection (#210)

**What changed.** Every TLS connection of zenvoyd (lightwalletd and merchants) now uses the aws-lc-rs provider instead of ring and offers the hybrid group X25519MLKEM768 first, X25519 second (ADR-0040). A server without ML-KEM still gets X25519. Building from source now needs a C compiler for aws-lc (the cmake program is not needed); `.cargo/config.toml` sets `AWS_LC_SYS_USE_SYSTEM=0`, so aws-lc is compiled from source and no system libcrypto is linked.

**Configurations that worked before and may now be refused:**

- A lightwalletd or merchant behind a middlebox that drops the larger ClientHello (an extra 1,216-byte key share). The connection fails instead of falling back. None of the servers measured did this (ADR-0040).
- A build of zenvoyd without rustls' `prefer-post-quantum` feature, or with a second provider installed first: `run`, `send` and `split` refuse to start; offline commands only warn.

**What to do.** There is no setting to turn the hybrid group off. Report the server; a remedy would need a new ADR.

**Rollback.** An older binary uses ring and X25519 only.

## 2026-12-08: payments and splits spend Ironwood notes only (#219)

**What changed.** Every payment and note split is funded from Ironwood notes only (ADR-0001 amendment 2026-12-08). Orchard and Sapling notes stay in the wallet and are never spent.

**Configurations that paid before and are now refused** (fail closed: nothing is paid):

- A wallet whose Ironwood notes cannot cover a payment but whose Orchard or Sapling notes could. The error reads "not enough spendable Ironwood funds: this wallet spends Ironwood notes only, and part of its balance is in Orchard or Sapling notes"; the agent gets `payment_failed` as for any payment the wallet could not make. `zenvoyd status` shows the Orchard and Sapling totals and a warning line.

**What to do.** Fund the wallet's Ironwood address (`zenvoyd address`; receives land in Ironwood). Zenvoy402 has no command to move Orchard or Sapling notes into Ironwood yet; a wallet restored from the same mnemonic that supports moving funds into Ironwood could do it (not tested by us), at the cost of publishing the moved amount on chain. A wallet created by Zenvoy402 and funded only through its own addresses holds no such notes.

**Rollback.** An older binary spends from every shielded pool again.

## 2026-12-07: a changed policy needs the operator's acceptance (#201)

**What changed.** `run`, `send` and `split` now start only under the policy the operator last accepted (ADR-0039, I-206). After editing `policy.toml`, review it and accept it, with the daemon stopped:

```sh
zenvoyd policy-check                          # prints the summary and "sha256: <hex>"
zenvoyd policy-accept --sha256 <hex>          # prints the summary again, asks for the passphrase
```

**Configurations that started before and are now refused** (fail closed: the daemon does not start, nothing is paid; the error names both digests):

- A deployment whose `policy.toml` changed since the daemon last started. The last digest an older build recorded counts as accepted, so an unchanged deployment keeps starting. That digest meant "loaded", not "reviewed": after upgrading, run `policy-check` and `policy-accept` once anyway, so the accepted policy is one you read.
- A data directory where `policy.toml` existed before `init` (the scripts that write their own policy first, or copy one in): `init` no longer accepts it.
- A ledger recreated by `ledger reset` from an old ledger that did not verify: no acceptance is carried.

`pause`, `resume` and `ledger verify` keep working under an unaccepted policy and print a warning. A systemd start under an unaccepted policy fails and the journal shows why; accept the policy, then run `unlock-service` again.

**Rollback.** An older binary ignores acceptance: it records the digest of whatever policy it loads, as before.

## 2026-12-07: who may own and read the policy file, and pins checked at load (#202)

**What changed.** On Unix the daemon now refuses to load `policy.toml` (the command stops with "policy file … is not trusted") unless it is a regular file, owned by the user the daemon runs as, with no group or other permission bits (I-204). Every pin must be a Unified Address with an Orchard receiver for the daemon's network, or the whole policy is refused (I-205). This applies to `run`, `send`, `split`, `pause`, `resume`, `ledger verify`, `ledger export` and `policy-check`.

**Configurations that loaded before and are now refused** (fail closed: the daemon does not start, nothing is paid):

- A policy with mode 0640 or 0644 (group or others may read it). Fix: `chmod 600 policy.toml`.
- A policy owned by another user, root included (for example written by root and left root-owned, readable by the service). Fix: `chown <service user> policy.toml`.
- A symlink at `policy.toml`. Fix: replace the link with the file itself.
- A `pay_to` that is not a Unified Address with an Orchard receiver for this network (a typo, a transparent or Sapling-only address, a testnet address on mainnet). Before, it loaded and every payment to that domain was denied; now no domain runs until it is fixed. Fix: pin the merchant's Unified Address, or remove the domain.

The reference deployments already comply (`init` writes 0600; `demo/setup-isolation.sh`, `demo/gate2-cipherpay/run.sh` and docs/DEPLOY-docker.md chown the policy to the service account and chmod 600). `zenvoyd doctor` FILE-03, run as root, names the same problems, and also a second hard link, which the daemon does not refuse.

**Rollback.** Older binaries accept every file the new one accepts.

## 2026-12-07: path and method scope per domain (#200)

**What changed.** A `[domains."<host>"]` rule may carry two optional keys (ADR-0010 amendment 2026-12-07, I-203):

```toml
[domains."api.example.com"]
pay_to = "utest1..."
max_price_zats = 10000
paths = ["/v1/reports/"]   # path prefixes; "/" means the whole host
methods = ["GET"]          # from GET, HEAD, POST, PUT, DELETE, upper case
```

A prefix ending in `/` covers what lies under it; any other prefix covers itself and what lies under it at a `/` (`/api` covers `/api` and `/api/x`, not `/apix`). The query and fragment are not compared.

**Existing policies.** Both keys are optional. A policy without them loads as before and covers the whole host with every method. No configuration that loaded before is refused.

**New refusals, only for policies that use the keys.** The policy is refused at load (fail closed, the daemon does not start) when a list is empty, when a path is not in the scope grammar (it must start with `/`; only letters, digits and `- . _ ~ / : @ + , =`; no `.`, `..` or empty segment except a trailing `/`), or when a method is not one of the five above in upper case. At request time, a scoped domain refuses (`merchant_not_allowed`, nothing sent) any request path outside that grammar, including percent-encoded paths, even when it would fall under a prefix after decoding. If a merchant's URLs need `%`-encoding, leave that domain unscoped and say so in an issue.

**Rollback.** A binary built before this change refuses a policy that uses `paths` or `methods` (unknown field), so the daemon does not start. Remove both keys before going back to an older binary.

**Known limit.** An agent can learn which paths and methods are in scope by asking for them: each refusal comes before any request and writes no ledger line (the operator's log has it). It is bounded by the agent API's request limits (ADR-0017).
