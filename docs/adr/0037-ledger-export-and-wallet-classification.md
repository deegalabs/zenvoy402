# ADR-0037: Ledger export, with every wallet spend classified against the ledger

- **Status:** Proposed
- **Date:** 2026-11-30
- **Refs:** ADR-0010 (guard, ledger), ADR-0019 (reconciliation, fee ceilings), ADR-0021 (ledger format and operator commands), ADR-0031 (clock and chain view), ADR-0032 (wallet database record), issue #184, issue #186 (live check, reuses the classifier)

## Context

The ledger records every decision of the guard, and the wallet records every transaction it built. An operator who wants to know whether anything left the wallet without a guard decision had no way to answer it: `ledger verify` checks the chain and prints 24 h usage, and the start-up reconciliation (ADR-0019) settles only reservations left open by a crash. Accountants, auditors and the operator need the decisions as rows, and the wallet's spends matched against them. Issue #186 will run the same check inside a running daemon, so the matching cannot live in the CLI.

## Decision

1. **`zenvoyd ledger export --out <file> [--since <unix-ts>] [--format csv|json]`** (CSV by default), operator only. It opens the ledger with its exclusive lock, so it refuses while `zenvoyd run` holds it, and verifies the chain as `ledger verify` does: a broken chain, a torn last line, a wrong passphrase or a held lock refuse before the wallet is read or any file is created.
2. **Read-only.** It never calls `record_policy` (renamed `accept_policy` by ADR-0039, whose `policy_loaded` entries mean "accepted"; older ones mean "observed"), so the ledger is byte-identical afterwards. The wallet database is read through `zenvoy_wallet::WalletReader`, which opens it read-only and never creates or migrates it: a missing database refuses. For the current policy file it reports the digest and whether it differs from the last digest the ledger recorded; the next `zenvoyd run` records it as usual.
3. **Rows, one per decision**, in ledger order: `paid` (a reserve and its commit; class `matched` with its txid, or `matched_by_amount` when reconciliation committed it with the unknown-txid marker), `released`, `open` (neither committed nor released: the process stopped in between; the next start reconciles it), `internal`, `refused`, `pause`, `resume`, `policy_loaded`. Each payment, internal and refusal row carries the digest of the policy in effect. Then one `wallet_spend` row per wallet spend with its class. The genesis, commit, release and wallet database entries are folded into these rows or into the header.
4. **One classifier, in `zenvoy-guard`** (`audit::classify`), over the ledger's events and a `WalletWindow`, read-only, so a running daemon (#186) calls it on its own events. Each wallet spend is:
   - `matched`: a commit records its txid, the spend's amount equals the reservation's, and its payee is the reservation's (or the wallet does not show one); each commit matches at most one spend. A spend with a committed txid that does not fit (another amount, another payee, a second output) is `unauthorised` whatever its date, and is never matched by amount to another reservation;
   - `matched_by_amount`: no commit records its txid, but the reconciliation rule assigns it to a reservation still open, or to one committed with the unknown-txid marker;
   - `before_ledger`: dated before the ledger's genesis (a reset ledger, an older wallet history);
   - `unauthorised`: nothing in the ledger accounts for it. A released reservation accounts for nothing.

   A commit with a real txid inside the window that the wallet does not hold is `unconfirmed`.
5. **One match rule.** The amount, payee and time predicate (`could_be_payment`) and the two-pass assignment (`assign_spends`, exact payee before unknown payee) are factored out of `reconcile_stale`, and both call them. The export assigns open reservations exactly as reconciliation would; a test runs both on the same scenarios and requires the same assignment.
6. **Window.** Rows and spends dated before `--since` are left out, except an unauthorised spend under a txid the ledger committed, which is never left out by date; the header names `window_start = max(--since, genesis)`. The wallet is read from `--since` minus the 2 h match slack, so a spend just before the start can still match its reservation; a commit is judged unconfirmed only when it is at least the slack inside the window.
7. **No sync.** The export reads the wallet as last synced. The header says `complete` only when the guard's clock state is `Agrees` (ADR-0031) **and** the wallet database read is the one the ledger last recorded (ADR-0032; header `wallet_database`: `matches`, `differs`, `not_recorded` or `not_shown`, never the identity itself). `zenvoyd run` records the database at each start, so a database rebuilt and then synced reads `matches`: the label shows that the export read the database the daemon last used, not that it is the one every earlier decision was made against; otherwise `incomplete`, with each reason and the way out. `Agrees` allows 2 h, so even a complete export can miss the newest 2 h of spends; the header says so. An incomplete export with no unauthorised spend exits 0, and says so on the terminal.
8. **The output file.** `--out` is required; rows never go to stdout. The file is created with `O_CREAT | O_EXCL | O_NOFOLLOW`, mode 0600, never overwritten and never written through a link in its last path component (directories on the path are followed: the operator chooses the directory); a write that fails removes it. The command tells the operator that the file holds payment metadata. CSV cells that a spreadsheet would read as a formula get a leading `'`: hosts, resources and reasons come from merchants. Control characters in a cell are written as escapes (`\n`, `\r`, `\t`, `\u{..}`), so each row is one line. The CSV ends with `# end: <n> lines`; a file without it was cut off (the write is not atomic: a crash can leave a partial file, which the operator removes).
9. **Exit codes:** 0 written; 1 refused (lock, chain, passphrase, policy, wallet, file); 2 written and at least one `unauthorised` spend (`export::exit_code`). The passphrase, seed and ledger key are dropped, and so zeroized, before the process exits with 2. A command-line usage error also exits 2, from the argument parser, and writes no file: a script tells them apart by the file's existence.
10. **Format-1 ledger lines** (written before fee ceilings were stored, ADR-0019) show the current policy's `max_fee_zats`, as the guard counts them, with `fee_from_current_policy = true`; the header says so.

## Alternatives rejected

- **Classify in `zenvoyd`.** #186 needs the same answer inside the daemon; two implementations of the match rule would drift, and the equivalence with reconciliation could not be tested in one place.
- **Record the policy as `ledger verify` does (`open_guard`).** An audit command that writes to the ledger it audits changes the evidence; the change is reported instead.
- **Sync before exporting.** Needs the network (and Tor where configured) in an operator command, and a sync can block. The clock state already says whether the wallet view is current; the label makes it visible.
- **Rows on stdout.** Terminal scrollback, shell logs and pipes keep payment metadata; a private file is the one place the operator chooses.
- **A MAC over the file.** The verifier would need the passphrase-derived key, and anyone holding it can forge the MAC anyway. A row missing from the file can be found against the wallet's history; a row added cannot be checked without the passphrase. Stated in the header.

## Security and privacy trade-offs

- The file holds hosts, amounts, payees and txids: the metadata invariant 1 and ADR-0022 keep out of logs. It is written only by the operator, under the data directory owner's account, with mode 0600 and no link following; where it goes afterwards is the operator's choice. Nothing of it reaches the agent socket, the MCP adapter or the SDKs: the agent API gains no method (I-188; `export` is in the names the agent must never reach).
- **Only this wallet database's transactions are seen.** The wallet lists the transactions it built. A spend built elsewhere with the same seed (a copied seed, a restored wallet on another machine) never appears in its outgoing view, and neither does a transaction back to the wallet's own address. The export therefore detects an unauthorised spend made through this daemon's wallet, not a theft of the seed; it says so in its header (`note_blind_spots`). Key custody is invariant 1's job, not the export's.
- **Self-transfers are not detected.** The wallet's outgoing view lists payments to other addresses; a transaction back to the wallet's own address never appears, so one the guard did not authorise is invisible to the export. Stated in the header.
- **`matched_by_amount` is a weaker claim than `matched`.** Two payments of the same amount to the same payee within the slack can be assigned to the other's reservation. The classification counts them correctly; which one paid which request is not proven.
- Wallet times come from block headers lightwalletd served (ADR-0019); the classifier inherits that trust. A hostile lightwalletd can date a spend before the genesis, so it reads `before_ledger` instead of `unauthorised`. An `incomplete` export may miss spends after the last sync.
- **Open reservations and unknown-txid commits match without an upper time bound**, as in reconciliation: a reservation left open can account for a later spend of the same amount and payee. The rule is shared with `reconcile_stale` on purpose; bounding it changes both and is tracked separately.
- Refusals are throttled in the ledger (one entry per host and code per minute, with a `suppressed` count); the export cannot show refusals the ledger never stored.

## Consequences

- #186 calls `audit::classify` with the running guard's events and the window it already reads.
- A change to the match rule changes reconciliation and the export together; the equivalence test catches a fork.
- Revisit when ledger checkpoints land (#80): rows before a checkpoint will no longer be in the file the export reads.
