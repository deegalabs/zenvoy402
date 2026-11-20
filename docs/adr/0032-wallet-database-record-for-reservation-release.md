# ADR-0032: The daemon records which wallet database it uses before a reservation can be released

- **Status:** Accepted
- **Date:** 2026-11-20

## Context

At startup, zenvoyd settles the reservations a previous process left open (issue #22, ADR-0019 amendment of 2026-11-18). It commits one when the wallet database shows a payment that could be its own, and releases one when the database shows none, given that the database has an account, holds every payment the ledger committed in the last 24 h, and its window covers the reservation's time with the 2 h slack.

A release is only as good as the claim that the database read at startup is the one the payment would have been built in. A database recreated from the seed after the reservation holds an account, and can hold the payments the ledger committed, without holding a payment that was in flight. ADR-0019 states this limit and leaves it for a later change (issue #75): the condition "this database was already in use when the reservation was made" was missing.

The wallet database does not record when its account was created. The wallet birthday (ADR-0015) is the chain height a scan starts from; it is rounded down to a 10,000-block bucket (about 2.9 days at 25 s blocks) and moved back 100 blocks, so a database recreated hours after a crash would nearly always carry a birthday older than the reservation. It cannot carry this condition.

## Decision

1. **The daemon records the fact itself, in the ledger.** A new ledger entry, `wallet_database { ts, id }`, says "from here on, the daemon uses the wallet database `id`". It is written when the database holds its account and the ledger's last such entry names another database or none: at every `zenvoyd run` start (before reconciliation and before the agent API exists), right after `run` creates the account, and in the operator's `send` before it reserves. It is an HMAC-chained entry like every other (ADR-0010): it cannot be edited, moved or dropped without the key.
2. **The identity is the database's own random account id.** `Wallet::database_id` returns the UUID that `zcash_client_sqlite` 0.23 generates for the account when the database creates it (`Uuid::new_v4()`, `zcash_client_sqlite-0.23.0/src/wallet.rs:487`, read 2026-11-20). It is not derived from the seed, so a database recreated from the same seed gets another one. zenvoyd creates exactly one account per database; any other number of accounts, or a read error, gives no identity.
3. **The release rule.** A stale reservation is released only if, on top of the existing conditions, the last `wallet_database` entry written before its `reserve` entry, in ledger order, names the database the reconciliation reads now. Ledger order, not timestamps, decides, so a clock that jumped cannot move a reservation to the other side of a record.
4. **Not shown means no release, never no start.** No record before the reservation, a record naming another database or garbled, a database whose identity cannot be read: the reservation is left open (`unverifiable`) and keeps counting until it leaves the 24 h window or the operator acts. None of these stops the daemon. A record may also name no database (an empty `id`): the daemon writes one when it cannot show the identity of the database it uses and the last record names a database. It matches nothing, so no reservation made after it is released until a database is recorded again; this closes an edge case in how the record in effect is consulted. A failure to write the entry is a ledger write failure and is handled like any other (the start fails; fail closed).
5. **Commits are not gated.** A reservation that matches a wallet payment is committed whatever the record says: committing counts the payment, which is the safe direction.
6. **Upgrade.** A ledger written before this ADR has no record. At the first start after the upgrade the record is written after every reservation already in the ledger, so those are never released automatically; reservations made after that start can be. An existing database counts as known only from its first start after the upgrade.
7. **Local data only.** The record and the identity come from the operator's own files (ledger and wallet database), never from lightwalletd.
8. **Compatibility with a ledger checkpoint (#80).** A checkpoint that carries open reservations across a cut must carry, in their original order relative to those reservations, the last `wallet_database` entry written before the oldest carried reservation and every later one. A checkpoint that drops them only withholds releases (decision 4).

## Alternatives rejected

- **The wallet birthday.** Too coarse by design (ADR-0015); see the context.
- **A time instead of an identity ("account first seen at T").** A recreated database would be recorded at its first start, after the reservation, so the time alone would work for that case, but it cannot tell apart two databases used one after the other, and comparing times reintroduces the clock into the decision. The identity plus ledger order needs neither.
- **The identity stored in a file of its own, or in the wallet database.** A file next to the database can be copied with it, and a value inside the database travels with any copy of it; the ledger is the file that already holds the reservations, is chained, and is what a checkpoint carries.
- **The identity in every `reserve` entry.** Equivalent in strength, but it changes the entry the budget is computed from and needs the guard to know the wallet on every evaluation; one record per change of database is enough.
- **File identity (inode, birth time).** An inode number is reused after a delete on common filesystems, and birth time is not available everywhere.
- **Never releasing automatically.** Rejected in ADR-0019 for the cost it puts on operators after a crash; this ADR narrows the release instead.

## Security and privacy trade-offs

- **What it closes.** A database created after the reservation, from the same seed or not, never releases it: its identity was recorded after the reservation, or not at all.
- **What remains.** A copy of the same database file, restored from a backup taken before the reservation, carries the same identity and can still release a reservation whose payment it does not hold. Restoring a database backup is an operator action; a release is bounded as ADR-0019 states (each reservation at most `max_per_call_zats + max_fee_zats`, out of the budget for at most 24 h). The release still rests on block times and heights the wallet received from lightwalletd (ADR-0019).
- **What the ledger learns.** The entry holds the database's random account id. It is not derived from the seed or any key, says nothing about funds or payments, and the ledger is readable by the service user only. The log line that announces a record names no identity.
- **Downgrade.** A binary from before this ADR does not know the `wallet_database` entry kind: deserializing that line into its `Event` enum fails (an unknown variant, found before the MAC check), so it refuses the ledger, and its `ledger repair` refuses too. Downgrading fails closed from the first start of this version on. What the operator sees is `spend ledger integrity check failed at line N: unparseable entry`, where line N is a `wallet_database` entry, the same text an edited line produces. Here it means the ledger is newer than the binary: upgrade zenvoyd again, never `ledger reset` (a reset moves the history aside and starts paused). The ledger format number is unchanged: it lives in the genesis line, existing ledgers take the new entry without a rewrite, and ADR-0021 decision 1 allows an addition that an older reader rejects.

## Consequences

- `zenvoy_guard::WalletWindow` carries the identity of the database it was read from (`database`); `Guard::record_wallet_database` writes the entry; `Guard::reconcile_stale` applies decisions 3 and 4. In `zenvoyd`, `service::create_account_and_record` (run's account step) and `service::send_guard` (send's guard) hold the two record steps outside startup, so each is tested.
- `zenvoyd ledger reset` starts a ledger without the record; it is written again at the next start, and the reset ledger holds no reservation to release.
- A future path that creates an account (a restore command) must write the record before any reservation, with a test, as `run` does.
- Invariants: I-024 (amended), I-162 in `docs/INVARIANTS.md`. ADR-0019 is amended by a pointer; the limit in `docs/AUDIT.md` is updated; the Reservations blocker in `docs/MAINNET-READINESS.md` is closed.
