# ADR-0021: Ledger format version and recovery paths

- **Status:** Accepted
- **Date:** 2026-11-18

## Context

ADR-0010 made the spend ledger an append-only HMAC chain and said only the operator, with the passphrase, may replace it. Three gaps remained (issues #43 and #58):

1. `zenvoyd ledger reset` renamed the live ledger and only then tried to take the ledger lock. While a daemon was running the rename succeeded, the new ledger could not be created, and the daemon's next append found no file. A reset also started a Genesis-only ledger, which silently released an engaged kill switch.
2. A crash during an append can leave a last line that is cut short. `Ledger::open` read it as an unparseable entry and reported tampering, so the daemon refused to start and the only way out was a reset that erased the history.
3. The ledger had no version. ADR-0019 added optional fields and relied on `deny_unknown_fields` to make an older binary fail, which works for one extra field but is not a stated rule.

## Decision

1. **Format number.** The genesis entry carries an optional `format`. A genesis without it is format 1 (every ledger written before this ADR). This binary writes format 2 and reads 1 and 2. A genesis whose format is higher than the binary knows is refused with `UnsupportedFormat` (a typed error telling the operator to upgrade); the check runs after the MAC check, so only the key holder can produce such a line. Format 1 entries re-serialize to the same bytes (the field is skipped when absent), so their HMACs still verify and an existing ledger keeps being appended to without conversion. A binary from before this ADR refuses a format 2 ledger because it does not know the genesis field (`deny_unknown_fields`): downgrading fails closed. The format number changes only for a change an older reader would misread; adding an optional field that an older reader rejects does not need a new number but is still refused by it.
2. **Reset takes the lock first.** `Ledger::reset` acquires the exclusive lock, and only then moves the old ledger aside and creates the new one while still holding it. A running daemon holds the lock, so a reset against it fails with `Locked` before anything moves (the operator stops the daemon or pauses it with SIGUSR1).
3. **Reset carries the kill switch.** The old ledger is read under the lock; when its last pause/resume entry is a pause, the new ledger starts with a `pause` entry of the same reason. If the old ledger cannot be read or verified, the new one starts paused ("could not be verified") because it cannot be shown that it was not paused; the operator runs `zenvoyd resume` deliberately. A failure to read the file (I/O) aborts the reset.
4. **A cut-short last line is named, not accepted.** Only the bytes after the last newline count as an incomplete append (an append writes the line and its newline in one `write_all`, then syncs). `open` verifies every complete line and then fails with `TornTail` if anything follows the last newline; a last line that is valid but lacks its newline is treated the same, because the next append would join it to a new line. Nothing is repaired automatically: the daemon does not start. A complete line that fails verification is still `Tampered`.
5. **Operator repair.** `zenvoyd ledger repair` (passphrase, lock held) verifies every complete line and truncates the incomplete tail, then syncs. It refuses a ledger with a failing complete line and one with no complete entry (that needs `ledger reset`). Dropping the tail loses no acknowledged event: a `reserve` is written before anything is built, so a cut-short `reserve` means nothing was paid; a cut-short `commit` or `release` leaves its reservation open, which startup reconciliation settles against the wallet (ADR-0019, I-024).
6. **Operator commands refuse a foreign data directory (RT2-L2).** Every command that uses the data directory, except `unlock-service` and the agent client, refuses to run when the directory is owned by another uid, before it changes the directory's mode or opens a file. Run them as the service user (`sudo -u zenvoy zenvoyd --dir ... pause`). `unlock-service` runs as root by design and is exempt.

## Rejected

- **Automatic tail repair at daemon start.** A crash is the benign cause, but an automatic truncate would also hide an attacker's partial edit of the last line; making the operator run one command costs a restart and keeps a human in the decision.
- **A version in every line.** It would change every MAC and make format 1 ledgers unreadable without a conversion pass.
- **Checkpoint/rotation.** The ledger still only grows (bounded per minute by ADR-0017 and I-112). A checkpoint entry would need a rule for carrying open reservations and the 24 h usage across the cut and a decision on what the chain's first MAC is; none of that is settled here. Tracked separately: see the checkpoint issue.

## Consequences

- Operator path, in documentation (`docs/AUDIT.md`, `README` commands in `CLAUDE.md`): `zenvoyd ledger verify` to check; `zenvoyd ledger repair` after a crash left an incomplete last line; `zenvoyd ledger reset --confirm-budget-reset` only to start over (daemon stopped; pause state carried; the old file kept as `ledger.jsonl.<unix-ts>.bak`).
- Invariants I-114 to I-117 in `docs/INVARIANTS.md`.
- ADR-0010 line "old one moved aside" stands; this ADR adds the order of operations.
