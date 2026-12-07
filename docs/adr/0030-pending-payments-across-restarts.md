# ADR-0030: Pending payments across restarts

- **Status:** Accepted
- **Date:** 2026-11-23

**Amendment 2026-12-07 (#74):** before `zenvoyd run` returns, whatever stopped it, and after the pay steps have ended, the daemon writes a degraded store once more, so entries kept only in memory after a failed write reach the file. If that write fails, `run` exits with an error. Remaining limits: the write is skipped after a panic while the store was locked (its memory may be half updated and the file keeps its last good state); an entry the file cannot hold stays out of it, as before; a hard kill, a crash, `run --once` and a start that fails before serving run no last write. The rest of this ADR is unchanged.

## Context

A payment the merchant has not accepted yet is a "pending payment": the daemon broadcast the
transaction, sent the proof, and the merchant answered "not yet" or did not answer before the
deadline. Until now the daemon kept these in memory only (ADR-0011, I-053). A restart forgot
them, and the same request retried after the restart was a new purchase through the guard: the
agent could pay twice for one resource with no hostile actor involved, only a crash, an upgrade
or a reboot (#74, and the comment on #115 that the retry contract promised more than the
daemon kept).

Forces:

- A payment made must never be forgotten while the merchant may still accept its proof.
- The store must not become a new leak: it sits in the data directory next to the wallet DB and
  the ledger, and its contents outlive the request.
- The store must never be a way to make the daemon pay: at worst a damaged or rolled-back file
  suppresses a payment, never causes one.
- Startup must fail closed on a file the daemon cannot trust (invariant 3), with a named
  recovery command rather than a silent reset.

## Decision

### 1. A separate authenticated file

Pending payments live in `pending.json` in the data directory (0600, the directory 0700), a
file the daemon rewrites whole and atomically (temporary file, fsync, rename, directory fsync
on Unix). It is keyed from the seed, like the ledger, and bound to the ledger's chain.

### 2. Keys, labels and identity

Three keys are derived from the seed with fixed labels (`zenvoy402/pending-id/v1`,
`zenvoy402/pending-seal/v1`, `zenvoy402/pending-mac/v1`); known-answer vectors in the tests pin
them. An entry's identity is an HMAC under the id key over the request's method, its URL
normalised by the one rule of I-178, the payee and the SHA-256 of the body. Not the price: a
merchant may quote a new price with every challenge, and the proof of the original payment is
what is sent again.

Rule A: a future change of the identity rule also looks up entries under the previous rule for
one maximum lifetime, so an upgrade never turns a pending payment into a new purchase.

### 3. File format 1

An envelope of two lines: the body (compact JSON, exactly as written) and the hex HMAC-SHA256 of
those exact bytes. The load checks, in order: a size bound on the read, the two-line shape, the
MAC in constant time before any parse, the format number, the strict parse, the network, the
ledger's chain id, every entry's shape (the same validation the writer runs before every write,
so the writer never writes a file the load refuses), that every reservation is a payment
reservation of this ledger, and that every sealed blob opens under its entry's associated data.
An entry whose recorded lifetime (expiry minus creation) is over the format's maximum refuses
the load; that maximum is part of format 1 and never shrinks, so a file one binary writes always
loads in a later binary of the same format.

Per entry the file holds: the keyed id, the reservation id, the txid, the amount, the creation
and expiry times (wall seconds), whether the payment went over Tor, and a sealed blob. The blob
is XChaCha20-Poly1305 over a fixed-length plaintext whose first byte is the kind: kind 0 is "no
proof recorded" and kind 1 the proof, each followed by an explicit length and zero padding;
every other kind is opaque to this binary and kept as "no usable proof", never a refusal. The
associated data binds the blob to its entry. An entry without a txid (`null`) is reserved for
a later writer; this binary never writes one, loads it, and never pays again for it (a call
that finds one gets `payment_failed` for the operator).

Two ledgers of the same seed created in the same second may share a chain id. The effect is
bounded: the wrong store could only suppress a payment, never cause one, and swapping the files
takes a writer of the data directory.

### 4. Bounds

The store holds at most 1,024 entries (rewrite cost measured, results/20261120T*-pending-store-
write-cost.md; confirmed 2026-11-23). A place in the store is taken before the guard reserves:
a store that is full, one whose last write failed (degraded), or one that hit an internal error
answers `unavailable` before any money moves, so a payment is never made that could not be
recorded. Expired entries are dropped to make room first. The daemon warns each time the store
rises to 75 % of its cap.

### 5. When an entry leaves the store

Only three things remove an entry: the merchant delivering the content for the entry's own
transaction, the entry's expiry, or an operator command (`zenvoyd pending discard
--confirm-may-pay-again`, or `zenvoyd ledger reset`, which moves the store aside). A refusal,
an error answer, a timeout or a restart never removes it. Startup never removes an entry
because of the ledger's state.

### 6. Expiry

An entry's expiry is absolute (wall seconds) and covered by the MAC; downtime counts. Its
lifetime is the challenge's `maxTimeoutSeconds` plus `--max-wait` rounded up to whole seconds,
clamped to the format's maximum (7,200 s). Its creation time is read once per payment, before
the store's lock, and never runs behind the ledger's last time, so a clock set back does not
create entries that outlive their window. A live entry is reused as recorded: the txid always,
and the proof byte for byte when one was recorded. It is reused without calling the payer; an
expired one is gone, and the same request is then a new purchase through the guard.

At load, and at every later look, the time an entry has left is bounded by the entry's own
recorded lifetime, not by the current `--max-wait`. So a lower `--max-wait` between runs never
shortens an entry already recorded, and a clock that went back gains an entry at most its own
lifetime.

An entry's creation time has its own type, issued only by the store's clock function (the one
that never runs behind the ledger's last time), so an entry cannot be dated with a time that
skipped that floor.

A live entry is reused under the policy of the run that finds it, not the one that recorded
it. Before any request the guard asks whether the host may be contacted: a host removed from
the allowlist, or a paused daemon, gets no request and its entry is kept until it expires. A
resent proof is checked against that host rule only: it moves no money, so the payee pin and
the price caps do not apply to it, and a host whose pin changed while its entry lives receives
the recorded proof of the old payment when its challenge still names the payee that was paid.
A challenge that names the new payee is another request (the payee is part of the request
identity, ADR-0011): a new purchase, decided by the guard like any other, and the entry for the
old payee is not used for it. Once the entry expires the same request is a new purchase, and
the guard refuses a challenge for the old payee.

### 7. Startup

`zenvoyd run` opens the guard, then loads the store, then opens the wallet. A store it cannot
trust refuses the start with an error that names `zenvoyd pending discard`. A missing file loads
as an empty store, and the load writes the empty file. The load logs its counts and the
entries created ahead of the clock, and warns when the store could not be written at load.
When the file was missing and the ledger records a commit within the store's maximum
lifetime, one warning says that a payment made in that time and not yet delivered is no longer
on record, so a retry of its request pays again. It looks at the ledger's latest payment
commit only, so it also follows a recent delivered payment, an operator `send`, or `zenvoyd
pending discard`. It is given at load, before the wallet is opened: a start that fails later has
already written the empty file, and the next start finds one, so a warning left for later would
be lost. The startup check below gives it only when the load did not, so a recent commit that
reconciliation adds still counts.

After the guard is reconciled with the wallet and before the daemon reports ready, every entry
is checked against the ledger state of its reservation (committed with the entry's txid,
committed with another or an unknown txid, still open, released, or not a reservation of this
ledger). The check logs one summary line with the counts and one warning per entry that is not
committed with its own txid; a warning carries the reservation id and the txid tag only. The
check removes nothing and writes nothing (section 5). The place of the check, after
reconciliation and before ready, holds by reading `zenvoyd run`; the test of the running daemon
shows that the check runs and comes before the first sweep, not its order against
reconciliation.

While running, the daemon sweeps the store every sync interval, dropping expired entries and
rewriting the file whenever it is degraded. The sweep task starts before the daemon reports
ready. From the moment the agent API serves it is watched: if it has ended, for any reason, the
daemon logs an error, shuts down as on a stop request, and exits with an error, so a supervisor
sees the failure. `run --once` stops the task and does not watch it. The daemon does not keep
serving without it: a store that is never swept again would keep expired entries on disk and,
once degraded, could refuse new payments indefinitely. The task is not restarted in place;
starting again is left to the operator or the supervisor.

### 8. Recording a payment

The payment is recorded on the paying task with no suspension point between the payer
returning and the record, while the shutdown gate still counts the call. A payment whose
outcome the wallet could not confirm, but whose txid is known, is recorded too. A payment whose
txid is known is recorded as soon as the payer returns: when the file cannot be written the
entry stays in memory, the store is degraded and new payments are refused until a write
succeeds. An entry the file cannot hold (a
txid of a shape the format refuses, or content that could not be sealed) stays in memory only
and is left out of the file; the other entries still reach the disk, and the store stays
degraded, refusing new payments, until that entry is delivered or expires. A recorded proof that cannot be
opened is `payment_failed` with the txid for the operator, never a new payment.

Two txid checks exist, with different bounds, on purpose: the file's shape (at most 128 bytes,
checked by the store when it writes and loads) and the proof's shape (checked by the x402
client when it builds the proof). Every combination ends without a second payment; which one
fails decides only whether the entry reaches the file or the store degrades.

A call keeps presenting the proof it holds: it never reads the store again after paying or
finding the entry, so an entry that leaves the store meanwhile never leads to a second payment
in the same call. One lock per request identity is held from the lookup until the payment is
recorded, so identical concurrent calls pay once.

Shutdown behaviour for calls in progress is section 10.

### 9. Fail-closed load and recovery

The load refusal is an integrity alarm against accidents and bugs, not a defence against a
writer of the data directory: such a writer can delete the file, which loads empty. Recovery is
`zenvoyd pending discard --confirm-may-pay-again`, which moves the store aside (never replacing
an existing backup) under the ledger's lock.

Moving the store aside makes a hard link to the backup name before it removes `pending.json`,
so it needs a filesystem with hard links.
Where the data directory has none, `zenvoyd pending discard` moves nothing and `zenvoyd ledger
reset` refuses before it touches the ledger; both say so, and the way out is to move
`pending.json` out of the data directory by hand with zenvoyd stopped.

### 10. Shutdown (amendment, 2026-11-23)

Shutdown answers the calls it can answer before the process exits, and never tells a call
whose payment may exist to retry as is.

- **Signal.** One level-triggered flag, set once and never cleared (`level::Level`). A waiter
  registers before it checks the level, so a call that asks after the flag was set still sees
  it; an edge-triggered notify is not used. Setting it closes the payment gate, ends the accept
  loop and the retry sleeps, and stops every connection loop from reading a further request.
- **Sequence.** Signal, then wait up to `--shutdown-wait` for the pay steps (the signal never
  touches them), then drain up to `min(--shutdown-wait, 5 s)`: the shutdown path waits until
  every connection slot is back, which means every answer is written (the slots are shared with
  the accept loop through `ipc::Control`; #133's refusal drains use their own slots and are not
  counted). At the last fifth of the drain the calls still running are answered (`cut_calls`),
  then the guard lock is taken and the wallet task stopped. Total at most `--shutdown-wait` plus
  5 s, which fits Compose's 45 s and systemd's 90 s.
- **Answers.** A call before the pay step: `unavailable` (no money moved). A call in the pay step
  at the cut: `payment_failed` "could not confirm" (`false`, `true`), no txid, never a retryable
  pair. A call holding a payment (made, or found in the store) and about to send, or in its retry
  sleep: `not_accepted` with the txid, and no new send starts. A paid request already on the wire
  finishes within the drain; past it, the same `not_accepted`. The `not_accepted` is `true`,
  `false` only when the store holds the entry in its file with a proof to send, otherwise
  `false`, `true`. The message is fixed and names no number.
- **Rejected:** cancelling the pay step on the signal (a reservation would open with no answer
  and no record); an edge-triggered notify (a late arrival misses it); answering only from the
  connection layer (it does not know which step a call is in).
- **Trade-off.** A payment made during the shutdown wait is recorded, and the merchant is
  never presented with it: no send starts once the signal is set, so the content is not
  fetched, the call gets `not_accepted` with the txid, and the payment stays unused at the
  merchant until the retry after the restart presents the stored proof (that retry is not a
  second payment, as long as the payment has not expired; the time the daemon is stopped counts
  towards the expiry, so a retry after it is a new purchase, within the budgets). The same holds for a call that finds a recorded entry after the signal. A
  paid request already on the wire is the only send that completes during shutdown.

## Alternatives rejected

- **Pending events in the ledger.** The ledger is append-only and HMAC-chained; entries that
  expire and are removed would grow it forever, and a proof in the ledger would make every
  ledger read carry payment proofs.
- **A checkpoint anchor tying the store to a ledger position.** Stronger against rollback, but
  ledger positions change with `ledger reset` and the planned checkpoint work (#80); deferred to
  that work instead of built twice.
- **Keeping the store in memory (the old behaviour).** Loses payments on every restart.

## Security and privacy trade-offs

- **Contents.** No URL, query, host, path, method, body, payee or challenge is stored in clear;
  the proof is sealed with a fixed length, in memory too, and opened only to send it. Expired
  entries leave the file within one sync interval while the daemon runs, otherwise at the next
  start.
- **Declared residuals.** Entries for the same request are linkable through their keyed id;
  the merchant's `maxTimeoutSeconds` shapes how long an entry stays; file times and old disk
  blocks can reveal activity; a `.bak` left by an operator command keeps old entries; the Tor
  flag is recorded but not yet enforced, so a retry after a restart without `--tor` may reach the
  merchant over clearnet; anyone with the seed can open the store; an entry kept in memory
  only (one the file cannot hold, or recorded while writes fail) is forgotten by a restart, and
  a retry of its request after the restart pays again, within the guard's caps and budgets.
- **Crash window.** A crash between the broadcast and the record can still lose a payment.
- **Rollback.** A writer of the data directory can restore an older file or delete it; the
  effect is a payment suppressed or paid again, as with no store, never a payment the store
  causes.
- **Clock.** A clock set forward expires entries early; downtime longer than an entry's life
  expires it. Durability on Windows (no directory fsync) is not claimed.

## Consequences

- The retry contract ("retry the same request; the daemon reuses the payment") now holds across
  restarts until the payment expires; messages say "until it expires".
- The store is a second file the operator commands must keep consistent with the ledger:
  `ledger reset` moves it aside.
- Later work: #80 (ids that are no longer positions, a chain id carried in checkpoints) amends
  sections 3 and 7; enforcing the Tor flag and narrowing the crash window are follow-ups.
- Amends ADR-0011 (pending payments kept across restarts until expiry), ADR-0021 (no ledger
  format change; reset moves the store aside), ADR-0022 (what the store holds) and ADR-0029
  (message text, a fifth `payment_failed` case and three `unavailable` messages; no new code or pair).
