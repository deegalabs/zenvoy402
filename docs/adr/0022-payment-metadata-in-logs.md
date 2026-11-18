# ADR-0022: Payment metadata in logs and the ledger

- **Status:** Accepted
- **Date:** 2026-11-18

## Context

CLAUDE.md asks for "structured logs with secrets and payment metadata redacted by type, not by convention". Until now the daemon logged, at `info`, the host paid, the amount, the txid (twice per payment), refusal texts with their caps, the clipped request URL (query string included) on failures, and the wallet balance every sync round. The systemd unit sends that to the journal (readable by `adm` and `systemd-journal`) and the container image to the Docker log driver. The ledger stored the request's path **and query string** for every reservation. Issue #38; findings ZV-SEC-L6, ZV-REV-1, PV-M4, RT2-M8, ZV-A14-4.

## Decision

1. **A type for payment metadata.** `crate::redact::Meta<T>` wraps a value a log line says about a payment: host, amount, payee, txid, URL, refusal text, error text that can carry them, balance and note counts. Its `Display` and `Debug` print `<redacted:xxxxxxxx>`. The tag is a keyed hash (SipHash with a key drawn at process start, `std` only, no new crate): the same value has the same tag inside one run, so an operator can follow one payment through its lines, and nothing can be checked against a guessed value or compared across runs.
2. **One operator switch.** `zenvoyd --log-payment-detail` makes `Meta` print the value. It is a process-wide flag set once from the command line; the agent API has no way to reach it and `RUST_LOG` does not: a more verbose level shows more lines, never more metadata. Starting with it logs one warning. This is the operator's way to see full detail for debugging; the ledger (`zenvoyd ledger verify`, the file itself, owner-only) remains the audit record and is unaffected.
3. **What the info log says now.** Reservation id, outcome, durations, chain heights, HTTP status, tags. The txid is no longer logged; the reservation id correlates a payment with its ledger entries. The per-round balance and note counts moved from `info` to `debug` and are `Meta` as well; chain tip and scanned height stay at `info` (public).
4. **The ledger keeps the path, not the query.** A `reserve` entry stores the resource's path only: the query string and fragment are cut before the entry is written (`clip_resource`), still clipped to `MAX_RESOURCE_BYTES`. The guard decides per domain and never reads the resource back, and reconciliation matches on payee, amount and time, so nothing that audit or reconciliation needs is lost. Host, payee, amount and txid stay: budgets, the wallet cross-check and the operator's audit use them. Entries written before this change keep their old resource (the HMAC chain forbids rewriting them); only new entries are cut. The format number does not change (the field and its type are the same).
5. **Backup refuses in a container (ZV-A14-3).** `zenvoyd backup` now needs a terminal on stdin and on stdout, and inside a container (marker file or the `container` variable) it refuses unless `--allow-container` is given: a container's pty goes to the log driver, which would store the 24 words. The flag is the operator's statement that the log driver is `none` (the Compose `operator` service). The daemon cannot read the driver, so the flag is an acknowledgement, not a check.
6. **Terminal echo off after unlock (ZV-A14-5, part).** After `zenvoyd run` unlocks, it turns echo off on its terminal and prints one line saying so, so a passphrase typed again after unlock is not echoed into a container log or a screen recording.

## Rejected

- **Redaction by convention (a `clip` helper and review).** That is the state that leaked; a wrapper that every payment-path field goes through, plus a test that runs the paths and scans every level, is checkable.
- **Hash the query in the ledger.** Nothing reads it; a hash of a low-entropy query is a dictionary oracle for anyone with the key, and the key lives with the ledger.
- **Unkeyed hashes in logs.** A hash of a host or an amount is a lookup table; the tag is keyed per process.
- **Log level as the switch.** Operators raise `RUST_LOG` for protocol problems; tying metadata to it would reveal payments in exactly the sessions that get pasted into issues.

## Security and privacy trade-offs

- A tag still shows that two lines are about the same host or amount within one run. That is the cost of being able to follow a payment; it reveals no value.
- Messages returned to the agent (error codes and text on the agent API) are a separate surface and unchanged here (I-056).
- Not done here: a retention rule for old ledgers and for backups `ledger reset` moves aside (they keep the old, query-bearing entries); the journal group check in `doctor`; the prompt reprint for a late `docker attach` (it needs a poll on stdin around the prompt, a separate change). Compose `logging:` rotation exists (ADR-0020).
- The unit and Compose file are unchanged: with `--log-payment-detail` absent, `StandardOutput=journal` carries tags only.
