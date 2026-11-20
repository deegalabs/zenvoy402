# ADR-0022: Payment metadata in logs and the ledger

- **Status:** Accepted
- **Date:** 2026-11-18

**Amendment 2026-11-20 (issue #88):** host, amount, payee, URL, refusal and error texts and balances now print a fixed marker `<redacted>`; only the txid keeps the per-process tag. See the amendment at the end. The decision below is otherwise unchanged.

## Context

CLAUDE.md asks for "structured logs with secrets and payment metadata redacted by type, not by convention". Until now the daemon logged, at `info`, the host paid, the amount, the txid (twice per payment), refusal texts with their caps, the clipped request URL (query string included) on failures, and the wallet balance every sync round. The systemd unit sends that to the journal (readable by `adm` and `systemd-journal`) and the container image to the Docker log driver. The ledger stored the request's path **and query string** for every reservation. Issue #38; findings ZV-SEC-L6, ZV-REV-1, PV-M4, RT2-M8, ZV-A14-4.

## Decision

1. **A type for payment metadata.** `crate::redact::Meta<T>` wraps a value a log line says about a payment: host, amount, payee, txid, URL, refusal text, error text that can carry them, balance and note counts. Its `Display` and `Debug` print `<redacted:xxxxxxxx>`. Wallet and payment lines in `service.rs` are small functions so a test can drive each one. The tag is a keyed hash (SipHash with a key drawn at process start, `std` only, no new crate): the same value has the same tag inside one run, so an operator can follow one payment through its lines, and tags cannot be compared across runs. What it protects against: a reader of the log who has no access to the daemon, who cannot check a guessed value against a tag without the key. What it does not protect against: someone who can both read the log and send requests to the daemon, such as an agent in the `adm`, `systemd-journal` or `docker` group (a deployment fault `doctor` is meant to catch). Such an agent chooses the host or amount it submits and compares the tag its own request produces with the tags of other payments in the same run. The reservation id already correlates the lines of one payment, so a follow-up may replace tags for hosts, amounts and payees with a fixed marker.
2. **One operator switch.** `zenvoyd --log-payment-detail` makes `Meta` print the value. It is a process-wide flag set once from the command line; the agent API has no way to reach it and `RUST_LOG` does not: a more verbose level shows more lines of the zenvoy crates, which redact by type, never more metadata. Dependencies do not redact (reqwest writes the host of every new connection at `debug`), so while the switch is off a dependency's lines are limited to warnings and errors whatever `RUST_LOG` says (a per-layer filter on the target prefix `zenvoy`). Residual: a dependency warning or error can still name a host; those lines are not redacted by type. Starting with it logs one warning. This is the operator's way to see full detail for debugging; the ledger (`zenvoyd ledger verify`, the file itself, owner-only) remains the audit record and is unaffected.
3. **What the info log says now.** Reservation id, outcome, durations, chain heights, HTTP status, tags. The txid is no longer logged in clear (it appears only as a tag); the reservation id correlates a payment with its ledger entries. The per-round balance and note counts moved from `info` to `debug` and are `Meta` as well; chain tip and scanned height stay at `info` (public).
4. **The ledger keeps the path, not the query.** A `reserve` entry stores the resource's path only: the query string and fragment are cut before the entry is written (`clip_resource`), still clipped to `MAX_RESOURCE_BYTES`. The guard decides per domain and never reads the resource back, and reconciliation matches on payee, amount and time, so nothing that audit or reconciliation needs is lost. Host, payee, amount and txid stay: budgets, the wallet cross-check and the operator's audit use them. Entries written before this change keep their old resource (the HMAC chain forbids rewriting them); only new entries are cut. The format number does not change (the field and its type are the same).
5. **Backup refuses in a container (ZV-A14-3).** `zenvoyd backup` now needs a terminal on stdin and on stdout, and inside a container (marker file or the `container` variable) it refuses unless `--allow-container` is given: a container's pty goes to the log driver, which would store the 24 words. The flag is the operator's statement that the log driver is `none` (the Compose `operator` service). The daemon cannot read the driver, so the flag is an acknowledgement, not a check.
6. **Terminal echo off after the passphrase (ZV-A14-5, part).** `zenvoyd run` turns echo off on its terminal as soon as the passphrase is read (so the key derivation wait is covered), prints one line after unlock, and puts the terminal settings back when it exits, on normal exit and on errors. The settings are restored only while the process is in the terminal's foreground process group (from the background `tcsetattr` would stop the process with SIGTTOU), and unread input is discarded with them so a passphrase typed again does not reach the shell. A hard kill, or a signal before the handlers exist, cannot restore them; `stty sane` does.
7. **Container detection.** Besides `/.dockerenv`, `/run/.containerenv` and the `container` variable, a runtime name in PID 1's cgroup and an overlay root filesystem count (containerd and CRI-O create neither marker file). It stays biased to refuse; CRI-O is not verified. Outside Docker and Podman, take the backup outside the container. The smoke test checks that `backup` in the `zenvoyd` service is refused and that the `operator` service can print it with its log driver `none`.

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

## Amendment 2026-11-20: a fixed marker except for the txid (issue #88)

Point 1 left a gap: someone who can read the log and send requests chooses the host or amount of their own request, reads the tag it produced, and finds the other payments of the same run with that host or amount. The reservation id already ties the lines of one payment together, so the tag on these fields bought the operator little and gave that reader a lookup.

Now `Meta<T>` prints `<redacted>`, the same text for every value, while payment detail is off. A second type, `TxidTag<T>`, keeps the keyed per-process tag of point 1 and is used for the txid only. Fields not yet sorted get the fixed marker by default, since a new field wrapped in `Meta` carries no tag. With `--log-payment-detail` both types print the value, as before.

Per field:

| Field | Now | Why |
| --- | --- | --- |
| host (`host=`) | fixed marker | The agent chooses it. A tag would link its own request to every payment to the same host in the run. |
| amount (`zats=`) | fixed marker | Same: the agent (or a merchant it controls) sets the price. |
| payee | fixed marker | It appears only inside refusal texts (payee pin mismatch). Those are whole `detail` values, see below. |
| URL (`url=`) | fixed marker | Agent-chosen; path and query. |
| refusal, failure and error texts (`detail=`, `error=`) | fixed marker | They embed host, payee, price and caps. An agent can trigger the same refusal on purpose, and a tag of the whole text would show which other requests were refused the same way. |
| balances and note counts (debug, every sync round) | fixed marker | No line has to be matched with another inside a run. A tag would show when the balance did not change between rounds, and so when payments happened. |
| txid (`txid=`) | per-process tag | It is the one value that ties the wallet task's `payment broadcast` line (which has no reservation id) to the flow's lines for the same payment: broadcast, merchant acceptance, retry, timeout, reuse of a pending payment. Nobody outside the wallet chooses it, and each payment has its own, so the tag links only the lines of that one payment. An agent learns the txid of its own payment from the API but cannot compute a tag without the key, and every other payment's txid is different from its own. |

Tests: `zenvoyd::redact::tests::metadata_prints_a_fixed_marker_with_no_tag`, `zenvoyd::redact::tests::a_txid_keeps_a_per_process_tag`, and the log tests in `flow`, `service`, `ipc` and `tests/no_secret_leak.rs`. Each of them fails if a tag appears in a field other than `txid`, or if the field's value appears.

Still not claimed: that the order and timing of lines hide which lines belong to one request. A reader who also sends requests can still find their own payment's lines by time or by reservation id, but those lines only describe a payment that reader made.
