# zenvoy402 (Python)

Thin, dependency-free client for the zenvoyd agent API ([docs/API.md](../../docs/API.md)). It holds no keys and makes no spending decisions — zenvoyd pays only within the operator's policy.

```python
from zenvoy402 import Zenvoy, PolicyDenied, NotAccepted

z = Zenvoy()  # default: ~/.zenvoy/testnet/zenvoyd.sock (Windows: \\.\pipe\zenvoyd-testnet)
try:
    r = z.pay_and_fetch("https://api.example.com/premium/report")
    print(r.status, r.json(), r.payment)
except PolicyDenied as e:
    print("refused by policy:", e.code)          # no money moved
except NotAccepted as e:
    if e.refused_for_good:                        # replayed or invalid proof: do not retry
        print("paid, refused for good; ask the operator to reconcile:", e.txid)
    else:
        print("paid, merchant not done yet:", e.txid) # retry later; the daemon reuses the payment until it expires
```

Every error has `code`, `message`, `txid` (when money moved or may have), `retryable` (retrying the same request later can succeed with nobody changing anything) and `owner_action` (the operator has to act first). With a `txid`, a retry reuses the payment until it expires (the challenge's `maxTimeoutSeconds` plus the daemon's `--max-wait` after the payment, as little as about 1 s with `--max-wait 0`; a daemon restart does not end it). A `pay_and_fetch` whose request reached zenvoyd but whose answer was lost raises `Unavailable` with `retryable` false: a payment may have been made. Against a daemon older than these fields the SDK fills them from `ERROR_CODES`, the copy of [crates/zenvoyd/agent-error-codes.json](../../crates/zenvoyd/agent-error-codes.json) the tests keep in step. They say what to do next, never which policy rule refused.

Timeout: the SDK waits up to `DEFAULT_TIMEOUT_SECONDS` (1200 s) for the daemon's answer, above the worst case of a paid call under `--tor` with the daemon's defaults (derived in [docs/API.md](../../docs/API.md), "How long a call can take"). Change it with `Zenvoy(timeout=1800)` (seconds, above 0; 0, negative, NaN and infinite values are refused with `ValueError`), and raise it when the operator raises `--max-wait`. A wait that runs out after a `pay_and_fetch` request was written is the lost answer above. The Windows named pipe has no timeout.

Price preview without paying: `r = z.pay_and_fetch(url, dry_run=True)` sends the same unpaid request; on a 402 with a Zcash option, `r.verdict` is `Verdict(allowed, code, amount_zats)`, the policy's answer for that challenge (`code` is the denial code when not allowed). Nothing is paid or reserved, and the answer can change before a real call. A free resource comes back as usual with `r.verdict` `None`. Before its first dry run the client reads the daemon's `status` once; a daemon that does not list the `dry_run` feature (an older one would ignore the flag and pay) gets nothing: the SDK raises `ZenvoyError` `invalid_request` with `owner_action` true and `DRY_RUN_UNSUPPORTED_MESSAGE`. The answer is kept for the life of the client, in both directions (restart it after the daemon is upgraded or downgraded). `dry_run` must be a `bool`. (`check()` was removed, #79.)

As an agent tool (any framework): expose one function that calls `pay_and_fetch(url)` and returns `r.text()`; surface `e.code`, `e.retryable` and `e.owner_action` on errors. Never give the agent anything else.

Tests: `python -m unittest discover -s tests`.
