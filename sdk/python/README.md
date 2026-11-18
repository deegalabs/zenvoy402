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
    print("paid, merchant not done yet:", e.txid) # retry later; the daemon reuses the payment while it remembers it
```

As an agent tool (any framework): expose one function that calls `pay_and_fetch(url)` and returns `r.text()`; surface `e.code` on errors. Never give the agent anything else.

Tests: `python -m unittest discover -s tests`.
