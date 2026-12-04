"""Thin client for the zenvoyd agent API (docs/API.md).

Holds no secrets and makes no payment decisions: it forwards a URL to zenvoyd over the local
socket (Unix) or named pipe (Windows); zenvoyd pays only if the operator's policy allows it.
Standard library only.
"""

from __future__ import annotations

import base64
import itertools
import json
import math
import os
import socket
import sys
from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional, Tuple

__all__ = [
    "Zenvoy",
    "FetchResult",
    "Payment",
    "Verdict",
    "ZenvoyError",
    "PolicyDenied",
    "NotAccepted",
    "PaymentFailed",
    "MerchantError",
    "Unavailable",
    "ERROR_CODES",
    "LOST_ANSWER_MESSAGE",
    "DEFAULT_TIMEOUT_SECONDS",
    "DRY_RUN_UNSUPPORTED_MESSAGE",
    "default_endpoint",
]

# Longest answer line read from zenvoyd: the daemon's `ipc::MAX_ANSWER_BYTES` (64 MiB), which
# fits the base64 of a body at the largest response limit an operator can set (32 MiB, #122).
MAX_RESPONSE_BYTES = 64 * 1024 * 1024

# How long to wait for zenvoyd's answer (#118): 1200 s, above the worst case of a paid call
# under `--tor` with the daemon's defaults (derived in docs/API.md, "How long a call can take").
# Raise it with `timeout=` when the operator raises `--max-wait`. A wait that runs out after the
# request was written is the lost-answer case (`LOST_ANSWER_MESSAGE`).
DEFAULT_TIMEOUT_SECONDS = 1200.0

# The largest timeout accepted, the same as the TypeScript SDK's (2**31 - 1 ms).
_MAX_TIMEOUT_SECONDS = 2_147_483.0


# The agent API's error codes (docs/API.md, ADR-0029): code -> (exception class, retryable,
# owner_action). The booleans are the fallback for a daemon that predates them; a newer daemon
# sends its own. Kept equal to crates/zenvoyd/agent-error-codes.json by the tests.
ERROR_CODES: Dict[str, Tuple[str, bool, bool]] = {
    "invalid_request": ("ZenvoyError", False, False),
    "unsupported_challenge": ("MerchantError", False, False),
    "no_compatible_option": ("MerchantError", False, False),
    "merchant_not_allowed": ("PolicyDenied", False, True),
    "payee_mismatch": ("PolicyDenied", False, True),
    "price_not_allowed": ("PolicyDenied", False, True),
    "rate_limited": ("PolicyDenied", True, False),
    "budget_exhausted": ("PolicyDenied", True, False),
    "paused": ("PolicyDenied", False, True),
    "policy_expired": ("PolicyDenied", False, True),
    "payment_failed": ("PaymentFailed", False, True),
    "not_accepted": ("NotAccepted", True, False),
    "fetch_failed": ("MerchantError", True, False),
    "response_too_large": ("MerchantError", False, True),
    "unavailable": ("Unavailable", True, True),
    "busy": ("Unavailable", True, False),
    "too_many_requests": ("Unavailable", True, False),
}

# Both fixed messages of a not_accepted refused for good say this (daemon #112).
_REFUSED_FOR_GOOD = "will not accept it"


class ZenvoyError(Exception):
    """Base error. `code` is the stable API error code; `txid` is set when money moved or may have moved.

    `retryable`: retrying the same request later can succeed with nobody changing anything.
    With a `txid`, a retry reuses the payment until it expires (the challenge's
    `maxTimeoutSeconds` plus the daemon's `--max-wait`, counted from the payment: as little as
    about 1 s with `--max-wait 0`, 121 s or more at the default; a daemon restart does not end
    it); after that a retry pays again, within the operator's budgets. Retry soon, not on a long
    backoff.
    `owner_action`: the operator has to act (or at least look) before it can succeed. Both come
    from the daemon; from an older daemon that omits them, from the code's entry in
    `ERROR_CODES` (an unknown code: not retryable, needs the owner). Neither says which policy
    rule refused: the daemon does not tell the agent.
    """

    def __init__(
        self,
        code: str,
        message: str,
        txid: Optional[str] = None,
        retryable: Optional[bool] = None,
        owner_action: Optional[bool] = None,
    ):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.txid = txid
        default_retryable, default_owner = _fallback(code, message)
        self.retryable = retryable if isinstance(retryable, bool) else default_retryable
        self.owner_action = owner_action if isinstance(owner_action, bool) else default_owner


def _fallback(code: str, message: str) -> Tuple[bool, bool]:
    if code == "not_accepted" and _REFUSED_FOR_GOOD in message:
        return (False, True)
    entry = ERROR_CODES.get(code)
    return (entry[1], entry[2]) if entry else (False, True)


class PolicyDenied(ZenvoyError):
    """The operator's spending policy refused the payment. No money moved."""


class NotAccepted(ZenvoyError):
    """Paid (`txid` set), but the merchant has not delivered the content. Two cases:

    - not yet (`retryable` True): retry the same request (same method, URL and body bytes)
      later; the daemon reuses the payment until it expires (its timeout plus the retry
      window, restarts included).
    - refused for good (`refused_for_good` True, `retryable` False, `owner_action` True): the
      merchant refused the proof as replayed or invalid and will not accept it. Do not retry:
      until the payment expires a retry gets the same refusal, and after that a
      retry pays again. Ask the operator to reconcile the txid with the merchant.

    A `not_accepted` sent while the daemon shuts down (the message says so) is not a refusal
    by the merchant: `retryable` True when the payment is on disk (retry the same request after
    the restart), otherwise `retryable` False and `owner_action` True with `refused_for_good`
    False: the payment exists, do not retry, ask the operator.
    """

    @property
    def refused_for_good(self) -> bool:
        # Not just "not retryable": a payment kept while the daemon shuts down, that is not
        # on disk, is also (false, true) and is not a refusal by the merchant.
        return not self.retryable and _REFUSED_FOR_GOOD in self.message


class PaymentFailed(ZenvoyError):
    """The wallet could not make the payment. No money moved, unless `txid` is set: then the payment may have been sent, and retrying the same request (same method, URL and body bytes) reuses it.

    `retryable` False with no `txid`: the outcome is unknown and a retry may pay again; leave it to the operator.
    """


class MerchantError(ZenvoyError):
    """The merchant was unreachable or its challenge unusable."""


class Unavailable(ZenvoyError):
    """zenvoyd is unreachable or its state is unavailable (`retryable` True).

    Raised by the SDK with `retryable` False and `owner_action` True, and `LOST_ANSWER_MESSAGE`,
    when a `pay_and_fetch` request was written but its answer was lost: a payment may have been
    made, and a retry may pay again.
    """


_CLASSES = {
    "ZenvoyError": ZenvoyError,
    "PolicyDenied": PolicyDenied,
    "NotAccepted": NotAccepted,
    "PaymentFailed": PaymentFailed,
    "MerchantError": MerchantError,
    "Unavailable": Unavailable,
}


def _error_for(
    code: str,
    message: str,
    txid: Optional[str],
    retryable: Optional[bool] = None,
    owner_action: Optional[bool] = None,
) -> ZenvoyError:
    entry = ERROR_CODES.get(code)
    cls = _CLASSES.get(entry[0], ZenvoyError) if entry else ZenvoyError
    return cls(code, message, txid, retryable, owner_action)


@dataclass(frozen=True)
class Payment:
    txid: str
    amount_zats: int
    settlement_success: Optional[bool]


@dataclass(frozen=True)
class Verdict:
    """The policy's answer for the challenge a dry run received: `code` is the coarse denial code
    when not allowed; `amount_zats` is the merchant's price. Nothing was paid or reserved, and the
    answer can change before a real payment."""

    allowed: bool
    code: Optional[str]
    amount_zats: int


@dataclass(frozen=True)
class FetchResult:
    status: int
    content_type: Optional[str]
    body: bytes
    payment: Optional[Payment]
    # Set only by a dry run that reached a 402 with a Zcash option (#79).
    verdict: Optional[Verdict] = None

    def text(self, encoding: str = "utf-8") -> str:
        return self.body.decode(encoding)

    def json(self) -> Any:
        return json.loads(self.body)


def default_endpoint(network: str = "testnet") -> str:
    """Default socket path (Unix) or pipe name (Windows) used by `zenvoyd run`."""
    if sys.platform == "win32":
        return rf"\\.\pipe\zenvoyd-{network}"
    return os.path.join(os.path.expanduser("~"), ".zenvoy", network, "zenvoyd.sock")


def _read_line(recv: Callable[[int], bytes]) -> bytes:
    buf = bytearray()
    while True:
        chunk = recv(65536)
        if not chunk:
            break
        buf.extend(chunk)
        if b"\n" in chunk:
            break
        if len(buf) > MAX_RESPONSE_BYTES:
            raise Unavailable("unavailable", "response from zenvoyd too large")
    line, _, _ = bytes(buf).partition(b"\n")
    return line


# A pay_and_fetch request reached zenvoyd but its answer was lost (connection closed, timeout,
# unreadable answer). The daemon may have paid, and a payment it could not record (a crash right
# after paying, or an uncertain outcome without a txid) is not reused, so a retry may pay again: not retryable, the operator checks (ADR-0029).
# Raised by the SDK, before anything is sent, when a dry run is asked of a daemon whose status
# does not list the dry_run feature: an older daemon ignores the flag and pays (#79).
DRY_RUN_UNSUPPORTED_MESSAGE = (
    "the daemon does not offer dry runs; nothing was sent; "
    "ask the operator to upgrade zenvoyd (its status lists no dry_run feature); "
    "this client reads the status once, so restart it after an upgrade"
)

LOST_ANSWER_MESSAGE = (
    "the request reached zenvoyd but its answer was lost; a payment may have been made; "
    "do not retry, ask the operator to check the daemon's log and ledger"
)


def _write_then_read(write: Callable[[bytes], Any], recv: Callable[[int], bytes], payload: bytes) -> bytes:
    """Writes the request and reads one answer line.

    zenvoyd answers and closes before reading the whole request when it refuses it (an
    oversized request: `invalid_request`; a connection over its cap: `busy`), so the write can
    fail with an answer already waiting. That answer is the outcome (#118); only a failed write
    with no answer is re-raised.
    """
    try:
        write(payload)
    except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
        try:
            line = _read_line(recv)
        except OSError:
            line = b""
        if line:
            return line
        raise
    return _read_line(recv)


def _socket_transport(endpoint: str, timeout: float) -> Callable[[Dict[str, Any]], Dict[str, Any]]:
    def send(request: Dict[str, Any]) -> Dict[str, Any]:
        payload = (json.dumps(request) + "\n").encode()
        written = False

        def lost(detail: str) -> Unavailable:
            if written and request.get("method") == "pay_and_fetch":
                return Unavailable("unavailable", LOST_ANSWER_MESSAGE, None, False, True)
            return Unavailable("unavailable", detail)

        try:
            if endpoint.startswith("\\\\.\\pipe\\"):
                with open(endpoint, "r+b", buffering=0) as pipe:
                    # Before the write, not after: the SDK cannot tell how much of a failed or
                    # timed-out write the daemon read, so a write cut short with no answer
                    # stays the cautious lost-answer case (tested, #118).
                    written = True
                    line = _write_then_read(pipe.write, pipe.read, payload)
            else:
                if not hasattr(socket, "AF_UNIX"):
                    raise Unavailable("unavailable", "Unix sockets are not available on this platform")
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                    s.settimeout(timeout)
                    s.connect(endpoint)
                    # Before the write, not after: the SDK cannot tell how much of a failed or
                    # timed-out write the daemon read, so a write cut short with no answer
                    # stays the cautious lost-answer case (tested, #118).
                    written = True
                    line = _write_then_read(s.sendall, s.recv, payload)
        except Unavailable as e:
            raise lost(e.message) from e
        except OSError as e:
            raise lost(f"cannot reach zenvoyd at {endpoint}: {e}") from e
        if not line:
            raise lost("zenvoyd closed the connection without answering")
        try:
            response = json.loads(line)
        except ValueError as e:
            raise lost("invalid response from zenvoyd") from e
        if not isinstance(response, dict):
            raise lost("invalid response from zenvoyd")
        return response

    return send


class Zenvoy:
    """Client for zenvoyd's local agent API.

    >>> z = Zenvoy()                                   # default endpoint for testnet
    >>> r = z.pay_and_fetch("https://api.example.com/premium/report")
    >>> r.status, r.payment

    `timeout`: seconds the Unix socket may stay silent while sending or waiting for the answer
    (default `DEFAULT_TIMEOUT_SECONDS`, which outlasts a paid call under `--tor` at the daemon's
    defaults). A number above 0 and at most 2147483; 0, negative, NaN and infinite values are
    refused with `ValueError` before anything connects. The Windows named pipe has no timeout.
    """

    def __init__(
        self,
        endpoint: Optional[str] = None,
        *,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        transport: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
    ):
        # 0 would make the socket non-blocking: a paid call written, then reported lost at once.
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
            raise TypeError(f"timeout must be a number of seconds, got {type(timeout).__name__}")
        if not (math.isfinite(timeout) and 0 < timeout <= _MAX_TIMEOUT_SECONDS):
            raise ValueError(f"timeout must be a number of seconds above 0 and at most {_MAX_TIMEOUT_SECONDS:.0f}, got {timeout!r}")
        self.endpoint = endpoint or default_endpoint()
        self._send = transport or _socket_transport(self.endpoint, float(timeout))
        self._ids = itertools.count(1)
        # The daemon's status `features`, read once on the first dry run; None until then.
        self._features: Optional[frozenset] = None

    def _call(self, method: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        req_id = next(self._ids)
        request: Dict[str, Any] = {"id": req_id, "method": method}
        if params is not None:
            request["params"] = params
        response = self._send(request)
        if response.get("ok") is True:
            result = response.get("result")
            if result is None:
                return {}
            if not isinstance(result, dict):
                raise Unavailable("unavailable", "daemon returned a malformed result")
            return result
        err = response.get("error") or {}
        raise _error_for(
            err.get("code", "unknown"),
            err.get("message", ""),
            err.get("txid"),
            err.get("retryable"),
            err.get("owner_action"),
        )

    def pay_and_fetch(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: Optional[Dict[str, str]] = None,
        body: Optional[bytes] = None,
        dry_run: bool = False,
    ) -> FetchResult:
        """Fetch an https URL, paying its x402 challenge if the operator's policy allows it.

        With `dry_run=True` zenvoyd sends the same unpaid request and, on a 402 with a Zcash
        option, returns the policy's `verdict` for that challenge (allowed, code, the merchant's
        price) and stops: nothing is paid or reserved. Any other answer comes back as usual."""
        # The dry_run flag is parsed strictly on every route.
        if not isinstance(dry_run, bool):
            raise TypeError("dry_run must be a bool")
        params: Dict[str, Any] = {"url": url, "method": method, "headers": headers or {}}
        if body is not None:
            params["body_base64"] = base64.b64encode(body).decode()
        if dry_run:
            # Only a daemon that lists the feature is sent the flag; an older one would pay.
            if "dry_run" not in self._daemon_features():
                raise ZenvoyError("invalid_request", DRY_RUN_UNSUPPORTED_MESSAGE, None, False, True)
            params["dry_run"] = True
        r = self._call("pay_and_fetch", params)
        p = r.get("payment")
        v = r.get("verdict")
        return FetchResult(
            status=int(r["status"]),
            content_type=r.get("content_type"),
            body=base64.b64decode(r.get("body_base64") or ""),
            payment=Payment(p["txid"], int(p["amount_zats"]), p.get("settlement_success")) if p else None,
            verdict=Verdict(v.get("allowed") is True, v["code"] if isinstance(v.get("code"), str) else None, int(v["amount_zats"])) if isinstance(v, dict) else None,
        )

    def _daemon_features(self) -> frozenset:
        """The daemon's `features`, asked once per client. A failed status call raises and is not
        cached; anything but a list of strings counts as no features."""
        if self._features is None:
            f = self._call("status").get("features")
            self._features = frozenset(x for x in f if isinstance(x, str)) if isinstance(f, list) else frozenset()
        return self._features

    def status(self) -> Dict[str, Any]:
        """Coarse daemon status: paused, synced, chain_tip, spendable_notes, api_version, network.

        `api_version` and `network` are None when the daemon is older than API version "1"
        and does not send them.
        """
        r = self._call("status")
        v, n = r.get("api_version"), r.get("network")
        return {**r, "api_version": v if isinstance(v, str) else None, "network": n if isinstance(n, str) else None}
