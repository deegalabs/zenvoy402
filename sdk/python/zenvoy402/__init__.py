"""Thin client for the zenvoyd agent API (docs/API.md).

Holds no secrets and makes no payment decisions: it forwards a URL to zenvoyd over the local
socket (Unix) or named pipe (Windows); zenvoyd pays only if the operator's policy allows it.
Standard library only.
"""

from __future__ import annotations

import base64
import itertools
import json
import os
import socket
import sys
from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional

__all__ = [
    "Zenvoy",
    "FetchResult",
    "Payment",
    "ZenvoyError",
    "PolicyDenied",
    "NotAccepted",
    "PaymentFailed",
    "MerchantError",
    "Unavailable",
    "default_endpoint",
]

MAX_RESPONSE_BYTES = 16 * 1024 * 1024


class ZenvoyError(Exception):
    """Base error. `code` is the stable API error code; `txid` is set when money moved or may have moved."""

    def __init__(self, code: str, message: str, txid: Optional[str] = None):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.txid = txid


class PolicyDenied(ZenvoyError):
    """The operator's spending policy refused the payment. No money moved."""


class NotAccepted(ZenvoyError):
    """Paid, but the merchant has not accepted yet. Retry the same request (same method, URL and body bytes) later; the daemon reuses the payment while it remembers it (in memory, until its timeout or a restart)."""


class PaymentFailed(ZenvoyError):
    """The wallet could not make the payment. No money moved, unless `txid` is set: then the payment may have been sent, and retrying the same request (same method, URL and body bytes) reuses it."""


class MerchantError(ZenvoyError):
    """The merchant was unreachable or its challenge unusable."""


class Unavailable(ZenvoyError):
    """zenvoyd is unreachable or its state is unavailable."""


_POLICY_CODES = {
    "merchant_not_allowed",
    "payee_mismatch",
    "price_not_allowed",
    "rate_limited",
    "budget_exhausted",
    "paused",
    "internal_limit",
}
_MERCHANT_CODES = {"fetch_failed", "unsupported_challenge", "no_compatible_option"}
# zenvoyd refused the connection or request under load (agent API limits); retry later.
_UNAVAILABLE_CODES = {"unavailable", "busy", "too_many_requests"}


def _error_for(code: str, message: str, txid: Optional[str]) -> ZenvoyError:
    if code in _POLICY_CODES:
        return PolicyDenied(code, message, txid)
    if code == "not_accepted":
        return NotAccepted(code, message, txid)
    if code == "payment_failed":
        return PaymentFailed(code, message, txid)
    if code in _MERCHANT_CODES:
        return MerchantError(code, message, txid)
    if code in _UNAVAILABLE_CODES:
        return Unavailable(code, message, txid)
    return ZenvoyError(code, message, txid)


@dataclass(frozen=True)
class Payment:
    txid: str
    amount_zats: int
    settlement_success: Optional[bool]


@dataclass(frozen=True)
class FetchResult:
    status: int
    content_type: Optional[str]
    body: bytes
    payment: Optional[Payment]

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


def _socket_transport(endpoint: str, timeout: float) -> Callable[[Dict[str, Any]], Dict[str, Any]]:
    def send(request: Dict[str, Any]) -> Dict[str, Any]:
        payload = (json.dumps(request) + "\n").encode()
        try:
            if endpoint.startswith("\\\\.\\pipe\\"):
                with open(endpoint, "r+b", buffering=0) as pipe:
                    pipe.write(payload)
                    line = _read_line(pipe.read)
            else:
                if not hasattr(socket, "AF_UNIX"):
                    raise Unavailable("unavailable", "Unix sockets are not available on this platform")
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                    s.settimeout(timeout)
                    s.connect(endpoint)
                    s.sendall(payload)
                    line = _read_line(s.recv)
        except OSError as e:
            raise Unavailable("unavailable", f"cannot reach zenvoyd at {endpoint}: {e}") from e
        if not line:
            raise Unavailable("unavailable", "zenvoyd closed the connection without answering")
        return json.loads(line)

    return send


class Zenvoy:
    """Client for zenvoyd's local agent API.

    >>> z = Zenvoy()                                   # default endpoint for testnet
    >>> r = z.pay_and_fetch("https://api.example.com/premium/report")
    >>> r.status, r.payment
    """

    def __init__(
        self,
        endpoint: Optional[str] = None,
        *,
        timeout: float = 300.0,
        transport: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
    ):
        self.endpoint = endpoint or default_endpoint()
        self._send = transport or _socket_transport(self.endpoint, timeout)
        self._ids = itertools.count(1)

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
        raise _error_for(err.get("code", "unknown"), err.get("message", ""), err.get("txid"))

    def pay_and_fetch(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: Optional[Dict[str, str]] = None,
        body: Optional[bytes] = None,
    ) -> FetchResult:
        """Fetch an https URL, paying its x402 challenge if the operator's policy allows it."""
        params: Dict[str, Any] = {"url": url, "method": method, "headers": headers or {}}
        if body is not None:
            params["body_base64"] = base64.b64encode(body).decode()
        r = self._call("pay_and_fetch", params)
        p = r.get("payment")
        return FetchResult(
            status=int(r["status"]),
            content_type=r.get("content_type"),
            body=base64.b64decode(r.get("body_base64") or ""),
            payment=Payment(p["txid"], int(p["amount_zats"]), p.get("settlement_success")) if p else None,
        )

    def check(self, url: str, pay_to: str, amount_zats: int) -> Optional[str]:
        """Dry run for a payment a merchant just asked for. Returns None if allowed now, else the
        denial code (`no_challenge` for a host, payee and amount no recent challenge contained).
        Reserves nothing."""
        r = self._call("check", {"url": url, "pay_to": pay_to, "amount_zats": amount_zats})
        return None if r.get("allowed") else r.get("code")

    def status(self) -> Dict[str, Any]:
        """Coarse daemon status: paused, synced, chain_tip, spendable_notes, api_version, network.

        `api_version` and `network` are None when the daemon is older than API version "1"
        and does not send them.
        """
        r = self._call("status")
        v, n = r.get("api_version"), r.get("network")
        return {**r, "api_version": v if isinstance(v, str) else None, "network": n if isinstance(n, str) else None}
