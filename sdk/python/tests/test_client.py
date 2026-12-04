import base64
import inspect
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import zenvoy402  # noqa: E402
from zenvoy402 import (  # noqa: E402
    NotAccepted,
    ZenvoyError,
    PaymentFailed,
    PolicyDenied,
    MerchantError,
    Unavailable,
    Zenvoy,
    _read_line,
)


def ok(result):
    return lambda req: {"id": req["id"], "ok": True, "result": result}


def err(code, message="m", txid=None, **extra):
    def f(req):
        e = {"code": code, "message": message, **extra}
        if txid:
            e["txid"] = txid
        return {"id": req["id"], "ok": False, "error": e}

    return f


SHARED_CODES = os.path.join(os.path.dirname(__file__), "..", "..", "..", "crates", "zenvoyd", "agent-error-codes.json")
NOT_YET = "payment broadcast but not yet accepted by the merchant; retry the same request (same method, URL and body bytes) later; the daemon reuses the payment until it expires"
REPLAYED = "payment broadcast but the merchant refused its proof as already used (replayed) and will not accept it again; the daemon does not pay the same request (same method, URL and body bytes) again until the payment expires; ask the operator to reconcile the transaction id with the merchant"
INVALID = "payment broadcast but the merchant rejected its proof as invalid or unsupported and will not accept it as sent; the daemon does not pay the same request (same method, URL and body bytes) again until the payment expires; ask the operator to reconcile the transaction id with the merchant"


def raised(transport):
    try:
        Zenvoy("x", transport=transport).pay_and_fetch("https://x/")
    except ZenvoyError as e:
        return e
    raise AssertionError("no error raised")


class ErrorContractTests(unittest.TestCase):
    """#36 / #113: retryable and owner_action, one list of codes shared with the daemon."""

    def setUp(self):
        with open(SHARED_CODES, encoding="utf-8") as f:
            self.shared = {c["code"]: c for c in json.load(f)["codes"]}

    def test_the_sdk_table_is_the_shared_list(self):
        self.assertEqual(set(zenvoy402.ERROR_CODES), set(self.shared))
        for code, entry in self.shared.items():
            with self.subTest(code=code):
                cls, retryable, owner_action = zenvoy402.ERROR_CODES[code]
                self.assertEqual(cls, entry["sdk_class"])
                self.assertEqual((retryable, owner_action), (entry["fallback"]["retryable"], entry["fallback"]["owner_action"]))
                e = raised(err(code))
                self.assertEqual(type(e).__name__, cls)
                self.assertEqual((e.retryable, e.owner_action), (retryable, owner_action), "fallback when the daemon omits the fields")

    def test_the_sdks_lost_answer_case_is_listed(self):
        sdk_cases = [c for c in self.shared["unavailable"]["cases"] if c.get("sdk_only")]
        self.assertEqual([(c["retryable"], c["owner_action"]) for c in sdk_cases], [(False, True)])
        self.assertIn(zenvoy402.LOST_ANSWER_MESSAGE.split(";")[0], sdk_cases[0]["when"])

    def test_the_sdks_dry_run_refusal_is_listed(self):
        sdk_cases = [c for c in self.shared["invalid_request"]["cases"] if c.get("sdk_only")]
        self.assertEqual([(c["retryable"], c["owner_action"]) for c in sdk_cases], [(False, True)])
        self.assertIn(zenvoy402.DRY_RUN_UNSUPPORTED_MESSAGE.split(";")[0], sdk_cases[0]["when"])

    def test_the_daemons_fields_win_over_the_fallback(self):
        for retryable, owner_action in [(True, False), (False, True), (True, True), (False, False)]:
            e = raised(err("payment_failed", retryable=retryable, owner_action=owner_action))
            self.assertEqual((e.retryable, e.owner_action), (retryable, owner_action))

    def test_fields_of_the_wrong_type_fall_back(self):
        e = raised(err("rate_limited", retryable="yes", owner_action=None))
        self.assertEqual((e.retryable, e.owner_action), (True, False))

    def test_an_older_daemons_payment_failed_is_not_retryable(self):
        # I-143: the cautious fallback, with and without a txid; and a non-boolean
        # "yes" is not read as True.
        for txid in (None, "cd" * 32):
            e = raised(err("payment_failed", "the wallet could not confirm the payment", txid))
            self.assertEqual((e.retryable, e.owner_action), (False, True), txid)
        e = raised(err("payment_failed", retryable="yes", owner_action="no"))
        self.assertEqual((e.retryable, e.owner_action), (False, True))
        e = raised(err("rate_limited", retryable="false", owner_action="true"))
        self.assertEqual((e.retryable, e.owner_action), (True, False))

    def test_not_accepted_tells_not_yet_from_refused_for_good(self):
        txid = "cd" * 32
        for daemon_sends_fields in (True, False):
            with self.subTest(daemon_sends_fields=daemon_sends_fields):
                extra_yet = {"retryable": True, "owner_action": False} if daemon_sends_fields else {}
                extra_final = {"retryable": False, "owner_action": True} if daemon_sends_fields else {}
                yet = raised(err("not_accepted", NOT_YET, txid, **extra_yet))
                self.assertIsInstance(yet, NotAccepted)
                self.assertEqual((yet.retryable, yet.owner_action, yet.refused_for_good), (True, False, False))
                for message in (REPLAYED, INVALID):
                    final = raised(err("not_accepted", message, txid, **extra_final))
                    self.assertIsInstance(final, NotAccepted)
                    self.assertEqual(final.txid, txid)
                    self.assertEqual((final.retryable, final.owner_action, final.refused_for_good), (False, True, True))

    def test_a_shutdown_not_accepted_is_never_a_refusal_for_good(self):
        txid = "cd" * 32
        shutdown = "the daemon is shutting down; the payment is kept until it expires, and the time the daemon is stopped counts; retry the same request (same method, URL and body bytes) after it restarts and the daemon reuses it; a retry after the expiry is a new purchase"
        kept = raised(err("not_accepted", shutdown, txid, retryable=True, owner_action=False))
        self.assertEqual((kept.retryable, kept.owner_action, kept.refused_for_good), (True, False, False))
        lost = raised(err("not_accepted", shutdown, txid, retryable=False, owner_action=True))
        self.assertIsInstance(lost, NotAccepted)
        self.assertEqual((lost.retryable, lost.owner_action, lost.refused_for_good), (False, True, False))

    def test_an_unknown_code_is_not_retryable_and_needs_the_owner(self):
        e = raised(err("something_new"))
        self.assertEqual(type(e), ZenvoyError)
        self.assertEqual((e.retryable, e.owner_action), (False, True))

    @unittest.skipUnless(hasattr(socket, "AF_UNIX") and sys.platform != "win32", "Unix sockets only")
    def test_a_lost_answer_to_pay_and_fetch_is_not_retryable(self):
        # I-143: once the request is written, the daemon may have paid; a lost answer is
        # not "retry later". A lost answer to status stays retryable.
        for behaviour in ("close", "garbage", "stall"):
            for method in ("pay_and_fetch", "status"):
                with self.subTest(behaviour=behaviour, method=method), tempfile.TemporaryDirectory() as d:
                    path = os.path.join(d, "zenvoyd.sock")
                    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    srv.bind(path)
                    srv.listen(1)
                    release = threading.Event()

                    def serve():
                        conn, _ = srv.accept()
                        with conn:
                            _read_line(conn.recv)
                            if behaviour == "garbage":
                                conn.sendall(b"not json\n")
                            elif behaviour == "stall":
                                release.wait(5)

                    t = threading.Thread(target=serve)
                    t.start()
                    z = Zenvoy(path, timeout=0.5)
                    started = time.monotonic()
                    with self.assertRaises(Unavailable) as cm:
                        z.pay_and_fetch("https://x/") if method == "pay_and_fetch" else z.status()
                    # #118: the client's timeout ends the stall, not the server giving up.
                    elapsed = time.monotonic() - started
                    release.set()
                    self.assertLess(elapsed, 2.0, f"{behaviour}: gave up after {elapsed:.2f} s with timeout=0.5")
                    t.join()
                    srv.close()
                    e = cm.exception
                    if method == "pay_and_fetch":
                        self.assertEqual((e.retryable, e.owner_action), (False, True))
                        self.assertIn("a payment may have been made", e.message)
                    else:
                        self.assertEqual((e.retryable, e.owner_action), (True, True))

    def _early_close(self, answer, read_bytes):
        """A daemon that reads at most `read_bytes` of a large pay_and_fetch request, writes
        `answer` (or nothing) and closes with the rest unread, as zenvoyd does for an
        oversized request (`invalid_request`) or a refused connection (`busy`, nothing read)."""
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "zenvoyd.sock")
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(path)
            srv.listen(1)

            def serve():
                conn, _ = srv.accept()
                with conn:
                    got = 0
                    while got < read_bytes:
                        chunk = conn.recv(min(65536, read_bytes - got))
                        if not chunk:
                            break
                        got += len(chunk)
                    if isinstance(answer, bytes):
                        conn.sendall(answer)
                    elif answer is not None:
                        conn.sendall((json.dumps(answer) + "\n").encode())

            t = threading.Thread(target=serve)
            t.start()
            try:
                Zenvoy(path, timeout=5).pay_and_fetch("https://x/", method="POST", body=b"\0" * (4 * 1024 * 1024))
            except ZenvoyError as e:
                return e
            finally:
                t.join()
                srv.close()
        raise AssertionError("no error raised")

    @unittest.skipUnless(hasattr(socket, "AF_UNIX") and sys.platform != "win32", "Unix sockets only")
    def test_an_answer_sent_before_the_request_was_read_is_returned(self):
        # #118: the daemon answered and closed before reading the whole request; its answer
        # is the outcome, not "a payment may have been made".
        too_large = {"id": None, "ok": False, "error": {"code": "invalid_request", "message": "request too large or not UTF-8", "retryable": False, "owner_action": False}}
        busy = {"id": None, "ok": False, "error": {"code": "busy", "message": "too many agent connections; retry shortly", "retryable": True, "owner_action": False}}
        for answer, read_bytes, cls in ((too_large, 1024 * 1024, ZenvoyError), (busy, 0, Unavailable)):
            with self.subTest(code=answer["error"]["code"]):
                e = self._early_close(answer, read_bytes)
                self.assertIsInstance(e, cls)
                self.assertEqual(e.code, answer["error"]["code"])
                self.assertNotIn("a payment may have been made", e.message)
                self.assertEqual((e.retryable, e.owner_action), (answer["error"]["retryable"], answer["error"]["owner_action"]))

    @unittest.skipUnless(hasattr(socket, "AF_UNIX") and sys.platform != "win32", "Unix sockets only")
    def test_a_write_cut_short_without_an_answer_is_a_lost_answer(self):
        # #118: the "written" mark is set before the write starts. A write the daemon cut
        # short with no answer stays the cautious case; were the mark set after the write
        # succeeds, this would be reported as a retryable "cannot reach".
        for read_bytes in (0, 64 * 1024):
            with self.subTest(read_bytes=read_bytes):
                e = self._early_close(None, read_bytes)
                self.assertIsInstance(e, Unavailable)
                self.assertEqual((e.retryable, e.owner_action), (False, True))
                self.assertIn("a payment may have been made", e.message)

    @unittest.skipUnless(hasattr(socket, "AF_UNIX") and sys.platform != "win32", "Unix sockets only")
    def test_a_partial_or_garbled_answer_after_a_failed_write_stays_lost(self):
        # I-143: only a complete, parsable answer counts as the daemon's refusal. Half a
        # `busy` line, or a line that is not a JSON object, after a write the daemon cut short
        # may follow a request it read: the lost-answer case.
        busy = json.dumps({"id": None, "ok": False, "error": {"code": "busy", "message": "too many agent connections; retry shortly", "retryable": True, "owner_action": False}}).encode()
        for answer in (busy[: len(busy) // 2], b"not json\n", b"[]\n", b"null\n", b"\n"):
            for read_bytes in (0, 64 * 1024):
                with self.subTest(answer=answer[:20], read_bytes=read_bytes):
                    e = self._early_close(answer, read_bytes)
                    self.assertIsInstance(e, Unavailable)
                    self.assertEqual((e.retryable, e.owner_action), (False, True))
                    self.assertIn("a payment may have been made", e.message)

    def test_an_unreachable_daemon_is_retryable(self):
        with self.assertRaises(Unavailable) as cm:
            Zenvoy(os.path.join(tempfile.gettempdir(), "definitely-missing.sock"), timeout=1).status()
        self.assertEqual((cm.exception.retryable, cm.exception.owner_action), (True, True))
        with self.assertRaises(Unavailable) as cm:
            Zenvoy(os.path.join(tempfile.gettempdir(), "definitely-missing.sock"), timeout=1).pay_and_fetch("https://x/")
        self.assertEqual((cm.exception.retryable, cm.exception.owner_action), (True, True), "nothing was written")


class TimeoutTests(unittest.TestCase):
    """#118: the default wait and the values the constructor refuses."""

    def test_the_default_timeout_is_1200_seconds(self):
        # #118: above the paid-call worst case under --tor derived once in docs/API.md
        # ("How long a call can take"); pinned here, not re-derived.
        self.assertEqual(zenvoy402.DEFAULT_TIMEOUT_SECONDS, 1200.0)
        self.assertEqual(inspect.signature(Zenvoy).parameters["timeout"].default, zenvoy402.DEFAULT_TIMEOUT_SECONDS)

    @unittest.skipUnless(hasattr(socket, "AF_UNIX") and sys.platform != "win32", "Unix sockets only")
    def test_a_timeout_that_is_not_a_positive_finite_number_is_refused_before_connecting(self):
        # #118: 0 made the socket non-blocking (a paid call written, then reported lost at
        # once while the daemon paid); negative, NaN, infinite or huge values failed later.
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "zenvoyd.sock")
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(path)
            srv.listen(1)
            srv.settimeout(0.2)
            try:
                for bad in (0, 0.0, -1, float("nan"), float("inf"), float("-inf"), 2_147_484, True, "5", None):
                    with self.subTest(timeout=bad):
                        with self.assertRaises((ValueError, TypeError)):
                            Zenvoy(path, timeout=bad)
                with self.assertRaises(socket.timeout):
                    srv.accept()
                Zenvoy(path, timeout=0.5)
                Zenvoy(path, timeout=2_147_483)
            finally:
                srv.close()


class ClientTests(unittest.TestCase):
    def test_pay_and_fetch_decodes_body_and_payment(self):
        seen = {}

        def transport(req):
            seen.update(req)
            return ok({
                "status": 200,
                "content_type": "application/json",
                "body_base64": base64.b64encode(b'{"data":42}').decode(),
                "payment": {"txid": "ab" * 32, "amount_zats": 50000, "settlement_success": True},
            })(req)

        r = Zenvoy("x", transport=transport).pay_and_fetch("https://api.example.com/r", headers={"Accept": "application/json"}, body=b"hi")
        self.assertEqual(seen["method"], "pay_and_fetch")
        self.assertEqual(seen["params"]["headers"], {"Accept": "application/json"})
        self.assertEqual(base64.b64decode(seen["params"]["body_base64"]), b"hi")
        self.assertEqual(r.status, 200)
        self.assertEqual(r.json(), {"data": 42})
        self.assertEqual(r.payment.amount_zats, 50000)

    def test_free_resource_has_no_payment(self):
        r = Zenvoy("x", transport=ok({"status": 200, "content_type": None, "body_base64": "", "payment": None})).pay_and_fetch("https://x/")
        self.assertIsNone(r.payment)

    def test_error_codes_map_to_typed_exceptions(self):
        cases = [
            ("payee_mismatch", PolicyDenied),
            ("budget_exhausted", PolicyDenied),
            ("paused", PolicyDenied),
            ("policy_expired", PolicyDenied),
            ("payment_failed", PaymentFailed),
            ("fetch_failed", MerchantError),
            ("response_too_large", MerchantError),
            ("unsupported_challenge", MerchantError),
            ("unavailable", Unavailable),
            ("busy", Unavailable),
            ("too_many_requests", Unavailable),
        ]
        for code, exc in cases:
            with self.subTest(code=code):
                with self.assertRaises(exc) as cm:
                    Zenvoy("x", transport=err(code)).pay_and_fetch("https://x/")
                self.assertEqual(cm.exception.code, code)

    def test_not_accepted_carries_txid(self):
        with self.assertRaises(NotAccepted) as cm:
            Zenvoy("x", transport=err("not_accepted", txid="cd" * 32)).pay_and_fetch("https://x/")
        self.assertEqual(cm.exception.txid, "cd" * 32)

    @staticmethod
    def daemon(result, status=None):
        """A fake daemon: `status` answers the status call (default: lists dry_run), every
        other call gets `result`. Returns (client, the list of requests it received)."""
        sent = []
        st = status if status is not None else {"api_version": "1", "features": ["dry_run"]}

        def f(req):
            sent.append(req)
            if req["method"] == "status":
                if isinstance(st, Exception):
                    raise st
                return {"id": req["id"], "ok": True, "result": st}
            return {"id": req["id"], "ok": True, "result": result}

        return Zenvoy("x", transport=f), sent

    def test_dry_run_sends_the_flag_and_returns_the_verdict(self):
        # #79: check() is gone; a dry run is pay_and_fetch(..., dry_run=True).
        self.assertFalse(hasattr(Zenvoy, "check"))
        challenge = {"status": 402, "content_type": None, "body_base64": "", "payment": None}
        z, sent = self.daemon({**challenge, "verdict": {"allowed": False, "code": "payee_mismatch", "amount_zats": 50000}})
        r = z.pay_and_fetch("https://x/", dry_run=True)
        self.assertIs(sent[-1]["params"]["dry_run"], True)
        self.assertEqual((r.status, r.payment), (402, None))
        self.assertEqual(r.verdict, zenvoy402.Verdict(False, "payee_mismatch", 50000))
        z, _ = self.daemon({**challenge, "verdict": {"allowed": True, "amount_zats": 7}})
        self.assertEqual(z.pay_and_fetch("https://x/", dry_run=True).verdict, zenvoy402.Verdict(True, None, 7))
        z, sent = self.daemon({**challenge, "status": 200})
        r = z.pay_and_fetch("https://x/")
        self.assertEqual([q["method"] for q in sent], ["pay_and_fetch"], "a real call asks no status")
        self.assertNotIn("dry_run", sent[-1]["params"], "a real call sends no flag")
        self.assertIsNone(r.verdict)

    def test_an_old_daemon_without_the_feature_never_receives_a_dry_run_call(self):
        # An older daemon ignores dry_run and pays, so the SDK refuses locally (#79).
        paid = {"status": 200, "content_type": None, "body_base64": "", "payment": {"txid": "ab" * 32, "amount_zats": 1}}
        for status in [{"api_version": "1"}, {"features": "dry_run"}, {"features": ["other"]}, {"features": [None]}]:
            with self.subTest(status=status):
                z, sent = self.daemon(paid, status)
                with self.assertRaises(ZenvoyError) as cm:
                    z.pay_and_fetch("https://x/", dry_run=True)
                e = cm.exception
                self.assertEqual((e.code, e.retryable, e.owner_action, e.txid), ("invalid_request", False, True, None))
                self.assertEqual(e.message, zenvoy402.DRY_RUN_UNSUPPORTED_MESSAGE)
                self.assertEqual([q["method"] for q in sent], ["status"], "nothing but status was sent")

    def test_the_dry_run_flag_must_be_a_bool(self):
        # The dry_run flag is parsed strictly on every route (#79).
        paid = {"status": 200, "content_type": None, "body_base64": "", "payment": {"txid": "ab" * 32, "amount_zats": 1}}
        for flag in [None, 0, 1, "true", "false", ""]:
            with self.subTest(flag=flag):
                z, sent = self.daemon(paid)
                with self.assertRaises(TypeError):
                    z.pay_and_fetch("https://x/", dry_run=flag)
                self.assertEqual(sent, [], "nothing sent")

    def test_a_status_failure_refuses_the_dry_run_and_is_not_cached(self):
        z, sent = self.daemon({}, Unavailable("unavailable", "down"))
        for _ in range(2):
            with self.assertRaises(Unavailable):
                z.pay_and_fetch("https://x/", dry_run=True)
        self.assertEqual([q["method"] for q in sent], ["status", "status"])

    def test_the_feature_list_is_fetched_once_per_client(self):
        challenge = {"status": 402, "content_type": None, "body_base64": "", "payment": None, "verdict": {"allowed": True, "amount_zats": 1}}
        z, sent = self.daemon(challenge)
        z.pay_and_fetch("https://x/", dry_run=True)
        z.pay_and_fetch("https://x/", dry_run=True)
        self.assertEqual([q["method"] for q in sent], ["status", "pay_and_fetch", "pay_and_fetch"])

    def test_status_exposes_api_version_and_network(self):
        r = {"api_version": "1", "network": "mainnet", "paused": False, "synced": True, "chain_tip": 1, "spendable_notes": 4}
        s = Zenvoy("x", transport=ok(r)).status()
        self.assertEqual((s["api_version"], s["network"], s["spendable_notes"]), ("1", "mainnet", 4))

    def test_status_against_an_older_daemon_without_the_new_fields(self):
        r = {"paused": False, "synced": True, "chain_tip": 1, "spendable_notes": 4}
        s = Zenvoy("x", transport=ok(r)).status()
        self.assertIsNone(s["api_version"])
        self.assertIsNone(s["network"])
        self.assertEqual(s["spendable_notes"], 4)

    def test_status_ignores_fields_of_the_wrong_type(self):
        r = {"api_version": 1, "network": None, "paused": False, "synced": True, "chain_tip": 1, "spendable_notes": 4}
        s = Zenvoy("x", transport=ok(r)).status()
        self.assertIsNone(s["api_version"])
        self.assertIsNone(s["network"])

    def test_non_object_result_raises_unavailable(self):
        for bad in ([1, 2], "x", 7):
            with self.assertRaises(Unavailable):
                Zenvoy("x", transport=lambda req, bad=bad: {"id": req["id"], "ok": True, "result": bad}).status()

    def test_request_ids_increase(self):
        ids = []

        def transport(req):
            ids.append(req["id"])
            return ok({})(req)

        z = Zenvoy("x", transport=transport)
        z.status()
        z.status()
        self.assertEqual(ids, [1, 2])

    def test_line_framing_over_a_real_socket(self):
        a, b = socket.socketpair()
        with a, b:
            b.sendall(b'{"id":1,"ok":true,"result":{}}\n{"next":1}\n')
            self.assertEqual(json.loads(_read_line(a.recv)), {"id": 1, "ok": True, "result": {}})

    @unittest.skipUnless(hasattr(socket, "AF_UNIX") and sys.platform != "win32", "Unix sockets only")
    def test_end_to_end_against_a_stub_unix_server(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "zenvoyd.sock")
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(path)
            srv.listen(1)

            def serve():
                conn, _ = srv.accept()
                with conn:
                    req = json.loads(_read_line(conn.recv))
                    resp = {"id": req["id"], "ok": True, "result": {"paused": False, "synced": True, "chain_tip": 1, "spendable_notes": 4}}
                    conn.sendall((json.dumps(resp) + "\n").encode())

            t = threading.Thread(target=serve)
            t.start()
            self.assertEqual(Zenvoy(path).status()["spendable_notes"], 4)
            t.join()
            srv.close()

    def test_the_answer_line_limit_is_the_daemons(self):
        # #122: the same 64 MiB as `ipc::MAX_ANSWER_BYTES`, which the daemon derives from its
        # largest response limit (32 MiB of body is 44,739,244 bytes of base64).
        src = os.path.join(os.path.dirname(__file__), "..", "..", "..", "crates", "zenvoyd", "src", "ipc.rs")
        with open(src, encoding="utf-8") as f:
            self.assertIn("pub const MAX_ANSWER_BYTES: usize = 64 * 1024 * 1024;", f.read())
        self.assertEqual(zenvoy402.MAX_RESPONSE_BYTES, 64 * 1024 * 1024)

    def _serve_once(self, path, answer):
        """A stub daemon at `path`: reads one request line, sends `answer`, then holds the
        connection open until the client closes it."""
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(path)
        srv.listen(1)

        def serve():
            conn, _ = srv.accept()
            with conn:
                _read_line(conn.recv)
                try:
                    conn.sendall(answer)
                    while conn.recv(65536):
                        pass
                except OSError:
                    pass

        t = threading.Thread(target=serve)
        t.start()
        return srv, t

    @unittest.skipUnless(hasattr(socket, "AF_UNIX") and sys.platform != "win32", "Unix sockets only")
    def test_an_answer_with_a_body_at_the_daemons_largest_limit_is_returned_whole(self):
        # #122: the operator can raise the daemon's response limit to 32 MiB; the answer then
        # carries 42.7 MiB of base64 on one line, which the client reads whole.
        body = bytes([0xA5]) * (32 * 1024 * 1024)
        answer = json.dumps({"id": 1, "ok": True, "result": {
            "status": 200,
            "content_type": "text/plain; x=\"" + "\\" * (200 * 1024) + "\"",
            "body_base64": base64.b64encode(body).decode(),
            "payment": {"txid": "ab" * 32, "amount_zats": 50000, "settlement_success": True},
        }}).encode() + b"\n"
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "zenvoyd.sock")
            srv, t = self._serve_once(path, answer)
            try:
                r = Zenvoy(path, timeout=60).pay_and_fetch("https://x/")
            finally:
                t.join()
                srv.close()
        self.assertEqual(len(r.body), len(body))
        self.assertEqual(r.body, body)
        self.assertEqual(r.payment.txid, "ab" * 32)

    @unittest.skipUnless(hasattr(socket, "AF_UNIX") and sys.platform != "win32", "Unix sockets only")
    def test_the_client_stops_reading_an_answer_over_its_line_limit(self):
        # #122: a peer that sends more than the line limit without a newline gets no
        # more read. A status call says why; a pay_and_fetch is the lost-answer case. Red without
        # the check: the client reads on until its timeout.
        over = b"a" * (zenvoy402.MAX_RESPONSE_BYTES + 1024 * 1024)
        for method in ("status", "pay_and_fetch"):
            with self.subTest(method=method), tempfile.TemporaryDirectory() as d:
                path = os.path.join(d, "zenvoyd.sock")
                srv, t = self._serve_once(path, over)
                try:
                    z = Zenvoy(path, timeout=30)
                    with self.assertRaises(Unavailable) as cm:
                        z.status() if method == "status" else z.pay_and_fetch("https://x/")
                finally:
                    t.join()
                    srv.close()
                if method == "status":
                    self.assertIn("too large", cm.exception.message)
                else:
                    self.assertEqual(cm.exception.message, zenvoy402.LOST_ANSWER_MESSAGE)
                    self.assertEqual((cm.exception.retryable, cm.exception.owner_action), (False, True))

    def test_unreachable_daemon_raises_unavailable(self):
        with self.assertRaises(Unavailable):
            Zenvoy(os.path.join(tempfile.gettempdir(), "definitely-missing.sock"), timeout=1).status()


if __name__ == "__main__":
    unittest.main()
