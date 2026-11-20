import base64
import json
import os
import socket
import sys
import tempfile
import threading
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
NOT_YET = "payment broadcast but not yet accepted by the merchant; retry the same request (same method, URL and body bytes) later; the daemon reuses the payment while it remembers it"
REPLAYED = "payment broadcast but the merchant refused its proof as already used (replayed) and will not accept it again; the daemon does not pay the same request (same method, URL and body bytes) again while it remembers the payment; ask the operator to reconcile the transaction id with the merchant"
INVALID = "payment broadcast but the merchant rejected its proof as invalid or unsupported and will not accept it as sent; the daemon does not pay the same request (same method, URL and body bytes) again while it remembers the payment; ask the operator to reconcile the transaction id with the merchant"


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
        # ZV-36-3: the cautious fallback, with and without a txid; and a non-boolean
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

    def test_an_unknown_code_is_not_retryable_and_needs_the_owner(self):
        e = raised(err("something_new"))
        self.assertEqual(type(e), ZenvoyError)
        self.assertEqual((e.retryable, e.owner_action), (False, True))

    @unittest.skipUnless(hasattr(socket, "AF_UNIX") and sys.platform != "win32", "Unix sockets only")
    def test_a_lost_answer_to_pay_and_fetch_is_not_retryable(self):
        # ZV-36-1: once the request is written, the daemon may have paid; a lost answer is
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
                    with self.assertRaises(Unavailable) as cm:
                        z.pay_and_fetch("https://x/") if method == "pay_and_fetch" else z.status()
                    release.set()
                    t.join()
                    srv.close()
                    e = cm.exception
                    if method == "pay_and_fetch":
                        self.assertEqual((e.retryable, e.owner_action), (False, True))
                        self.assertIn("a payment may have been made", e.message)
                    else:
                        self.assertEqual((e.retryable, e.owner_action), (True, True))

    def test_an_unreachable_daemon_is_retryable(self):
        with self.assertRaises(Unavailable) as cm:
            Zenvoy(os.path.join(tempfile.gettempdir(), "definitely-missing.sock"), timeout=1).status()
        self.assertEqual((cm.exception.retryable, cm.exception.owner_action), (True, True))
        with self.assertRaises(Unavailable) as cm:
            Zenvoy(os.path.join(tempfile.gettempdir(), "definitely-missing.sock"), timeout=1).pay_and_fetch("https://x/")
        self.assertEqual((cm.exception.retryable, cm.exception.owner_action), (True, True), "nothing was written")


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

    def test_unreachable_daemon_raises_unavailable(self):
        with self.assertRaises(Unavailable):
            Zenvoy(os.path.join(tempfile.gettempdir(), "definitely-missing.sock"), timeout=1).status()


if __name__ == "__main__":
    unittest.main()
