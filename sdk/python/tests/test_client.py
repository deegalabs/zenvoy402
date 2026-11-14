import base64
import json
import os
import socket
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from zenvoy402 import (  # noqa: E402
    NotAccepted,
    PaymentFailed,
    PolicyDenied,
    MerchantError,
    Unavailable,
    Zenvoy,
    _read_line,
)


def ok(result):
    return lambda req: {"id": req["id"], "ok": True, "result": result}


def err(code, message="m", txid=None):
    def f(req):
        e = {"code": code, "message": message}
        if txid:
            e["txid"] = txid
        return {"id": req["id"], "ok": False, "error": e}

    return f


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

    def test_check_returns_none_or_code(self):
        self.assertIsNone(Zenvoy("x", transport=ok({"allowed": True})).check("https://x/", "utest1a", 1))
        self.assertEqual(Zenvoy("x", transport=ok({"allowed": False, "code": "payee_mismatch"})).check("https://x/", "utest1a", 1), "payee_mismatch")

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
