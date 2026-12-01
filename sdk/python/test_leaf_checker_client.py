"""Unit tests for the Python client: python3 -m unittest -v test_leaf_checker_client (needs `cryptography`)."""
import base64
import hashlib
import json
import sqlite3
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

import leaf_checker_client as lc

NOW = 1_800_000_000
TBS = b"\x30\x03\x02\x01\x07"
SIGNER = "ef" * 32


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def sign_token(priv, claims: dict, alg: str | None) -> str:
    pub = priv.public_key()
    c = dict(claims, kid=lc.key_id(pub), v=lc.APPROVAL_VERSION)
    if alg:
        c["alg"] = alg
    payload = json.dumps(c, sort_keys=True, separators=(",", ":")).encode()
    if isinstance(priv, ed25519.Ed25519PrivateKey):
        sig = priv.sign(payload)
    elif isinstance(priv, ec.EllipticCurvePrivateKey):
        sig = priv.sign(payload, ec.ECDSA(hashes.SHA256()))
    else:
        sig = priv.sign(payload, padding.PKCS1v15(), hashes.SHA256())
    return b64u(payload) + "." + b64u(sig)


def claims(**over):
    c = {"iat": NOW, "nbf": NOW, "exp": NOW + 300, "tbsSha256": hashlib.sha256(TBS).hexdigest(), "artifactType": "CERTIFICATE",
         "signerCertSha256": SIGNER, "phase": "PRE_SIGN", "profileId": "p1", "activation": "PRODUCTION", "jti": "j-" + str(time.time_ns())}
    c.update(over)
    return c


KEYS = {
    "Ed25519": ed25519.Ed25519PrivateKey.generate(),
    "ES256": ec.generate_private_key(ec.SECP256R1()),
    "RS256": rsa.generate_private_key(65537, 2048),
}


class GuardTest(unittest.TestCase):
    def guard(self, key, store=None):
        return lc.SigningGuard([key.public_key()], {"PRODUCTION"}, store, clock=lambda: NOW + 10)

    def test_each_algorithm_signs_once(self):
        for alg, k in KEYS.items():
            with self.subTest(alg=alg):
                g = self.guard(k)
                t = sign_token(k, claims(), alg)
                g.check_and_consume(t, TBS, "CERTIFICATE", SIGNER, "p1")
                with self.assertRaisesRegex(lc.ApprovalRefused, "already used"):
                    g.check_and_consume(t, TBS, "CERTIFICATE", SIGNER, "p1")

    def test_bindings_are_enforced(self):
        k = KEYS["ES256"]
        g = self.guard(k)
        cases = [
            (dict(), b"\x30\x00", "CERTIFICATE", SIGNER, "p1", "TBS bytes differ"),
            (dict(), TBS, "CRL", SIGNER, "p1", "artifact type"),
            (dict(), TBS, "CERTIFICATE", "00" * 32, "p1", "signer differs"),
            (dict(), TBS, "CERTIFICATE", SIGNER, "p2", "profile differs"),
            (dict(phase="POST_SIGN"), TBS, "CERTIFICATE", SIGNER, "p1", "not a PRE_SIGN"),
            (dict(activation="SYNTHETIC_DEMO"), TBS, "CERTIFICATE", SIGNER, "p1", "activation"),
            (dict(exp=NOW), TBS, "CERTIFICATE", SIGNER, "p1", "expired"),
            (dict(nbf=NOW + 60), TBS, "CERTIFICATE", SIGNER, "p1", "not yet valid"),
            (dict(jti="bad jti!"), TBS, "CERTIFICATE", SIGNER, "p1", "jti"),
        ]
        for over, tbs, typ, signer, prof, msg in cases:
            with self.subTest(msg=msg):
                with self.assertRaisesRegex(lc.ApprovalRefused, msg):
                    g.check_and_consume(sign_token(k, claims(**over), "ES256"), tbs, typ, signer, prof)

    def test_forgery_and_algorithm_confusion_are_refused(self):
        es, ed = KEYS["ES256"], KEYS["Ed25519"]
        g = self.guard(es)
        good = sign_token(es, claims(), "ES256")
        payload, sig = good.split(".")
        tampered = b64u(json.dumps(dict(json.loads(lc._b64url(payload)), profileId="p1x")).encode()) + "." + sig
        with self.assertRaisesRegex(lc.ApprovalRefused, "signature invalid"):
            g.check(tampered, TBS, "CERTIFICATE", SIGNER, "p1x")
        with self.assertRaisesRegex(lc.ApprovalRefused, "does not match"):
            g.check(sign_token(es, claims(), "Ed25519"), TBS, "CERTIFICATE", SIGNER, "p1")
        with self.assertRaisesRegex(lc.ApprovalRefused, "does not match"):
            g.check(sign_token(es, claims(), None), TBS, "CERTIFICATE", SIGNER, "p1")
        with self.assertRaisesRegex(lc.ApprovalRefused, "untrusted key"):
            g.check(sign_token(ed, claims(), "Ed25519"), TBS, "CERTIFICATE", SIGNER, "p1")
        for bad in ["", "a.b.c", "!!.??", "x" * 9000]:
            with self.assertRaises(lc.ApprovalRefused):
                g.check(bad, TBS, "CERTIFICATE", SIGNER, "p1")
        # legacy Ed25519 tokens without alg are still accepted
        self.guard(ed).check(sign_token(ed, claims(), None), TBS, "CERTIFICATE", SIGNER, "p1")
        with self.assertRaises(ValueError):
            lc.SigningGuard([rsa.generate_private_key(65537, 1024).public_key()])

    def test_shared_sql_store_and_fail_closed(self):
        with tempfile.TemporaryDirectory() as d:
            db = str(Path(d) / "replay.db")
            con = sqlite3.connect(db)
            con.execute("CREATE TABLE leaf_checker_used_approval (jti VARCHAR(128) NOT NULL PRIMARY KEY, expires_at BIGINT NOT NULL, "
                        "used_at BIGINT NOT NULL, used_by VARCHAR(128))")
            con.commit()
            con.close()
            k = KEYS["Ed25519"]
            a = self.guard(k, lc.SqlReplayStore(lambda: sqlite3.connect(db, timeout=10), sqlite3.IntegrityError, node="a", paramstyle="?"))
            b = self.guard(k, lc.SqlReplayStore(lambda: sqlite3.connect(db, timeout=10), sqlite3.IntegrityError, node="b", paramstyle="?"))
            t = sign_token(k, claims(), "Ed25519")
            signed, lock = [], threading.Lock()

            def attempt(g):
                try:
                    g.check_and_consume(t, TBS, "CERTIFICATE", SIGNER, "p1")
                    with lock:
                        signed.append(1)
                except lc.ApprovalRefused:
                    pass

            threads = [threading.Thread(target=attempt, args=(a if i % 2 else b,)) for i in range(16)]
            [x.start() for x in threads]
            [x.join() for x in threads]
            self.assertEqual(len(signed), 1)
            broken = self.guard(k, lc.SqlReplayStore(lambda: sqlite3.connect(db), sqlite3.IntegrityError, table="missing", paramstyle="?"))
            with self.assertRaisesRegex(lc.ApprovalRefused, "replay store unavailable"):
                broken.check_and_consume(sign_token(k, claims(), "Ed25519"), TBS, "CERTIFICATE", SIGNER, "p1")
        with self.assertRaises(ValueError):
            lc.SqlReplayStore(sqlite3.connect, sqlite3.IntegrityError, table="t; DROP TABLE x")


class ClientTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.calls, cls.fail_first, cls.response = [], 0, {}
        pem = KEYS["ES256"].public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        test = cls

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                test.calls.append((json.loads(body), self.headers.get("Authorization")))
                fail = len(test.calls) <= test.fail_first
                out = json.dumps({"status": 503, "message": "warming up"} if fail else test.response).encode()
                self.send_response(503 if fail else 200)
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            def do_GET(self):
                out = json.dumps({"keys": [{"publicKeyPem": pem}]}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.srv.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def setUp(self):
        type(self).calls.clear()
        type(self).fail_first = 0

    def test_pre_sign_request_and_retry(self):
        type(self).fail_first = 1
        type(self).response = {"verdict": "PASS", "signingPermitted": True, "approval": {"token": "a.b"}, "decisionId": "d"}
        d = lc.LintClient(self.url, "tok", max_attempts=2).pre_sign("PRECERTIFICATE", b"\x30\x00", "tls", SIGNER)
        self.assertTrue(d.permitted)
        self.assertTrue(d.passed)
        self.assertEqual(d.approval, "a.b")
        req, auth = self.calls[-1]
        self.assertEqual(auth, "Bearer tok")
        self.assertEqual(req["artifact"], {"type": "PRECERTIFICATE", "form": "TBS", "encoding": "BASE64_DER", "data": "MAA="})
        self.assertTrue(req["requestApproval"])
        self.assertEqual(len(self.calls), 2)

    def test_failures_never_permit(self):
        type(self).fail_first = 9
        d = lc.LintClient(self.url, "tok", max_attempts=1).pre_sign("CERTIFICATE", b"\x01", "p")
        self.assertFalse(d.permitted)
        self.assertEqual(d.hold_reasons(), ["HTTP 503: warming up"])
        type(self).fail_first = 0
        type(self).response = {"verdict": "FAIL", "signingPermitted": False, "holdReasons": ["BLOCKING_FINDINGS"],
                               "findings": [{"ruleId": "r1", "blocking": True, "message": "m"}]}
        d = lc.LintClient(self.url, "tok").post_sign("CERTIFICATE", b"\x01", "p", approval_token="a.b")
        self.assertEqual(d.hold_reasons(), ["BLOCKING_FINDINGS", "r1: m"])
        self.assertFalse(d.passed)
        self.assertEqual(self.calls[-1][0]["context"], {"approvalToken": "a.b"})
        with self.assertRaises(OSError):
            lc.LintClient("http://127.0.0.1:1", max_attempts=1).pre_sign("CERTIFICATE", b"\x01", "p")

    def test_approval_keys(self):
        keys = lc.LintClient(self.url).approval_public_keys()
        self.assertEqual(lc.key_id(keys[0]), lc.key_id(KEYS["ES256"].public_key()))


if __name__ == "__main__":
    unittest.main()
