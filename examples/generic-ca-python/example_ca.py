#!/usr/bin/env python3
"""A minimal, CA-product-neutral issuing CA that gates every signature with Leaf Checker.

It shows the integration any CA software needs, using only the Python SDK (sdk/python/leaf_checker_client.py):

    1. Build the TBS (here: read from a file your CA produced; real CAs build it from the approved request)
    2. PRE_SIGN lint, requesting an approval          -> hold issuance unless PASS
    3. SigningGuard.check_and_consume immediately before the key signs (bindings + single use)
    4. Sign (here: a software key; production: your HSM)
    5. POST_SIGN lint of the signed artifact with the approval -> release only on PASS

    python3 example_ca.py --url http://127.0.0.1:8443 --token-file ca.token \
        --issuer-cert issuing.cert.der --issuer-key issuing.key.pem \
        --tbs leaf.tbs.der --type CERTIFICATE --profile tls-server-dv --out issued.der

`--self-test` runs the scenario used in Leaf Checker's acceptance tests against the SYNTHETIC demo PKI (gen-fixtures
output) and checks every outcome, including refusals.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "sdk" / "python"))

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa  # noqa: E402

import leaf_checker_client as lc  # noqa: E402

# ------------------------------------------------------------------------------------------------ minimal DER tools


def _tlv(buf: bytes, off: int) -> tuple[int, int, int]:
    """(tag, start of value, end of element) of the DER element at off."""
    tag, n = buf[off], buf[off + 1]
    off += 2
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(buf[off:off + k], "big")
        off += k
    return tag, off, off + n


def _children(seq: bytes) -> list[bytes]:
    _, start, end = _tlv(seq, 0)
    out, off = [], start
    while off < end:
        _, _, e = _tlv(seq, off)
        out.append(seq[off:e])
        off = e
    return out


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _seq(*parts: bytes) -> bytes:
    body = b"".join(parts)
    return b"\x30" + _der_len(len(body)) + body


def tbs_fields(tbs: bytes) -> tuple[bytes, bytes]:
    """(signature AlgorithmIdentifier, issuer Name) of a TBSCertificate, as DER."""
    c = _children(tbs)
    i = 1 if c[0][0] == 0xA0 else 0  # optional [0] version
    return c[i + 1], c[i + 2]


ECDSA = {"2a8648ce3d040302": hashes.SHA256(), "2a8648ce3d040303": hashes.SHA384(), "2a8648ce3d040304": hashes.SHA512()}
RSA_PKCS1 = {"2a864886f70d01010b": hashes.SHA256(), "2a864886f70d01010c": hashes.SHA384(), "2a864886f70d01010d": hashes.SHA512()}


def sign_certificate(tbs: bytes, key) -> bytes:
    """Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue BIT STRING }"""
    alg, _ = tbs_fields(tbs)
    oid = _children(alg)[0][2:].hex()
    if oid in ECDSA and isinstance(key, ec.EllipticCurvePrivateKey):
        sig = key.sign(tbs, ec.ECDSA(ECDSA[oid]))
    elif oid in RSA_PKCS1 and isinstance(key, rsa.RSAPrivateKey):
        sig = key.sign(tbs, padding.PKCS1v15(), RSA_PKCS1[oid])
    else:
        raise ValueError(f"signature algorithm {oid} not supported by this example")
    bits = b"\x00" + sig
    return _seq(tbs, alg, b"\x03" + _der_len(len(bits)) + bits)


# ------------------------------------------------------------------------------------------------------- the CA


class ExampleCa:
    def __init__(self, lint: lc.LintClient, guard: lc.SigningGuard, issuer_cert_der: bytes, issuer_key):
        self.lint, self.guard, self.key = lint, guard, issuer_key
        self.issuer_cert = x509.load_der_x509_certificate(issuer_cert_der)
        self.signer_sha256 = hashlib.sha256(issuer_cert_der).hexdigest()

    def issue(self, tbs: bytes, artifact_type: str, profile: str) -> dict:
        """Returns {"status": "ISSUED"|"HELD", ...}. Never signs unless Leaf Checker approved these exact bytes."""
        _, issuer = tbs_fields(tbs)
        if issuer != self.issuer_cert.subject.public_bytes():
            return {"status": "HELD", "reasons": ["TBS issuer is not this CA"]}
        pre = self.lint.pre_sign(artifact_type, tbs, profile, self.signer_sha256)
        if not pre.permitted or not pre.approval:
            return {"status": "HELD", "verdict": pre.verdict, "decisionId": pre.decision_id, "reasons": pre.hold_reasons()}
        try:
            self.guard.check_and_consume(pre.approval, tbs, artifact_type, self.signer_sha256, profile)
        except lc.ApprovalRefused as e:
            return {"status": "HELD", "verdict": pre.verdict, "reasons": [f"signing guard: {e}"]}
        signed = sign_certificate(tbs, self.key)  # production: the HSM signs here
        post = self.lint.post_sign(artifact_type, signed, profile, self.signer_sha256, approval_token=pre.approval)
        if not post.passed:
            # signed but not released: quarantine it and alert, never hand it to the subscriber or a CT log
            return {"status": "QUARANTINED", "verdict": post.verdict, "reasons": post.hold_reasons()}
        return {"status": "ISSUED", "der": signed, "preDecisionId": pre.decision_id, "postDecisionId": post.decision_id,
                "approval": pre.approval}


# ---------------------------------------------------------------------------------------------------- self-test


def self_test(args) -> int:
    fx, keys = Path(args.fixtures), Path(args.keys)
    lint = lc.LintClient(args.url, Path(args.token_file).read_text().strip(), ca_file=args.ca_file)
    approval_keys = lint.approval_public_keys()
    guard = lc.SigningGuard(approval_keys, {"SYNTHETIC_DEMO"})
    ca = ExampleCa(lint, guard, (keys / "issuing-g2.cert.der").read_bytes(),
                   serialization.load_pem_private_key((keys / "issuing-g2.key.pem").read_bytes(), None))
    steps, ok = [], True

    def step(name, expected, actual, detail=""):
        nonlocal ok
        good = expected == actual
        ok &= good
        steps.append({"step": name, "expected": expected, "actual": actual, "ok": good, "detail": detail})
        print(f"  [{'ok' if good else 'FAIL'}] {name:<64} {actual}" + ("" if good else f"  expected={expected} {detail}"))

    step("approval keys published (algorithms)", True, bool(approval_keys),
         ",".join(sorted({lc._algorithm(k) for k in approval_keys})))
    cases = [("tls-server-dv.precert.tbs.der", "PRECERTIFICATE", "tls-server-dv"),
             ("tls-server-ev.precert.tbs.der", "PRECERTIFICATE", "tls-server-ev"),
             ("code-signing-ov.tbs.der", "CERTIFICATE", "code-signing-ov"),
             ("code-signing-ev.tbs.der", "CERTIFICATE", "code-signing-ev"),
             ("smime-mv-strict.tbs.der", "CERTIFICATE", "smime-mv-strict"),
             ("smime-iv-multipurpose.tbs.der", "CERTIFICATE", "smime-iv-multipurpose"),
             ("tsa.tbs.der", "CERTIFICATE", "tsa")]
    issued = {}
    for f, typ, prof in cases:
        tbs = (fx / "by-profile" / f).read_bytes()
        r = ca.issue(tbs, typ, "synthetic-demo-" + prof)
        step(f"issue {prof} ({typ})", "ISSUED", r["status"], "; ".join(r.get("reasons", [])))
        if r["status"] == "ISSUED":
            issued[prof] = (tbs, typ, r)
            x509.load_der_x509_certificate(r["der"]).verify_directly_issued_by(ca.issuer_cert)  # signature is valid
    if "tls-server-dv" in issued:
        tbs, typ, r = issued["tls-server-dv"]
        prof = "synthetic-demo-tls-server-dv"

        def refused(token, data, t=typ, p=prof):
            try:
                guard.check_and_consume(token, data, t, ca.signer_sha256, p)
                return "SIGNED"
            except lc.ApprovalRefused as e:
                return "REFUSED:" + str(e).split(" ")[0]

        step("approval reuse refused (single use)", "REFUSED:approval", refused(r["approval"], tbs))
        other = bytearray(tbs)
        other[-5] ^= 0x01
        step("TBS changed after approval refused", "REFUSED:TBS", refused(r["approval"], bytes(other)))
        step("approval for another profile refused", "REFUSED:profile", refused(r["approval"], tbs, p="synthetic-demo-tls-server-ov"))
        step("approval for another artifact type refused", "REFUSED:artifact", refused(r["approval"], tbs, t="CERTIFICATE"))
    bad = ca.issue((fx / "tls-precert-400-days.tbs.der").read_bytes(), "PRECERTIFICATE", "synthetic-demo-tls-server-dv")
    step("400-day TLS precertificate held (FAIL)", "HELD/FAIL", f"{bad['status']}/{bad.get('verdict')}")
    dup = ca.issue((fx / "tls-precert-duplicate-eku.tbs.der").read_bytes(), "PRECERTIFICATE", "synthetic-demo-tls-server-dv")
    step("duplicate-extension precertificate held (FAIL)", "HELD/FAIL", f"{dup['status']}/{dup.get('verdict')}")
    wrong = ca.issue((fx / "by-profile" / "code-signing-ov.tbs.der").read_bytes(), "CERTIFICATE", "synthetic-demo-tls-server-dv")
    step("code-signing TBS under a TLS profile held", "HELD/FAIL", f"{wrong['status']}/{wrong.get('verdict')}")
    nolint = ExampleCa(lc.LintClient("http://127.0.0.1:1", "x", max_attempts=1), guard,
                       (keys / "issuing-g2.cert.der").read_bytes(), ca.key)
    try:
        nolint.issue((fx / "by-profile" / "tsa.tbs.der").read_bytes(), "CERTIFICATE", "synthetic-demo-tsa")
        outcome = "SIGNED"
    except OSError:
        outcome = "HELD"
    step("Leaf Checker unreachable: issuance held", "HELD", outcome)
    Path(args.out).write_text(json.dumps({"allAsExpected": ok, "steps": steps}, indent=2) + "\n")
    print(f"{'ALL AS EXPECTED' if ok else 'MISMATCHES'}: {sum(s['ok'] for s in steps)}/{len(steps)} steps, summary in {args.out}")
    return 0 if ok else 1


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--url", required=True)
    p.add_argument("--token-file", required=True)
    p.add_argument("--ca-file", help="trust store (PEM) for an https Leaf Checker URL")
    p.add_argument("--self-test", action="store_true")
    p.add_argument("--fixtures", help="--self-test: gen-fixtures output directory")
    p.add_argument("--keys", default="deploy/demo/keys", help="--self-test: SYNTHETIC demo keys")
    p.add_argument("--issuer-cert")
    p.add_argument("--issuer-key")
    p.add_argument("--tbs")
    p.add_argument("--type", default="CERTIFICATE")
    p.add_argument("--profile")
    p.add_argument("--activation", action="append", default=None, help="accepted profile activations (default PRODUCTION)")
    p.add_argument("--out", default="example-ca-result.json")
    a = p.parse_args()
    if a.self_test:
        return self_test(a)
    lint = lc.LintClient(a.url, Path(a.token_file).read_text().strip(), ca_file=a.ca_file)
    guard = lc.SigningGuard(lint.approval_public_keys(), a.activation or ["PRODUCTION"])
    key = serialization.load_pem_private_key(Path(a.issuer_key).read_bytes(), None)
    r = ExampleCa(lint, guard, Path(a.issuer_cert).read_bytes(), key).issue(Path(a.tbs).read_bytes(), a.type, a.profile)
    if r["status"] == "ISSUED":
        Path(a.out).write_bytes(r.pop("der"))
    print(json.dumps({k: v for k, v in r.items() if k != "approval"}, indent=2))
    return 0 if r["status"] == "ISSUED" else 2


if __name__ == "__main__":
    sys.exit(main())
