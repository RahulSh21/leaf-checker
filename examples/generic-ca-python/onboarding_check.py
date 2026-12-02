#!/usr/bin/env python3
"""Second half of scripts/onboarding-test.sh: issue through an onboarded, independent CA hierarchy in production mode."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "sdk" / "python"))

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402

import leaf_checker_client as lc  # noqa: E402
from build_tbs import Issuer  # noqa: E402
from example_ca import ExampleCa  # noqa: E402

REPO = "http://repo.example.net/"  # RFC 2606 documentation domains: public TLDs, never real customers


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--url", required=True)
    p.add_argument("--token-file", required=True)
    p.add_argument("--pki", required=True)
    p.add_argument("--out", required=True)
    a = p.parse_args()
    pki = Path(a.pki)
    lint = lc.LintClient(a.url, Path(a.token_file).read_text().strip())
    keys = lint.approval_public_keys()
    guard = lc.SigningGuard(keys, {"PRODUCTION"})   # production only: synthetic approvals are not accepted

    def ca(name: str) -> tuple[ExampleCa, Issuer]:
        pem = (pki / f"{name}.pem").read_bytes()
        cert = x509.load_pem_x509_certificate(pem)
        key = serialization.load_pem_private_key((pki / f"{name}.key").read_bytes(), None)
        issuer = Issuer(cert, f"http://crl.example.net/{name}.crl", "http://ocsp.example.net", REPO + f"{name}.der")
        return ExampleCa(lint, guard, cert.public_bytes(serialization.Encoding.DER), key), issuer

    steps, ok = [], True

    def step(name, expected, actual, detail=""):
        nonlocal ok
        good = expected == actual
        ok &= good
        steps.append({"step": name, "expected": expected, "actual": actual, "ok": good, "detail": detail})
        print(f"  [{'ok' if good else 'FAIL'}] {name:<70} {actual}" + ("" if good else f"  expected={expected}  {detail}"))

    def outcome(r):
        return r["status"] if r["status"] == "ISSUED" else f"{r['status']}/{r.get('verdict')}"

    tls, tls_i = ca("tls")
    smime, smime_i = ca("smime")
    cs, cs_i = ca("cs")
    root = x509.load_pem_x509_certificate((pki / "root.pem").read_bytes())
    step("approval key published", "ES256", ",".join(sorted({lc._algorithm(k) for k in keys})))

    cases = [
        ("TLS OV precertificate (exampletrust-tls-server-ov)", tls, "PRECERTIFICATE", "exampletrust-tls-server-ov",
         tls_i.tls_ov_precert("www.example.com", "Example Customer Pvt Ltd", "Karnataka", "Bengaluru", "IN")),
        ("S/MIME mailbox certificate (exampletrust-smime-mv-strict)", smime, "CERTIFICATE", "exampletrust-smime-mv-strict",
         smime_i.smime_mv_strict("priya@example.org")),
        ("code signing OV certificate (exampletrust-code-signing-ov)", cs, "CERTIFICATE", "exampletrust-code-signing-ov",
         cs_i.code_signing_ov("Example Customer Pvt Ltd", "Karnataka", "Bengaluru", "IN")),
    ]
    for name, the_ca, typ, prof, tbs in cases:
        r = the_ca.issue(tbs, typ, prof)
        step(f"issue {name}", "ISSUED", outcome(r), "; ".join(r.get("reasons", []))[:600])
        if r["status"] == "ISSUED":
            cert = x509.load_der_x509_certificate(r["der"])
            cert.verify_directly_issued_by(the_ca.issuer_cert)
            the_ca.issuer_cert.verify_directly_issued_by(root)
            (Path(a.out).parent / f"{prof}.der").write_bytes(r["der"])

    # negative: a reserved, non-public domain name (.test) is not issuable in the public WebPKI
    r = tls.issue(tls_i.tls_ov_precert("www.example-trust.test", "Example Customer Pvt Ltd", "Karnataka", "Bengaluru", "IN"),
                  "PRECERTIFICATE", "exampletrust-tls-server-ov")
    step("reserved .test domain name held", "HELD/FAIL", outcome(r), "; ".join(r.get("reasons", []))[:300])
    # negative: a rogue CA certificate with the same subject name as the TLS issuing CA
    rogue_cert = x509.load_pem_x509_certificate((pki / "rogue.pem").read_bytes())
    rogue = ExampleCa(lint, guard, rogue_cert.public_bytes(serialization.Encoding.DER),
                      serialization.load_pem_private_key((pki / "rogue.key").read_bytes(), None))
    rogue_issuer = Issuer(rogue_cert, "http://crl.example.net/tls.crl", "http://ocsp.example.net", REPO + "tls.der")
    r = rogue.issue(rogue_issuer.tls_ov_precert("www.example.com", "Example Customer Pvt Ltd", "Karnataka", "Bengaluru", "IN"),
                    "PRECERTIFICATE", "exampletrust-tls-server-ov")
    step("rogue CA with the same name (not in the bundle) held", "HELD/FAIL", outcome(r), "; ".join(r.get("reasons", []))[:300])
    # negative: the S/MIME CA is not authorized for the TLS profile
    r = smime.issue(smime_i.tls_ov_precert("www.example.com", "Example Customer Pvt Ltd", "Karnataka", "Bengaluru", "IN"),
                    "PRECERTIFICATE", "exampletrust-tls-server-ov")
    step("issuing CA not authorized for the profile held", "HELD/FAIL", outcome(r), "; ".join(r.get("reasons", []))[:300])
    # negative: a profile whose evidence was never recorded (activation UNAVAILABLE) never yields an approval
    r = tls.issue(tls_i.tls_ov_precert("www.example.com", "Example Customer Pvt Ltd", "Karnataka", "Bengaluru", "IN"),
                  "PRECERTIFICATE", "exampletrust-tls-server-dv")
    step("profile without authorization evidence held (no approval)", "HELD", r["status"], "; ".join(r.get("reasons", []))[:300])
    # negative: synthetic demo profiles are refused in production mode
    d = lint.pre_sign("PRECERTIFICATE", tls_i.tls_ov_precert("www.example.com", "Example Customer Pvt Ltd", "Karnataka", "Bengaluru", "IN"),
                      "synthetic-demo-tls-server-ov", tls.signer_sha256)
    step("synthetic demo profile in production mode: no approval", "False", str(d.permitted), "; ".join(d.hold_reasons())[:300])

    Path(a.out).write_text(json.dumps({"allAsExpected": ok, "steps": steps}, indent=2) + "\n")
    print(f"{'ALL AS EXPECTED' if ok else 'MISMATCHES'}: {sum(s['ok'] for s in steps)}/{len(steps)} steps, summary in {a.out}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
