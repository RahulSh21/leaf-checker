#!/usr/bin/env python3
"""Leaf Checker manual penetration-test suite (self-assessment).

Runs scripted attacks against a running deployment and records expected vs observed behaviour, mapped to the
OWASP API Security Top 10 (2023). Uses only the Python standard library.

Usage:
  LC_URL=http://127.0.0.1:8443 LC_TOKEN=<LINT+APPROVE token> LC_RO_TOKEN=<LINT-only token> \
  LC_FIXTURES=build/fixtures scripts/vapt/attack-suite.py build/vapt/attack-suite.json

Exit code 0 when every test behaves as expected, 1 otherwise. This is not a substitute for an independent audit.
"""
import base64
import hashlib
import json
import os
import socket
import sys
import time
import urllib.error
import urllib.request
from urllib.parse import urlparse

URL = os.environ.get("LC_URL", "http://127.0.0.1:8443").rstrip("/")
TOKEN = os.environ["LC_TOKEN"]
RO = os.environ["LC_RO_TOKEN"]
FIX = os.environ.get("LC_FIXTURES", "build/fixtures")
OUT = sys.argv[1] if len(sys.argv) > 1 else "build/vapt/attack-suite.json"
results = []


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


OPENER = urllib.request.build_opener(NoRedirect, urllib.request.ProxyHandler({}))


def req(method, path, body=None, token=None, headers=None, raw=None, timeout=30):
    h = {"Content-Type": "application/json"}
    if token:
        h["Authorization"] = "Bearer " + token
    h.update(headers or {})
    data = raw if raw is not None else (None if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode()))
    r = urllib.request.Request(URL + path, data=data, method=method, headers=h)
    t0 = time.time()
    try:
        with OPENER.open(r, timeout=timeout) as resp:
            return resp.status, dict(resp.headers), resp.read(), time.time() - t0
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read(), time.time() - t0


def fixture(name):
    with open(os.path.join(FIX, name), "rb") as f:
        return f.read()


def lint_body(der, profile="synthetic-demo-tls-server-dv", typ="PRECERTIFICATE", approval=True, **extra):
    b = {"artifact": {"type": typ, "form": "TBS", "encoding": "BASE64_DER", "data": base64.b64encode(der).decode()},
         "phase": "PRE_SIGN", "profileId": profile, "requestApproval": approval}
    b.update(extra)
    return b


def record(tid, owasp, title, expected, observed, ok):
    results.append({"id": tid, "owasp": owasp, "title": title, "expected": expected, "observed": observed, "result": "PASS" if ok else "FAIL"})
    print("%-6s %-4s %-62s %s" % (tid, "ok" if ok else "FAIL", title[:62], observed[:90]))


def no_leak(body):
    s = body.decode("utf-8", "replace")
    return not any(x in s for x in ("Exception", "at nixi.", "at org.", "tools.jackson", "springframework", "Tomcat", "stack"))


VALID = fixture("tls-precert-valid.tbs.der")

# ---------------------------------------------------------------- API2 Broken Authentication
for tid, title, tok, hdr in [
    ("AUTH-1", "No credentials on /v1/lint", None, {}),
    ("AUTH-2", "Wrong bearer token", "x" * 48, {}),
    ("AUTH-3", "Empty bearer token", "", {"Authorization": "Bearer "}),
    ("AUTH-4", "HTTP Basic instead of bearer", None, {"Authorization": "Basic " + base64.b64encode(b"ca:" + TOKEN.encode()).decode()}),
    ("AUTH-5", "Token hash presented as token", hashlib.sha256(TOKEN.encode()).hexdigest(), {}),
    ("AUTH-6", "Token with trailing NUL / CRLF smuggling", None, {"Authorization": "Bearer " + TOKEN + "\x00"}),
]:
    try:
        st, h, b, _ = req("POST", "/v1/lint", lint_body(VALID), token=tok, headers=hdr)
        # 400 = the HTTP layer rejected an invalid header character before authentication: also a rejection
        record(tid, "API2", title, "401 (or 400 for an invalid header), no decision", "HTTP %d" % st, st in (400, 401) and b"verdict" not in b)
    except Exception as e:  # urllib refuses some malformed headers client-side: that is not acceptance
        record(tid, "API2", title, "401, no decision", "rejected before sending (%s)" % type(e).__name__, True)
st, _, b, _ = req("POST", "/v1/lint?access_token=" + TOKEN, lint_body(VALID))
record("AUTH-7", "API2", "Token in query string is not accepted", "401", "HTTP %d" % st, st == 401)
# timing: wrong tokens of equal length must not be distinguishable from random ones (constant-time compare of hashes)
samples = {"prefix": [], "random": []}
for i in range(30):
    for k, t in (("prefix", TOKEN[:-1] + ("0" if TOKEN[-1] != "0" else "1")), ("random", os.urandom(24).hex())):
        samples[k].append(req("GET", "/v1/rules", token=t)[3])
med = {k: sorted(v)[len(v) // 2] * 1000 for k, v in samples.items()}
record("AUTH-8", "API2", "No timing oracle between near-miss and random tokens", "median difference < 5 ms",
       "near-miss %.2f ms, random %.2f ms" % (med["prefix"], med["random"]), abs(med["prefix"] - med["random"]) < 5)

# ---------------------------------------------------------------- API1/API5 Authorization
st, _, b, _ = req("POST", "/v1/lint", lint_body(VALID), token=RO)
d = json.loads(b) if st == 200 else {}
record("AUTHZ-1", "API5", "LINT-only client cannot obtain a signing approval", "decision without approval",
       "HTTP %d verdict=%s approval=%s" % (st, d.get("verdict"), "present" if d.get("approval") else "absent"), st == 200 and not d.get("approval"))
st, _, _, _ = req("POST", "/v1/admin/policy/reload", {}, token=TOKEN)
record("AUTHZ-2", "API5", "Non-admin cannot reload policy", "403", "HTTP %d" % st, st == 403)
st, _, _, _ = req("GET", "/actuator/prometheus", token=TOKEN)
record("AUTHZ-3", "API5", "Non-admin cannot read metrics", "403", "HTTP %d" % st, st == 403)
st, _, b, _ = req("POST", "/v1/lint", lint_body(VALID, evaluationTime="2026-01-01T00:00:00Z"), token=TOKEN)
record("AUTHZ-4", "API5", "Historic evaluationTime requires REPLAY role", "400 EVALUATION_TIME_UNTRUSTED", "HTTP %d %s" % (st, b[:60].decode(errors="replace")),
       st == 400 and b"EVALUATION_TIME" in b)
st, _, b, _ = req("POST", "/v1/lint", lint_body(VALID, profile="synthetic-demo-code-signing-ov"), token=TOKEN)
record("AUTHZ-5", "API1", "TLS artifact against a code-signing profile is not approved", "no approval",
       "HTTP %d %s" % (st, (json.loads(b).get("verdict") if st == 200 else b[:50].decode(errors="replace"))),
       st != 200 or not json.loads(b).get("approval"))
for p in ("../../etc/passwd", "..%2f..%2fetc%2fpasswd", "synthetic-demo-tls-server-dv/../x", "%00"):
    st, _, b, _ = req("GET", "/v1/profiles/" + p, token=TOKEN)
    record("AUTHZ-6", "API1", "Path traversal in profile id: " + p, "400/404, no file content", "HTTP %d" % st, st in (400, 404) and b"root:" not in b)

# ---------------------------------------------------------------- API4 Unrestricted resource consumption
st, _, _, _ = req("POST", "/v1/lint", raw=b"{" + b" " * 5000 + b"}")
record("RES-1", "API4", "Unauthenticated 5 KB body is refused before buffering", "413", "HTTP %d" % st, st == 413)
big = b'{"x":"' + b"A" * (13 * 1024 * 1024) + b'"}'
try:
    st, _, _, _ = req("POST", "/v1/lint", raw=big, token=TOKEN, timeout=60)
    record("RES-2", "API4", "Authenticated 13 MiB body exceeds the request limit", "413", "HTTP %d" % st, st == 413)
except (ConnectionResetError, BrokenPipeError, urllib.error.URLError) as e:
    record("RES-2", "API4", "Authenticated 13 MiB body exceeds the request limit", "413 or connection closed", "closed: " + type(e).__name__, True)
nested = ("[" * 20000 + "]" * 20000).encode()
st, _, b, _ = req("POST", "/v1/lint", raw=nested, token=TOKEN)
record("RES-3", "API4", "Deeply nested JSON (20,000 levels)", "400, service healthy", "HTTP %d" % st, st == 400 and no_leak(b))
st, _, b, _ = req("POST", "/v1/lint", lint_body(fixture("subscriber-crl.tbs.der"), "synthetic-demo-subscriber-crl", "CRL",
                                                 context={"previousCrlNumber": "9" * 100000}), token=TOKEN)
record("RES-4", "API4", "100,000-digit CRL number", "400, no CPU blow-up", "HTTP %d" % st, st == 400)
# a DER length field claiming 2 GiB inside a small body
evil = bytes([0x30, 0x84, 0x7F, 0xFF, 0xFF, 0xFF]) + b"\x00" * 16
st, _, b, _ = req("POST", "/v1/lint", lint_body(evil), token=TOKEN)
record("RES-5", "API4", "DER length field claiming 2 GiB", "FAIL decision (ART-DECODE), no allocation",
       "HTTP %d %s" % (st, json.loads(b).get("verdict") if st == 200 else ""), st == 200 and json.loads(b)["verdict"] == "FAIL")
codes = []
for i in range(260):
    codes.append(req("GET", "/v1/rules", token=RO)[0])
n429 = codes.count(429)
record("RES-6", "API4", "Per-client rate limit (burst 200)", "some 429 with Retry-After", "%d x 200, %d x 429" % (codes.count(200), n429), n429 > 0)
# slow request (slowloris): headers never completed
host = urlparse(URL)
s = socket.create_connection((host.hostname, host.port or 80), timeout=30)
s.sendall(b"POST /v1/lint HTTP/1.1\r\nHost: x\r\n")
t0 = time.time()
try:
    s.settimeout(30)
    closed = s.recv(1) == b""
except socket.timeout:
    closed = False
except ConnectionResetError:
    closed = True
s.close()
record("RES-7", "API4", "Incomplete request headers are dropped (slowloris)", "connection closed <= ~20 s",
       "closed after %.1f s" % (time.time() - t0) if closed else "still open after 30 s", closed and time.time() - t0 < 25)

# ---------------------------------------------------------------- API8 Security misconfiguration / injection
st, h, b, _ = req("POST", "/v1/lint", raw=b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><x>&e;</x>',
                  token=TOKEN, headers={"Content-Type": "application/xml"})
record("INJ-1", "API8", "XML/XXE body", "415 or 400, no file content", "HTTP %d" % st, st in (400, 415) and b"root:" not in b)
st, _, b, _ = req("POST", "/v1/lint", raw=b'{"artifact":', token=TOKEN)
record("INJ-2", "API8", "Malformed JSON", "400 without internals", "HTTP %d leak=%s" % (st, not no_leak(b)), st == 400 and no_leak(b))
st, _, b, _ = req("POST", "/v1/lint", dict(lint_body(VALID), **{"__proto__": {"admin": True}, "extra": 1}), token=TOKEN)
record("INJ-3", "API8", "Unknown / prototype-pollution fields", "400 UNKNOWN_FIELD", "HTTP %d" % st, st == 400)
for name, data in (("AND", "MIIB... AND 1=1 -- "), ("OR", "MIIB... OR 1=1 -- ")):
    body = lint_body(VALID)
    body["artifact"]["data"] = data
    st, _, b, _ = req("POST", "/v1/lint", body, token=TOKEN)
    d = json.loads(b) if st == 200 else {}
    msg = (d.get("findings") or [{}])[0].get("message", "")
    record("INJ-4" + name, "API8", "SQL-style payload in artifact data (ZAP 40018 re-test)", "artifact decode FAIL; no database exists",
           "HTTP %d verdict=%s: %s" % (st, d.get("verdict"), msg[:60]), st == 200 and d.get("verdict") == "FAIL")
st, _, b, _ = req("POST", "/v1/lint", lint_body(VALID, profile="x\r\nX-Injected: 1\n{\"verdict\":\"PASS\"}"), token=TOKEN)
record("INJ-5", "API8", "CRLF / log-injection in profileId", "404, newline not echoed raw", "HTTP %d" % st, st == 404 and b"\r\nX-Injected" not in b)
for m in ("PUT", "DELETE", "PATCH", "TRACE", "OPTIONS"):
    st, h, b, _ = req(m, "/v1/lint", raw=b"", token=TOKEN)
    record("CFG-1", "API8", "HTTP %s on /v1/lint" % m, "not 2xx (OPTIONS: no CORS grant)", "HTTP %d" % st,
           (st >= 400) or (m == "OPTIONS" and "Access-Control-Allow-Origin" not in h))
st, h, _, _ = req("POST", "/v1/lint", lint_body(VALID), token=TOKEN, headers={"Origin": "https://evil.example"})
record("CFG-2", "API8", "Cross-origin request gets no CORS grant", "no Access-Control-Allow-Origin", str(h.get("Access-Control-Allow-Origin")),
       "Access-Control-Allow-Origin" not in h)
for p in ("/actuator/env", "/actuator/heapdump", "/actuator/beans", "/actuator/configprops", "/actuator/mappings", "/actuator/threaddump",
          "/actuator/loggers", "/actuator/shutdown", "/v3/api-docs", "/swagger-ui.html", "/error", "/.git/config", "/WEB-INF/web.xml"):
    st, _, b, _ = req("GET", p, token=TOKEN)
    record("CFG-3", "API8", "Sensitive endpoint " + p, "not exposed (401/403/404)", "HTTP %d" % st, st in (401, 403, 404) and no_leak(b))
st, _, b, _ = req("GET", "/actuator/health")
record("CFG-4", "API8", "Unauthenticated health shows no component details", "status only", b[:80].decode(errors="replace"),
       st == 200 and b"components" not in b and b"lintEngine" not in b)
st, h, _, _ = req("GET", "/v1/profiles", token=TOKEN)
want = {"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer"}
miss = [k for k, v in want.items() if h.get(k) != v] + ([] if "default-src 'none'" in h.get("Content-Security-Policy", "") else ["CSP"]) \
       + ([] if "no-store" in h.get("Cache-Control", "") else ["Cache-Control"]) + (["Server"] if "Server" in h else [])
record("CFG-5", "API8", "Security headers present; no Server banner", "all present", "missing: %s" % (miss or "none"), not miss)

# ---------------------------------------------------------------- Approval and decision integrity (business logic, API6)
st, _, b, _ = req("GET", "/v1/approval-keys")
record("APR-1", "API3", "Approval key endpoint exposes only public keys", "no private key material", "HTTP %d" % st,
       st == 200 and b"PRIVATE" not in b and b"\"d\"" not in b)
st, _, b, _ = req("POST", "/v1/lint", lint_body(VALID), token=TOKEN)
dec = json.loads(b)
token = dec.get("approval", {}).get("token") if isinstance(dec.get("approval"), dict) else dec.get("approval")
record("APR-2", "API6", "Valid TBS gets a PASS with an approval", "PASS + approval", "verdict=%s approval=%s" % (dec.get("verdict"), bool(token)),
       dec.get("verdict") == "PASS" and bool(token))
bad = fixture("tls-precert-400-days.tbs.der")
st, _, b, _ = req("POST", "/v1/lint", lint_body(bad), token=TOKEN)
d = json.loads(b)
record("APR-3", "API6", "Non-compliant TBS (400-day validity) never gets an approval", "FAIL, no approval",
       "verdict=%s approval=%s" % (d.get("verdict"), bool(d.get("approval"))), d.get("verdict") == "FAIL" and not d.get("approval"))
if token:
    for name, forged in (("signature stripped", token.split(".")[0] + "."), ("signature from other payload", token.split(".")[0] + "." + "A" * 86),
                         ("garbage", "eyJhbGciOiJub25lIn0.e30.")):
        body = lint_body(VALID)
        body["phase"] = "POST_SIGN"
        body["artifact"]["form"] = "SIGNED"
        body["context"] = {"approvalToken": forged}
        st, _, b, _ = req("POST", "/v1/lint", body, token=TOKEN)
        v = json.loads(b).get("verdict") if st == 200 else "HTTP %d" % st
        record("APR-4", "API6", "Forged approval at POST_SIGN (%s)" % name, "not PASS", str(v), v != "PASS")
st, _, b, _ = req("POST", "/v1/lint", lint_body(fixture("tls-precert-not-der.tbs.der")), token=TOKEN)
record("APR-5", "API6", "BER (non-DER) encoding is rejected", "FAIL", json.loads(b).get("verdict"), json.loads(b).get("verdict") == "FAIL")
st, _, b, _ = req("POST", "/v1/lint", lint_body(fixture("garbage.bin")), token=TOKEN)
record("APR-6", "API6", "Garbage artifact", "FAIL (artifact defect), HTTP 200", "HTTP %d %s" % (st, json.loads(b).get("verdict") if st == 200 else ""),
       st == 200 and json.loads(b).get("verdict") == "FAIL")

with open(OUT, "w") as f:
    json.dump({"target": URL, "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "results": results}, f, indent=2)
failed = [r for r in results if r["result"] != "PASS"]
print("\n%d tests, %d as expected, %d not as expected -> %s" % (len(results), len(results) - len(failed), len(failed), OUT))
sys.exit(1 if failed else 0)
