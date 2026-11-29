#!/usr/bin/env python3
"""Load / soak test: N concurrent clients POST /v1/lint for D seconds against a running deployment.

Usage: LC_URL=http://127.0.0.1:8443 LC_TOKEN=... LC_FIXTURES=build/fixtures \
       scripts/load-test.py <concurrency> <seconds> [out.json]

Mixes valid and invalid TLS precertificates, S/MIME and code-signing certificates so every request exercises the
native rules, issuer linking and the external engine. Reports throughput, latency percentiles, the verdict mix and
every non-200 status (429 = rate limit / 503 = bulkhead shedding are counted separately from errors).
"""
import base64
import collections
import json
import os
import sys
import threading
import time
import urllib.error
import urllib.request

URL = os.environ.get("LC_URL", "http://127.0.0.1:8443").rstrip("/") + "/v1/lint"
TOKEN = os.environ["LC_TOKEN"]
FIX = os.environ.get("LC_FIXTURES", "build/fixtures")
CONC = int(sys.argv[1]) if len(sys.argv) > 1 else 16
SECS = int(sys.argv[2]) if len(sys.argv) > 2 else 60
OUT = sys.argv[3] if len(sys.argv) > 3 else None
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def body(path, profile, typ):
    with open(os.path.join(FIX, path), "rb") as f:
        der = f.read()
    return json.dumps({"artifact": {"type": typ, "form": "TBS", "encoding": "BASE64_DER", "data": base64.b64encode(der).decode()},
                       "phase": "PRE_SIGN", "profileId": profile, "requestApproval": True}).encode()


MIX = [body("tls-precert-valid.tbs.der", "synthetic-demo-tls-server-dv", "PRECERTIFICATE"),
       body("tls-precert-400-days.tbs.der", "synthetic-demo-tls-server-dv", "PRECERTIFICATE"),
       body("by-profile/tls-server-ev.precert.tbs.der", "synthetic-demo-tls-server-ev", "PRECERTIFICATE"),
       body("by-profile/tls-server-ov.rsa-pss-sha256.precert.tbs.der", "synthetic-demo-tls-server-ov", "PRECERTIFICATE"),
       body("by-profile/smime-mv-strict.tbs.der", "synthetic-demo-smime-mv-strict", "CERTIFICATE"),
       body("by-profile/code-signing-ev.tbs.der", "synthetic-demo-code-signing-ev", "CERTIFICATE")]

lat, status, verdicts, errors = [], collections.Counter(), collections.Counter(), collections.Counter()
lock = threading.Lock()
stop = time.time() + SECS


def worker(i):
    n = i
    while time.time() < stop:
        b = MIX[n % len(MIX)]
        n += 1
        r = urllib.request.Request(URL, data=b, method="POST", headers={"Content-Type": "application/json", "Authorization": "Bearer " + TOKEN})
        t0 = time.time()
        try:
            with OPENER.open(r, timeout=60) as resp:
                code, data = resp.status, resp.read()
        except urllib.error.HTTPError as e:
            code, data = e.code, e.read()
        except Exception as e:  # noqa: BLE001 - counted, not hidden
            with lock:
                errors[type(e).__name__] += 1
            continue
        dt = time.time() - t0
        with lock:
            status[code] += 1
            if code == 200:
                lat.append(dt)
                verdicts[json.loads(data)["verdict"]] += 1


threads = [threading.Thread(target=worker, args=(i,)) for i in range(CONC)]
t_start = time.time()
for t in threads:
    t.start()
for t in threads:
    t.join()
elapsed = time.time() - t_start
lat.sort()


def pct(p):
    return round(1000 * lat[min(len(lat) - 1, int(p * len(lat)))], 1) if lat else None


res = {"concurrency": CONC, "seconds": round(elapsed, 1), "requests_ok": len(lat), "throughput_rps": round(len(lat) / elapsed, 1),
       "latency_ms": {"p50": pct(0.50), "p95": pct(0.95), "p99": pct(0.99), "max": pct(1.0)},
       "status": dict(status), "verdicts": dict(verdicts), "client_errors": dict(errors)}
print(json.dumps(res, indent=2))
if OUT:
    with open(OUT, "w") as f:
        json.dump(res, f, indent=2)
bad = sum(v for k, v in status.items() if k not in (200, 429, 503)) + sum(errors.values())
sys.exit(1 if bad else 0)
