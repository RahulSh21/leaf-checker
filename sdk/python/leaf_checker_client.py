"""Leaf Checker client for Python CA workflows, RA portals and CRM middleware.

Two parts:

* ``LintClient`` calls the lint API (``POST /v1/lint``, ``GET /v1/approval-keys``). It uses only the standard library.
* ``SigningGuard`` is the CA-side check, done immediately before the CA key signs. It verifies the approval and binds
  it to the exact TBS bytes, signer, profile and phase, and consumes it once. It needs the ``cryptography`` package.

Typical use in a CA signing service::

    lint = LintClient("https://leaf-checker:8443", token=open("/run/secrets/lc_token").read().strip(),
                      ca_file="/etc/leaf-checker/ca.pem", client_cert=("client.pem", "client.key"))
    guard = SigningGuard(lint.approval_public_keys(), allowed_activations={"PRODUCTION"})

    decision = lint.pre_sign("PRECERTIFICATE", tbs_der, "tls-server-dv", signer_cert_sha256)
    if not decision.permitted:
        raise HoldIssuance(decision.hold_reasons())
    guard.check_and_consume(decision.approval, tbs_der, "PRECERTIFICATE", signer_cert_sha256, "tls-server-dv")
    signature = hsm.sign(tbs_der)        # only reached if every check passed
    post = lint.post_sign("PRECERTIFICATE", signed_der, "tls-server-dv", signer_cert_sha256, decision.approval)
    if not post.passed:
        quarantine(signed_der)           # signed but never released

Signing requires ``permitted`` on the PRE_SIGN decision and a successful ``check_and_consume``. Release requires
``passed`` on the POST_SIGN decision. Every error, timeout and unexpected answer means: do not sign or release.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import ssl
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Iterable

__all__ = ["LintClient", "Decision", "SigningGuard", "ApprovalRefused", "ReplayStore", "InMemoryReplayStore",
           "SqlReplayStore", "key_id"]

APPROVAL_VERSION = "nixi-lint-approval/1"


# --------------------------------------------------------------------------------------------------------------- API


@dataclass
class Decision:
    """The decision, or the problem body for a non-200 status. Anything but ``permitted`` means: do not sign."""

    status: int
    body: dict = field(default_factory=dict)

    @property
    def verdict(self) -> str:
        return self.body.get("verdict", f"HTTP_{self.status}") if self.status == 200 else f"HTTP_{self.status}"

    @property
    def permitted(self) -> bool:
        return self.status == 200 and self.body.get("signingPermitted") is True

    @property
    def passed(self) -> bool:
        """Verdict PASS. The release criterion after POST_SIGN (which never issues approvals)."""
        return self.status == 200 and self.body.get("verdict") == "PASS"

    @property
    def approval(self) -> str | None:
        a = self.body.get("approval")
        return a.get("token") if isinstance(a, dict) else None

    @property
    def decision_id(self) -> str | None:
        return self.body.get("decisionId")

    def hold_reasons(self) -> list[str]:
        if self.status != 200:
            return [f"HTTP {self.status}: {self.body.get('message', self.body)}"]
        out = list(self.body.get("holdReasons", [])) + list(self.body.get("indeterminateReasons", []))
        out += [f"{f.get('ruleId')}: {f.get('message')}" for f in self.body.get("findings", []) if f.get("blocking")]
        return out


class LintClient:
    """HTTP client for the lint API. Retries network errors, 429 and 503 with backoff."""

    def __init__(self, base_url: str, token: str | None = None, *, ca_file: str | None = None,
                 client_cert: tuple[str, str] | None = None, timeout: float = 30.0, max_attempts: int = 3):
        if max_attempts < 1:
            raise ValueError("max_attempts must be >= 1")
        self.base = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout
        self.max_attempts = max_attempts
        self.ctx = None
        if self.base.startswith("https://"):
            self.ctx = ssl.create_default_context(cafile=ca_file)
            self.ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            if client_cert:
                self.ctx.load_cert_chain(*client_cert)

    # -- requests

    def pre_sign(self, artifact_type: str, tbs_der: bytes, profile_id: str, signer_cert_sha256: str | None = None) -> Decision:
        return self.lint(artifact_type, "PRE_SIGN", tbs_der, profile_id, signer_cert_sha256, request_approval=True)

    def post_sign(self, artifact_type: str, signed_der: bytes, profile_id: str, signer_cert_sha256: str | None = None,
                  approval_token: str | None = None, context: dict | None = None) -> Decision:
        ctx = dict(context or {})
        if approval_token:
            ctx["approvalToken"] = approval_token
        return self.lint(artifact_type, "POST_SIGN", signed_der, profile_id, signer_cert_sha256, context=ctx)

    def lint(self, artifact_type: str, phase: str, der: bytes, profile_id: str, signer_cert_sha256: str | None = None,
             *, context: dict | None = None, request_approval: bool = False) -> Decision:
        req: dict[str, Any] = {
            "artifact": {"type": artifact_type, "form": "TBS" if phase == "PRE_SIGN" else "SIGNED", **der_bytes(der)},
            "phase": phase,
            "profileId": profile_id,
            "requestApproval": request_approval,
        }
        if signer_cert_sha256:
            req["signerCertSha256"] = signer_cert_sha256
        if context:
            req["context"] = context
        return self.lint_raw(req)

    def lint_raw(self, request: dict) -> Decision:
        status, raw = self._send("POST", "/v1/lint", json.dumps(request).encode())
        try:
            body = json.loads(raw or b"{}")
            if not isinstance(body, dict):
                body = {"message": "unexpected response"}
        except ValueError:
            body = {"message": "non-JSON response"}
        return Decision(status, body)

    def approval_public_keys(self) -> list:
        """All approval public keys the service publishes (current and, during rotation, previous)."""
        from cryptography.hazmat.primitives.serialization import load_pem_public_key
        status, raw = self._send("GET", "/v1/approval-keys")
        if status != 200:
            raise OSError(f"GET /v1/approval-keys returned HTTP {status}")
        keys = [load_pem_public_key(k["publicKeyPem"].encode()) for k in json.loads(raw)["keys"]]
        if not keys:
            raise OSError("the service published no approval keys")
        return keys

    def ready(self) -> bool:
        try:
            return self._send("GET", "/actuator/health/readiness")[0] == 200
        except OSError:
            return False

    # -- transport

    def _send(self, method: str, path: str, body: bytes | None = None) -> tuple[int, bytes]:
        headers = {"Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        last: Exception | None = None
        for attempt in range(1, self.max_attempts + 1):
            req = urllib.request.Request(self.base + path, data=body, method=method, headers=headers)
            try:
                with urllib.request.urlopen(req, timeout=self.timeout, context=self.ctx) as r:
                    return r.status, r.read()
            except urllib.error.HTTPError as e:
                if e.code in (429, 503) and attempt < self.max_attempts:
                    time.sleep(0.2 * 2 ** (attempt - 1))
                    continue
                return e.code, e.read()
            except (urllib.error.URLError, OSError) as e:
                last = e
                if attempt < self.max_attempts:
                    time.sleep(0.2 * 2 ** (attempt - 1))
        raise OSError(f"Leaf Checker unreachable: {last}")


def der_bytes(der: bytes) -> dict:
    return {"encoding": "BASE64_DER", "data": base64.b64encode(der).decode()}


# ------------------------------------------------------------------------------------------------- CA-side checking


class ApprovalRefused(Exception):
    """The approval does not allow this signature. Do not sign."""


def key_id(public_key) -> str:
    """Key id used in approvals: first 16 hex characters of SHA-256 over the SubjectPublicKeyInfo DER."""
    from cryptography.hazmat.primitives import serialization
    spki = public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(spki).hexdigest()[:16]


def _algorithm(public_key) -> str:
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
    if isinstance(public_key, ed25519.Ed25519PublicKey):
        return "Ed25519"
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        if not isinstance(public_key.curve, ec.SECP256R1):
            raise ValueError("ECDSA approval keys must be P-256")
        return "ES256"
    if isinstance(public_key, rsa.RSAPublicKey):
        if public_key.key_size < 2048:
            raise ValueError("RSA approval keys must be at least 2048 bits")
        return "RS256"
    raise ValueError("unsupported approval key type")


def _b64url(s: str) -> bytes:
    if not re.fullmatch(r"[A-Za-z0-9_-]*", s):
        raise ApprovalRefused("approval token is not base64url")
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def verify_approval(token: str, trusted_keys: Iterable, now: float | None = None, grace_seconds: int = 0) -> dict:
    """Verifies the signature, version and validity window. Returns the claims. The algorithm comes from the key."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding

    if not token or len(token) > 8192:
        raise ApprovalRefused("missing or oversized approval token")
    parts = token.split(".")
    if len(parts) != 2:
        raise ApprovalRefused("malformed approval token")
    payload, sig = _b64url(parts[0]), _b64url(parts[1])
    try:
        claims = json.loads(payload)
    except ValueError:
        raise ApprovalRefused("approval payload is not JSON") from None
    if not isinstance(claims, dict):
        raise ApprovalRefused("approval payload is not a JSON object")
    trusted = {key_id(k): k for k in trusted_keys}
    key = trusted.get(str(claims.get("kid")))
    if key is None:
        raise ApprovalRefused(f"approval signed by an untrusted key id {claims.get('kid')}")
    alg = _algorithm(key)
    claimed = claims.get("alg")
    if (claimed is not None and claimed != alg) or (claimed is None and alg != "Ed25519"):
        raise ApprovalRefused(f"approval algorithm {claimed} does not match the trusted key ({alg})")
    try:
        if alg == "Ed25519":
            key.verify(sig, payload)
        elif alg == "ES256":
            key.verify(sig, payload, ec.ECDSA(hashes.SHA256()))  # DER-encoded ECDSA signature
        else:
            key.verify(sig, payload, padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature:
        raise ApprovalRefused("approval signature invalid") from None
    if claims.get("v") != APPROVAL_VERSION:
        raise ApprovalRefused("unsupported approval version")
    t = int(time.time() if now is None else now)
    if t < int(claims.get("nbf", 0)):
        raise ApprovalRefused("approval not yet valid")
    if t > int(claims.get("exp", 0)) + grace_seconds:
        raise ApprovalRefused("approval expired")
    return claims


class ReplayStore:
    """Records approval ids (jti). ``consume`` must be atomic: True the first time, False on every reuse."""

    def consume(self, jti: str, expires: int, now: int) -> bool:  # pragma: no cover - interface
        raise NotImplementedError


class InMemoryReplayStore(ReplayStore):
    """For a single signing process only. A CA with several signing nodes needs SqlReplayStore."""

    def __init__(self):
        self._used: dict[str, int] = {}
        self._lock = threading.Lock()

    def consume(self, jti: str, expires: int, now: int) -> bool:
        with self._lock:
            if len(self._used) > 1024:
                self._used = {k: v for k, v in self._used.items() if v >= now}
            if jti in self._used:
                return False
            self._used[jti] = expires
            return True


class SqlReplayStore(ReplayStore):
    """Shared store over a DB-API connection factory (psycopg, PyMySQL, sqlite3, ...), same table as the Java SDK.

    ``connect`` returns a new DB-API connection; ``integrity_error`` is the driver's IntegrityError class;
    ``paramstyle`` is "%s" (psycopg, PyMySQL) or "?" (sqlite3). Any error other than a duplicate key is raised, and
    SigningGuard then refuses to sign.
    """

    def __init__(self, connect, integrity_error: type[Exception], *, table: str = "leaf_checker_used_approval",
                 node: str = "", paramstyle: str = "%s"):
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,62}(\.[A-Za-z_][A-Za-z0-9_]{0,62})?", table):
            raise ValueError("invalid table name")
        self.connect, self.integrity_error, self.table, self.node, self.p = connect, integrity_error, table, node[:128], paramstyle

    def consume(self, jti: str, expires: int, now: int) -> bool:
        p = self.p
        sql = f"INSERT INTO {self.table} (jti, expires_at, used_at, used_by) VALUES ({p}, {p}, {p}, {p})"  # nosec B608 - validated name
        conn = self.connect()
        try:
            cur = conn.cursor()
            cur.execute(sql, (jti, int(expires), int(now), self.node))
            conn.commit()
            return True
        except self.integrity_error:
            conn.rollback()
            return False
        finally:
            conn.close()


class SigningGuard:
    """CA-side gate: verify the approval, bind it to exactly what is about to be signed, and use it once."""

    _JTI = re.compile(r"[A-Za-z0-9._:-]{1,128}")

    def __init__(self, trusted_keys: Iterable, allowed_activations: Iterable[str] = ("PRODUCTION",),
                 replay: ReplayStore | None = None, clock=time.time):
        self.keys = list(trusted_keys)
        if not self.keys:
            raise ValueError("no approval keys")
        for k in self.keys:
            _algorithm(k)
        self.allowed = set(allowed_activations)
        self.replay = replay or InMemoryReplayStore()
        self.clock = clock

    def check(self, token: str, tbs: bytes, artifact_type: str, signer_cert_sha256: str, profile_id: str) -> dict:
        c = verify_approval(token, self.keys, self.clock())

        def require(ok: bool, why: str):
            if not ok:
                raise ApprovalRefused(why)

        require(hashlib.sha256(tbs).hexdigest() == c.get("tbsSha256"), "TBS bytes differ from the approved TBS")
        require(artifact_type == c.get("artifactType"), "artifact type differs from approval")
        require(signer_cert_sha256.lower() == str(c.get("signerCertSha256", "")).lower(), "signer differs from approval")
        require(c.get("phase") == "PRE_SIGN", "approval is not a PRE_SIGN approval")
        require(profile_id == c.get("profileId"), "profile differs from approval")
        require(c.get("activation") in self.allowed, f"profile activation {c.get('activation')} not accepted by this CA")
        require(bool(self._JTI.fullmatch(str(c.get("jti", "")))), "approval has no valid jti (single-use id)")
        return c

    def check_and_consume(self, token: str, tbs: bytes, artifact_type: str, signer_cert_sha256: str, profile_id: str) -> dict:
        """Call immediately before signing. Raises ApprovalRefused unless signing may proceed, exactly once."""
        c = self.check(token, tbs, artifact_type, signer_cert_sha256, profile_id)
        try:
            first = self.replay.consume(c["jti"], int(c["exp"]), int(self.clock()))
        except Exception as e:  # fail closed
            raise ApprovalRefused(f"approval replay store unavailable; refusing to sign ({type(e).__name__})") from e
        if not first:
            raise ApprovalRefused(f"approval {c['jti']} was already used to sign")
        return c
