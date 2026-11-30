#!/usr/bin/env python3
"""Leaf Checker policy administration: issuer bundles and production profiles.

Subcommands
  bundle     Build bundles/<id>/ from your CA certificates (PEM or DER) described in a JSON spec. Checks that every
             CA certificate is a CA, that every non-root certificate chains to a root in the bundle, and prints the
             SHA-256 fingerprints so they can be confirmed out of band with the certificate owner. Registers the bundle
             in manifest.json and re-pins its digest in every profile that references it.
  profile    Create a profile from a template profile (one of the shipped synthetic-demo-* profiles), bound to your bundle
             (or self-signed for a root certificate). New profiles start as EVIDENCE_MISSING / IMPLEMENTED_UNVERIFIED,
             so they cannot produce approvals until the next two steps are done.
  authorize  Record the issuer authorization evidence (root program inclusion / audit / CP-CPS approval) -> AUTHORIZED.
  verify     Record the independent review of the profile's rules against your approved profile specification -> VERIFIED.
  status     Show every profile with its bundle, authorization, implementation and resulting activation.

Every change bumps policyVersion (or use --policy-version). Validate with:
  java -jar lint-cli/target/lint-cli-0.1.0-all.jar profiles --local --policy <dir>

Only the Python standard library and the openssl command are required.
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROLES = ("ROOT", "INTERMEDIATE", "CROSS", "OCSP_RESPONDER", "PRECERT_SIGNING")
CA_ROLES = ("ROOT", "INTERMEDIATE", "CROSS", "PRECERT_SIGNING")
MISSING_EVIDENCE = [
    "Approved CP/CPS revision listing this exact profile (profile ID, revision, effective date)",
    "Approved certificate profile specification for this profile (field-by-field)",
    "Issuer authorization record binding the issuing CA certificate(s) in the bundle to this profile",
    "Independent verification report of this profile's rule set against the approved specification",
]


def die(msg):
    print("error: " + msg, file=sys.stderr)
    sys.exit(2)


def openssl(*args, data=None):
    r = subprocess.run(["openssl", *args], input=data, capture_output=True)
    if r.returncode != 0:
        raise RuntimeError(r.stderr.decode(errors="replace").strip())
    return r.stdout


def to_der(path):
    raw = open(path, "rb").read()
    if b"-----BEGIN" in raw:
        if raw.count(b"-----BEGIN CERTIFICATE-----") != 1:
            die(path + ": expected exactly one PEM certificate")
        return openssl("x509", "-outform", "DER", data=raw)
    openssl("x509", "-inform", "DER", "-noout", data=raw)  # validates
    return raw


def cert_info(der):
    text = openssl("x509", "-inform", "DER", "-noout", "-subject", "-issuer", "-dates", "-ext", "basicConstraints",
                   "-nameopt", "RFC2253", data=der).decode()
    info = {"subject": re.search(r"^subject=(.*)$", text, re.M).group(1).strip(),
            "issuer": re.search(r"^issuer=(.*)$", text, re.M).group(1).strip(),
            "notBefore": re.search(r"^notBefore=(.*)$", text, re.M).group(1).strip(),
            "notAfter": re.search(r"^notAfter=(.*)$", text, re.M).group(1).strip(),
            "ca": "CA:TRUE" in text}
    return info


def slug(s):
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")[:60] or "cert"


def load_json(p):
    with open(p) as f:
        return json.load(f)


def save_json(p, d, compact_bundle_ref=False):
    s = json.dumps(d, indent=2)
    if compact_bundle_ref and d.get("issuerBundle"):
        b = d["issuerBundle"]
        s = s.replace(json.dumps(b, indent=2).replace("\n", "\n  "), '{"id": "%s", "digest": "%s"}' % (b["id"], b["digest"]))
    with open(p, "w") as f:
        f.write(s + "\n")


def bump(policy, version):
    m = load_json(os.path.join(policy, "manifest.json"))
    m["policyVersion"] = version or datetime.datetime.now(datetime.timezone.utc).strftime("%Y.%m.%d-%H%M%S")
    save_json(os.path.join(policy, "manifest.json"), m)
    return m["policyVersion"]


def pin(policy, bundle_id, digest):
    n = 0
    pdir = os.path.join(policy, "profiles")
    for f in sorted(os.listdir(pdir)):
        p = os.path.join(pdir, f)
        d = load_json(p)
        if d.get("issuerBundle") and d["issuerBundle"].get("id") == bundle_id and d["issuerBundle"].get("digest") != digest:
            d["issuerBundle"]["digest"] = digest
            save_json(p, d, compact_bundle_ref=True)
            n += 1
    return n


# ------------------------------------------------------------------------------------------------ bundle
def cmd_bundle(a):
    spec = load_json(a.spec)
    bid = spec["id"]
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,62}", bid):
        die("bundle id must be lower-case letters, digits and '-'")
    base = os.path.dirname(os.path.abspath(a.spec))
    out = os.path.join(a.policy, "bundles", bid)
    entries, ders = [], {}
    for c in spec["certificates"]:
        if c.get("role") not in ROLES:
            die("%s: role must be one of %s" % (c.get("name"), ", ".join(ROLES)))
        der = to_der(os.path.join(base, c["file"]))
        info = cert_info(der)
        sha = hashlib.sha256(der).hexdigest()
        if sha in ders:
            die("duplicate certificate: " + c["file"])
        if c["role"] in CA_ROLES and not info["ca"]:
            die("%s has role %s but basicConstraints cA is not TRUE" % (c["file"], c["role"]))
        if c["role"] == "ROOT" and info["subject"] != info["issuer"]:
            die("%s has role ROOT but is not self-issued (subject != issuer); use INTERMEDIATE or CROSS" % c["file"])
        ders[sha] = der
        entries.append((c, der, info, sha))

    # chain check: every non-root certificate must verify up to a ROOT in this bundle
    with tempfile.TemporaryDirectory() as t:
        roots = os.path.join(t, "roots.pem")
        inter = os.path.join(t, "inter.pem")
        with open(roots, "wb") as fr, open(inter, "wb") as fi:
            for c, der, info, sha in entries:
                pem = openssl("x509", "-inform", "DER", data=der)
                (fr if c["role"] == "ROOT" else fi).write(pem)
        if not any(c["role"] == "ROOT" for c, *_ in entries):
            die("the bundle needs at least one ROOT (the self-signed root your hierarchy chains to)")
        for c, der, info, sha in entries:
            if c["role"] == "ROOT":
                continue
            leaf = os.path.join(t, "leaf.pem")
            open(leaf, "wb").write(openssl("x509", "-inform", "DER", data=der))
            try:
                openssl("verify", "-no_check_time", "-purpose", "any", "-CAfile", roots, "-untrusted", inter, leaf)
            except RuntimeError as e:
                if not a.allow_unchained:
                    die("%s does not chain to a ROOT in the bundle: %s (add the missing issuer, or pass --allow-unchained)" % (c["file"], e))
                print("warning: %s does not chain to a ROOT in the bundle" % c["file"], file=sys.stderr)

    if os.path.isdir(out):
        if not a.replace:
            die(out + " exists; pass --replace to rebuild it")
        shutil.rmtree(out)
    os.makedirs(out)
    certs = []
    print("\nConfirm these fingerprints out of band with each certificate's owner before activating any profile:\n")
    print("%-14s %-64s %s" % ("role", "SHA-256 (DER)", "subject"))
    for c, der, info, sha in entries:
        fname = slug(c.get("name") or info["subject"]) + ".der"
        while os.path.exists(os.path.join(out, fname)):
            fname = fname[:-4] + "-1.der"
        open(os.path.join(out, fname), "wb").write(der)
        certs.append({"name": c.get("name") or info["subject"], "file": fname, "sha256": sha, "role": c["role"],
                      "authorizedProfiles": sorted(c.get("authorizedProfiles", [])),
                      "issuanceNotBefore": c.get("issuanceNotBefore"), "issuanceNotAfter": c.get("issuanceNotAfter")})
        print("%-14s %s %s\n%14s valid %s .. %s" % (c["role"], sha, info["subject"], "", info["notBefore"], info["notAfter"]))
    bundle = {"id": bid, "version": spec.get("version", "1"), "synthetic": False,
              "description": spec.get("description", ""), "certificates": certs}
    with open(os.path.join(out, "bundle.json"), "w") as f:
        json.dump(bundle, f, indent=2)
        f.write("\n")
    digest = hashlib.sha256(open(os.path.join(out, "bundle.json"), "rb").read()).hexdigest()
    m = load_json(os.path.join(a.policy, "manifest.json"))
    rel = "bundles/" + bid
    if rel not in m["bundles"]:
        m["bundles"].append(rel)
        save_json(os.path.join(a.policy, "manifest.json"), m)
    n = pin(a.policy, bid, digest)
    v = bump(a.policy, a.policy_version)
    print("\nbundle %s written (%d certificates), digest %s; %d profile(s) re-pinned; policyVersion %s" % (bid, len(certs), digest, n, v))


# ------------------------------------------------------------------------------------------------ profile
def cmd_profile(a):
    pdir = os.path.join(a.policy, "profiles")
    tpath = os.path.join(pdir, a.template + ".json")
    if not os.path.exists(tpath):
        die("template %s not found in %s (use one of the shipped synthetic-demo-* profiles)" % (a.template, pdir))
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{2,80}", a.id):
        die("profile id must be lower-case letters, digits and '-'")
    if a.id.startswith("synthetic-demo-"):
        die("the synthetic-demo- prefix is reserved for the demo hierarchy")
    dest = os.path.join(pdir, a.id + ".json")
    if os.path.exists(dest) and not a.replace:
        die(dest + " exists; pass --replace to overwrite")
    p = load_json(tpath)
    p["id"] = a.id
    p["revision"] = a.revision
    p["title"] = a.title
    p["trustProgram"] = a.trust_program
    p["trustHierarchy"] = a.hierarchy
    p["authorizedIssuer"] = a.issuer
    if a.self_signed:
        if p.get("issuerResolution") != "SELF_SIGNED":
            die("--self-signed only applies to the root-ca template")
        p["issuerBundle"] = None
    else:
        if not a.bundle:
            die("--bundle is required (or --self-signed for a root certificate profile)")
        bj = os.path.join(a.policy, "bundles", a.bundle, "bundle.json")
        if not os.path.exists(bj):
            die("bundle %s not found; create it first with: policy-admin.py bundle" % a.bundle)
        p["issuerBundle"] = {"id": a.bundle, "digest": hashlib.sha256(open(bj, "rb").read()).hexdigest()}
        p["issuerResolution"] = "BUNDLE"
        listed = [c for c in load_json(bj)["certificates"] if a.id in c.get("authorizedProfiles", [])]
        if not listed:
            print("warning: no certificate in bundle %s lists %s in authorizedProfiles: every request will FAIL with NOT_AUTHORIZED "
                  "until you add it to the bundle spec and rebuild the bundle" % (a.bundle, a.id), file=sys.stderr)
    if a.policy_oid:
        p["policyOids"] = sorted(set(p.get("policyOids", []) + a.policy_oid))
    p["authorization"] = {"status": "EVIDENCE_MISSING", "evidence": [], "missingEvidence": MISSING_EVIDENCE}
    p["implementation"] = {"status": "IMPLEMENTED_UNVERIFIED", "notes": "Created from template %s by policy-admin.py" % a.template,
                           "gaps": ["Not yet reviewed against the approved profile specification"]}
    for w in p.get("engineWaivers", []):
        w["approvedBy"] = "PENDING: requires sign-off by the CA's policy authority"
    # trust-program compatibility of the template's overlays
    bad = []
    for oid in p["overlays"]:
        o = load_json(os.path.join(a.policy, "overlays", oid + ".json"))
        if a.trust_program not in o["appliesToTrustPrograms"]:
            bad.append("%s (applies to %s)" % (oid, ", ".join(o["appliesToTrustPrograms"])))
    if bad:
        die("trust program %s is not accepted by these overlays of the template: %s" % (a.trust_program, "; ".join(bad)))
    save_json(dest, p, compact_bundle_ref=True)
    m = load_json(os.path.join(a.policy, "manifest.json"))
    rel = "profiles/%s.json" % a.id
    if rel not in m["profiles"]:
        m["profiles"].append(rel)
        save_json(os.path.join(a.policy, "manifest.json"), m)
    v = bump(a.policy, a.policy_version)
    print("profile %s created from %s (EVIDENCE_MISSING / IMPLEMENTED_UNVERIFIED -> UNAVAILABLE); policyVersion %s" % (a.id, a.template, v))


def edit_profile(a, fn):
    path = os.path.join(a.policy, "profiles", a.id + ".json")
    if not os.path.exists(path):
        die("profile %s not found" % a.id)
    p = load_json(path)
    fn(p)
    save_json(path, p, compact_bundle_ref=True)
    v = bump(a.policy, a.policy_version)
    act = activation(p)
    print("profile %s: authorization %s, implementation %s -> activation %s; policyVersion %s"
          % (a.id, p["authorization"]["status"], p["implementation"]["status"], act, v))


def cmd_authorize(a):
    def fn(p):
        if p.get("issuerResolution") == "UNCONFIGURED":
            die("profile has no issuer bundle; bind one first (policy-admin.py profile --replace --bundle ...)")
        p["authorization"] = {"status": "AUTHORIZED", "evidence": a.evidence, "missingEvidence": []}
        if a.approver:
            for w in p.get("engineWaivers", []):
                w["approvedBy"] = a.approver
    edit_profile(a, fn)


def cmd_verify(a):
    def fn(p):
        p["implementation"] = {"status": "VERIFIED", "notes": "Reviewed: %s" % a.review, "gaps": a.gap or []}
    edit_profile(a, fn)


def activation(p):
    s, i = p["authorization"]["status"], p["implementation"]["status"]
    if s == "SYNTHETIC_DEMO_ONLY":
        return "SYNTHETIC_DEMO"
    return "PRODUCTION" if s == "AUTHORIZED" and i == "VERIFIED" else "UNAVAILABLE"


def cmd_status(a):
    pdir = os.path.join(a.policy, "profiles")
    print("%-44s %-22s %-20s %-24s %s" % ("profile", "bundle", "authorization", "implementation", "activation"))
    for f in sorted(os.listdir(pdir)):
        p = load_json(os.path.join(pdir, f))
        if a.all or not p["id"].startswith(("synthetic-demo-", "nixi-")):
            b = p["issuerBundle"]["id"] if p.get("issuerBundle") else p.get("issuerResolution")
            print("%-44s %-22s %-20s %-24s %s" % (p["id"], b, p["authorization"]["status"], p["implementation"]["status"], activation(p)))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(s):
        s.add_argument("--policy", default="deploy/policy", help="policy directory (default deploy/policy)")
        s.add_argument("--policy-version", help="set policyVersion explicitly (default: UTC timestamp)")

    b = sub.add_parser("bundle", help="build an issuer bundle from a JSON spec")
    common(b)
    b.add_argument("spec", help="bundle spec JSON (see docs/INSTALLATION_AND_USAGE.md)")
    b.add_argument("--replace", action="store_true", help="rebuild an existing bundle")
    b.add_argument("--allow-unchained", action="store_true", help="accept certificates that do not chain to a ROOT in the bundle")
    b.set_defaults(fn=cmd_bundle)

    p = sub.add_parser("profile", help="create a profile from a template")
    common(p)
    p.add_argument("--template", required=True, help="e.g. synthetic-demo-tls-server-ov")
    p.add_argument("--id", required=True, help="new profile id, e.g. exampleca-tls-server-ov")
    p.add_argument("--bundle", help="issuer bundle id")
    p.add_argument("--self-signed", action="store_true", help="root certificate profile (template synthetic-demo-root-ca)")
    p.add_argument("--trust-program", required=True, choices=["PUBLIC_WEBPKI", "PUBLIC_SMIME", "PUBLIC_CODESIGNING", "CCA_INDIA_SSL"])
    p.add_argument("--title", required=True)
    p.add_argument("--hierarchy", required=True, help="e.g. 'Example Root CA R1 > Example Issuing CA G1'")
    p.add_argument("--issuer", required=True, help="the issuing CA this profile is for, e.g. 'Example Issuing CA G1'")
    p.add_argument("--revision", default="1.0")
    p.add_argument("--policy-oid", action="append", help="your CP/CPS OID(s) asserted in certificates (informational)")
    p.add_argument("--replace", action="store_true")
    p.set_defaults(fn=cmd_profile)

    z = sub.add_parser("authorize", help="record issuer authorization evidence -> AUTHORIZED")
    common(z)
    z.add_argument("--id", required=True)
    z.add_argument("--evidence", action="append", required=True, help="evidence reference (repeat), e.g. 'WebTrust BR audit 2026, report ref ...'")
    z.add_argument("--approver", help="policy authority signing off the profile's engine waivers")
    z.set_defaults(fn=cmd_authorize)

    v = sub.add_parser("verify", help="record the independent review -> VERIFIED")
    common(v)
    v.add_argument("--id", required=True)
    v.add_argument("--review", required=True, help="review reference, e.g. 'Profile review PR-12 by <reviewer>, 2026-12-01'")
    v.add_argument("--gap", action="append", help="accepted residual gap (repeat)")
    v.set_defaults(fn=cmd_verify)

    s = sub.add_parser("status", help="list profiles and their activation")
    s.add_argument("--policy", default="deploy/policy")
    s.add_argument("--all", action="store_true", help="include the synthetic-demo-* and nixi-* profiles")
    s.set_defaults(fn=cmd_status)

    a = ap.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
