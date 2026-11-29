#!/usr/bin/env python3
"""Generates docs/COVERAGE_MATRIX.md and docs/REQUIREMENTS_MATRIX.md from the policy snapshot and the rule catalog.

    java -jar lint-cli/target/lint-cli-0.1.0-all.jar rules --local --policy deploy/policy > build/rules.json
    java -jar lint-cli/target/lint-cli-0.1.0-all.jar profiles --local --policy deploy/policy > build/profiles.json
    python3 scripts/gen-matrices.py build/rules.json build/profiles.json
"""
import json, sys, os
rules = json.load(open(sys.argv[1]))
profiles = json.load(open(sys.argv[2]))
root = os.path.join(os.path.dirname(__file__), "..")
overlays = {}
for f in sorted(os.listdir(os.path.join(root, "deploy/policy/overlays"))):
    o = json.load(open(os.path.join(root, "deploy/policy/overlays", f)))
    overlays[o["id"]] = o
rule_by_id = {r["id"]: r for r in rules["rules"]}

def src(s):
    return f'{s["document"]} {s["revision"]}' + (f' §{s["section"]}' if s.get("section") else "") + (f' (eff. {s["effective"]})' if s.get("effective") else "") + f' [{s["verification"]}]'

def esc(x):
    return str(x).replace("|", "\\|").replace("\n", " ")

out = []
out.append("# Profile coverage matrix\n")
out.append(f'Generated from policy `{profiles["policyVersion"]}` (sha256 `{profiles["policySha256"]}`) by `scripts/gen-matrices.py`. '
           "Authorization status and implementation status are independent; activation is PRODUCTION only when the issuer is "
           "AUTHORIZED for the exact profile **and** implementation is VERIFIED. No NIXI profile meets that today.\n")
out.append("## Summary\n")
out.append("| Profile | Family | Trust program | Types / phases | Authorization | Implementation | Activation | Native bindings | Required engines |")
out.append("|---|---|---|---|---|---|---|---|---|")
for p in sorted(profiles["profiles"], key=lambda x: x["id"]):
    n = len(p["ruleBindings"])
    eng = "; ".join(f'{e["engine"]}:{e["profile"]}' + (f'/{e["precertProfile"]}' if e.get("precertProfile") else "") + f' [{", ".join(sorted(e["requiredLinters"]))}]' for e in p["engines"]) or "none"
    out.append(f'| `{p["id"]}`@{p["revision"]} | {p["family"]} | {p["trustProgram"]} | {", ".join(p["artifactTypes"])} / {", ".join(p["phases"])} | '
               f'{p["authorization"]["status"]} | {p["implementation"]["status"]} | **{p["activation"]}** | {n} | {esc(eng)} |')
out.append("\n## Per-profile detail\n")
for p in sorted(profiles["profiles"], key=lambda x: x["id"]):
    out.append(f'### `{p["id"]}` — {esc(p["title"])}\n')
    out.append(f'- Trust hierarchy: {esc(p["trustHierarchy"])}')
    out.append(f'- Authorized issuer: {esc(p["authorizedIssuer"])}' + (f' (bundle `{p["issuerBundle"]["id"]}` digest `{p["issuerBundle"]["digest"][:16]}…`)' if p.get("issuerBundle") else " (no approved issuer bundle)"))
    out.append(f'- Policy OIDs: {", ".join(f"`{o}`" for o in p["policyOids"]) or "none"} — status: {esc(p["policyOidStatus"])}')
    out.append(f'- Phases: {", ".join(p["phases"])}; artifact types: {", ".join(p["artifactTypes"])}')
    out.append(f'- Overlays: {", ".join(f"`{o}`" for o in p["overlays"])}')
    out.append("- Governing sources:")
    for s in p["governingSources"]:
        out.append(f'  - {esc(src(s))}')
    out.append(f'- Authorization: **{p["authorization"]["status"]}**')
    for e in p["authorization"]["evidence"]:
        out.append(f'  - evidence: {esc(e)}')
    for e in p["authorization"]["missingEvidence"]:
        out.append(f'  - MISSING: {esc(e)}')
    out.append(f'- Implementation: **{p["implementation"]["status"]}** — {esc(p["implementation"]["notes"])}')
    for g in p["implementation"]["gaps"]:
        out.append(f'  - gap: {esc(g)}')
    out.append("- Obligations requiring evidence outside the linter: " + ("; ".join(esc(x) for x in p["externalEvidence"]) or "none listed"))
    out.append("")

out.append("## Out of scope or not implemented\n")
out.append("| Item | Source | Status |")
out.append("|---|---|---|")
for c in [
    ("DSC and eSign (CCA India) certificates", "CCA IOG / eSign guidelines", "Out of scope for this product (TLS, EV, code signing, S/MIME, CT only)"),
    ("Cross-certificates and TLS/S-MIME specific subordinate CA profiles", "BR 7.1.2.2, 7.1.2.10; SBR 7.1.2.2", "Only the generic RFC 5280 CA profile is encoded natively; the engine checks rfc5280_subordinate"),
    ("Onion domain names in EV certificates", "EVG Appendix B / BR Appendix C", "EV profile rejects wildcards except .onion; onion validation evidence is external"),
    ("CT log submission and log inclusion proofs", "RFC 6962 4.5/4.6, Chrome CT policy", "SCT signatures and log states are verified; inclusion (audit) proofs are not fetched"),
    ("Mozilla / Apple / Microsoft root-program specific rules", "Root store policies", "Not encoded beyond what the BRs and linters check"),
    ("Code-signing signing-service and key-protection obligations", "CSBR 6.2.7", "Process obligations, external evidence"),
]:
    out.append(f"| {c[0]} | {c[1]} | {c[2]} |")
open(os.path.join(root, "docs/COVERAGE_MATRIX.md"), "w").write("\n".join(out) + "\n")

# ---------------------------------------------------------------- requirements matrix
r = ["# Requirement-to-rule matrix\n",
     f'Generated from policy `{rules["policyVersion"]}` by `scripts/gen-matrices.py`. Each row is one overlay binding: a requirement from one source revision bound to one stable rule ID, with its severity (ERROR/FATAL = blocking, WARNING = non-blocking), effective window and time basis. `[VERIFIED_TEXT]` = checked against the source text for this release; `[UNVERIFIED]` = cited from knowledge or a search snippet and must be re-verified.\n']
for oid, o in overlays.items():
    r.append(f'## Overlay `{oid}` — {esc(o["title"])}\n')
    r.append(f'Source: {esc(src(o["source"]))}. Applies to trust programs: {", ".join(o["appliesToTrustPrograms"])}.\n')
    r.append("| Section | Requirement | Rule ID | Severity | Effective (basis) | Parameters | Tests |")
    r.append("|---|---|---|---|---|---|---|")
    for b in o["bindings"]:
        rd = rule_by_id[b["rule"]]
        eff = f'{b["effectiveFrom"] or "—"} → {b["effectiveUntil"] or "—"} ({b["basis"] or rd["effectiveDateBasis"]})'
        params = esc(json.dumps(b["params"], separators=(",", ":")))
        if len(params) > 160:
            params = params[:157] + "…"
        tests = "<br>".join(t.split(".")[-1] for t in rd["tests"])
        r.append(f'| {esc(b["section"] or "")} | {esc(rd["title"])}' + (f' — _{esc(b["note"])}_' if b.get("note") else "") +
                 f' | `{b["rule"]}` | {b["severity"]} | {eff} | `{params}` | {tests} |')
    r.append("")
r.append("## Rule catalog\n")
r.append("| Rule ID | Title | Types | Phases | Required context | Default sources |")
r.append("|---|---|---|---|---|---|")
for rd in rules["rules"]:
    r.append(f'| `{rd["id"]}` | {esc(rd["title"])} | {", ".join(rd["artifactTypes"])} | {", ".join(rd["phases"])} | {", ".join(rd["requiredContext"]) or "—"} | '
             + "; ".join(esc(src(s)) for s in rd["sources"]) + " |")
r.append("\n## Obligations that require evidence outside the linter\n")
r.append("These cannot be decided from artifact bytes; the linter never reports them as satisfied.\n")
seen = []
for p in sorted(profiles["profiles"], key=lambda x: x["id"]):
    for e in p["externalEvidence"]:
        if e not in seen:
            seen.append(e)
for e in seen + ["Issuer authorization for each exact profile (CCA licence / CPS approval / root program inclusion)",
                 "CT log list (log identity, state, SCT signature verification)", "Revocation status completeness against the CA database",
                 "Key generation, HSM custody and ceremony evidence", "Audit reports (WebTrust/ETSI/CCA compliance audit)"]:
    r.append(f"- {esc(e)}")
open(os.path.join(root, "docs/REQUIREMENTS_MATRIX.md"), "w").write("\n".join(r) + "\n")
print("wrote docs/COVERAGE_MATRIX.md and docs/REQUIREMENTS_MATRIX.md")
