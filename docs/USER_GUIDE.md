# Leaf Checker user guide

This guide is for the people who work with Leaf Checker day to day:

- **PKI operations** staff, who keep issuance running;
- **RA and validation officers**, who see held orders;
- **compliance staff and auditors**, who need the evidence.

Installation is in [INSTALLATION_AND_USAGE.md](INSTALLATION_AND_USAGE.md). Connecting a CA is in
[INTEGRATION_GUIDE.md](INTEGRATION_GUIDE.md). Architecture and internals are in
[SOFTWARE_DOCUMENTATION.md](SOFTWARE_DOCUMENTATION.md).

## 1. What Leaf Checker does for you

Your CA asks Leaf Checker before each signature: *"Is this exact certificate (or CRL, or OCSP response) allowed under
our profile?"*. It also asks again after signing, before anything leaves the CA.

- **PASS**: the CA may sign. It receives a one-time **approval** bound to those exact bytes.
- **FAIL**: a rule is broken. The CA holds the order, and nothing is signed.
- **INDETERMINATE**: a check could not be completed, for example because the lint engine is down or context is
  missing. The CA holds the order.

Leaf Checker never signs anything and never holds a CA key. It fails closed: if anything is uncertain, issuance waits.

## 2. Reading a decision

Every decision has a **decision ID**: your CA records it with the order, and the audit log holds the full record.

| Field | What it tells you |
|---|---|
| `verdict` | PASS, FAIL or INDETERMINATE |
| `signingPermitted` | `true` only for a PRE_SIGN PASS with an approval |
| `holdReasons` | Short reasons, e.g. `verdict FAIL`, `profile activation UNAVAILABLE is not enabled` |
| `findings[]` | Each problem: `ruleId`, `severity`, `blocking`, `message`, `field`; `engine` shows whether it came from Leaf Checker's own rules (`native`) or an external linter |
| `checks[]` | Every rule that ran, with its status and the standard it comes from (`source`, `section`) |
| `profile` | Profile ID and revision, and its activation (`PRODUCTION`, `UNAVAILABLE`, `SYNTHETIC_DEMO`) |
| `policy` | Policy version and SHA-256: exactly which rule set decided |

Only `blocking: true` findings cause a FAIL. Warnings and notices are recorded for review, but do not stop issuance.

## 3. An order is held: what to do

| What you see | Usual cause | Who acts | Action |
|---|---|---|---|
| FAIL with `VALIDITY-*` (e.g. validity too long) | CA template or product setting | PKI operations | Fix the CA certificate template; reissue the request |
| FAIL with `TLS-SAN-*`, `SMIME-MAILBOX-*`, "internal domain name", "valid TLD" | The requested name cannot appear in a public certificate (typo, internal name, reserved domain) | RA officer | Correct the order with the customer |
| FAIL with `LINK-ISSUER-*` | The CA signing the request is not in the approved bundle, or is not authorised for that profile | PKI operations | Check that the CA uses the right issuing CA and profile; update the bundle after a CA change ([INSTALLATION_AND_USAGE.md](INSTALLATION_AND_USAGE.md) C10) |
| FAIL with `CT-SCT-VERIFIED` | Final certificate without enough valid SCTs, or an outdated CT log list | PKI operations | Check the CT submission step; update the log list ([CT_LOG_LIST.md](CT_LOG_LIST.md)) |
| FAIL with an `ENGINE:external-engine/...` finding you believe is wrong | Possible linter false positive | Policy authority | Do not bypass. Record a reviewed, time-limited `engineWaivers` entry in a new policy version |
| INDETERMINATE, "engine unavailable" or "timeout" | The lint engine is down or overloaded | PKI operations | See the alerts and [RUNBOOK.md](RUNBOOK.md). Held orders can be retried once it is back |
| INDETERMINATE, "required context … unavailable" | The CA did not send required context (e.g. the previous CRL number, or the precertificate) | CA integration owner | Fix the integration ([INTEGRATION_GUIDE.md](INTEGRATION_GUIDE.md) §2) |
| `profile activation UNAVAILABLE` | New profile without recorded evidence or review | Policy authority | Complete `authorize` and `verify` (Part C6–C7) |
| HTTP 401/403 in the CA log | Wrong token or missing role | PKI operations | Check the client entry in the service configuration |
| Signed but **quarantined** (POST_SIGN FAIL) | The signed artifact differs from what was approved, or a post-sign check failed | PKI operations + compliance | Do not release it. Investigate it as an incident, and revoke if it was ever distributed |

## 4. Finding a decision in the audit log

Every decision is one line in the audit file (`NIXI_LINT_AUDIT_FILE`, `/audit/decisions.jsonl` by default), also
written to the service log under the `AUDIT` logger.

```bash
grep '"decisionId":"4e5b5b24-7cd3-4fb4-b58a-40411139a291"' /audit/decisions.jsonl | python3 -m json.tool
```

The record contains:

- who asked (`caller`);
- the profile and policy SHA-256;
- the artifact, TBS and signer hashes;
- the failed checks and finding IDs;
- the external engine versions;
- whether an approval was issued.

It does **not** contain the certificate itself. Keep that in the CA's database, linked by the decision ID.

### Is the audit log intact?

Each record carries a sequence number and the SHA-256 of the previous record, so a deleted, edited, inserted or
reordered record is detectable:

```bash
docker compose -f deploy/docker-compose.yml exec lint java -jar /app/tools/leaf-checker-cli.jar audit-verify --file /audit/decisions.jsonl
```

Exit code 0 and `"intact": true` mean the chain is unbroken. Run it monthly and before an audit, and keep the output.

If the service ever refuses to start because the audit file "ends with an incomplete record" (power loss during a
write):

1. Move the file aside.
2. Run `audit-verify` on it and keep the report.
3. Start the service; it begins a new file.

Never edit an audit file.

## 5. Routine tasks

| When | Task | How |
|---|---|---|
| Daily | Check the dashboard and alerts | `deploy/monitoring` (Grafana dashboard, Prometheus rules) |
| Weekly | Update the CT log list | `scripts/update-ct-log-list.sh` (scheduled), then reload the policy |
| Monthly | Verify the audit chain; review FAIL trends per profile | `audit-verify`; dashboard "FAIL decisions by profile" |
| On CA changes (new issuing CA, root renewal, new product) | Update the bundle or profiles, dry run, evidence, review | [INSTALLATION_AND_USAGE.md](INSTALLATION_AND_USAGE.md) C10 |
| On a CA/B Forum or root-program change | Install the Leaf Checker release that encodes it; re-run your sample issuance | Release notes; [RELEASE_AND_DELIVERY.md](RELEASE_AND_DELIVERY.md) |
| Yearly, or by key policy | Rotate the approval key | [HSM.md](HSM.md#key-rotation) |

See the profile status at any time:

```bash
python3 scripts/policy-admin.py status --policy /srv/leaf-checker/policy
```

## 6. Evidence for auditors

| Question | Evidence |
|---|---|
| Was every certificate linted before signing? | CA issuance records with PRE_SIGN `decisionId`s, and the matching audit records with `approvalIssued: true` |
| Against which rules? | `policySha256` in each record; the policy directory in version control at that SHA |
| Was the log tampered with? | `audit-verify` reports; copies in your write-once log store |
| Who approved the profiles and on what basis? | `authorization` and `verification` blocks in each profile (evidence references, approver, review), from `policy-admin.py` |
| Was the approval key protected? | HSM key attributes and the start-up log line `approval key loaded from HSM` ([HSM.md](HSM.md)) |
| Could an approval be reused? | The CA's replay store records ([APPROVAL_REPLAY_STORE.md](APPROVAL_REPLAY_STORE.md)) |
