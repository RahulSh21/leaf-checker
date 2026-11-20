# leaf-checker CLI

`java -jar lint-cli/target/lint-cli-0.1.0-all.jar <command>`. JSON goes to stdout, diagnostics to stderr.

Exit codes: `0` PASS (or success), `10` FAIL, `11` INDETERMINATE, `12` approval invalid, `2` usage error,
`3` request rejected (4xx), `4` service unavailable / I/O error.

```bash
# Remote: pre-sign lint of a precertificate TBS, requesting an approval
java -jar lint-cli-0.1.0-all.jar lint --server https://lint.internal --token-file /run/secrets/lint.token \
  --in precert.tbs.der --type PRECERTIFICATE --phase PRE_SIGN --profile synthetic-demo-tls-server-dv \
  --signer-sha256 "$(cat issuing-g2.sha256)" --request-approval --summary > decision.json
```

```bash
# Post-sign lint of the signed certificate before release (binds to the approval and links the precertificate)
java -jar lint-cli-0.1.0-all.jar lint --server https://lint.internal --token-file /run/secrets/lint.token \
  --in cert.der --type CERTIFICATE --phase POST_SIGN --profile synthetic-demo-tls-server-dv \
  --precert precert.der --approval-file approval.token
```

```bash
# OCSP response (TBS ResponseData) about a target certificate; CRL with the previous CRL number
java -jar lint-cli-0.1.0-all.jar lint --server … --in ocsp.tbs.der --type OCSP_RESPONSE --phase PRE_SIGN \
  --profile synthetic-demo-ocsp-response --target-cert cert.der
```

```bash
java -jar lint-cli-0.1.0-all.jar lint --server … --in crl.tbs.der --type CRL --phase PRE_SIGN \
  --profile synthetic-demo-subscriber-crl --previous-crl-number 6
```

```bash
# Local in-process engine (no approvals usable by a CA); catalog views
java -jar lint-cli-0.1.0-all.jar lint --local --policy deploy/policy --engine http://127.0.0.1:8080 --allow-synthetic …
```

```bash
java -jar lint-cli-0.1.0-all.jar profiles --local --policy deploy/policy
```

```bash
java -jar lint-cli-0.1.0-all.jar rules --server https://lint.internal --token-file …
```

```bash
# CA-side approval check against the exact TBS bytes
java -jar lint-cli-0.1.0-all.jar verify-approval --approval-file approval.token --public-key approval.pub.pem \
  --tbs precert.tbs.der --type PRECERTIFICATE --signer-sha256 <hex> --profile synthetic-demo-tls-server-dv
```

## Recorded run (2026-11-20, against the compose stack with real lint engine)

```
tls-precert-valid      PASS          signingPermitted=true  blocking=0 indeterminate=0   exit 0
tls-precert-400-days   FAIL          signingPermitted=false blocking=5 indeterminate=0   exit 10
tls-precert-not-der    FAIL          signingPermitted=false blocking=1 indeterminate=0   exit 10
subscriber-crl (no previous CRL number) INDETERMINATE signingPermitted=false             exit 11
```

The blocking findings for the 400-day case keep the original engine IDs and versions:
`certlint v1.8.6 "BR certificates must be 200 days in validity or less"`,
`linter-b v0.13.3 cabf.serverauth.certificate_validity_period_exceeds_200_days`,
`linter-a v3.7.3 e_server_cert_valid_time_longer_than_200_days` and `e_tls_server_cert_valid_time_longer_than_398_days`,
plus the native `VALIDITY-MAX`.

Synthetic fixtures for these examples come from
`java -jar reference-ca/target/reference-ca-0.1.0-all.jar gen-fixtures --keys deploy/demo/keys --out build/fixtures`.
