# Keeping the approval key in an HSM (PKCS#11)

## Why

Leaf Checker signs every PASS decision with its **approval key**, and your CA signs only what an approval covers.
Whoever holds that key can therefore mint approvals. For production it belongs in a hardware security module, just
like your CA keys: the private key is generated inside the HSM, never leaves it, and every signature is made by the
HSM.

Leaf Checker talks to the HSM through **PKCS#11**, using Java's built-in SunPKCS11 provider. No vendor SDK is compiled
in: you mount your HSM vendor's PKCS#11 library and point Leaf Checker at it.

| | |
|---|---|
| **Works with** | Any PKCS#11 token: network HSMs (Thales Luna, Entrust nShield, Utimaco), cloud HSMs (AWS CloudHSM), USB HSMs (YubiHSM 2), cloud-KMS PKCS#11 libraries, and SoftHSM2 for testing. Tested with **SoftHSM2 2.6.1**, both directly and inside the service container |
| **Key types** | **EC P-256 → approvals signed ES256** (recommended), or **RSA 2048+ → RS256**. A software key file may also be Ed25519 (the default for demos) |
| **Key protection** | The service **refuses to start** if the HSM reports the key as extractable or not sensitive, if the PIN is wrong, the alias unknown, or the key weak. It also runs a signing self-test at start-up |
| **While running** | The readiness component `approvalKey` re-tests signing every 30 s. If the HSM session is lost, the instance goes not-ready, and any approval attempt fails closed (INDETERMINATE, no approval) |
| **CA side** | Nothing changes for the verifier. Your CA verifies approvals with the **public key** from `GET /v1/approval-keys`, and the algorithm comes from that key, never from the token |

## Step 1: PKCS#11 configuration file

Create `pkcs11.cfg`. It is read by Java's SunPKCS11 provider, not by Leaf Checker:

```text
name = LeafCheckerHSM
library = /opt/hsm/lib/<vendor PKCS#11 library>.so
slot = <slot id>            # or: slotListIndex = 0  (first slot with a token)
# Keys created through Java must stay in the HSM: sensitive and never extractable.
attributes(*, CKO_PRIVATE_KEY, *) = {
  CKA_TOKEN = true
  CKA_PRIVATE = true
  CKA_SENSITIVE = true
  CKA_EXTRACTABLE = false
}
```

- SunPKCS11 has **no `tokenLabel` keyword**. Address the token with `slot` (the slot ID from your HSM tool, e.g.
  `pkcs11-tool --list-slots`) or `slotListIndex`.
- The `attributes(*, …)` template matters. In testing, `attributes(generate, …)` alone was **not** enough: `keytool`
  stores the key in a second PKCS#11 operation, and without the `*` template the RSA key was created **not
  sensitive**.

Typical library locations (check your vendor's documentation and client version):

| HSM | Typical PKCS#11 library | Notes |
|---|---|---|
| Thales Luna Network HSM | `/usr/safenet/lunaclient/lib/libCryptoki2_64.so` | Luna client configured (`Chrystoki.conf`, NTLS certificates) |
| Entrust nShield | `/opt/nfast/toolkits/pkcs11/libcknfast.so` | Security World and `cknfastrc` present |
| AWS CloudHSM | `/opt/cloudhsm/lib/libcloudhsm_pkcs11.so` | CloudHSM client configured for the cluster |
| Yubico YubiHSM 2 | `/usr/lib/x86_64-linux-gnu/pkcs11/yubihsm_pkcs11.so` | `yubihsm_pkcs11.conf` pointing to the connector |
| SoftHSM2 (testing only) | `/usr/lib/softhsm/libsofthsm2.so` | `SOFTHSM2_CONF` environment variable |

## Step 2: generate the approval key inside the HSM

SunPKCS11 lists a private key only if a certificate object with the same `CKA_ID` exists. `keytool` creates both the
key and a self-signed certificate in one step, and the certificate is only a carrier for the public key. Run this on
a host with the HSM client installed, as the HSM's crypto user:

```bash
keytool -genkeypair -storetype PKCS11 -addprovider SunPKCS11 -providerarg pkcs11.cfg -storepass:file pin.txt \
  -alias leaf-checker-approval-2026 -keyalg EC -groupname secp256r1 -sigalg SHA256withECDSA \
  -dname "CN=Leaf Checker approval key 2026" -validity 3650
```

For RSA, use `-keyalg RSA -keysize 3072 -sigalg SHA256withRSA`. If your HSM policy requires keys to be generated with
the vendor's own tool, do that with `CKA_SENSITIVE=true` and `CKA_EXTRACTABLE=false`. Then create a certificate object
with the same `CKA_ID`; the vendor tools and `pkcs11-tool --write-object --type cert` can do this.

Check the key's attributes:

```bash
pkcs11-tool --module <library> --login --list-objects --type privkey
```

Expected: `Access: sensitive, always sensitive, never extractable, local` (wording varies by tool).

## Step 3: PIN file

Put the crypto-user PIN in a file readable only by the service (mode 0400; in Kubernetes, a Secret). Only the first
line is read.

## Step 4: configure Leaf Checker

| Environment variable | Value |
|---|---|
| `NIXI_LINT_APPROVAL_PKCS11_CONFIG` | path to `pkcs11.cfg` inside the container |
| `NIXI_LINT_APPROVAL_PKCS11_PIN_FILE` | path to the PIN file |
| `NIXI_LINT_APPROVAL_PKCS11_KEY_ALIAS` | the alias from step 2, e.g. `leaf-checker-approval-2026` |
| `NIXI_LINT_APPROVAL_KEY_FILE` | **leave unset**; a file key and an HSM key together are refused |

Mount the vendor library, its client configuration and the PKCS#11 config **read-only**.

**Docker Compose**: add to the `lint` service, for example in `docker-compose.override.yml`:

```yaml
services:
  lint:
    environment:
      NIXI_LINT_APPROVAL_KEY_FILE: ""
      NIXI_LINT_APPROVAL_PKCS11_CONFIG: /etc/leaf-checker/hsm/pkcs11.cfg
      NIXI_LINT_APPROVAL_PKCS11_PIN_FILE: /run/secrets/hsm_pin
      NIXI_LINT_APPROVAL_PKCS11_KEY_ALIAS: leaf-checker-approval-2026
    volumes:
      - /opt/hsm:/opt/hsm:ro                                   # vendor library and client configuration
      - ./hsm/pkcs11.cfg:/etc/leaf-checker/hsm/pkcs11.cfg:ro
    secrets: [hsm_pin]
    networks: [backend, frontend, hsm]                        # a network with a route to the HSM
secrets:
  hsm_pin:
    file: ./secrets/hsm-pin.txt
```

**Kubernetes**: build the vendor client into an image derived from the service image (or mount it from a
volume). Put `pkcs11.cfg` in a ConfigMap and the PIN in a Secret mounted with `defaultMode: 0400`. Then set the three
variables on the `lint` container. The default-deny network policy must also allow the service to reach the HSM.
Add:

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: lint-egress-hsm, namespace: leaf-checker }
spec:
  podSelector: { matchLabels: { app.kubernetes.io/name: lint } }
  policyTypes: [Egress]
  egress:
    - to: [ { ipBlock: { cidr: 10.20.30.40/32 } } ]          # your HSM address(es)
      ports: [ { protocol: TCP, port: 1792 } ]               # e.g. Luna NTLS 1792, nShield 9004, CloudHSM 2223-2225
```

## Step 5: verify

1. The start-up log contains
   `approval key loaded from HSM: PKCS#11 SunPKCS11-LeafCheckerHSM alias=leaf-checker-approval-2026 alg=ES256 kid=…`.
2. `curl -s https://<leaf-checker>/v1/approval-keys` shows `"alg":"ES256"` (or `RS256`). Distribute this public key
   to your CA's signing systems.
3. Readiness is UP, and the `approvalKey` component reports `source: hsm`. Detailed health requires an ADMIN token.
4. Lint a test artifact with `requestApproval: true`, then check the approval on the CA side:

   ```bash
   leaf-checker-cli verify-approval --approval-file a.token --public-key approval.pub.pem --tbs x.tbs.der …
   ```

   Exit code 0 means valid. Tested end to end in the service container with the PKCS#11 library mounted:
   `PASS signingPermitted=true`, and `verify-approval` returned `valid: true`.

## Key rotation

1. Generate a new key in the HSM under a new alias (step 2).
2. Give the new **public key** to every CA signing system, as an additional trusted key. The verifier accepts
   approvals from any key it trusts, by key ID.
3. Switch `NIXI_LINT_APPROVAL_PKCS11_KEY_ALIAS` to the new alias and restart or roll out the service.
4. Once the longest approval lifetime plus grace has passed (5 + 10 minutes by default), remove the old public key
   from the CA side and destroy or archive the old HSM key according to your key-management procedure.

## Troubleshooting

| Message (start-up or log) | Cause | Fix |
|---|---|---|
| `Unknown keyword 'tokenLabel'` | SunPKCS11 has no `tokenLabel` keyword | Use `slot` or `slotListIndex` |
| `cannot initialise the PKCS#11 library` | Wrong library path, missing dependencies, or the vendor client is not configured | `ldd <library>` inside the container; check the vendor client configuration is mounted |
| `cannot log in to the PKCS#11 token` | Wrong PIN, locked token, or wrong slot | Check the PIN file (first line only) and the slot |
| `set the approval key alias` | Several keys on the token, and no alias configured | Set `NIXI_LINT_APPROVAL_PKCS11_KEY_ALIAS` |
| `no private key with alias …` / `has no certificate object` | Wrong alias, or the key has no matching certificate object | Use the alias from step 2; create the certificate object |
| `is not protected: CKA_SENSITIVE is false …` | The key can be exported from the HSM | Regenerate it with the attribute template (step 1) |
| `ECDSA approval keys must be P-256` / `at least 2048 bits` | Unsupported key | Use EC P-256 or RSA 2048+ |
| Readiness `approvalKey` DOWN after running fine | HSM session lost, token removed, or network to the HSM blocked | Restore HSM connectivity; the instance returns to ready automatically when signing works again |

`NIXI_LINT_APPROVAL_PKCS11_ALLOW_UNPROTECTED_KEY=true` (or `nixi.lint.approval-pkcs11-allow-unprotected-key`)
accepts an unprotected key. It exists for test tokens only; never set it in production.
