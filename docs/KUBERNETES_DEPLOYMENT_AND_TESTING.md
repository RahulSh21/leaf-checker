# Kubernetes: deploy, test and promote to production

This is the complete path from an empty Kubernetes cluster to a tested production deployment. Each step ends with
**Expected result**: if you do not see it, stop and use the troubleshooting table at the end.

> **Status of this guide.** The manifests pass the Trivy IaC scan, render correctly with `kubectl kustomize`, and
> implement behaviour that was tested with the same images under Docker Compose: hardening, network separation,
> readiness warm-up, the management port and the attack suite. They have **not yet been run on a real Kubernetes
> cluster**, because the environment this release was built in cannot run one. Your first staging run (steps 1–8) is
> that test. Please report any deviation.

```text
                     your CA signing system (namespace labelled leaf-checker/client=true)
                                         │  HTTPS 8443 (+ client certificate in production)
 ┌───────────────────────── namespace leaf-checker (Pod Security: restricted) ─────────────────────────┐
 │  Deployment lint (2×) ── HTTP 8080 ──▶ Deployment lint-engine (2×)        default-deny network policy │
 │   uid 10001, read-only FS            uid 10002, read-only FS, NO egress                              │
 │   probes + metrics on :8081 (monitoring namespace only)                                             │
 └──────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

| Phase | Steps | You end with |
|---|---|---|
| Prepare | 1–4 | Images in your registry, pinned by digest; secrets created |
| Staging test | 5–8 | Staging deployment that passes the acceptance test and a soak |
| Production | 9–11 | Production deployment with TLS and mTLS, onboarded CA profiles, canary issuance |

---

## 1. Prerequisites

| Need | Detail |
|---|---|
| Kubernetes | 1.27 or newer, with the built-in Pod Security admission (on by default since 1.25) |
| **A CNI that enforces NetworkPolicy** | Calico, Cilium, Antrea, or a managed cluster with network policy enabled (GKE Dataplane V2 or network policy add-on, AKS with Azure/Calico network policy, EKS with the VPC CNI network policy agent). **Plain flannel does not enforce policies.** Step 7 detects this |
| Capacity (staging) | About 2 vCPU and 3.5 GiB free on one node: engine 1–4 vCPU and 2.5–3 GiB, service 0.5–2 vCPU and 0.75–1 GiB |
| Capacity (production) | 2 × (4 vCPU, 3 GiB) for the engine, plus 2 × (2 vCPU, 1 GiB) for the service; about 18 artifacts/s per engine replica |
| A container registry the cluster can pull from | Private, with access control |
| Admin workstation | `kubectl` (with kustomize, built in), `docker`, `openssl`, `python3`, `curl`; JDK 25 is optional (the scripts fall back to Docker) |

```bash
kubectl version
```

Expected result: client and server versions are printed, and the server is at least `v1.27`.

## 2. Build, scan and push the images

On the admin workstation, in the repository:

```bash
export REG=registry.example.internal/leaf-checker   # your registry path
```

```bash
docker build -t $REG/lint-engine:1.54.0 deploy/lint-engine
```

```bash
docker build -f deploy/service/Dockerfile -t $REG/service:0.1.0 .
```

The engine build downloads the badkeys blocklist by default (`BADKEYS_UPDATE_BL=1`). Keep it on for production.

Scan before pushing. The scan must report no fixable CRITICAL or HIGH vulnerabilities:

```bash
scripts/vapt/run-all.sh
```

That command also runs ZAP and the attack suite against a local Compose stack. To run only the image scan:

```bash
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock aquasec/trivy:0.69.1 image --severity CRITICAL,HIGH --ignore-unfixed $REG/service:0.1.0
```

```bash
docker push $REG/lint-engine:1.54.0 && docker push $REG/service:0.1.0
```

```bash
docker inspect --format '{{index .RepoDigests 0}}' $REG/lint-engine:1.54.0 $REG/service:0.1.0
```

Expected result: two `…@sha256:<digest>` references. Write them down; every later step pins these digests.

## 3. Build your policy image (production only; skip for the first staging run)

Staging step 5 uses the built-in demo policy, which is already in the service image. For production, put **your**
policy into an image derived from the service image. Prepare the policy first: issuer bundles, profiles and the
real CT log list (see [INSTALLATION_AND_USAGE.md](INSTALLATION_AND_USAGE.md), Part C or D, and
[CT_LOG_LIST.md](CT_LOG_LIST.md)).

```dockerfile
# policy-image/Dockerfile  (with your policy directory copied to policy-image/policy/)
FROM registry.example.internal/leaf-checker/service@sha256:<service digest>
USER 0
RUN rm -rf /app/policy
COPY --chmod=0444 policy/ /app/policy/
RUN find /app/policy -type d -exec chmod 0555 {} +
USER 10001:10001
```

```bash
docker build -t $REG/service-policy:<policyVersion> policy-image && docker push $REG/service-policy:<policyVersion>
```

Expected result: running `docker run --rm --entrypoint java $REG/service-policy:<policyVersion> -jar
/app/tools/leaf-checker-cli.jar profiles --local --policy /app/policy` prints your profiles, with `activation:
PRODUCTION` for the ones you authorised and verified.

## 4. Point the manifests at your images

Create your own overlay, kept in your deployment repository, instead of editing `deploy/k8s`. Then a future
Leaf Checker update does not overwrite your settings:

```yaml
# my-deploy/staging/kustomization.yaml
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
  - <path to leaf-checker>/deploy/k8s-staging
images:
  - name: leaf-checker/lint-engine
    newName: registry.example.internal/leaf-checker/lint-engine
    digest: sha256:<engine digest>
  - name: leaf-checker/service
    newName: registry.example.internal/leaf-checker/service
    digest: sha256:<service digest>
```

For production, write `my-deploy/production/kustomization.yaml` in the same way, with `resources: [<path>/deploy/k8s]`.
Point `leaf-checker/service` at your **policy image** from step 3.

```bash
kubectl kustomize my-deploy/staging | grep -E "image:"
```

Expected result: both images are listed as `registry.example.internal/...@sha256:...`.

## 5. Create the namespace and secrets (staging)

```bash
kubectl apply -f deploy/k8s/namespace.yaml
```

**Approval signing key.** Use a separate key per environment, and never use the production key in staging:

```bash
openssl genpkey -algorithm ed25519 -out approval-ed25519.key.pem
```

```bash
kubectl -n leaf-checker create secret generic leaf-checker-approval-key --from-file=approval-ed25519.key.pem
```

**Two client tokens**: one for the CA signing system (`LINT,APPROVE`) and one with `LINT` only. The acceptance test
needs both:

```bash
openssl rand -hex 32 > ca.token && openssl rand -hex 32 > reader.token
```

```bash
h() { printf %s "$(cat "$1")" | sha256sum | cut -d' ' -f1; }
```

```bash
printf '{"nixi":{"lint":{"clients":[{"id":"ca-signing","tokenSha256":"%s","roles":["LINT","APPROVE"]},{"id":"reader","tokenSha256":"%s","roles":["LINT"]}]}}}' "$(h ca.token)" "$(h reader.token)" > clients.json
```

```bash
kubectl -n leaf-checker create secret generic leaf-checker-clients --from-file=clients.json
```

Store `ca.token`, `reader.token` and the approval key in your secret manager, then delete the local copies.

Expected result: `kubectl -n leaf-checker get secrets` lists `leaf-checker-approval-key` and `leaf-checker-clients`.
In staging, the TLS secret is optional.

## 6. Deploy staging

```bash
kubectl apply -k my-deploy/staging
```

```bash
kubectl -n leaf-checker get pods -w
```

Expected result, typically within 1–3 minutes:

```text
NAME                           READY   STATUS    RESTARTS
lint-engine-xxxxxxxxxx-xxxxx   1/1     Running   0          # Ready about 10–30 s after start
lint-xxxxxxxxxx-xxxxx          1/1     Running   0          # Ready only after the engine is ready AND warm (canary lints)
```

`lint` stays `0/1` for up to about a minute after the engine becomes ready. That is the warm-up gate; do not route
traffic before it turns `1/1`. If a pod is rejected with a `violates PodSecurity "restricted"` event, or never becomes
ready, see the troubleshooting table.

## 7. Run the acceptance test (staging)

```bash
LC_TOKEN=$(cat ca.token) LC_RO_TOKEN=$(cat reader.token) PROBE_IMAGE=$REG/lint-engine@sha256:<engine digest> \
  scripts/k8s-acceptance-test.sh --staging
```

The script uses the engine image as a throw-away network probe, because it contains `curl`. It must be pullable by
the cluster, so set `PROBE_IMAGE` to your registry path. The script creates and then deletes two test namespaces
(`lc-accept-client`, labelled as a client, and `lc-accept-other`).

**Expected result:** every line `[ok]`, ending with `0 failed`:

```text
== 1. rollout
  [ok]   deployment lint-engine available                                   ok
  [ok]   deployment lint available (readiness includes engine warm-up)      ok
== 2. pod security
  [ok]   namespace enforces the restricted Pod Security Standard            restricted
  [ok]   lint runAsNonRoot                                                  true
  [ok]   lint readOnlyRootFilesystem                                        true
  [ok]   lint capabilities dropped                                          ["ALL"]
  [ok]   lint no service-account token                                      false
  [ok]   lint runs as non-root uid (id -u != 0)                             nonroot
  [ok]   lint root filesystem not writable                                  denied
  … the same six checks for lint-engine …
== 3. network policies (enforcement by the CNI)
  [ok]   client namespace (labelled) reaches the API                        200
  [ok]   unlabelled namespace cannot reach the API                          blocked
  [ok]   client namespace cannot reach the lint engine                      blocked
  [ok]   lint engine has no egress                                          blocked
== 4. readiness and approval key (port-forward)
  [ok]   readiness UP (management port)                                     {"status":"UP"}
  [ok]   metrics need an ADMIN token                                        401
  [ok]   approval public key published                                      yes
== 5. functional, attack suite and load (staging overlay)
  [ok]   valid synthetic precertificate                                     PASS+approval
  [ok]   400-day synthetic precertificate                                   FAIL
  [ok]   attack suite (59 cases)                                            all as expected
  [ok]   load test 8 clients x 60 s: no errors                              ok
    throughput … req/s, p50 … ms, p99 … ms, status {'200': …}
== Kubernetes acceptance: 26 passed, 0 failed (details in build/k8s-acceptance)
```

How to read the network-policy results: `blocked` means the connection was refused or timed out (curl exit 7 or 28),
which is what you want. If **"unlabelled namespace cannot reach the API" shows `reached`**, your CNI is not enforcing
NetworkPolicy. Fix that before going further; without it, any pod in the cluster can call the API.

Throughput through `kubectl port-forward` is lower than in-cluster. The load test here proves there are no errors;
measure capacity in step 8. Detailed results are in `build/k8s-acceptance/`:
- `attack-suite.json`: every attack, expected versus observed;
- `load-8x60.json`: the load-test measurements;
- `port-forward.log`.

## 8. Soak test (staging, 24 hours)

Run a sustained load. From a workstation with a stable port-forward:

```bash
kubectl -n leaf-checker port-forward deploy/lint 18443:8443 &
```

```bash
LC_URL=http://127.0.0.1:18443 LC_TOKEN=$(cat ca.token) python3 scripts/load-test.py 16 86400 build/soak-24h.json
```

Better still, run the same script in a pod in a client namespace, so the port-forward is not the bottleneck. Watch
the cluster while it runs:

```bash
watch -n 300 kubectl -n leaf-checker top pods
```

```bash
kubectl -n leaf-checker get pods
```

Expected result after 24 hours:
- the load test exits 0, with only HTTP `200` in its `status` (429/503 only if you overload it on purpose);
- the verdict mix is stable;
- the pods show `RESTARTS 0`;
- memory reaches a plateau: the engine stays roughly flat at 2.3–2.5 GiB, and the service levels off below its
  1 GiB limit after JVM heap growth.

Steady growth to the limit, or any OOMKilled restart, is a defect: report it with the `kubectl top` history.

## 9. Deploy production

Production differences:
- PRODUCTION-only activation;
- TLS 1.2/1.3 with **client certificates (mTLS)** in the pod;
- two replicas of each component;
- your policy image.

1. Create the namespace and the **production** approval key and clients (step 5, with new keys and tokens). Then
   create the TLS secret: a server certificate for the service's DNS name, and the CA that issues your signing
   system's client certificates:

   ```bash
   kubectl -n leaf-checker create secret generic leaf-checker-tls --from-file=tls.crt --from-file=tls.key --from-file=client-ca.crt
   ```

2. Label the namespace of your CA signing system, and of your monitoring stack if it scrapes metrics:

   ```bash
   kubectl label namespace <ca-signing-namespace> leaf-checker/client=true
   ```

   ```bash
   kubectl label namespace <monitoring-namespace> leaf-checker/monitoring=true
   ```

3. Deploy production:

   ```bash
   kubectl apply -k my-deploy/production
   ```

   If clients outside the cluster must connect, expose port 8443 with **TLS passthrough** (a LoadBalancer Service, or
   an Ingress or Gateway in passthrough mode), because the pod itself terminates mTLS.
4. Run the acceptance test in production mode. That is checks 1–4: rollout, pod security, network policies,
   readiness. No synthetic profile can produce approvals in production:

   ```bash
   LC_TOKEN=$(cat ca.token) LC_RO_TOKEN=$(cat reader.token) PROBE_IMAGE=$REG/lint-engine@sha256:<digest> scripts/k8s-acceptance-test.sh
   ```

   Expected result: `21 passed, 0 failed`. In production, check 3 reads "client namespace (labelled) reaches the API
   port: reached". The probe has no client certificate, so the TLS handshake is refused (curl exit 56), but the
   connection itself got through the network policy. End-to-end client access is verified in step 10.

## 10. Onboard your CA and run canaries (production)

1. Follow [INSTALLATION_AND_USAGE.md](INSTALLATION_AND_USAGE.md): Part C for a subordinate (issuing) CA, Part D for a
   root CA. The policy goes into the policy image (step 3). Roll out a new policy image for every policy change.
2. From the CA signing system, for **each active profile**, run one canary: PRE_SIGN lint → verify the approval →
   sign a test certificate (in a test or "pre-production" profile of your CA) → POST_SIGN lint.

   Expected result: `PASS signingPermitted=true` at PRE_SIGN; `verify-approval` exits 0; PASS at POST_SIGN.
   `GET /v1/profiles` shows your `policyVersion` and `activation: PRODUCTION` for every profile you onboarded, and
   `UNAVAILABLE` for the rest.
3. Confirm that a deliberately bad TBS (for example an over-long validity) gives `FAIL` and **no approval**.

## 11. Operate

| Task | How |
|---|---|
| Upgrade Leaf Checker | Build or scan or push the new images (step 2), update the digests in your overlays, apply to staging, re-run step 7, then production |
| Policy change | New policy image (step 3), then roll out (`kubectl apply -k my-deploy/production`); the old ReplicaSet is the rollback |
| CT log list | Weekly, see [CT_LOG_LIST.md](CT_LOG_LIST.md); it ships as a policy change |
| Roll back | `kubectl -n leaf-checker rollout undo deploy/lint`, or re-apply the previous overlay commit |
| Rotate the approval key | Publish the new public key to the CA first, then update the secret and `kubectl -n leaf-checker rollout restart deploy/lint` (RUNBOOK) |
| Audit trail | Replace the manifest's `emptyDir` audit volume with durable storage, or ship `/audit/decisions.jsonl` to your log store |
| Security re-test | Every release: `scripts/vapt/run-all.sh`, plus step 7 in staging |

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `ImagePullBackOff` | The image or digest is not in a registry the cluster can pull from | Check step 4's `images:`; add an `imagePullSecret` if your registry requires one |
| Pod not created: `violates PodSecurity "restricted"` | A patch or overlay removed a security setting | Keep the base `securityContext` blocks; the restricted level is intentional |
| `lint-engine` CrashLoopBackOff, log `numGoroutines must be 0 or 1` | x509lint or dwklint set to more than 1 worker | Keep `LINT_ENGINE_LINTER_X509LINT_NUMGOROUTINES` and `..._DWKLINT_...` at `1` |
| `lint` never becomes Ready; readiness shows `warm: false` | The engine is still warming up, or the canary lints cannot reach the engine | Wait a minute. Then check that the engine pod is Ready, and that the `lint-egress` policy allows `lint-engine:8080` and DNS (some clusters label DNS pods differently from `k8s-app: kube-dns`; adjust the selector) |
| `lint` Ready, but every decision is INDETERMINATE "lint engine unreachable" | DNS or egress blocked by a policy or CNI mismatch | Check `kubectl -n leaf-checker exec deploy/lint -- getent hosts lint-engine` |
| Acceptance: "unlabelled namespace cannot reach the API" shows `reached` | The CNI does not enforce NetworkPolicy | Use a CNI with policy enforcement (step 1) |
| Acceptance: "client namespace reaches the API" fails | `PROBE_IMAGE` cannot be pulled (shows an empty value), or the namespace label differs | Set `PROBE_IMAGE` to a pullable image that has `sh` and `curl`; check the label `leaf-checker/client=true` |
| Probes fail in production | Probes pointed at 8443 (mTLS) instead of the management port | Keep the probes on port `management` (8081) |
| HTTP 429 from the API | Per-client rate limit (default 1200 requests/min, burst 200, per pod) | Raise `NIXI_LINT_RATE_LIMIT_PER_MINUTE` for that deployment, or add replicas |
