#!/usr/bin/env bash
# Acceptance test for a Leaf Checker deployment on Kubernetes (docs/KUBERNETES_DEPLOYMENT_AND_TESTING.md).
#
#   LC_TOKEN=<LINT+APPROVE token> LC_RO_TOKEN=<LINT-only token> scripts/k8s-acceptance-test.sh [--staging]
#
# Checks, in order:
#   1. both deployments rolled out and ready;
#   2. pod security (restricted PSS label, non-root, read-only root filesystem, no capabilities, no SA token);
#   3. network policies are ENFORCED by the cluster's CNI (allowed vs not-allowed namespace; engine has no egress
#      and is not reachable from clients);
#   4. readiness via the management port, published approval key;
#   5. with --staging (deploy/k8s-staging): a synthetic precertificate gets PASS + approval, a 400-day one gets FAIL,
#      then the scripted attack suite and a 60 s load test run through kubectl port-forward.
# Without --staging only checks 1-4 run (production allows only your own PRODUCTION profiles).
#
# Needs: kubectl (pointed at the cluster), curl, python3, openssl; for --staging also java 25 OR docker (to generate
# the synthetic test artifacts). Exit 0 when everything is as expected.
set -euo pipefail
cd "$(dirname "$0")/.."
NS=${NAMESPACE:-leaf-checker}
STAGING=0; [ "${1:-}" = "--staging" ] && STAGING=1
PROBE_IMAGE=${PROBE_IMAGE:-leaf-checker/lint-engine:1.54.0}   # any image with curl; must be pullable by the cluster
OUT=build/k8s-acceptance; mkdir -p "$OUT"
pass=0; fail=0
check() { # name expected actual
  if [ "$2" = "$3" ]; then printf '  [ok]   %-66s %s\n' "$1" "$3"; pass=$((pass+1)); else printf '  [FAIL] %-66s expected=%s actual=%s\n' "$1" "$2" "$3"; fail=$((fail+1)); fi
}
: "${LC_TOKEN:?set LC_TOKEN (client with LINT,APPROVE)}"
: "${LC_RO_TOKEN:?set LC_RO_TOKEN (client with LINT only)}"

echo "== 1. rollout"
check "deployment lint-engine available" ok "$(kubectl -n "$NS" rollout status deploy/lint-engine --timeout=600s >/dev/null 2>&1 && echo ok || echo not-ready)"
check "deployment lint available (readiness includes engine warm-up)" ok "$(kubectl -n "$NS" rollout status deploy/lint --timeout=600s >/dev/null 2>&1 && echo ok || echo not-ready)"

echo "== 2. pod security"
check "namespace enforces the restricted Pod Security Standard" restricted "$(kubectl get ns "$NS" -o jsonpath='{.metadata.labels.pod-security\.kubernetes\.io/enforce}')"
for app in lint lint-engine; do
  pod=$(kubectl -n "$NS" get pod -l app.kubernetes.io/name=$app -o jsonpath='{.items[0].metadata.name}')
  check "$app runAsNonRoot" true "$(kubectl -n "$NS" get pod "$pod" -o jsonpath='{.spec.securityContext.runAsNonRoot}')"
  check "$app readOnlyRootFilesystem" true "$(kubectl -n "$NS" get pod "$pod" -o jsonpath='{.spec.containers[0].securityContext.readOnlyRootFilesystem}')"
  check "$app capabilities dropped" '["ALL"]' "$(kubectl -n "$NS" get pod "$pod" -o jsonpath='{.spec.containers[0].securityContext.capabilities.drop}')"
  check "$app no service-account token" false "$(kubectl -n "$NS" get pod "$pod" -o jsonpath='{.spec.automountServiceAccountToken}')"
  check "$app runs as non-root uid (id -u != 0)" nonroot "$(kubectl -n "$NS" exec "$pod" -- sh -c '[ "$(id -u)" != 0 ] && echo nonroot || echo root' 2>/dev/null)"
  check "$app root filesystem not writable" denied "$(kubectl -n "$NS" exec "$pod" -- sh -c 'touch /probe 2>/dev/null && echo writable || echo denied' 2>/dev/null)"
done

echo "== 3. network policies (enforcement by the CNI)"
probe() { # namespace url -> "<http_code> <curl_exit>": blocked = curl exit 7 (refused) or 28 (timeout)
  local ov
  ov=$(python3 -I -c 'import json,sys
img,url=sys.argv[1],sys.argv[2]
cmd="curl -sk -m 8 -o /dev/null -w %%{http_code} %s; echo \" $?\"" % url
print(json.dumps({"spec":{"securityContext":{"runAsNonRoot":True,"runAsUser":10002,"seccompProfile":{"type":"RuntimeDefault"}},
  "containers":[{"name":"p","image":img,"command":["sh","-c",cmd],
  "securityContext":{"allowPrivilegeEscalation":False,"capabilities":{"drop":["ALL"]}}}]}}))' "$PROBE_IMAGE" "$2")
  kubectl -n "$1" run "lc-probe-$RANDOM" --image="$PROBE_IMAGE" --image-pull-policy=IfNotPresent --restart=Never --rm -i --quiet \
    --overrides="$ov" 2>/dev/null | tail -1 || true
}
reached() { case "${1##* }" in 7|28|"") echo blocked ;; *) echo reached ;; esac; }
kubectl create namespace lc-accept-client >/dev/null 2>&1 || true
kubectl label namespace lc-accept-client leaf-checker/client=true --overwrite >/dev/null
kubectl create namespace lc-accept-other >/dev/null 2>&1 || true
if [ "$STAGING" = 1 ]; then API="http://lint.$NS.svc:8443/v1/approval-keys"; else API="https://lint.$NS.svc:8443/v1/approval-keys"; fi
ENGINE="http://lint-engine.$NS.svc:8080/"
r=$(probe lc-accept-client "$API")
if [ "$STAGING" = 1 ]; then
  check "client namespace (labelled) reaches the API" 200 "${r%% *}"
else
  # production requires a client certificate: the TCP/TLS connection is reached even though the handshake is refused
  check "client namespace (labelled) reaches the API port" reached "$(reached "$r")"
fi
check "unlabelled namespace cannot reach the API" blocked "$(reached "$(probe lc-accept-other "$API")")"
check "client namespace cannot reach the lint engine" blocked "$(reached "$(probe lc-accept-client "$ENGINE")")"
epod=$(kubectl -n "$NS" get pod -l app.kubernetes.io/name=lint-engine -o jsonpath='{.items[0].metadata.name}')
c=$(kubectl -n "$NS" exec "$epod" -- sh -c 'curl -s -m 8 -o /dev/null https://www.example.com; echo $?' 2>/dev/null || true)
check "lint engine has no egress" blocked "$( [ "${c:-0}" = 0 ] && echo open || echo blocked )"
kubectl delete namespace lc-accept-client lc-accept-other --wait=false >/dev/null 2>&1 || true

echo "== 4. readiness and approval key (port-forward)"
kubectl -n "$NS" port-forward deploy/lint 18443:8443 18081:8081 >"$OUT/port-forward.log" 2>&1 &
PF=$!
trap 'kill $PF 2>/dev/null || true' EXIT
for _ in $(seq 1 30); do curl -s -o /dev/null http://127.0.0.1:18081/actuator/health/liveness && break; sleep 1; done
if [ "$STAGING" = 1 ]; then BASE=http://127.0.0.1:18443; else BASE=https://127.0.0.1:18443; fi
check "readiness UP (management port)" '{"status":"UP"}' "$(curl -s http://127.0.0.1:18081/actuator/health/readiness)"
check "metrics need an ADMIN token" 401 "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18081/actuator/prometheus)"
if [ "$STAGING" = 1 ]; then
  check "approval public key published" yes "$(curl -s "$BASE/v1/approval-keys" | grep -q Ed25519 && echo yes || echo no)"
fi

if [ "$STAGING" = 1 ]; then
  echo "== 5. functional, attack suite and load (staging overlay)"
  mkdir -p build/fixtures
  if command -v java >/dev/null && [ -f reference-ca/target/reference-ca-0.1.0-all.jar ]; then
    java -jar reference-ca/target/reference-ca-0.1.0-all.jar gen-fixtures --keys deploy/demo/keys --out build/fixtures >/dev/null 2>&1
  else
    docker run --rm --entrypoint java -u "$(id -u):$(id -g)" -v "$PWD/deploy/demo/keys:/keys:ro" -v "$PWD/build/fixtures:/out" \
      leaf-checker/service:0.1.0 -jar /app/tools/reference-ca.jar gen-fixtures --keys /keys --out /out >/dev/null
  fi
  lint() { # file -> verdict and approval presence
    python3 -I - "$1" <<'EOF'
import base64, json, os, sys, urllib.request
der = open(sys.argv[1], "rb").read()
body = json.dumps({"artifact": {"type": "PRECERTIFICATE", "form": "TBS", "encoding": "BASE64_DER", "data": base64.b64encode(der).decode()},
                   "phase": "PRE_SIGN", "profileId": "synthetic-demo-tls-server-dv", "requestApproval": True}).encode()
r = urllib.request.Request("http://127.0.0.1:18443/v1/lint", data=body, method="POST",
                           headers={"Content-Type": "application/json", "Authorization": "Bearer " + os.environ["LC_TOKEN"]})
d = json.loads(urllib.request.build_opener(urllib.request.ProxyHandler({})).open(r, timeout=60).read())
print(d["verdict"] + ("+approval" if d.get("approval") else ""))
EOF
  }
  check "valid synthetic precertificate" PASS+approval "$(lint build/fixtures/tls-precert-valid.tbs.der)"
  check "400-day synthetic precertificate" FAIL "$(lint build/fixtures/tls-precert-400-days.tbs.der)"
  if LC_URL=$BASE LC_FIXTURES=build/fixtures NO_PROXY=127.0.0.1,localhost python3 scripts/vapt/attack-suite.py "$OUT/attack-suite.json" >"$OUT/attack-suite.log" 2>&1; then
    check "attack suite (59 cases)" "all as expected" "all as expected"
  else
    check "attack suite (59 cases)" "all as expected" "$(tail -1 "$OUT/attack-suite.log")"
  fi
  sleep 65   # let the rate-limit buckets refill after the attack suite
  if LC_URL=$BASE LC_FIXTURES=build/fixtures python3 scripts/load-test.py 8 60 "$OUT/load-8x60.json" >"$OUT/load.log" 2>&1; then
    check "load test 8 clients x 60 s: no errors" ok ok
  else
    check "load test 8 clients x 60 s: no errors" ok "errors (see $OUT/load.log)"
  fi
  python3 -c "import json;d=json.load(open('$OUT/load-8x60.json'));print('    throughput %.1f req/s, p50 %s ms, p99 %s ms, status %s' % (d['throughput_rps'], d['latency_ms']['p50'], d['latency_ms']['p99'], d['status']))" 2>/dev/null || true
fi

echo "== Kubernetes acceptance: $pass passed, $fail failed (details in $OUT)"
[ "$fail" = 0 ]
