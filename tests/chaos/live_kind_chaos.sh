#!/usr/bin/env bash
set -euo pipefail

# Live chaos verification on isolated kind-vtcp cluster ONLY.
# Never touches ~/.kube/config or *:6443.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
export PATH="${HOME}/.local/bin:${HOME}/.local/go/bin:${HOME}/go/bin:/usr/local/bin:${PATH}"
export KUBECONFIG="${KUBECONFIG:-${ROOT}/.kube/vtcp-kind.yaml}"
export VTCP_DEV_KIND_GUARD=1
CTX="${KUBE_CONTEXT:-kind-vtcp}"
NS="vtcp-chaos-smoke"
IMAGE="busybox:1.37.0@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028"
BIN="${ROOT}/bin/vtcp"

SERVER_PID=""
TMPDIR_CHAOS="$(mktemp -d)"

cleanup() {
  if [[ -n "${SERVER_PID}" ]]; then
    kill "${SERVER_PID}" 2>/dev/null || true
    wait "${SERVER_PID}" 2>/dev/null || true
  fi
  rm -rf "${TMPDIR_CHAOS}"
  kubectl --kubeconfig "${KUBECONFIG}" --context "${CTX}" delete namespace "${NS}" --ignore-not-found --wait=false >/dev/null 2>&1 || true
}
trap cleanup EXIT

if [[ ! -f "${KUBECONFIG}" ]]; then
  echo "[chaos] FAIL: KUBECONFIG=${KUBECONFIG} not found (pass a kind-* kubeconfig; never ~/.kube/config)"
  exit 1
fi

echo "[chaos] building ${BIN}..."
mkdir -p "${ROOT}/bin"
CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o "${BIN}" ./cmd/vtcp

echo "[chaos] recreating Kyverno-compliant namespace ${NS}..."
kubectl --kubeconfig "${KUBECONFIG}" --context "${CTX}" delete namespace "${NS}" --ignore-not-found --wait=true >/dev/null 2>&1 || true
cat <<EOF | kubectl --kubeconfig "${KUBECONFIG}" --context "${CTX}" apply -f -
apiVersion: v1
kind: Namespace
metadata:
  name: ${NS}
  labels:
    vtcp.io/contract: "chaos-smoke"
    vtcp.io/workload-type: "microservice"
    vtcp.io/cost-center: "platform-chaos"
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: chaos-web
  namespace: ${NS}
  labels:
    app: chaos-web
    vtcp.io/contract: "chaos-smoke"
    vtcp.io/workload-type: "microservice"
    vtcp.io/cost-center: "platform-chaos"
  annotations:
    vtcp.io/budget-monthly-cap-usd: "100"
    vtcp.io/budget-alert-threshold-pct: "80"
spec:
  replicas: 1
  selector:
    matchLabels:
      app: chaos-web
  template:
    metadata:
      labels:
        app: chaos-web
        vtcp.io/contract: "chaos-smoke"
        vtcp.io/workload-type: "microservice"
        vtcp.io/cost-center: "platform-chaos"
      annotations:
        vtcp.io/budget-monthly-cap-usd: "100"
        vtcp.io/budget-alert-threshold-pct: "80"
    spec:
      automountServiceAccountToken: false
      containers:
        - name: web
          image: ${IMAGE}
          imagePullPolicy: IfNotPresent
          command: ["sh", "-c", "sleep 3600"]
EOF

kubectl --kubeconfig "${KUBECONFIG}" --context "${CTX}" -n "${NS}" rollout status deploy/chaos-web --timeout=120s

echo "[chaos] 1/4: vtcp doctor"
"${BIN}" doctor --kubeconfig "${KUBECONFIG}" --context "${CTX}" --namespace "${NS}" --state-namespace "${NS}"

TOK="vtcp-live-chaos-token"
HASH="$(printf '%s' "${TOK}" | sha256sum | awk '{print $1}')"
echo "${HASH}:chaos-tester:sre" > "${TMPDIR_CHAOS}/tokens"

PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
BASE_URL="http://127.0.0.1:${PORT}"

"${BIN}" serve --http \
  --listen "127.0.0.1:${PORT}" \
  --auth bearer \
  --bearer-tokens-file "${TMPDIR_CHAOS}/tokens" \
  --kubeconfig "${KUBECONFIG}" \
  --context "${CTX}" \
  --namespaces "${NS}" \
  --state-namespace "${NS}" \
  --settle 5s \
  --interval 3s \
  --samples 3 \
  --cooldown 15s \
  --poll-interval 1s \
  >"${TMPDIR_CHAOS}/server.log" 2>&1 &
SERVER_PID=$!

for i in $(seq 1 30); do
  if curl -fsS "${BASE_URL}/healthz" >/dev/null 2>&1; then
    break
  fi
  sleep 0.5
done
curl -fsS "${BASE_URL}/healthz" >/dev/null

poll_phase() {
  local saga_id="$1"
  local want="$2"
  local phase=""
  for i in $(seq 1 45); do
    phase="$("${BIN}" status "${saga_id}" --controller-url "${BASE_URL}" --token "${TOK}" | jq -r '.phase')"
    if [[ "${phase}" == "${want}" ]]; then
      echo "[chaos] saga ${saga_id} reached ${phase}"
      return 0
    fi
    if [[ "${phase}" != "applied" && "${phase}" != "accepted" && "${phase}" != "converged" && "${phase}" != "awaiting_confirm" ]]; then
      echo "[chaos] FAIL: saga ${saga_id} reached unexpected terminal phase ${phase}"
      "${BIN}" status "${saga_id}" --controller-url "${BASE_URL}" --token "${TOK}"
      return 1
    fi
    sleep 1
  done
  echo "[chaos] FAIL: timed out waiting for ${want} (last=${phase})"
  return 1
}

echo "[chaos] 2/4: live broken-image disconnect auto-rollback -> rolled_back"
SAGA1="$(curl -fsS -X POST "${BASE_URL}/v1/apply" \
  -H "Authorization: Bearer ${TOK}" \
  -H "Content-Type: application/json" \
  -d "{\"tool\":\"k8s_set_image\",\"namespace\":\"${NS}\",\"deployment\":\"chaos-web\",\"args\":{\"container\":\"web\",\"image\":\"127.0.0.1:1/vtcp-nonexistent:broken-500\"}}" \
  | jq -r '.id')"
echo "[chaos] started saga1=${SAGA1} (client disconnected immediately)"
poll_phase "${SAGA1}" "rolled_back"
CUR_IMG="$(kubectl --kubeconfig "${KUBECONFIG}" --context "${CTX}" -n "${NS}" get deploy chaos-web -o jsonpath='{.spec.template.spec.containers[0].image}')"
if [[ "${CUR_IMG}" != "${IMAGE}" ]]; then
  echo "[chaos] FAIL: expected image restored to ${IMAGE}, got ${CUR_IMG}"
  exit 1
fi
echo "[chaos] verified image restored to ${CUR_IMG}"

echo "[chaos] 3/4: live HPA guard -> ErrHPAManaged"
cat <<EOF | kubectl --kubeconfig "${KUBECONFIG}" --context "${CTX}" apply -f -
apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
metadata:
  name: chaos-web-hpa
  namespace: ${NS}
spec:
  scaleTargetRef:
    apiVersion: apps/v1
    kind: Deployment
    name: chaos-web
  minReplicas: 1
  maxReplicas: 3
EOF
HPA_RESP="$(curl -sS -w "\n%{http_code}" -X POST "${BASE_URL}/v1/apply" \
  -H "Authorization: Bearer ${TOK}" \
  -H "Content-Type: application/json" \
  -d "{\"tool\":\"k8s_scale\",\"namespace\":\"${NS}\",\"deployment\":\"chaos-web\",\"args\":{\"replicas\":2}}")"
HPA_CODE="$(echo "${HPA_RESP}" | tail -n1)"
if [[ "${HPA_CODE}" != "409" ]] || ! echo "${HPA_RESP}" | grep -qi "hpa"; then
  echo "[chaos] FAIL: expected HTTP 409 HPA error, got ${HPA_RESP}"
  exit 1
fi
echo "[chaos] verified HPA guard blocked k8s_scale (HTTP 409)"
kubectl --kubeconfig "${KUBECONFIG}" --context "${CTX}" -n "${NS}" delete hpa chaos-web-hpa --wait=true

echo "[chaos] waiting 16s for rollback cooldown to expire..."
sleep 16

echo "[chaos] 4/4: live concurrent kubectl set image -> HTTP 422 rollback_conflict"
SAGA2="$(curl -fsS -X POST "${BASE_URL}/v1/apply" \
  -H "Authorization: Bearer ${TOK}" \
  -H "Content-Type: application/json" \
  -d "{\"tool\":\"k8s_set_image\",\"namespace\":\"${NS}\",\"deployment\":\"chaos-web\",\"args\":{\"container\":\"web\",\"image\":\"127.0.0.1:1/vtcp-nonexistent:v2\"}}" \
  | jq -r '.id')"
kubectl --kubeconfig "${KUBECONFIG}" --context "${CTX}" -n "${NS}" set image deploy/chaos-web web=127.0.0.1:1/vtcp-nonexistent:v3-human
poll_phase "${SAGA2}" "rollback_conflict"
CUR_IMG="$(kubectl --kubeconfig "${KUBECONFIG}" --context "${CTX}" -n "${NS}" get deploy chaos-web -o jsonpath='{.spec.template.spec.containers[0].image}')"
if [[ "${CUR_IMG}" != "127.0.0.1:1/vtcp-nonexistent:v3-human" ]]; then
  echo "[chaos] FAIL: expected concurrent image v3-human preserved, got ${CUR_IMG}"
  exit 1
fi
echo "[chaos] verified concurrent image ${CUR_IMG} preserved"

echo "[chaos] restoring healthy image + waiting cooldown for final verified smoke..."
kubectl --kubeconfig "${KUBECONFIG}" --context "${CTX}" -n "${NS}" set image deploy/chaos-web web="${IMAGE}"
kubectl --kubeconfig "${KUBECONFIG}" --context "${CTX}" -n "${NS}" rollout status deploy/chaos-web --timeout=120s
sleep 16

SAGA3="$(curl -fsS -X POST "${BASE_URL}/v1/apply" \
  -H "Authorization: Bearer ${TOK}" \
  -H "Content-Type: application/json" \
  -d "{\"tool\":\"k8s_patch_env\",\"namespace\":\"${NS}\",\"deployment\":\"chaos-web\",\"args\":{\"container\":\"web\",\"name\":\"VTCP_SMOKE\",\"value\":\"ok\"}}" \
  | jq -r '.id')"
poll_phase "${SAGA3}" "verified"

echo "[chaos] ALL LIVE KIND-VTCP CHAOS SCENARIOS PASSED"
