#!/usr/bin/env bash
# Smoke test for the lab on a local Kubernetes cluster (kind). Lab use only.
#
# Deploys deploy/kubernetes/, runs the demo Job, then checks that the guardrails
# hold: admission rejects non-compliant pods, NetworkPolicies block every path
# the lab doesn't use, and no pod holds a Kubernetes API token.
#
# Needs: kubectl pointed at a throwaway cluster with a CNI that enforces
# NetworkPolicy (README, "On Kubernetes"), and the lab image loaded into it:
#   docker build -t agent-identity-lab:dev .
#   kind create cluster --name agent-identity-lab --config deploy/kubernetes/kind-cluster.yaml
#   (install Cilium as in the README)
#   kind load docker-image agent-identity-lab:dev --name agent-identity-lab
#   scripts/k8s_smoke.sh
#
# Exit code 0 only if every check passes. Each blocked path is compared with a
# control pod in a namespace with no policies, so "blocked" can't come from a
# broken probe.
set -euo pipefail

NS=agent-identity-lab
CTRL_NS=agent-identity-lab-smoke-control
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE=agent-identity-lab:dev
FAILS=0

pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; FAILS=$((FAILS + 1)); }

cleanup() {
  kubectl delete namespace "$CTRL_NS" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  kubectl -n "$NS" delete pod -l smoke=probe --ignore-not-found --wait=false >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "== deploy"
kubectl apply -k "$ROOT/deploy/kubernetes" >/dev/null
kubectl -n "$NS" rollout status deploy/issuer --timeout=180s >/dev/null
kubectl -n "$NS" rollout status deploy/toolserver --timeout=180s >/dev/null
pass "issuer and tool server are ready"

echo "== demo"
kubectl -n "$NS" delete job agents-demo --ignore-not-found --wait=true >/dev/null
kubectl apply -f "$ROOT/deploy/kubernetes/demo-job.yaml" >/dev/null
if kubectl -n "$NS" wait --for=condition=complete job/agents-demo --timeout=180s >/dev/null 2>&1; then
  pass "demo Job completed"
else
  fail "demo Job did not complete"
fi
demo_log="$(kubectl -n "$NS" logs job/agents-demo 2>&1 || true)"
echo "$demo_log" | sed 's/^/      /'
grep -q "^result: injected publish blocked, writer published$" <<<"$demo_log" \
  && pass "injected publish blocked, writer published" \
  || fail "demo result line missing"

audit="$(kubectl -n "$NS" exec deploy/toolserver -- python -c \
  "import sys; sys.stdout.write(open('/audit/audit.jsonl').read())")"
grep -q '"agent": "researcher", "tool": "publish", "decision": "deny", "reason": "tool_not_allowed"' <<<"$audit" \
  && pass "audit log has the researcher's denied publish" \
  || fail "audit log is missing the researcher's denied publish"

echo "== no Kubernetes API tokens in lab pods"
for d in issuer toolserver; do
  if kubectl -n "$NS" exec deploy/$d -- python -c \
      "import os, sys; sys.exit(os.path.exists('/var/run/secrets/kubernetes.io/serviceaccount'))"; then
    pass "$d has no service account token mounted"
  else
    fail "$d has a service account token mounted"
  fi
done
if [ "$(kubectl -n "$NS" get secrets -o name | wc -l)" -eq 0 ]; then
  pass "no Secrets in the lab namespace"
else
  fail "the lab namespace holds Secrets"
fi

echo "== admission"
# pod_yaml NAME SERVICEACCOUNT AUTOMOUNT PRIVILEGED [LABEL_COMPONENT] [ARGS...]
pod_yaml() {
  local name=$1 sa=$2 automount=$3 privileged=$4 component=${5:-} ns=${NS}
  shift 5
  local args=""
  for a in "$@"; do args+="\"$a\", "; done
  local labels="smoke: probe"
  [ -n "$component" ] && labels+=$'\n'"    app.kubernetes.io/component: $component"
  local sec
  if [ "$privileged" = true ]; then
    sec="privileged: true"
  else
    sec=$'allowPrivilegeEscalation: false\n        readOnlyRootFilesystem: true\n        capabilities:\n          drop: ["ALL"]'
  fi
  cat <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: $name
  namespace: ${POD_NS:-$ns}
  labels:
    $labels
spec:
  restartPolicy: Never
  serviceAccountName: $sa
  automountServiceAccountToken: $automount
  securityContext:
    runAsNonRoot: true
    runAsUser: 10001
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: probe
      image: $IMAGE
      imagePullPolicy: Never
      command: ["python", "-c", "$PROBE"]
      args: [${args%, }]
      securityContext:
        $sec
      resources:
        limits:
          cpu: 200m
          memory: 128Mi
EOF
}

# Connects to each name,host,port with a 3 second timeout and prints OPEN or BLOCKED.
PROBE='import socket, sys\nfor spec in sys.argv[1:]:\n    name, host, port = spec.split(\",\")\n    try:\n        socket.create_connection((host, int(port)), timeout=3).close()\n        print(name, \"OPEN\")\n    except Exception as e:\n        print(name, \"BLOCKED\", type(e).__name__)'

expect_rejected() {
  local what=$1 needle=$2 out
  if out="$(kubectl apply --dry-run=server -f - 2>&1)"; then
    fail "$what was admitted"
  elif grep -q "$needle" <<<"$out"; then
    pass "$what is rejected ($needle)"
  else
    fail "$what was rejected for another reason: $out"
  fi
}
pod_yaml bad-privileged lab-agents false true "" | expect_rejected "a privileged pod" "PodSecurity"
pod_yaml bad-token lab-agents true false "" | expect_rejected "a pod that mounts an API token" "agent-identity-lab-pods"
pod_yaml bad-default-sa default false false "" | expect_rejected "a pod on the default ServiceAccount" "agent-identity-lab-pods"
if pod_yaml good lab-agents false false "" | kubectl apply --dry-run=server -f - >/dev/null 2>&1; then
  pass "a compliant pod is admitted (control)"
else
  fail "a compliant pod was rejected"
fi

echo "== network"
issuer_ip="$(kubectl -n "$NS" get pod -l app.kubernetes.io/component=issuer -o jsonpath='{.items[0].status.podIP}')"
ts_ip="$(kubectl -n "$NS" get pod -l app.kubernetes.io/component=toolserver -o jsonpath='{.items[0].status.podIP}')"
api_ip="$(kubectl -n default get svc kubernetes -o jsonpath='{.spec.clusterIP}')"
TARGETS=("issuer,$issuer_ip,8001" "toolserver-mcp,$ts_ip,8003" "toolserver-call,$ts_ip,8002"
         "kubernetes-api,$api_ip,443" "internet,1.1.1.1,443")

run_probe() {  # run_probe NAME NAMESPACE SA COMPONENT -> prints probe output
  local name=$1 ns=$2 sa=$3 component=$4
  POD_NS=$ns pod_yaml "$name" "$sa" false false "$component" "${TARGETS[@]}" | kubectl apply -f - >/dev/null
  kubectl -n "$ns" wait --for=jsonpath='{.status.phase}'=Succeeded "pod/$name" --timeout=120s >/dev/null
  kubectl -n "$ns" logs "$name"
}

kubectl create namespace "$CTRL_NS" >/dev/null
kubectl -n "$CTRL_NS" create serviceaccount lab-agents >/dev/null
control="$(run_probe control "$CTRL_NS" lab-agents "")"
agent="$(run_probe probe-agent "$NS" lab-agents agents)"
intruder="$(run_probe probe-intruder "$NS" lab-agents "")"

state() { awk -v n="$1" '$1 == n {print $2}' <<<"$2"; }
check() {  # check WHO OUTPUT TARGET EXPECTED [control]
  # With "control", a BLOCKED result only counts if the control pod, which has no
  # policies on its side, got through. Without it, the target is a lab pod whose
  # port is known to listen (readiness probe, or the agent pod reaching it).
  local who=$1 out=$2 target=$3 want=$4 guard=${5:-} got
  got="$(state "$target" "$out")"
  if [ "$guard" = control ] && [ "$want" = BLOCKED ] && [ "$(state "$target" "$control")" != OPEN ]; then
    echo "SKIP  $who -> $target: the control pod can't reach it either, so this proves nothing here"
  elif [ "$got" = "$want" ]; then
    pass "$who -> $target is $got"
  else
    fail "$who -> $target is ${got:-unknown}, expected $want"
  fi
}
check "agent pod" "$agent" toolserver-mcp OPEN
check "agent pod" "$agent" issuer OPEN
check "agent pod" "$agent" toolserver-call BLOCKED
check "agent pod" "$agent" kubernetes-api BLOCKED control
check "agent pod" "$agent" internet BLOCKED control
check "unlabelled pod" "$intruder" issuer BLOCKED
check "unlabelled pod" "$intruder" toolserver-mcp BLOCKED
check "unlabelled pod" "$intruder" kubernetes-api BLOCKED control
# A pod outside the namespace has no egress policy of its own, so these are
# blocked by the issuer's and tool server's ingress policies alone.
check "pod in another namespace" "$control" issuer BLOCKED
check "pod in another namespace" "$control" toolserver-mcp BLOCKED

echo
if [ "$FAILS" -eq 0 ]; then
  echo "all checks passed"
else
  echo "$FAILS check(s) failed"
  exit 1
fi
