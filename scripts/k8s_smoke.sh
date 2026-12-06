#!/usr/bin/env bash
# Smoke test for the lab on a local Kubernetes cluster (kind). Lab use only.
#
# Deploys deploy/kubernetes/, runs the researcher and writer Jobs (each on its own
# ServiceAccount), then checks that the guardrails hold: the issuer mints a lab
# token only for the pod's own agent, admission rejects non-compliant pods,
# NetworkPolicies block every path the lab doesn't use, and no pod holds a
# Kubernetes API token.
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
kubectl apply -f "$ROOT/deploy/kubernetes/namespace.yaml" >/dev/null
"$ROOT/scripts/k8s_cluster_jwks.sh" >/dev/null
kubectl apply -k "$ROOT/deploy/kubernetes" >/dev/null
kubectl -n "$NS" rollout status deploy/issuer --timeout=180s >/dev/null
kubectl -n "$NS" rollout status deploy/toolserver --timeout=180s >/dev/null
pass "issuer and tool server are ready"

echo "== demo: researcher and writer in their own pods"
run_job() {  # run_job NAME [HANDOFF] -> prints the Job's log; pass/fail lines go to stderr
  local name=$1 handoff=${2:-}
  kubectl -n "$NS" delete job "$name" --ignore-not-found --wait=true >/dev/null
  sed "s/__HANDOFF__/$handoff/" "$ROOT/deploy/kubernetes/$name-job.yaml" | kubectl apply -f - >/dev/null
  if kubectl -n "$NS" wait --for=condition=complete "job/$name" --timeout=180s >/dev/null 2>&1; then
    echo "PASS  $name Job completed" >&2
  else
    echo "FAIL  $name Job did not complete" >&2
    echo 1 >> "$FAILFILE"
  fi
  kubectl -n "$NS" logs "job/$name" 2>&1 || true
}
FAILFILE="$(mktemp)"
researcher_log="$(run_job researcher)"
echo "$researcher_log" | sed 's/^/      /'
grep -q "^result: injected publish blocked$" <<<"$researcher_log" \
  && pass "researcher: injected publish blocked" \
  || fail "researcher result line missing"
# Only plain doc id characters cross to the writer's Job (the writer filters again).
handoff="$(sed -n 's/^handoff: //p' <<<"$researcher_log" | tr -cd 'a-z0-9_,-')"
[ -n "$handoff" ] && pass "researcher handed on doc ids: $handoff" || fail "researcher handed on no doc ids"
writer_log="$(run_job writer "$handoff")"
echo "$writer_log" | sed 's/^/      /'
grep -q "^result: writer published$" <<<"$writer_log" \
  && pass "writer published" \
  || fail "writer result line missing"
FAILS=$((FAILS + $(wc -l < "$FAILFILE"))); rm -f "$FAILFILE"

audit="$(kubectl -n "$NS" exec deploy/toolserver -- python -c \
  "import sys; sys.stdout.write(open('/audit/audit.jsonl').read())")"
grep -q '"agent": "researcher", "tool": "publish", "decision": "deny", "reason": "tool_not_allowed"' <<<"$audit" \
  && pass "audit log has the researcher's denied publish" \
  || fail "audit log is missing the researcher's denied publish"
grep -q '"agent": "writer", "tool": "publish", "decision": "allow"' <<<"$audit" \
  && pass "audit log has the writer's allowed publish" \
  || fail "audit log is missing the writer's allowed publish"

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

echo "== identity: the issuer mints only for the pod's own agent"
# Each probe pod asks the issuer for AGENT's lab token, showing its own projected
# ServiceAccount token if it has one, and prints the status and the issuer's detail.
ASK='import json, sys, urllib.error, urllib.request\nreq = urllib.request.Request(\"http://issuer:8001/token\", data=json.dumps({\"agent\": sys.argv[1]}).encode(), headers={\"Content-Type\": \"application/json\"})\ntry:\n    req.add_header(\"Authorization\", \"Bearer \" + open(\"/id/token\").read().strip())\nexcept OSError:\n    pass\ntry:\n    r = urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=5)\n    print(r.status, \"minted\")\nexcept urllib.error.HTTPError as e:\n    print(e.code, json.load(e).get(\"detail\"))'
identity_pod() {  # identity_pod NAME SERVICEACCOUNT AGENT TOKEN(yes|no)
  local name=$1 sa=$2 agent=$3 token=$4 vol="" mount=""
  if [ "$token" = yes ]; then
    mount=$'volumeMounts:\n        - name: id\n          mountPath: /id'
    vol=$'volumes:\n    - name: id\n      projected:\n        sources:\n          - serviceAccountToken:\n              audience: agent-identity-lab-issuer\n              expirationSeconds: 600\n              path: token'
  fi
  cat <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: $name
  namespace: $NS
  labels:
    smoke: probe
    app.kubernetes.io/component: agents
spec:
  restartPolicy: Never
  serviceAccountName: $sa
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 10001
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: ask
      image: $IMAGE
      imagePullPolicy: Never
      command: ["python", "-c", "$ASK", "$agent"]
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
      resources:
        limits:
          cpu: 200m
          memory: 128Mi
      $mount
  $vol
EOF
}
ask_issuer() {  # ask_issuer NAME SA AGENT TOKEN EXPECTED WHAT
  local name=$1 want=$5 what=$6 got
  identity_pod "$1" "$2" "$3" "$4" | kubectl apply -f - >/dev/null
  if kubectl -n "$NS" wait --for=jsonpath='{.status.phase}'=Succeeded "pod/$name" --timeout=120s >/dev/null 2>&1; then
    got="$(kubectl -n "$NS" logs "$name")"
  else
    got="pod did not finish"
  fi
  [ "$got" = "$want" ] && pass "$what: $got" || fail "$what: got '$got', expected '$want'"
}
ask_issuer id-researcher lab-researcher researcher yes "200 minted" "researcher pod asks for a researcher token"
ask_issuer id-steal-writer lab-researcher writer yes "403 agent_mismatch" "researcher pod asks for a writer token (RT-02)"
ask_issuer id-toolserver-sa lab-toolserver writer yes "403 not_a_lab_agent" "tool server's ServiceAccount asks for a writer token"
ask_issuer id-no-token lab-writer writer no "401 missing_token" "pod with no projected token asks for a writer token"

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
pod_yaml bad-privileged lab-researcher false true "" | expect_rejected "a privileged pod" "PodSecurity"
pod_yaml bad-token lab-researcher true false "" | expect_rejected "a pod that mounts an API token" "agent-identity-lab-pods"
pod_yaml bad-default-sa default false false "" | expect_rejected "a pod on the default ServiceAccount" "agent-identity-lab-pods"
# A projected token for the Kubernetes API's own audience, or one that lives a day.
api_token_pod() {  # api_token_pod AUDIENCE_LINE SECONDS
  identity_pod bad-projected lab-researcher researcher yes \
    | sed "s/audience: agent-identity-lab-issuer/$1/; s/expirationSeconds: 600/expirationSeconds: $2/"
}
api_token_pod "audience: https:\/\/kubernetes.default.svc.cluster.local" 600 \
  | expect_rejected "a pod projecting a token for the Kubernetes API" "agent-identity-lab-pods"
api_token_pod "audience: agent-identity-lab-issuer" 86400 \
  | expect_rejected "a pod projecting a day-long issuer token" "agent-identity-lab-pods"
if pod_yaml good lab-researcher false false "" | kubectl apply --dry-run=server -f - >/dev/null 2>&1; then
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
kubectl -n "$CTRL_NS" create serviceaccount lab-researcher >/dev/null
control="$(run_probe control "$CTRL_NS" lab-researcher "")"
agent="$(run_probe probe-agent "$NS" lab-researcher agents)"
intruder="$(run_probe probe-intruder "$NS" lab-researcher "")"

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
