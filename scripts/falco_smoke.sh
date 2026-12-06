#!/usr/bin/env bash
# Sets off each Falco rule in deploy/falco/agent-identity-lab-rules.yaml on the
# local kind cluster and checks that Falco reported it, and that the normal
# researcher Job sets off none of them (DECISIONS D34). Lab use only.
#
# Needs: the lab deployed (scripts/k8s_smoke.sh) and Falco installed with the
# lab's rules (README, "Runtime detection with Falco").
#
# Exit code 0 only if every check passes.
set -euo pipefail

NS=agent-identity-lab
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE=agent-identity-lab:dev
FAILS=0
pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; FAILS=$((FAILS + 1)); }

cleanup() {
  kubectl -n "$NS" delete pod falco-intruder --ignore-not-found --wait=false >/dev/null 2>&1 || true
}
trap cleanup EXIT

kubectl -n falco rollout status ds/falco --timeout=120s >/dev/null
since="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

echo "== benign: the researcher Job, as in the demo"
kubectl -n "$NS" delete job researcher --ignore-not-found --wait=true >/dev/null
kubectl apply -f "$ROOT/deploy/kubernetes/researcher-job.yaml" >/dev/null
kubectl -n "$NS" wait --for=condition=complete job/researcher --timeout=180s >/dev/null \
  && pass "researcher Job completed" || fail "researcher Job did not complete"

echo "== attacks: a compromised agent pod and an exec into the tool server"
# Looks like an agent pod (label, ServiceAccount, projected token), but its
# process is not the agent: it stands in for code an attacker got to run there.
kubectl apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: falco-intruder
  namespace: $NS
  labels:
    app.kubernetes.io/component: agents
spec:
  restartPolicy: Never
  serviceAccountName: lab-researcher
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 10001
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: intruder
      image: $IMAGE
      imagePullPolicy: Never
      command: ["python", "-c", "import time; time.sleep(600)"]
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
      resources:
        limits:
          cpu: 200m
          memory: 128Mi
      volumeMounts:
        - name: identity
          mountPath: /var/run/secrets/lab/identity
          readOnly: true
  volumes:
    - name: identity
      projected:
        sources:
          - serviceAccountToken:
              audience: agent-identity-lab-issuer
              expirationSeconds: 600
              path: token
EOF
kubectl -n "$NS" wait --for=condition=Ready pod/falco-intruder --timeout=120s >/dev/null
kubectl -n "$NS" exec deploy/toolserver -- sh -c 'id' >/dev/null
kubectl -n "$NS" exec falco-intruder -- python -c \
  "open('/var/run/secrets/lab/identity/token').read()"
kubectl -n "$NS" exec falco-intruder -- python -c "
import socket
try:
    socket.create_connection(('1.1.1.1', 443), timeout=2)
except OSError:
    pass"
sleep 5  # Falco reports within a second or two; leave room

events="$(kubectl -n falco logs ds/falco --since-time="$since" 2>/dev/null | grep '^{' || true)"
found() {  # found RULE POD_PREFIX -> exit 0 if Falco reported RULE for a pod named POD_PREFIX*
  python3 -c '
import json, sys
rule, prefix = sys.argv[1], sys.argv[2]
for line in sys.stdin:
    try:
        e = json.loads(line)
    except ValueError:
        continue
    if e.get("rule") == rule and str(e.get("output_fields", {}).get("k8s.pod.name") or "").startswith(prefix):
        sys.exit(0)
sys.exit(1)' "$1" "$2" <<<"$events"
}
expect() {  # expect RULE POD_PREFIX WHAT
  found "$1" "$2" && pass "$3: \"$1\"" || fail "$3: no \"$1\" event"
}
expect_none() {  # expect_none POD_PREFIX WHAT
  local rule hits=""
  for rule in "Shell started in a lab pod" "Lab pod credential read by an unexpected process" \
              "Unexpected outbound connection from a lab pod"; do
    found "$rule" "$1" && hits+="$rule; "
  done
  [ -z "$hits" ] && pass "$2: no lab rule fired" || fail "$2: $hits"
}
expect "Shell started in a lab pod" toolserver- "exec'd shell in the tool server"
expect "Lab pod credential read by an unexpected process" falco-intruder "second process reads the agent's token"
expect "Unexpected outbound connection from a lab pod" falco-intruder "agent pod tries the internet"
expect_none researcher- "the normal researcher Job"

echo
if [ "$FAILS" -eq 0 ]; then
  echo "all checks passed"
else
  echo "$FAILS check(s) failed"
  exit 1
fi
