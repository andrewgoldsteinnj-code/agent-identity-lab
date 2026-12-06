#!/usr/bin/env bash
# Copies the cluster's public ServiceAccount signing keys into the lab namespace
# as the `cluster-jwks` ConfigMap, so the issuer can check agent pods' projected
# tokens without any access to the Kubernetes API (DECISIONS D29). Lab use only.
#
# Run it after the namespace exists and before the issuer starts, and again if
# the cluster's signing key changes. Prints the cluster's token issuer, which
# must match --cluster-issuer in deploy/kubernetes/issuer.yaml.
set -euo pipefail
NS=${NS:-agent-identity-lab}

tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
kubectl get --raw /openid/v1/jwks > "$tmp"
python3 - "$tmp" <<'PY'
import json, sys
jwks = json.load(open(sys.argv[1]))
keys = jwks.get("keys") or []
assert keys and all("d" not in k for k in keys), "cluster JWKS must hold public keys only"
PY
kubectl -n "$NS" create configmap cluster-jwks --from-file=jwks.json="$tmp" \
  --dry-run=client -o yaml | kubectl apply -f - >/dev/null
iss="$(kubectl get --raw /.well-known/openid-configuration \
  | python3 -c 'import json, sys; print(json.load(sys.stdin)["issuer"])')"
echo "cluster-jwks ConfigMap updated; cluster token issuer is $iss"
