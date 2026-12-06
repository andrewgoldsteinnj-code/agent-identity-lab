#!/usr/bin/env bash
# Renders the Helm chart with its default values and a SAMPLE cluster JWKS (a
# public key made for this repo, not any real cluster's) into
# charts/rendered/default.yaml. tests/test_helm_chart.py compares that file with
# deploy/kubernetes/ and checks it was made from the chart as it is now.
# Needs Helm (tested with v4.3.2). Run after any change to the chart.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CHART="$ROOT/charts/agent-identity-lab"
OUT="$ROOT/charts/rendered/default.yaml"
mkdir -p "$(dirname "$OUT")"
helm lint "$CHART" --set-file cluster.jwks="$CHART/ci/sample-jwks.json" >/dev/null
digest="$(python3 "$ROOT/scripts/chart_digest.py")"
{
  echo "# Rendered by scripts/render_chart.sh from chart sources with sha256 $digest"
  echo "# (helm template lab charts/agent-identity-lab --set-file cluster.jwks=charts/agent-identity-lab/ci/sample-jwks.json)"
  helm template lab "$CHART" --set-file cluster.jwks="$CHART/ci/sample-jwks.json"
} > "$OUT"
echo "wrote $OUT"
