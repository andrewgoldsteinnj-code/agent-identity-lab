#!/bin/sh
# Check the Sigma rules and convert them to SIEM queries with sigma-cli.
#
#   SIGMA=/path/to/sigma SIGMA_KUSTO=/path/to/sigma scripts/convert_sigma.sh
#
# sigma-cli is not a lab dependency. detections/README.md says which versions
# were used and why there are two. Output goes to detections/converted/, which
# is committed so a reviewer can read the queries without installing anything.
set -eu
cd "$(dirname "$0")/.."
: "${SIGMA:?set SIGMA to sigma-cli 4.x with the splunk and elasticsearch backends}"
: "${SIGMA_KUSTO:?set SIGMA_KUSTO to sigma-cli 3.x with the kusto backend}"

RULES=detections/rules
OUT=detections/converted
BASE="$RULES/lab_tool_call_denied.yml"   # the rule the correlation counts
SINGLE=$(grep -L '^correlation:' "$RULES"/*.yml | sort)
CORRELATION=$(grep -l '^correlation:' "$RULES"/*.yml | sort)

# The ATT&CK tag validator downloads ATT&CK data at run time. The rules carry
# no ATT&CK tags (their ATLAS and OWASP ids are in the descriptions), so skip it.
"$SIGMA" check --fail-on-issues -x attacktag "$RULES"

# convert TARGET OUTFILE SIGMA_BINARY PIPELINE_OR_EMPTY
convert() {
    target=$1 out=$2 bin=$3 pipeline=$4
    : > "$out"
    for rule in $SINGLE; do
        echo "### $rule" >> "$out"
        if [ -n "$pipeline" ]; then
            "$bin" convert -t "$target" -p "$pipeline" "$rule" >> "$out"
        else
            "$bin" convert -t "$target" "$rule" >> "$out"
        fi
        echo >> "$out"
    done
}

convert splunk "$OUT/splunk.txt" "$SIGMA" detections/pipelines/splunk.yml
convert esql "$OUT/elastic-esql.txt" "$SIGMA" detections/pipelines/elastic.yml
convert lucene "$OUT/elastic-lucene.txt" "$SIGMA" detections/pipelines/elastic.yml
convert kusto "$OUT/sentinel-kql.txt" "$SIGMA_KUSTO" ""

# Correlation rules: only the Splunk and ES|QL backends support them. The
# output repeats the base rule's query first, then the correlation query.
for rule in $CORRELATION; do
    for pair in "splunk splunk.txt splunk.yml" "esql elastic-esql.txt elastic.yml"; do
        set -- $pair
        echo "### $rule (correlation; first query is the base rule)" >> "$OUT/$2"
        "$SIGMA" convert -t "$1" -p "detections/pipelines/$3" "$rule" "$BASE" >> "$OUT/$2"
        echo >> "$OUT/$2"
    done
done
echo "checked and converted $(ls "$RULES"/*.yml | wc -l) rule files into $OUT"
