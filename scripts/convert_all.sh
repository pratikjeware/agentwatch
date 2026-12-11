#!/usr/bin/env bash
# Convert every AgentWatch Sigma rule to every supported backend (README M4, ADR 0017).
#
# Usage: scripts/convert_all.sh [OUTPUT_DIR]   (default: dist)
#
# Writes one file per backend and rule group under OUTPUT_DIR:
#   lucene/   Lucene query strings: opensearch.txt for OpenSearch (flat_object fields
#             queried through _valueAndPath), elasticsearch.txt for Elasticsearch
#   esql/     Elasticsearch ES|QL
#   splunk/   Splunk SPL
#   sqlite/   SQLite, the backend the test harness runs
#   opensearch_monitors/   the generated Alerting monitors (copied from lab/monitors/)
#
# Single-event rules convert to every backend. Threshold correlations (event_count,
# value_count) convert to ES|QL, Splunk and SQLite; sequence correlations
# (temporal_ordered) only to SQLite, because the other backends do not support them.
# In OpenSearch every correlation runs as its generated monitor (ADR 0019).
# Any conversion error fails the script.
set -euo pipefail

cd "$(dirname "$0")/.."
OUT="${1:-dist}"
PIPELINE="agentwatch"
SINGLE_EVENT_TARGETS=(esql splunk sqlite)
THRESHOLD_TARGETS=(esql splunk sqlite)

single_event_dirs=()
for dir in rules/*/; do
  [[ "$dir" == "rules/correlation/" ]] || single_event_dirs+=("$dir")
done
# Each correlation directory holds its correlations and their base rules.
threshold=(rules/correlation/threshold)
sequence=(rules/correlation/sequence)

convert() {
  local target="$1" output="$2"
  shift 2
  convert_with "$target" "$output" --pipeline "$PIPELINE" "$@"
}

convert_with() {
  local target="$1" output="$2"
  shift 2
  mkdir -p "$(dirname "$output")"
  uv run --frozen sigma convert --target "$target" --output "$output" "$@"
  echo "converted: $output"
}

rm -rf "$OUT"
convert lucene "$OUT/lucene/elasticsearch.txt" "${single_event_dirs[@]}"
convert_with lucene "$OUT/lucene/opensearch.txt" --pipeline "$PIPELINE" \
  --pipeline "${PIPELINE}_opensearch" "${single_event_dirs[@]}"
for target in "${SINGLE_EVENT_TARGETS[@]}"; do
  convert "$target" "$OUT/$target/single_event.txt" "${single_event_dirs[@]}"
done
for target in "${THRESHOLD_TARGETS[@]}"; do
  convert "$target" "$OUT/$target/correlation_threshold.txt" "${threshold[@]}"
done
convert sqlite "$OUT/sqlite/correlation_sequence.txt" "${sequence[@]}"

mkdir -p "$OUT/opensearch_monitors"
cp lab/monitors/*.json "$OUT/opensearch_monitors/"
echo "copied: $OUT/opensearch_monitors/ ($(find "$OUT/opensearch_monitors" -name '*.json' | wc -l) monitors)"
