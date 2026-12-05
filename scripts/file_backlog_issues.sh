#!/usr/bin/env bash
# File one GitHub issue per backlog rule, idempotently.
#
# Usage: scripts/file_backlog_issues.sh <owner/repo> [--dry-run]
#
# Renders issue payloads with `agentwatch backlog issues`, makes sure every
# label and the M4 milestone exist, then creates an issue for each rule that
# does not have one yet. An existing issue is recognised by the hidden
# `<!-- agentwatch-rule-id: ... -->` marker in its body, so re-running the
# script after adding rules to backlog/rules.yaml files only the new ones.
#
# Requires: gh (authenticated, with issues:write on the repository), jq, uv.
set -euo pipefail

usage() {
  echo "usage: $0 <owner/repo> [--dry-run]" >&2
  exit 2
}

[[ $# -ge 1 && $# -le 2 ]] || usage
repo="$1"
dry_run=false
if [[ $# -eq 2 ]]; then
  [[ "$2" == "--dry-run" ]] || usage
  dry_run=true
fi
[[ "$repo" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || usage

milestone_title="M4: Detection rules v1 + test harness"

for tool in gh jq uv; do
  command -v "$tool" >/dev/null || { echo "error: $tool is required" >&2; exit 1; }
done

workdir="$(mktemp -d)"
trap 'rm -rf "$workdir"' EXIT
uv run agentwatch backlog issues --out "$workdir/issues.json"

label_meta() {
  case "$1" in
    detection-rule) echo "5319e7|Planned AgentWatch detection rule" ;;
    M4) echo "fbca04|Milestone M4: detection rules v1" ;;
    *) echo "0e8a16|Rule category: $1" ;;
  esac
}

existing_labels="$(gh api "repos/$repo/labels?per_page=100" --jq '.[].name')"
while read -r label; do
  if grep -qxF "$label" <<<"$existing_labels"; then
    continue
  fi
  IFS='|' read -r color description <<<"$(label_meta "$label")"
  echo "create label: $label"
  if [[ "$dry_run" == false ]]; then
    gh api "repos/$repo/labels" -f name="$label" -f color="$color" \
      -f description="$description" >/dev/null
  fi
done < <(jq -r '.labels[]' "$workdir/issues.json")

milestone_number="$(gh api "repos/$repo/milestones?state=all&per_page=100" \
  --jq ".[] | select(.title == \"$milestone_title\") | .number")"
if [[ -z "$milestone_number" ]]; then
  echo "create milestone: $milestone_title"
  if [[ "$dry_run" == false ]]; then
    milestone_number="$(gh api "repos/$repo/milestones" -f title="$milestone_title" \
      -f description="Write the planned Sigma rules with positive and negative tests (README M4)." \
      --jq '.number')"
  fi
fi

# Collect rule IDs that already have an issue (open or closed), page by page.
filed="$workdir/filed.txt"
: >"$filed"
page=1
while :; do
  batch="$(gh api "repos/$repo/issues?state=all&labels=detection-rule&per_page=100&page=$page")"
  count="$(jq 'length' <<<"$batch")"
  jq -r '.[].body // "" | capture("<!-- agentwatch-rule-id: (?<id>AW-[A-Z]+-[0-9]{3}) -->")? | .id' \
    <<<"$batch" >>"$filed"
  [[ "$count" -lt 100 ]] && break
  page=$((page + 1))
done

created=0
skipped=0
total="$(jq '.issues | length' "$workdir/issues.json")"
for ((i = 0; i < total; i++)); do
  rule_id="$(jq -r ".issues[$i].rule_id" "$workdir/issues.json")"
  if grep -qxF "$rule_id" "$filed"; then
    skipped=$((skipped + 1))
    continue
  fi
  echo "create issue: $rule_id"
  created=$((created + 1))
  [[ "$dry_run" == true ]] && continue
  jq ".issues[$i] | {title, body, labels, milestone: ${milestone_number}}" \
    "$workdir/issues.json" >"$workdir/payload.json"
  gh api "repos/$repo/issues" --input "$workdir/payload.json" --jq '.html_url'
done

echo "done: $created to create, $skipped already filed (dry run: $dry_run)"
