#!/usr/bin/env bash
# daily-review.sh: run logtriage on one auth log and save a dated JSON report.
# Usage: ./daily-review.sh AUTH_LOG [REPORT_DIR]
# Exit codes: 0 nothing flagged, 1 sources flagged (report saved), 2 error.
set -euo pipefail

usage() { echo "usage: $0 AUTH_LOG [REPORT_DIR]" >&2; exit 2; }
[[ $# -ge 1 && $# -le 2 ]] || usage
log="$1"
outdir="${2:-reports}"
[[ -r "$log" ]] || { echo "$0: cannot read $log" >&2; exit 2; }

here="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$outdir"
report="$outdir/review-$(date -u +%Y-%m-%d).json"
tmp="$(mktemp "$outdir/.review.XXXXXX")"
trap 'rm -f "$tmp"' EXIT

# logtriage exits 1 when it flags something; that is a result, not a failure.
status=0
python3 "$here/logtriage.py" "$log" > "$tmp" || status=$?
if [[ $status -ge 2 ]]; then
  echo "$0: logtriage failed with exit code $status" >&2
  exit 2
fi
mv "$tmp" "$report"
echo "saved $report"
exit "$status"
