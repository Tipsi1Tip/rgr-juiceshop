#!/usr/bin/env bash
# Run the full scan suite against the vulnerable baseline and the fixed tree,
# using a throwaway git worktree checked out at the vulnerable-baseline tag.
# Usage: scripts/scan-before-after.sh
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

BASELINE_REF="${BASELINE_REF:-vulnerable-baseline}"
WT=".baseline"

echo "== BEFORE: $BASELINE_REF =="
rm -rf "$WT"
git worktree remove --force "$WT" 2>/dev/null || true
git worktree add --detach "$WT" "$BASELINE_REF"
scripts/run-scans.sh "$WT/target" scans/before

echo "== AFTER: working tree (HEAD) =="
scripts/run-scans.sh target scans/after

git worktree remove --force "$WT" 2>/dev/null || true
echo "== DIFF =="
python3 tools/compare.py scans/before/summary.tsv scans/after/summary.tsv
