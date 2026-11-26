#!/usr/bin/env bash
# RGR variant 7 — reproducible SAST / SCA / secret scan of one source tree.
# Usage: scripts/run-scans.sh <source-dir> <output-dir>
# Runs pinned tool containers, writes JSON reports and a merged summary.tsv.
set -euo pipefail

SRC=$(realpath "$1")
OUT=$(realpath -m "$2")
ROOT=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$OUT"

SEMGREP=semgrep/semgrep:1.95.0
TRIVY=aquasec/trivy:0.58.1
GITLEAKS=zricethezav/gitleaks:v8.21.2

echo "[*] SAST (standard rulesets) ..."
docker run --rm -v "$SRC:/src:ro" "$SEMGREP" semgrep scan \
  --config p/typescript --config p/nodejs --config p/security-audit \
  --json --metrics=off \
  /src/routes /src/lib /src/models /src/data \
  > "$OUT/semgrep.json" 2> "$OUT/semgrep.log" || true

echo "[*] SAST (variant-7 custom rules) ..."
docker run --rm -v "$SRC:/src:ro" -v "$ROOT/tools/semgrep:/rules:ro" "$SEMGREP" semgrep scan \
  --config /rules/variant7.yml --json --metrics=off \
  /src/routes/login.ts /src/routes/search.ts /src/routes/trackOrder.ts \
  /src/routes/updateProductReviews.ts /src/routes/showProductReviews.ts \
  > "$OUT/semgrep-variant7.json" 2>> "$OUT/semgrep.log" || true

echo "[*] SCA (dependencies) + SBOM ..."
docker run --rm -v "$SRC:/src:ro" "$TRIVY" fs -q --scanners vuln,secret --format json /src \
  > "$OUT/trivy.json" 2> "$OUT/trivy.log" || true
docker run --rm -v "$SRC:/src:ro" -v "$OUT:/out" "$TRIVY" fs -q --format cyclonedx --output /out/sbom.json /src || true

echo "[*] Secret scan ..."
docker run --rm -v "$SRC:/src:ro" -v "$OUT:/out" "$GITLEAKS" dir /src \
  --report-format json --report-path /out/gitleaks.json --exit-code 0 > "$OUT/gitleaks.log" 2>&1 || true

python3 "$ROOT/tools/summarize.py" "$OUT" > "$OUT/summary.tsv"
echo "[+] findings written to $OUT (summary.tsv: $(($(wc -l < "$OUT/summary.tsv") - 1)) rows)"
