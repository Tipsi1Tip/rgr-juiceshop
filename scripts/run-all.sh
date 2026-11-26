#!/usr/bin/env bash
# One-command dynamic pipeline for the RGR run (execute on a host with Docker).
#   1. prepare vulnerable-baseline worktree (for the before/after SAST)
#   2. deploy both copies (build fixed, pull vulnerable) on an internal network
#   3. capture manual exploitation evidence (vulnerable + fixed)
#   4. run SAST/SCA/secret scans before/after and the quality gate
#   5. run the regression suite against both copies
# Logs and artifacts land in docs/run-logs/, scans/ and evidence/.
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd); cd "$ROOT"
LOGS=docs/run-logs; mkdir -p "$LOGS"

wait_up() {  # $1 = base url, $2 = name
  echo -n "[*] waiting for $2 ($1) "
  for _ in $(seq 1 90); do
    if curl -sf "$1/rest/admin/application-version" >/dev/null 2>&1; then echo "up"; return 0; fi
    echo -n "."; sleep 2
  done
  echo " TIMEOUT"; return 1
}

echo "### 1/5 baseline worktree"
git worktree remove --force .baseline 2>/dev/null || true
git worktree add --detach .baseline vulnerable-baseline

echo "### 2/5 deploy"
docker compose pull juice-vuln 2>&1 | tee "$LOGS/compose-pull.log"
docker image inspect bkimminich/juice-shop:latest --format 'vuln image digest: {{index .RepoDigests 0}}' | tee "$LOGS/vuln-image-digest.txt" || true
docker compose up -d --build 2>&1 | tee "$LOGS/compose-up.log"
wait_up http://127.0.0.1:4281 juice-vuln
wait_up http://127.0.0.1:4280 juice-fixed

echo "### 3/5 exploitation evidence"
TARGET=http://127.0.0.1:4281 bash scripts/exploit.sh 2>&1 | tee "$LOGS/exploit-vuln.log"
TARGET=http://127.0.0.1:4280 bash scripts/exploit.sh 2>&1 | tee "$LOGS/exploit-fixed.log"

echo "### 4/5 scans before/after + gate"
bash scripts/scan-before-after.sh 2>&1 | tee "$LOGS/scans.log"
REPORTS_DIR=scans/after python3 tools/gate.py 2>&1 | tee "$LOGS/gate-after.log" || true
REPORTS_DIR=scans/before python3 tools/gate.py 2>&1 | tee "$LOGS/gate-before.log" || true

echo "### 5/5 regression tests"
( cd tests && TARGET=http://127.0.0.1:4281 EVIDENCE_TAG=vulnerable python3 -m pytest -v ) 2>&1 | tee "$LOGS/pytest-vuln.log" || true
( cd tests && TARGET=http://127.0.0.1:4280 EVIDENCE_TAG=fixed      python3 -m pytest -v ) 2>&1 | tee "$LOGS/pytest-fixed.log" || true

git worktree remove --force .baseline 2>/dev/null || true
echo "[+] done. Logs in $LOGS/, scans in scans/, evidence in evidence/"
