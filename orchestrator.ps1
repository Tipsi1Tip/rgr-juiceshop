$ErrorActionPreference = "Continue"
$repo = $PSScriptRoot
Set-Location $repo
function Log($m){ $t = Get-Date -Format "HH:mm:ss"; $line = "$t  $m"; $line | Tee-Object -FilePath (Join-Path $repo 'run.log') -Append }
"START" | Out-File -Encoding ascii (Join-Path $repo 'STATUS.txt')
Remove-Item (Join-Path $repo 'run.log') -ErrorAction SilentlyContinue
Log "repo=$repo"

# wait for docker daemon (up to ~3 min)
Log "waiting for Docker daemon..."
$dockerOk = $false
for ($i=0; $i -lt 60; $i++) {
  docker info *> $null
  if ($LASTEXITCODE -eq 0) { $dockerOk = $true; break }
  Start-Sleep 3
}
if (-not $dockerOk) { Log "DOCKER NOT AVAILABLE"; "FAIL:docker" | Out-File -Encoding ascii STATUS.txt; exit 1 }
Log "Docker ready"

# python resolver
$PY = "python"; & $PY --version *> $null; if ($LASTEXITCODE -ne 0) { $PY = "py" }
Log "python = $PY"

# 0. baseline worktree
git config --global --add safe.directory '*' *>> run.log
git worktree remove --force .baseline *>> run.log 2>&1
if (Test-Path .baseline) { Remove-Item -Recurse -Force .baseline -ErrorAction SilentlyContinue }
git worktree add --detach .baseline vulnerable-baseline *>> run.log
Log "baseline worktree ready"

# 1. deploy (build fixed, pull vuln) -- several minutes
Log "docker compose up --build (several minutes)..."
docker compose up -d --build *>> run.log
"DEPLOYED" | Out-File -Encoding ascii STATUS.txt
Log "compose up returned"

function WaitUp($url,$name){
  for($i=0;$i -lt 120;$i++){
    try { $r = Invoke-WebRequest -UseBasicParsing "$url/rest/admin/application-version" -TimeoutSec 5
          if ($r.StatusCode -eq 200) { Log "$name UP"; return $true } } catch {}
    Start-Sleep 3
  }
  Log "$name TIMEOUT"; return $false
}
WaitUp "http://127.0.0.1:4281" "vuln"  | Out-Null
WaitUp "http://127.0.0.1:4280" "fixed" | Out-Null
docker image inspect bkimminich/juice-shop:latest --format '{{index .RepoDigests 0}}' | Out-File -Encoding ascii (Join-Path $repo 'docs\run-logs\vuln-image-digest.txt')

# 2. regression tests on host
Log "install test deps"
& $PY -m pip install --quiet --disable-pip-version-check requests pytest *>> run.log
Log "pytest against vulnerable (4281)"
$env:EVIDENCE_TAG="vulnerable"; $env:TARGET="http://127.0.0.1:4281"
& $PY -m pytest -v (Join-Path $repo 'tests') > (Join-Path $repo 'docs\run-logs\pytest-vuln.log') 2>&1
Log "pytest against fixed (4280)"
$env:EVIDENCE_TAG="fixed"; $env:TARGET="http://127.0.0.1:4280"
& $PY -m pytest -v (Join-Path $repo 'tests') > (Join-Path $repo 'docs\run-logs\pytest-fixed.log') 2>&1
"TESTED" | Out-File -Encoding ascii STATUS.txt

# 3. scanners (docker)
$SG="semgrep/semgrep:1.95.0"; $TV="aquasec/trivy:0.58.1"; $GL="zricethezav/gitleaks:v8.21.2"
function Scan($srcrel,$out){
  New-Item -ItemType Directory -Force -Path (Join-Path $repo $out) | Out-Null
  Log "SAST std  $srcrel"
  docker run --rm -v "${repo}:/work" -w /work $SG semgrep scan --config p/typescript --config p/nodejs --config p/security-audit --json --metrics=off --output "$out/semgrep.json" "$srcrel/routes" "$srcrel/lib" "$srcrel/models" "$srcrel/data" *>> run.log
  Log "SAST v7   $srcrel"
  docker run --rm -v "${repo}:/work" -w /work $SG semgrep scan --config tools/semgrep/variant7.yml --json --metrics=off --output "$out/semgrep-variant7.json" "$srcrel/routes/login.ts" "$srcrel/routes/search.ts" "$srcrel/routes/trackOrder.ts" "$srcrel/routes/updateProductReviews.ts" "$srcrel/routes/showProductReviews.ts" *>> run.log
  Log "SCA       $srcrel"
  docker run --rm -v "${repo}:/work" -w /work $TV fs -q --scanners vuln,secret --format json --output "$out/trivy.json" "$srcrel" *>> run.log
  Log "secrets   $srcrel"
  docker run --rm -v "${repo}:/work" -w /work $GL dir "$srcrel" --report-format json --report-path "$out/gitleaks.json" --exit-code 0 *>> run.log
}
Scan ".baseline/target" "scans/before"
Scan "target" "scans/after"
"SCANNED" | Out-File -Encoding ascii STATUS.txt

git worktree remove --force .baseline *>> run.log 2>&1
Log "ALL DONE"
"DONE" | Out-File -Encoding ascii (Join-Path $repo 'STATUS.txt')
