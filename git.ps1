$repo = $PSScriptRoot; Set-Location $repo
Remove-Item (Join-Path $repo 'GIT.txt') -ErrorAction SilentlyContinue
git config --global --add safe.directory '*' *> gitpush.log
git add -A 2>> gitpush.log
git commit -F docs/commit-msg.txt 2>> gitpush.log | Out-File -Append gitpush.log
git tag -f rgr-submission 2>> gitpush.log
git rev-parse HEAD | Out-File -Encoding ascii (Join-Path $repo 'commit-hash.txt')
"--- gh check ---" | Out-File -Append gitpush.log
gh --version 2>> gitpush.log | Out-File -Append gitpush.log
if ($LASTEXITCODE -eq 0) {
  "--- gh repo create + push ---" | Out-File -Append gitpush.log
  gh repo create Tipsi1Tip/rgr-juiceshop --public --source . --remote origin --push 2>&1 | Out-File -Append gitpush.log
  git push origin rgr-submission 2>&1 | Out-File -Append gitpush.log
} else {
  "gh NOT available - will use GitHub Desktop" | Out-File -Append gitpush.log
}
"GIT_DONE" | Out-File -Encoding ascii (Join-Path $repo 'GIT.txt')
