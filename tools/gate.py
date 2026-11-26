#!/usr/bin/env python3
"""Quality gate for the variant-7 (injections) profile.

Fails the build (exit 1) when the custom variant-7 Semgrep rules report any
ERROR-level finding, i.e. an unfixed SQL/NoSQL injection in the audited routes.
Dependency (SCA) and secret findings are reported for information but do not
gate, because they fall outside the injections profile of this variant and are
tracked in the risk register / remediation plan instead.

Fails closed: a missing or corrupt report also blocks the build.
"""
import json
import os
import sys

REPORTS = os.environ.get("REPORTS_DIR", "reports")


def load(name):
    try:
        with open(os.path.join(REPORTS, name), encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, json.JSONDecodeError):
        return None


def main():
    report = load("semgrep-variant7.json")
    if report is None:
        print("::error::Quality gate: missing or broken semgrep-variant7.json, build blocked")
        return 1

    errors = [r for r in report.get("results", []) if r["extra"]["severity"] == "ERROR"]
    for r in errors:
        rule = r["check_id"].split(".")[-1]
        print(f"::error file={r['path']},line={r['start']['line']}::{rule}")

    # Informational: surface SCA HIGH/CRITICAL and secrets without gating.
    trivy = load("trivy.json") or {}
    high = sum(1 for res in trivy.get("Results", []) or []
               for v in res.get("Vulnerabilities", []) or []
               if v.get("Severity") in ("HIGH", "CRITICAL"))
    secrets = load("gitleaks.json") or []
    print(f"[info] SCA HIGH/CRITICAL dependencies (not gated): {high}")
    print(f"[info] hardcoded secrets (not gated): {len(secrets) if isinstance(secrets, list) else 0}")

    if errors:
        print(f"Quality gate: FAILED ({len(errors)} injection finding(s))")
        return 1
    print("Quality gate: PASSED (no injection findings in audited routes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
