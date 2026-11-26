#!/usr/bin/env python3
"""Merge Semgrep / Trivy / Gitleaks JSON reports in a directory into one TSV."""
import json
import os
import sys


def load(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, json.JSONDecodeError):
        return None


def rel(path):
    # Strip the container mount prefix so paths read as repo-relative.
    for marker in ("/src/", "/juice-shop/", "target/"):
        i = path.find(marker)
        if i != -1:
            return path[i + len(marker.split("/")[-2]) + 2:] if marker == "target/" else path[i + len(marker):]
    return path.lstrip("/")


def main(out_dir):
    rows = [("tool", "rule", "file", "loc", "severity")]

    sg = load(os.path.join(out_dir, "semgrep.json")) or {}
    for r in sg.get("results", []):
        rows.append(("SAST/semgrep", r["check_id"].split(".")[-1], rel(r["path"]),
                     str(r["start"]["line"]), r["extra"]["severity"]))

    sgv = load(os.path.join(out_dir, "semgrep-variant7.json")) or {}
    for r in sgv.get("results", []):
        rows.append(("SAST/semgrep-v7", r["check_id"].split(".")[-1], rel(r["path"]),
                     str(r["start"]["line"]), r["extra"]["severity"]))

    tv = load(os.path.join(out_dir, "trivy.json")) or {}
    for res in tv.get("Results", []) or []:
        for v in res.get("Vulnerabilities", []) or []:
            rows.append(("SCA/trivy", v.get("VulnerabilityID", ""),
                         rel(res.get("Target", "")),
                         f"{v.get('PkgName','')}@{v.get('InstalledVersion','')}",
                         v.get("Severity", "")))
        for s in res.get("Secrets", []) or []:
            rows.append(("Secrets/trivy", s.get("RuleID", ""), rel(res.get("Target", "")),
                         str(s.get("StartLine", "")), s.get("Severity", "")))

    gl = load(os.path.join(out_dir, "gitleaks.json")) or []
    for s in gl if isinstance(gl, list) else []:
        rows.append(("Secrets/gitleaks", s.get("RuleID", ""), rel(s.get("File", "")),
                     str(s.get("StartLine", "")), "HIGH"))

    for r in rows:
        print("\t".join(r))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else ".")
