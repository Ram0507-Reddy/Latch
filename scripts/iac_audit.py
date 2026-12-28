"""Latch IaC & Dockerfile Hardening Auditor (stdlib only).

Scans Dockerfile, docker-compose*.yml, and Kubernetes YAML manifests for:
- Missing non-root USER or USER root
- Floating :latest base image tags
- privileged: true / hostNetwork: true
- Exposed debug ports (e.g. 22, 2375, 5678, 9229)
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

FROM_LATEST_RE = re.compile(r"^\s*FROM\s+\S+:latest\b", re.IGNORECASE)
USER_RE = re.compile(r"^\s*USER\s+(\S+)", re.IGNORECASE)
EXPOSE_DEBUG_RE = re.compile(r"^\s*EXPOSE\s+.*\b(22|2375|5678|9229)\b", re.IGNORECASE)
PRIV_RE = re.compile(r"^\s*privileged:\s*true\b", re.IGNORECASE)
HOSTNET_RE = re.compile(r"^\s*hostNetwork:\s*true\b", re.IGNORECASE)


def audit_dockerfile(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    findings: list[dict[str, Any]] = []
    users: list[str] = []
    for idx, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if line.strip().startswith("#"):
            continue
        if FROM_LATEST_RE.search(line):
            findings.append({
                "rule": "latch-iac-latest-tag",
                "severity": "MEDIUM",
                "location": f"{path}:{idx}",
                "message": "Base image uses floating ':latest' tag. Pin to a version or digest.",
            })
        um = USER_RE.match(line)
        if um:
            users.append(um.group(1).lower())
        if EXPOSE_DEBUG_RE.search(line):
            findings.append({
                "rule": "latch-iac-debug-port",
                "severity": "HIGH",
                "location": f"{path}:{idx}",
                "message": "Debug/admin port exposed in Dockerfile.",
            })
    if not users or users[-1] in {"root", "0"}:
        findings.append({
            "rule": "latch-iac-root-user",
            "severity": "HIGH",
            "location": str(path),
            "message": "Container runs as root (missing non-root USER directive).",
        })
    return findings


def audit_yaml_manifest(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    findings: list[dict[str, Any]] = []
    for idx, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if line.strip().startswith("#"):
            continue
        if PRIV_RE.search(line):
            findings.append({
                "rule": "latch-iac-privileged",
                "severity": "CRITICAL",
                "location": f"{path}:{idx}",
                "message": "privileged: true grants near-host root access.",
            })
        if HOSTNET_RE.search(line):
            findings.append({
                "rule": "latch-iac-host-network",
                "severity": "HIGH",
                "location": f"{path}:{idx}",
                "message": "hostNetwork: true bypasses container network isolation.",
            })
    return findings


def audit_repo(root: Path) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for df in root.rglob("Dockerfile*"):
        findings.extend(audit_dockerfile(df))
    for yf in list(root.rglob("docker-compose*.yml")) + list(root.rglob("k8s*.yml")):
        findings.extend(audit_yaml_manifest(yf))
    return findings


def main() -> int:
    ap = argparse.ArgumentParser(description="Latch IaC & Dockerfile hardening auditor")
    ap.add_argument("--root", default=".")
    ap.add_argument("--out", default="reports/iac-audit.json")
    ap.add_argument("--warn-only", action="store_true")
    args = ap.parse_args()

    findings = audit_repo(Path(args.root))
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"findings": findings, "count": len(findings)}, indent=2), encoding="utf-8")

    print(f"[Latch] IaC Audit: {len(findings)} finding(s)")
    for f in findings:
        print(f"  [{f['severity']}] {f['rule']} @ {f['location']} — {f['message']}")
    blocking = [f for f in findings if f["severity"] in {"CRITICAL", "HIGH"}]
    return 1 if blocking and not args.warn_only else 0


if __name__ == "__main__":
    sys.exit(main())
