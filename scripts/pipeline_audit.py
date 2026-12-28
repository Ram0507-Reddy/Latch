"""AegisGate Pipeline Self-Defense Auditor (stdlib only).

Defends the CI/CD pipeline itself against supply-chain attacks such as:
- Action tag-hijacking (enforces 40-char immutable commit SHAs on uses:)
- Overly broad GITHUB_TOKEN permissions (flags write-all / contents: write)
- pull_request_target misuse (executing untrusted PR code with secrets)
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

USES_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*['\"]?([^'\"\s#]+)['\"]?")
SHA_PIN_RE = re.compile(r"^[0-9a-f]{40}$")
PERM_RE = re.compile(r"^\s*([a-z-]+):\s*(write|write-all)\b", re.IGNORECASE)
PR_TARGET_RE = re.compile(r"(?:^|\bon:\s*)(?:pull_request_target|workflow_run)\b")
UNSAFE_CHECKOUT_RE = re.compile(r"github\.event\.pull_request\.head\.(sha|ref)")
SCRIPT_INJECTION_RE = re.compile(r"\$\{\{\s*github\.event\.pull_request\.(title|body|head\.ref|head\.label)\s*\}\}")
LONG_LIVED_KEY_RE = re.compile(r"\b(AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|AZURE_CREDENTIALS|GOOGLE_APPLICATION_CREDENTIALS)\b")


def audit_workflow(path: Path, allow_floating: bool = False) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    has_pr_target = any(PR_TARGET_RE.search(line) for line in lines)

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue

        m = USES_RE.match(line)
        if m:
            action = m.group(1)
            # Local actions (./...) and docker:// digests are exempt from SHA tag check.
            if not action.startswith("./") and not action.startswith("docker://"):
                if "@" not in action:
                    findings.append({
                        "rule": "aegis-action-unpinned",
                        "severity": "HIGH",
                        "location": f"{path}:{idx}",
                        "message": f"Action '{action}' has no version or commit SHA.",
                    })
                else:
                    ref = action.rsplit("@", 1)[1]
                    if not SHA_PIN_RE.match(ref) and not allow_floating:
                        findings.append({
                            "rule": "aegis-action-sha-pinning",
                            "severity": "HIGH",
                            "location": f"{path}:{idx}",
                            "message": f"Action '{action}' uses floating ref '@{ref}'. Pin to a 40-char commit SHA.",
                        })

        pm = PERM_RE.match(line)
        if pm and pm.group(1).lower() in {"contents", "permissions", "actions", "packages"}:
            findings.append({
                "rule": "aegis-overbroad-permissions",
                "severity": "MEDIUM",
                "location": f"{path}:{idx}",
                "message": f"Overbroad permission '{pm.group(1)}: {pm.group(2)}'. Prefer least-privilege read access.",
            })

        if has_pr_target and UNSAFE_CHECKOUT_RE.search(line):
            findings.append({
                "rule": "aegis-pr-target-checkout",
                "severity": "CRITICAL",
                "location": f"{path}:{idx}",
                "message": "pull_request_target/workflow_run checks out untrusted PR head ref/sha.",
            })

        if SCRIPT_INJECTION_RE.search(line):
            findings.append({
                "rule": "aegis-pr-script-injection",
                "severity": "CRITICAL",
                "location": f"{path}:{idx}",
                "message": "Untrusted github.event.pull_request.* interpolation inside workflow (ForkJack/script injection risk).",
            })

        if LONG_LIVED_KEY_RE.search(line):
            findings.append({
                "rule": "latch-long-lived-cloud-key",
                "severity": "HIGH",
                "location": f"{path}:{idx}",
                "message": f"Long-lived cloud credential '{LONG_LIVED_KEY_RE.search(line).group(1)}' referenced. Prefer short-lived OIDC (id-token: write).",
            })

    return findings


def audit_directory(workflows_dir: Path, allow_floating: bool = False) -> list[dict[str, Any]]:
    if not workflows_dir.exists():
        return []
    findings: list[dict[str, Any]] = []
    for wf in sorted(list(workflows_dir.glob("*.yml")) + list(workflows_dir.glob("*.yaml"))):
        findings.extend(audit_workflow(wf, allow_floating=allow_floating))
    return findings


def main() -> int:
    ap = argparse.ArgumentParser(description="Audit GitHub Actions workflows for supply-chain risks")
    ap.add_argument("--dir", default=".github/workflows")
    ap.add_argument("--out", default="reports/pipeline-audit.json")
    ap.add_argument("--warn-only", action="store_true", help="Report findings without failing exit code")
    ap.add_argument("--allow-floating", action="store_true")
    args = ap.parse_args()

    findings = audit_directory(Path(args.dir), allow_floating=args.allow_floating)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"findings": findings, "count": len(findings)}, indent=2), encoding="utf-8")

    print(f"[AegisGate] Pipeline Audit: {len(findings)} finding(s)")
    for f in findings:
        print(f"  [{f['severity']}] {f['rule']} @ {f['location']} — {f['message']}")
    if findings and not args.warn_only:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
