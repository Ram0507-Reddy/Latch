"""Latch Pre-Install Dependency Firewall (stdlib only).

Runs BEFORE `pip install` to catch malicious/risky packages:
- Typosquatting against popular PyPI packages (difflib similarity)
- Unpinned versions (e.g. `requests` instead of `requests==2.32.3`)
- Missing hash verification (`--hash=sha256:...`)
- Optional 72-hour PyPI release-age cooldown (--online, graceful offline fallback)
"""
from __future__ import annotations

import argparse
import datetime as dt
import difflib
import json
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

TOP_PYPI = (
    "requests", "urllib3", "numpy", "pandas", "flask", "django", "fastapi",
    "pydantic", "cryptography", "boto3", "pyyaml", "jinja2", "click",
    "pytest", "scipy", "matplotlib", "pillow", "sqlalchemy", "httpx", "certifi",
)
REQ_RE = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*(==|~=|>=|<=|>|<)?\s*([A-Za-z0-9_.*+\-]+)?")


def parse_requirements(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    items = []
    for idx, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        m = REQ_RE.match(line)
        if not m:
            continue
        items.append({
            "line": idx,
            "name": m.group(1),
            "op": m.group(2) or "",
            "version": m.group(3) or "",
            "has_hash": "--hash=" in raw,
        })
    return items


def check_release_age(name: str, version: str, min_hours: int = 72, timeout: int = 5) -> bool | None:
    """Returns True if package release is older than min_hours, False if too new, None if offline."""
    url = f"https://pypi.org/pypi/{name}/{version}/json" if version else f"https://pypi.org/pypi/{name}/json"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        files = data.get("urls") or []
        if not files:
            return None
        upload_time = dt.datetime.fromisoformat(files[0]["upload_time_iso_8601"].replace("Z", "+00:00"))
        age_hours = (dt.datetime.now(dt.timezone.utc) - upload_time).total_seconds() / 3600.0
        return age_hours >= min_hours
    except (urllib.error.URLError, TimeoutError, KeyError, ValueError, json.JSONDecodeError):
        return None


def scan_requirements(path: Path, online: bool = False, min_age_hours: int = 72) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for req in parse_requirements(path):
        name_l = req["name"].lower()
        loc = f"{path}:{req['line']}"

        if name_l not in TOP_PYPI:
            matches = difflib.get_close_matches(name_l, TOP_PYPI, n=1, cutoff=0.82)
            if matches:
                findings.append({
                    "rule": "latch-dep-typosquat",
                    "severity": "CRITICAL",
                    "location": loc,
                    "message": f"'{req['name']}' closely resembles popular package '{matches[0]}'. Verify before installing.",
                })

        if req["op"] != "==" or not req["version"]:
            findings.append({
                "rule": "latch-dep-unpinned",
                "severity": "MEDIUM",
                "location": loc,
                "message": f"Dependency '{req['name']}' is not strictly pinned with '=='.",
            })

        if not req["has_hash"]:
            findings.append({
                "rule": "latch-dep-missing-hash",
                "severity": "LOW",
                "location": loc,
                "message": f"Dependency '{req['name']}' has no --hash=sha256 integrity pin.",
            })

        if online and req["version"]:
            ok = check_release_age(req["name"], req["version"], min_hours=min_age_hours)
            if ok is False:
                findings.append({
                    "rule": "latch-dep-cooldown",
                    "severity": "HIGH",
                    "location": loc,
                    "message": f"'{req['name']}=={req['version']}' was published <{min_age_hours}h ago (cooldown violation).",
                })
    return findings


def scan_pth_hooks(site_packages: Path) -> list[dict[str, Any]]:
    """Detect suspicious executable .pth startup hooks (e.g. LiteLLM-style backdoors)."""
    if not site_packages.exists():
        return []
    findings: list[dict[str, Any]] = []
    for pth in sorted(site_packages.rglob("*.pth")):
        try:
            lines = pth.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        for idx, raw in enumerate(lines, start=1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("import ") or "exec(" in line or "eval(" in line or "subprocess" in line:
                findings.append({
                    "rule": "latch-pth-startup-hook",
                    "severity": "CRITICAL",
                    "location": f"{pth}:{idx}",
                    "message": f"Executable .pth startup hook detected: {line[:80]}",
                })
    return findings


def scan_package_json(path: Path) -> list[dict[str, Any]]:
    """Flag unpinned or wildcard JS/TS dependencies in package.json."""
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        return []
    findings: list[dict[str, Any]] = []
    for section in ("dependencies", "devDependencies"):
        for pkg, ver in (data.get(section) or {}).items():
            v = str(ver).strip()
            if v in {"*", "latest", ""} or v.startswith("^") or v.startswith("~"):
                findings.append({
                    "rule": "latch-js-unpinned",
                    "severity": "MEDIUM" if v in {"*", "latest"} else "LOW",
                    "location": f"{path}#{section}.{pkg}",
                    "message": f"JS/TS dependency '{pkg}' uses floating version '{v}'. Pin exact version.",
                })
    return findings


def main() -> int:
    ap = argparse.ArgumentParser(description="Latch pre-install dependency firewall")
    ap.add_argument("--requirements", default="requirements.txt")
    ap.add_argument("--site-packages", default="", help="Optional site-packages dir to scan for .pth hooks")
    ap.add_argument("--online", action="store_true", help="Check PyPI 72h release-age cooldown")
    ap.add_argument("--out", default="reports/dep-firewall.json")
    ap.add_argument("--warn-only", action="store_true")
    args = ap.parse_args()

    findings: list[dict[str, Any]] = []
    req_path = Path(args.requirements)
    req_files = [req_path] if req_path.exists() else sorted(Path(".").rglob("requirements*.txt"))
    if not req_files:
        print(f"[Latch] Dep Firewall: WARN — no requirements*.txt found (skipped dependency scan)")
    for rf in req_files:
        findings.extend(scan_requirements(rf, online=args.online))
    if args.site_packages:
        findings.extend(scan_pth_hooks(Path(args.site_packages)))
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"findings": findings, "count": len(findings)}, indent=2), encoding="utf-8")

    print(f"[Latch] Dep Firewall: {len(findings)} finding(s)")
    for f in findings:
        print(f"  [{f['severity']}] {f['rule']} @ {f['location']} — {f['message']}")
    blocking = [f for f in findings if f["severity"] in {"CRITICAL", "HIGH"}]
    return 1 if blocking and not args.warn_only else 0


if __name__ == "__main__":
    sys.exit(main())
