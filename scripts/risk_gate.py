"""Latch Risk-Weighted Policy Engine (2027 Edition, stdlib only).

Features:
- Normalizes Semgrep, Trivy, Gitleaks, pip-audit, and pipeline_audit findings.
- Python AST reachability check to dampen unimported transitive dependency CVEs.
- Optional live CISA KEV + FIRST EPSS enrichment (--enrich, offline-safe).
- Time-boxed expiring waivers with automatic failure on expiry.
- Diff-aware PR ratchet (--baseline) to block net-new high-risk debt.
- Standards-compliant OpenVEX JSON (--openvex) and SARIF 2.1.0 (--sarif) export.
"""
from __future__ import annotations

import argparse
import ast
import datetime as dt
import hashlib
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss?cve="
IMPORT_ALIASES = {
    "pyyaml": "yaml",
    "psycopg2_binary": "psycopg2",
    "pillow": "pil",
    "beautifulsoup4": "bs4",
    "scikit_learn": "sklearn",
    "python_dotenv": "dotenv",
}


def load_json(path: Path) -> Any:
    if not path.exists() or path.stat().st_size == 0:
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def fingerprint(finding: dict[str, Any]) -> str:
    raw = f"{finding['tool']}|{finding['id']}|{finding['location']}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def collect_imported_modules(source_dir: Path) -> set[str]:
    """Parse Python files using stdlib ast to collect top-level imported modules."""
    imports: set[str] = set()
    if not source_dir.exists():
        return imports
    for py_file in source_dir.rglob("*.py"):
        try:
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        except (SyntaxError, UnicodeDecodeError):
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imports.add(alias.name.split(".")[0].lower().replace("-", "_"))
            elif isinstance(node, ast.ImportFrom) and node.module:
                imports.add(node.module.split(".")[0].lower().replace("-", "_"))
    return imports


def collect_called_functions(source_dir: Path) -> set[str]:
    """Parse Python files with stdlib ast to collect called function names (pkg.func / func)."""
    calls: set[str] = set()
    if not source_dir.exists():
        return calls
    for py_file in source_dir.rglob("*.py"):
        try:
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        except (SyntaxError, UnicodeDecodeError):
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Attribute):
                    owner = node.func.value.id if isinstance(node.func.value, ast.Name) else ""
                    if owner:
                        calls.add(f"{owner}.{node.func.attr}")
                    calls.add(node.func.attr)
                elif isinstance(node.func, ast.Name):
                    calls.add(node.func.id)
    return calls


def context_multiplier(context: dict[str, Any] | None) -> float:
    """Compute blast-radius multiplier from optional cloud/runtime context.json."""
    if not context:
        return 1.0
    m = 1.0
    if context.get("internet_facing"):
        m *= 1.5
    if context.get("has_pii"):
        m *= 1.3
    if context.get("iam_admin"):
        m *= 1.4
    return round(m, 2)


def fetch_kev_set(timeout: int = 5) -> set[str]:
    try:
        with urllib.request.urlopen(KEV_URL, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return {v["cveID"] for v in data.get("vulnerabilities", []) if "cveID" in v}
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, KeyError):
        return set()


def fetch_epss_map(cves: list[str], timeout: int = 5) -> dict[str, float]:
    unique = sorted({c for c in cves if c.startswith("CVE-")})[:50]
    if not unique:
        return {}
    try:
        with urllib.request.urlopen(EPSS_URL + ",".join(unique), timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return {item["cve"]: float(item["epss"]) for item in data.get("data", []) if "cve" in item}
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, KeyError, ValueError):
        return {}


def parse_semgrep(data: Any) -> list[dict[str, Any]]:
    if not data:
        return []
    findings = []
    for r in data.get("results", []):
        sev = (r.get("extra", {}).get("severity") or "WARNING").upper()
        norm_sev = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}.get(sev, sev)
        findings.append({
            "id": r.get("check_id", "semgrep-rule"),
            "tool": "semgrep",
            "category": "SAST",
            "severity": norm_sev,
            "location": f"{r.get('path', '?')}:{r.get('start', {}).get('line', '?')}",
            "message": r.get("extra", {}).get("message", ""),
            "package": None,
            "reachable": True,
            "secret": False,
        })
    return findings


def parse_trivy(data: Any) -> list[dict[str, Any]]:
    if not data:
        return []
    findings = []
    for result in data.get("Results", []) or []:
        target = result.get("Target", "image")
        for v in result.get("Vulnerabilities", []) or []:
            pkg = v.get("PkgName", "?")
            findings.append({
                "id": v.get("VulnerabilityID", "CVE-UNKNOWN"),
                "tool": "trivy",
                "category": "CONTAINER/SCA",
                "severity": (v.get("Severity") or "LOW").upper(),
                "location": f"{target} ({pkg}@{v.get('InstalledVersion', '?')})",
                "message": v.get("Title") or v.get("Description", "")[:140],
                "package": pkg,
                "reachable": True,
                "secret": False,
            })
    return findings


def parse_gitleaks(data: Any) -> list[dict[str, Any]]:
    if not data:
        return []
    items = data if isinstance(data, list) else data.get("findings", [])
    return [{
        "id": item.get("RuleID", "secret-detected"),
        "tool": "gitleaks",
        "category": "SECRET",
        "severity": "CRITICAL",
        "location": f"{item.get('File', '?')}:{item.get('StartLine', '?')}",
        "message": item.get("Description", "Hardcoded secret detected"),
        "package": None,
        "reachable": True,
        "secret": True,
    } for item in items]


def parse_pip_audit(data: Any) -> list[dict[str, Any]]:
    if not data:
        return []
    findings = []
    for dep in data.get("dependencies", []) or []:
        pkg = dep.get("name", "?")
        for vuln in dep.get("vulns", []) or []:
            findings.append({
                "id": vuln.get("id", "PYSEC-UNKNOWN"),
                "tool": "pip-audit",
                "category": "DEPENDENCY",
                "severity": "HIGH",
                "location": f"{pkg}=={dep.get('version', '?')}",
                "message": (vuln.get("description") or "")[:140],
                "package": pkg,
                "reachable": True,
                "secret": False,
            })
    return findings


def parse_pipeline_audit(data: Any) -> list[dict[str, Any]]:
    if not data:
        return []
    return [{
        "id": item.get("rule", "pipeline-risk"),
        "tool": "pipeline-audit",
        "category": "CI/CD",
        "severity": (item.get("severity") or "HIGH").upper(),
        "location": item.get("location", ".github/workflows"),
        "message": item.get("message", "Workflow supply-chain risk"),
        "package": None,
        "reachable": True,
        "secret": False,
    } for item in data.get("findings", [])]


def evaluate(
    findings: list[dict[str, Any]],
    policy: dict[str, Any],
    waivers: list[dict[str, Any]],
    today: dt.date | None = None,
    imported_modules: set[str] | None = None,
    kev_set: set[str] | None = None,
    epss_map: dict[str, float] | None = None,
    baseline_fps: set[str] | None = None,
) -> dict[str, Any]:
    today = today or dt.date.today()
    kev_set = kev_set or set()
    epss_map = epss_map or {}
    weights = policy.get("weights", {})
    mult = policy.get("multipliers", {})
    thresholds = policy.get("thresholds", {})

    active_waivers: dict[str, dict[str, Any]] = {}
    expired_waivers: list[dict[str, Any]] = []
    for w in waivers:
        exp = dt.date.fromisoformat(w["expires"])
        if exp < today:
            expired_waivers.append(w)
        else:
            active_waivers[w["id"]] = w

    kept: list[dict[str, Any]] = []
    waived: list[dict[str, Any]] = []
    baseline_debt: list[dict[str, Any]] = []
    score = 0.0
    blocking_reasons: list[str] = []

    if expired_waivers and thresholds.get("fail_on_expired_waiver", True):
        blocking_reasons.append(f"{len(expired_waivers)} expired waiver(s)")

    fail_sevs = {s.upper() for s in thresholds.get("fail_on_severity", ["CRITICAL", "HIGH"])}

    for f in findings:
        fp = fingerprint(f)
        pkg = f.get("package")
        reachable = f.get("reachable", True)
        if pkg and imported_modules is not None:
            norm_pkg = pkg.lower().replace("-", "_")
            import_name = IMPORT_ALIASES.get(norm_pkg, norm_pkg)
            if norm_pkg not in imported_modules and import_name not in imported_modules:
                reachable = False

        in_kev = f["id"] in kev_set
        epss = epss_map.get(f["id"])

        if f["id"] in active_waivers:
            waived.append({
                **f,
                "fingerprint": fp,
                "reachable": reachable,
                "waiver_expires": active_waivers[f["id"]]["expires"],
                "waiver_reason": active_waivers[f["id"]].get("reason", "Time-boxed waiver"),
            })
            continue

        base = float(weights.get(f["severity"], 0))
        if reachable:
            base *= float(mult.get("reachable", 1.0))
        else:
            base *= 0.25  # Dampen unimported transitive dependency CVEs.
        if in_kev:
            base *= float(mult.get("kev_or_exploited", 1.5))
        elif epss is not None and epss < 0.05:
            base *= 0.5
        if f.get("secret"):
            base *= float(mult.get("secret", 1.0))

        f_out = {
            **f,
            "fingerprint": fp,
            "reachable": reachable,
            "in_kev": in_kev,
            "epss": epss,
            "risk_points": round(base, 1),
            "is_new": (baseline_fps is None) or (fp not in baseline_fps),
        }

        if baseline_fps is not None and fp in baseline_fps:
            baseline_debt.append(f_out)
            continue

        kept.append(f_out)
        score += base

        if f.get("secret") and thresholds.get("fail_on_secrets", True):
            blocking_reasons.append(f"Secret exposed: {f['id']} at {f['location']}")
        elif f["severity"] in fail_sevs and (reachable or in_kev or not pkg):
            blocking_reasons.append(f"{f['severity']} finding: {f['id']} ({f['tool']})")

    score = round(score, 1)
    max_score = float(thresholds.get("max_risk_score", 100))
    if score > max_score:
        blocking_reasons.append(f"Risk score {score} exceeds threshold {max_score}")

    passed = len(blocking_reasons) == 0
    return {
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "status": "PASS" if passed else "FAIL",
        "risk_score": score,
        "max_risk_score": max_score,
        "counts": {
            "total": len(findings),
            "active": len(kept),
            "baseline_debt": len(baseline_debt),
            "waived": len(waived),
            "expired_waivers": len(expired_waivers),
        },
        "blocking_reasons": blocking_reasons,
        "findings": kept,
        "baseline_debt": baseline_debt,
        "waived": waived,
    }


def export_openvex(summary: dict[str, Any]) -> dict[str, Any]:
    statements = []
    for w in summary.get("waived", []):
        statements.append({
            "vulnerability": {"name": w["id"]},
            "products": [{"@id": w.get("package") or w["location"]}],
            "status": "not_affected",
            "justification": "vulnerable_code_not_in_execute_path",
            "impact_statement": w.get("waiver_reason", "Time-boxed Latch waiver"),
        })
    for f in summary.get("findings", []):
        if f.get("package") and not f.get("reachable", True):
            statements.append({
                "vulnerability": {"name": f["id"]},
                "products": [{"@id": f["package"]}],
                "status": "not_affected",
                "justification": "vulnerable_code_not_present",
                "impact_statement": "Package not imported by application code (AST reachability check).",
            })
    return {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": f"https://latch.local/vex/{summary['generated_at']}",
        "author": "Latch CI/CD Policy Engine",
        "timestamp": summary["generated_at"],
        "version": 1,
        "statements": statements,
    }


def export_sarif(summary: dict[str, Any]) -> dict[str, Any]:
    level_map = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
    results = []
    for f in summary.get("findings", []):
        loc = f.get("location", "unknown:1")
        if f.get("tool") == "trivy" or " (" in loc:
            uri = "Dockerfile"
            start_line = 1
        else:
            file_part, _, line_part = loc.rpartition(":")
            uri = file_part.replace("\\", "/") if file_part else "README.md"
            if ":" in uri or " " in uri:
                uri = "README.md"
            try:
                start_line = max(1, int(line_part.split()[0]))
            except ValueError:
                start_line = 1
        results.append({
            "ruleId": f["id"],
            "level": level_map.get(f["severity"], "warning"),
            "message": {"text": f"[{f['tool']}] {loc} — {f['message']} (risk={f['risk_points']}, reachable={f['reachable']})"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": start_line},
                }
            }],
        })
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {"name": "Latch", "version": "2.0.0"}},
            "results": results,
        }],
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Latch risk-weighted CI/CD policy gate")
    ap.add_argument("--policy", default=".latch/policy.json")
    ap.add_argument("--waivers", default=".latch/waivers.json")
    ap.add_argument("--semgrep", default="reports/semgrep.json")
    ap.add_argument("--trivy", default="reports/trivy.json")
    ap.add_argument("--gitleaks", default="reports/gitleaks.json")
    ap.add_argument("--pip-audit", dest="pip_audit", default="reports/pip-audit.json")
    ap.add_argument("--pipeline-audit", dest="pipeline_audit", default="")
    ap.add_argument("--app-dir", default="app")
    ap.add_argument("--baseline", default="", help="Optional baseline security-summary.json for PR ratchet")
    ap.add_argument("--enrich", action="store_true", help="Fetch live CISA KEV + FIRST EPSS metadata")
    ap.add_argument("--out", default="reports/security-summary.json")
    ap.add_argument("--openvex", default="reports/openvex.json")
    ap.add_argument("--sarif", default="reports/latch.sarif")
    args = ap.parse_args()

    policy = load_json(Path(args.policy)) or {}
    waivers_data = load_json(Path(args.waivers)) or {}
    findings = (
        parse_semgrep(load_json(Path(args.semgrep)))
        + parse_trivy(load_json(Path(args.trivy)))
        + parse_gitleaks(load_json(Path(args.gitleaks)))
        + parse_pip_audit(load_json(Path(args.pip_audit)))
        + (parse_pipeline_audit(load_json(Path(args.pipeline_audit))) if args.pipeline_audit else [])
    )

    imported = collect_imported_modules(Path(args.app_dir))
    kev_set = fetch_kev_set() if args.enrich else set()
    epss_map = fetch_epss_map([f["id"] for f in findings]) if args.enrich else {}

    baseline_fps = None
    if args.baseline:
        base_data = load_json(Path(args.baseline))
        if base_data:
            baseline_fps = {f["fingerprint"] for f in base_data.get("findings", []) if "fingerprint" in f}

    result = evaluate(
        findings,
        policy,
        waivers_data.get("waivers", []),
        imported_modules=imported,
        kev_set=kev_set,
        epss_map=epss_map,
        baseline_fps=baseline_fps,
    )

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
    Path(args.openvex).write_text(json.dumps(export_openvex(result), indent=2), encoding="utf-8")
    Path(args.sarif).write_text(json.dumps(export_sarif(result), indent=2), encoding="utf-8")

    print(
        f"[Latch] Status={result['status']} RiskScore={result['risk_score']}/{result['max_risk_score']} "
        f"Active={result['counts']['active']} Baseline={result['counts']['baseline_debt']} Waived={result['counts']['waived']}"
    )
    for reason in result["blocking_reasons"]:
        print(f"  BLOCKED: {reason}")
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
