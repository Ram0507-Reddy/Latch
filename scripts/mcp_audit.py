"""Latch MCP & AI Agent Config Auditor (stdlib only).

Audits mcp.json / .mcp.json configs for non-human identity & agent risks:
- Hardcoded API keys/tokens in env blocks
- Unpinned remote package execution (e.g. npx -y ...)
- Shell command execution flags (sh -c, cmd /c, bash -c)
- Plaintext HTTP remote MCP server URLs
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

SECRET_KEY_RE = re.compile(r"(api[_-]?key|token|secret|password)", re.IGNORECASE)
SHELL_EXEC_RE = re.compile(r"\b(sh\s+-c|bash\s+-c|cmd\s+/c|powershell\s+-c)\b", re.IGNORECASE)


def audit_mcp_config(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        return []
    findings: list[dict[str, Any]] = []
    servers = data.get("mcpServers", {}) or {}
    for name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        loc = f"{path}#{name}"
        env = cfg.get("env", {}) or {}
        for k, v in env.items():
            if SECRET_KEY_RE.search(k) and isinstance(v, str) and v and not v.startswith("${"):
                findings.append({
                    "rule": "latch-mcp-hardcoded-secret",
                    "severity": "CRITICAL",
                    "location": loc,
                    "message": f"Hardcoded secret in env '{k}'. Reference an environment variable instead.",
                })
        cmd_str = " ".join([str(cfg.get("command", ""))] + [str(a) for a in (cfg.get("args") or [])])
        if SHELL_EXEC_RE.search(cmd_str):
            findings.append({
                "rule": "latch-mcp-shell-exec",
                "severity": "HIGH",
                "location": loc,
                "message": "MCP server spawns a shell interpreter (-c). Prefer direct binary invocation.",
            })
        if "npx" in cmd_str and "-y" in cmd_str:
            findings.append({
                "rule": "latch-mcp-unpinned-npx",
                "severity": "MEDIUM",
                "location": loc,
                "message": "Unpinned 'npx -y' downloads and runs latest remote code automatically.",
            })
        url = str(cfg.get("url", ""))
        if url.startswith("http://") and "127.0.0.1" not in url and "localhost" not in url:
            findings.append({
                "rule": "latch-mcp-insecure-http",
                "severity": "HIGH",
                "location": loc,
                "message": f"Remote MCP URL '{url}' uses plaintext HTTP. Use HTTPS.",
            })
    return findings


def main() -> int:
    ap = argparse.ArgumentParser(description="Latch MCP & AI agent config auditor")
    ap.add_argument("--config", default="mcp.json")
    ap.add_argument("--out", default="reports/mcp-audit.json")
    ap.add_argument("--warn-only", action="store_true")
    args = ap.parse_args()

    findings = audit_mcp_config(Path(args.config))
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"findings": findings, "count": len(findings)}, indent=2), encoding="utf-8")

    print(f"[Latch] MCP Audit: {len(findings)} finding(s)")
    for f in findings:
        print(f"  [{f['severity']}] {f['rule']} @ {f['location']} — {f['message']}")
    blocking = [f for f in findings if f["severity"] in {"CRITICAL", "HIGH"}]
    return 1 if blocking and not args.warn_only else 0


if __name__ == "__main__":
    sys.exit(main())
