"""Minimal stdio MCP server wrapper for AegisGate (stdlib JSON-RPC 2.0).

Lets AI coding agents run pipeline_audit and read security-summary/OpenVEX
before opening a PR.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from scripts.pipeline_audit import audit_directory  # noqa: E402

TOOLS = [
    {
        "name": "aegis_pipeline_audit",
        "description": "Audit .github/workflows for floating action tags and overbroad permissions.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "aegis_read_summary",
        "description": "Read the latest reports/security-summary.json output.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "aegis_read_openvex",
        "description": "Read the latest reports/openvex.json statements.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def handle_request(req: dict) -> dict | None:
    method = req.get("method")
    req_id = req.get("id")
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": req_id, "result": {
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "aegisgate-mcp", "version": "1.0.0"},
        }}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        name = req.get("params", {}).get("name")
        if name == "aegis_pipeline_audit":
            data = {"findings": audit_directory(ROOT / ".github" / "workflows")}
        elif name == "aegis_read_summary":
            p = ROOT / "reports" / "security-summary.json"
            data = json.loads(p.read_text(encoding="utf-8")) if p.exists() else {"error": "not generated"}
        elif name == "aegis_read_openvex":
            p = ROOT / "reports" / "openvex.json"
            data = json.loads(p.read_text(encoding="utf-8")) if p.exists() else {"error": "not generated"}
        else:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unknown tool: {name}"}}
        return {"jsonrpc": "2.0", "id": req_id, "result": {
            "content": [{"type": "text", "text": json.dumps(data, indent=2)}],
        }}
    return None


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        resp = handle_request(json.loads(line))
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
