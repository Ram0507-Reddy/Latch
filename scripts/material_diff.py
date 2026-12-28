"""Latch AST Material Change Detector (stdlib only).

Highlights security-relevant architectural signals in Python source:
- subprocess / os.system calls
- outbound network calls (urllib / requests / httpx)
- environment variable reads (os.environ / os.getenv)
- legacy crypto primitives (md5 / sha1) for post-quantum crypto agility
"""
from __future__ import annotations

import argparse
import ast
import json
from pathlib import Path
from typing import Any


def analyze_file(path: Path) -> dict[str, list[str]]:
    signals: dict[str, list[str]] = {
        "exec_calls": [],
        "outbound_net": [],
        "env_reads": [],
        "legacy_crypto": [],
    }
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except (SyntaxError, UnicodeDecodeError):
        return signals

    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            attr = node.func.attr
            owner = node.func.value.id if isinstance(node.func.value, ast.Name) else ""
            ref = f"{path.name}:{getattr(node, 'lineno', '?')} ({owner}.{attr})"
            if (owner == "subprocess" and attr in {"run", "Popen", "check_output", "call"}) or (owner == "os" and attr == "system"):
                signals["exec_calls"].append(ref)
            elif owner in {"requests", "httpx", "urllib"} or attr == "urlopen":
                signals["outbound_net"].append(ref)
            elif owner == "os" and attr == "getenv":
                signals["env_reads"].append(ref)
            elif owner == "hashlib" and attr in {"md5", "sha1"}:
                signals["legacy_crypto"].append(ref)
        elif isinstance(node, ast.Attribute) and node.attr == "environ":
            signals["env_reads"].append(f"{path.name}:{getattr(node, 'lineno', '?')} (os.environ)")
    return signals


def scan_dir(target: Path) -> dict[str, Any]:
    agg: dict[str, list[str]] = {"exec_calls": [], "outbound_net": [], "env_reads": [], "legacy_crypto": []}
    if not target.exists():
        return agg
    for py_file in sorted(target.rglob("*.py")):
        res = analyze_file(py_file)
        for k in agg:
            agg[k].extend(res[k])
    return agg


def render_md(signals: dict[str, list[str]]) -> str:
    lines = ["### Material Security Signals (AST)", ""]
    for label, key in [
        ("Subprocess / Exec Calls", "exec_calls"),
        ("Outbound Network Calls", "outbound_net"),
        ("Environment Variable Reads", "env_reads"),
        ("Legacy Crypto (PQ-Agility)", "legacy_crypto"),
    ]:
        items = signals.get(key, [])
        lines.append(f"- **{label}:** `{len(items)}`")
    return "\n".join(lines) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser(description="Latch AST material change detector")
    ap.add_argument("--dir", default="app")
    ap.add_argument("--out", default="reports/material-signals.json")
    ap.add_argument("--md", default="reports/material-signals.md")
    args = ap.parse_args()

    signals = scan_dir(Path(args.dir))
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(signals, indent=2), encoding="utf-8")
    Path(args.md).write_text(render_md(signals), encoding="utf-8")
    print(f"[Latch] Material Signals: exec={len(signals['exec_calls'])} net={len(signals['outbound_net'])} env={len(signals['env_reads'])} legacy_crypto={len(signals['legacy_crypto'])}")


if __name__ == "__main__":
    main()
