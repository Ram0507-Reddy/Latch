"""Latch Opt-In Auto-Remediation Patch Generator (stdlib only).

Generates deterministic remediation suggestions & unified diffs for common
findings (e.g., hashlib.md5 -> hashlib.sha256, missing non-root USER in Dockerfile).
"""
from __future__ import annotations

import argparse
import difflib
from pathlib import Path


def suggest_fixes(target: Path) -> str:
    patches: list[str] = []
    for py_file in sorted(target.rglob("*.py")):
        if "examples" in py_file.parts or "reports" in py_file.parts:
            continue
        orig = py_file.read_text(encoding="utf-8")
        fixed = orig.replace("hashlib.md5(", "hashlib.sha256(").replace("hashlib.sha1(", "hashlib.sha256(")
        if fixed != orig:
            diff = difflib.unified_diff(
                orig.splitlines(keepends=True),
                fixed.splitlines(keepends=True),
                fromfile=f"a/{py_file}",
                tofile=f"b/{py_file}",
            )
            patches.append("".join(diff))

    for df in sorted(target.rglob("Dockerfile*")):
        if "reports" in df.parts:
            continue
        orig = df.read_text(encoding="utf-8")
        if "USER " not in orig:
            fixed = orig.rstrip() + "\nUSER 1000\n"
            diff = difflib.unified_diff(
                orig.splitlines(keepends=True),
                fixed.splitlines(keepends=True),
                fromfile=f"a/{df}",
                tofile=f"b/{df}",
            )
            patches.append("".join(diff))
    return "\n".join(patches)


def main() -> None:
    ap = argparse.ArgumentParser(description="Generate Latch auto-remediation unified diff")
    ap.add_argument("--root", default=".")
    ap.add_argument("--out", default="reports/autofix.patch")
    args = ap.parse_args()

    patch = suggest_fixes(Path(args.root))
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(patch, encoding="utf-8")
    print(f"[Latch] Autofix patch written: {args.out} ({len(patch.splitlines())} lines)")


if __name__ == "__main__":
    main()
