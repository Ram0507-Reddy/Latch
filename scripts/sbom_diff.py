"""AegisGate CycloneDX SBOM Diff Tool (stdlib only).

Highlights Added / Removed / Upgraded dependencies between builds so reviewers
immediately spot stealthy transitive dependency swaps.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path


def load_components(path: Path) -> dict[str, str]:
    if not path.exists() or path.stat().st_size == 0:
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    comps: dict[str, str] = {}
    for c in data.get("components", []) or []:
        name = c.get("name")
        if name:
            comps[name] = c.get("version", "unknown")
    return comps


def diff_sboms(old: dict[str, str], new: dict[str, str]) -> dict[str, list[str]]:
    added = [f"{k}@{new[k]}" for k in sorted(new) if k not in old]
    removed = [f"{k}@{old[k]}" for k in sorted(old) if k not in new]
    changed = [f"{k}: {old[k]} -> {new[k]}" for k in sorted(new) if k in old and old[k] != new[k]]
    return {"added": added, "removed": removed, "changed": changed}


def render_md(diff: dict[str, list[str]]) -> str:
    lines = ["### CycloneDX SBOM Diff", ""]
    if not any(diff.values()):
        lines.append("No dependency changes detected.")
        return "\n".join(lines) + "\n"
    for label, key in [("Added", "added"), ("Removed", "removed"), ("Upgraded/Changed", "changed")]:
        if diff[key]:
            lines.append(f"**{label} ({len(diff[key])})**")
            lines.extend(f"- `{item}`" for item in diff[key])
            lines.append("")
    return "\n".join(lines)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--old", default="reports/sbom-prev.cdx.json")
    ap.add_argument("--new", default="reports/sbom.cdx.json")
    ap.add_argument("--out", default="reports/sbom-diff.md")
    args = ap.parse_args()

    diff = diff_sboms(load_components(Path(args.old)), load_components(Path(args.new)))
    Path(args.out).write_text(render_md(diff), encoding="utf-8")
    print(f"[AegisGate] SBOM diff written to {args.out}")


if __name__ == "__main__":
    main()
