"""AegisGate Audit-Ready Release Evidence Bundle (stdlib only).

Packages security-summary.json, openvex.json, aegisgate.sarif, sbom.cdx.json,
sbom-diff.md, pipeline-audit.json, dep-firewall.json, and security-report.html
into one zip archive with a SHA-256 manifest for SOC 2 / ISO 27001 / NIST audits.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import zipfile
from pathlib import Path

DEFAULT_FILES = [
    "security-summary.json",
    "security-summary.md",
    "security-report.html",
    "openvex.json",
    "aegisgate.sarif",
    "pipeline-audit.json",
    "dep-firewall.json",
    "sbom.cdx.json",
    "sbom-diff.md",
]


def hash_file(path: Path, algorithm: str = "sha384") -> str:
    h = hashlib.new(algorithm)
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def build_bundle(reports_dir: Path, out_zip: Path, algorithm: str = "sha384") -> dict:
    included = {}
    out_zip.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name in DEFAULT_FILES:
            fp = reports_dir / name
            if fp.exists():
                included[name] = hash_file(fp, algorithm=algorithm)
                zf.write(fp, arcname=name)
        manifest = {
            "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
            "algorithm": algorithm.upper().replace("SHA", "SHA-"),
            "quantum_security_bits": 192 if algorithm == "sha384" else 128,
            "files": included,
        }
        zf.writestr("manifest.json", json.dumps(manifest, indent=2))
    return manifest


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--reports-dir", default="reports")
    ap.add_argument("--out", default="reports/aegisgate-evidence-bundle.zip")
    args = ap.parse_args()

    manifest = build_bundle(Path(args.reports_dir), Path(args.out))
    print(f"[AegisGate] Evidence bundle written: {args.out} ({len(manifest['files'])} files hashed)")


if __name__ == "__main__":
    main()
