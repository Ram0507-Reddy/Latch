"""Latch Deploy-Time Evidence Bundle Verifier (stdlib only).

Fails closed if manifest.json is missing, any listed file is absent, or even
1 byte of any evidence artifact has been tampered with since build time.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import zipfile
from pathlib import Path


def verify_bundle(bundle_path: Path) -> list[str]:
    if not bundle_path.exists():
        return [f"Bundle not found: {bundle_path}"]
    errors: list[str] = []
    with zipfile.ZipFile(bundle_path, "r") as zf:
        names = set(zf.namelist())
        if "manifest.json" not in names:
            return ["manifest.json missing from evidence bundle"]
        manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
        algo = manifest.get("algorithm", "SHA-256").lower().replace("-", "")
        for filename, expected_hash in manifest.get("files", {}).items():
            if filename not in names:
                errors.append(f"Missing artifact in bundle: {filename}")
                continue
            actual = hashlib.new(algo, zf.read(filename)).hexdigest()
            if actual != expected_hash:
                errors.append(f"{manifest.get('algorithm', 'SHA-256')} mismatch for {filename}: expected {expected_hash}, got {actual}")
    return errors


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify Latch release evidence bundle integrity")
    ap.add_argument("--bundle", default="reports/aegisgate-evidence-bundle.zip")
    args = ap.parse_args()

    errors = verify_bundle(Path(args.bundle))
    if errors:
        print("[Latch] Bundle Verification: FAIL")
        for e in errors:
            print(f"  - {e}")
        return 1
    print(f"[Latch] Bundle Verification: PASS ({args.bundle})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
