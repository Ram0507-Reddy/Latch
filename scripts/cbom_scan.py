"""Latch Post-Quantum CBOM (Cryptographic Bill of Materials) Scanner (stdlib only).

Scans source files for legacy / quantum-vulnerable cryptographic primitives:
- Weak hashes: MD5, SHA-1 (migrate to SHA-256 / SHA-384 / SHA-3)
- Legacy ciphers/TLS: DES, RC4, TLSv1, TLSv1.1
- Classical public-key crypto: RSA, ECDSA, DSA (plan migration to ML-KEM / ML-DSA / SLH-DSA)
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

RULES = [
    ("cbom-md5", "HIGH", "hash", re.compile(r"\b(?:hashlib\.md5|MD5\.new)\b"), "Migrate to SHA-256/SHA-384"),
    ("cbom-sha1", "HIGH", "hash", re.compile(r"\b(?:hashlib\.sha1|SHA\.new)\b"), "Migrate to SHA-256/SHA-384"),
    ("cbom-legacy-cipher", "CRITICAL", "symmetric", re.compile(r"\b(?:DES|ARC4|RC4)\b"), "Migrate to AES-256-GCM / ChaCha20-Poly1305"),
    ("cbom-legacy-tls", "HIGH", "protocol", re.compile(r"\b(?:TLSv1(?:\.0|\.1)?|SSLv2|SSLv3|PROTOCOL_TLSv1)\b"), "Enforce TLS 1.3"),
    ("cbom-classical-pk", "MEDIUM", "asymmetric", re.compile(r"\b(?:RSA\.generate|rsa\.generate_private_key|ec\.generate_private_key|dsa\.generate_private_key|ECDSA)\b"), "Plan hybrid/PQC migration (ML-KEM / ML-DSA / SLH-DSA)"),
]


def scan_file(path: Path) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return findings
    for idx, line in enumerate(lines, start=1):
        if line.strip().startswith("#"):
            continue
        for rule_id, sev, category, pattern, rec in RULES:
            if pattern.search(line):
                findings.append({
                    "rule": rule_id,
                    "severity": sev,
                    "category": category,
                    "location": f"{path}:{idx}",
                    "recommendation": rec,
                    "pq_safe": False,
                })
    return findings


def scan_dir(target: Path) -> list[dict[str, Any]]:
    if not target.exists():
        return []
    findings: list[dict[str, Any]] = []
    for py_file in sorted(target.rglob("*.py")):
        findings.extend(scan_file(py_file))
    return findings


def main() -> int:
    ap = argparse.ArgumentParser(description="Latch Post-Quantum CBOM scanner")
    ap.add_argument("--dir", default="app")
    ap.add_argument("--out", default="reports/cbom.json")
    ap.add_argument("--warn-only", action="store_true")
    args = ap.parse_args()

    findings = scan_dir(Path(args.dir))
    cbom = {
        "schema": "latch-cbom/v1",
        "pq_ready": len(findings) == 0,
        "target": args.dir,
        "findings": findings,
        "count": len(findings),
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(cbom, indent=2), encoding="utf-8")

    print(f"[Latch] CBOM Scan: pq_ready={cbom['pq_ready']} findings={cbom['count']}")
    for f in findings:
        print(f"  [{f['severity']}] {f['rule']} @ {f['location']} — {f['recommendation']}")
    blocking = [f for f in findings if f["severity"] in {"CRITICAL", "HIGH"}]
    return 1 if blocking and not args.warn_only else 0


if __name__ == "__main__":
    sys.exit(main())
