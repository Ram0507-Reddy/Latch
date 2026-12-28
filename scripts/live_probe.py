"""AegisGate Live Dynamic Regression Probe (stdlib only).

Probes a running AegisGate HTTP server or ephemeral container on 127.0.0.1 to
verify security headers and live rejection of SQLi / path traversal payloads.
"""
from __future__ import annotations

import argparse
import sys
import urllib.error
import urllib.parse
import urllib.request


def _get(url: str, timeout: int = 5) -> tuple[int, dict[str, str], str]:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            return resp.status, dict(resp.headers.items()), resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers.items()), e.read().decode("utf-8", errors="replace")


def run_probe(base_url: str) -> list[str]:
    base = base_url.rstrip("/")
    failures: list[str] = []

    code, headers, _ = _get(f"{base}/health")
    if code != 200:
        failures.append(f"/health returned {code} (expected 200)")
    if headers.get("X-Content-Type-Options", "").lower() != "nosniff":
        failures.append("Missing X-Content-Type-Options: nosniff header")

    sqli = urllib.parse.quote("admin' OR '1'='1", safe="")
    code, _, _ = _get(f"{base}/user?username={sqli}")
    if code != 404:
        failures.append(f"SQLi payload returned {code} (expected 404)")

    trav = urllib.parse.quote("../main.py", safe="")
    code, _, _ = _get(f"{base}/file?name={trav}")
    if code not in {403, 404}:
        failures.append(f"Path traversal payload returned {code} (expected 403/404)")

    return failures


def main() -> int:
    ap = argparse.ArgumentParser(description="Live dynamic security probe for AegisGate")
    ap.add_argument("--url", default="http://127.0.0.1:8080")
    args = ap.parse_args()

    failures = run_probe(args.url)
    if failures:
        print("[AegisGate] Live Probe: FAIL")
        for f in failures:
            print(f"  - {f}")
        return 1
    print(f"[AegisGate] Live Probe: PASS ({args.url})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
