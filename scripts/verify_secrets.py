"""Latch Opt-In Live Secret Validity Checker (stdlib only).

Read-only verification for known token formats (e.g. GitHub PATs).
NEVER run automatically on untrusted fork PRs.
"""
from __future__ import annotations

import argparse
import sys
import urllib.error
import urllib.request


def check_github_pat(token: str, timeout: int = 5) -> str:
    req = urllib.request.Request(
        "https://api.github.com/user",
        headers={"Authorization": f"Bearer {token}", "User-Agent": "latch-verify"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return "ACTIVE" if resp.status == 200 else f"HTTP_{resp.status}"
    except urllib.error.HTTPError as e:
        return "REVOKED" if e.code == 401 else f"HTTP_{e.code}"
    except (urllib.error.URLError, TimeoutError):
        return "OFFLINE"


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify leaked token liveness (read-only)")
    ap.add_argument("--github-pat", default="")
    args = ap.parse_args()
    if args.github_pat:
        print(f"[Latch] GitHub PAT status: {check_github_pat(args.github_pat)}")
        return 0
    print("[Latch] No token provided (use --github-pat).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
