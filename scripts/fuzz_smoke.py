"""Latch Differential / Fuzz Smoke Gate (stdlib only).

Throws malformed Unicode, null bytes, oversized strings, and encoded path
traversal variants at app/main.py core functions to catch edge-case parser
and boundary bugs before deployment.
"""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.main import get_user, health_check_host, init_db, read_public_file  # noqa: E402

FUZZ_PAYLOADS = [
    "",
    "\x00",
    "a" * 4096,
    "../main.py",
    "..\\main.py",
    "%2e%2e%2fmain.py",
    "////etc/passwd",
    "' OR 1=1 --",
    "admin\x00' OR '1'='1",
    "127.0.0.1; id",
    "127.0.0.1\nwhoami",
    "\ud800",
    "../" * 20 + "secret",
]


def run_fuzz() -> list[str]:
    failures: list[str] = []
    conn = init_db(":memory:")
    with tempfile.TemporaryDirectory() as td:
        base = Path(td) / "public"
        base.mkdir()
        (base / "ok.txt").write_text("ok", encoding="utf-8")
        (Path(td) / "secret.txt").write_text("secret", encoding="utf-8")

        for p in FUZZ_PAYLOADS:
            # SQLi / malformed username must never return admin
            try:
                user = get_user(conn, p)
                if user and user.get("role") == "admin":
                    failures.append(f"get_user bypassed with payload: {p!r}")
            except Exception as e:
                failures.append(f"get_user crashed on {p!r}: {e}")

            # Host allowlist must only ever raise ValueError
            try:
                health_check_host(p)
                failures.append(f"health_check_host accepted fuzz payload: {p!r}")
            except ValueError:
                pass
            except Exception as e:
                failures.append(f"health_check_host crashed on {p!r}: {e}")

            # Path containment must only raise ValueError/FileNotFoundError/OSError
            try:
                content = read_public_file(p, base)
                if "secret" in content:
                    failures.append(f"read_public_file escaped base_dir with: {p!r}")
            except (ValueError, FileNotFoundError, OSError):
                pass
            except Exception as e:
                failures.append(f"read_public_file crashed on {p!r}: {e}")

    return failures


def main() -> int:
    failures = run_fuzz()
    if failures:
        print("[Latch] Fuzz Smoke Gate: FAIL")
        for f in failures:
            print(f"  - {f}")
        return 1
    print(f"[Latch] Fuzz Smoke Gate: PASS ({len(FUZZ_PAYLOADS)} adversarial payloads x 3 boundaries)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
