"""Deliberately INSECURE example for demonstrating AegisGate detection.

DO NOT DEPLOY. This file exists solely so the pipeline's demo mode and
before/after tests prove that Semgrep, Gitleaks, and security tests catch
high-risk vulnerabilities before deployment.
"""
from __future__ import annotations

import os
import sqlite3
import subprocess
from pathlib import Path

# [FINDING: Hardcoded Secret]
HARDCODED_API_KEY = "sk_live_FAKE_DEMO_KEY_0000000000000000"


def insecure_get_user(conn: sqlite3.Connection, username: str) -> dict | None:
    # [FINDING: SQL Injection - string interpolation]
    query = f"SELECT id, username, role FROM users WHERE username = '{username}'"
    row = conn.execute(query).fetchone()
    return {"id": row[0], "username": row[1], "role": row[2]} if row else None


def insecure_read_file(filename: str, base_dir: Path) -> str:
    # [FINDING: Path Traversal - unvalidated join]
    return (base_dir / filename).read_text(encoding="utf-8")


def insecure_ping(host: str) -> str:
    # [FINDING: Command Injection - shell=True with user input]
    return subprocess.check_output(f"ping -c 1 {host}", shell=True, text=True)
