"""AegisGate Demo App — Hardened minimal HTTP service (stdlib only).

Demonstrates secure coding patterns for:
- SQLite parameterized queries (no SQL injection)
- Safe path resolution confined to ALLOWED_DIR (no path traversal)
- Subprocess without shell=True and strict allowlist (no command injection)
- Environment-sourced secrets (no hardcoded credentials)
"""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

ALLOWED_DIR = Path(__file__).resolve().parent / "public"
ALLOWED_PING_HOSTS = frozenset({"127.0.0.1", "localhost"})


def init_db(db_path: str = ":memory:") -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, role TEXT)")
    conn.execute("INSERT OR IGNORE INTO users (username, role) VALUES (?, ?)", ("alice", "user"))
    conn.execute("INSERT OR IGNORE INTO users (username, role) VALUES (?, ?)", ("admin", "admin"))
    conn.commit()
    return conn


def get_user(conn: sqlite3.Connection, username: str) -> dict | None:
    """Parameterized query prevents SQL injection."""
    try:
        username.encode("utf-8")
    except UnicodeEncodeError:
        return None
    cur = conn.execute("SELECT id, username, role FROM users WHERE username = ?", (username,))
    row = cur.fetchone()
    return {"id": row[0], "username": row[1], "role": row[2]} if row else None


def read_public_file(filename: str, base_dir: Path = ALLOWED_DIR) -> str:
    """Resolves path and enforces containment within base_dir."""
    base = base_dir.resolve()
    target = (base / filename).resolve()
    if base not in target.parents and target != base:
        raise ValueError("Path traversal blocked")
    if not target.is_file():
        raise FileNotFoundError(filename)
    return target.read_text(encoding="utf-8")


def health_check_host(host: str) -> list[str]:
    """Strict allowlist + list args (shell=False) prevents command injection."""
    if host not in ALLOWED_PING_HOSTS:
        raise ValueError(f"Host not allowed: {host}")
    flag = "-n" if os.name == "nt" else "-c"
    return ["ping", flag, "1", host]


def get_api_token() -> str:
    """Secrets come from environment variables, never source code."""
    return os.environ.get("AEGIS_API_TOKEN", "")


def run_health_check(host: str) -> str:
    cmd = health_check_host(host)
    result = subprocess.run(cmd, shell=False, capture_output=True, text=True, timeout=5, check=False)
    return result.stdout


class Handler(BaseHTTPRequestHandler):
    conn = init_db()

    def _send(self, code: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)
        if parsed.path == "/health":
            self._send(200, {"status": "ok", "token_configured": bool(get_api_token())})
        elif parsed.path == "/user":
            username = params.get("username", [""])[0]
            user = get_user(self.conn, username)
            self._send(200 if user else 404, user or {"error": "not found"})
        elif parsed.path == "/file":
            name = params.get("name", [""])[0]
            try:
                content = read_public_file(name)
                self._send(200, {"name": name, "content": content})
            except ValueError:
                self._send(403, {"error": "forbidden"})
            except FileNotFoundError:
                self._send(404, {"error": "not found"})
        else:
            self._send(404, {"error": "route not found"})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8080"))
    server = HTTPServer(("0.0.0.0", port), Handler)
    print(f"AegisGate demo listening on :{port}")
    server.serve_forever()
