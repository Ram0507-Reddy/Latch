"""AegisGate Unified Security Report Generator (HTML + Markdown)."""
from __future__ import annotations

import argparse
import html
import json
from pathlib import Path


def render_html(summary: dict) -> str:
    status = summary["status"]
    badge_color = "#10b981" if status == "PASS" else "#ef4444"
    rows = []
    for f in summary.get("findings", []):
        rows.append(
            "<tr>"
            f"<td><span class='sev sev-{html.escape(f['severity'].lower())}'>{html.escape(f['severity'])}</span></td>"
            f"<td>{html.escape(f['tool'])}</td>"
            f"<td><code>{html.escape(f['id'])}</code></td>"
            f"<td>{html.escape(f['location'])}</td>"
            f"<td>{html.escape(f['message'])}</td>"
            f"<td>{f.get('risk_points', 0)}</td>"
            "</tr>"
        )
    table_body = "\n".join(rows) or "<tr><td colspan='6' class='empty'>No active security findings. Pipeline clean.</td></tr>"
    reasons = "".join(f"<li>{html.escape(r)}</li>" for r in summary.get("blocking_reasons", []))
    reasons_block = f"<div class='alert'><h3>Blocking Reasons</h3><ul>{reasons}</ul></div>" if reasons else ""

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>AegisGate Security Report</title>
<style>
  :root {{ --bg:#0b0f19; --card:#111827; --border:#1f2937; --text:#e5e7eb; --muted:#9ca3af; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family:system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); padding:2rem; }}
  .wrap {{ max-width:1100px; margin:0 auto; }}
  header {{ display:flex; justify-content:space-between; align-items:center; border-bottom:1px solid var(--border); padding-bottom:1rem; margin-bottom:1.5rem; }}
  h1 {{ margin:0; font-size:1.5rem; }}
  .badge {{ background:{badge_color}; color:#fff; padding:.35rem .9rem; border-radius:999px; font-weight:700; font-size:.9rem; }}
  .grid {{ display:grid; grid-template-columns:repeat(4,1fr); gap:1rem; margin-bottom:1.5rem; }}
  .card {{ background:var(--card); border:1px solid var(--border); border-radius:10px; padding:1rem; }}
  .card .label {{ color:var(--muted); font-size:.8rem; text-transform:uppercase; letter-spacing:.05em; }}
  .card .val {{ font-size:1.6rem; font-weight:700; margin-top:.3rem; }}
  .alert {{ background:rgba(239,68,68,.12); border:1px solid #ef4444; border-radius:10px; padding:1rem 1.25rem; margin-bottom:1.5rem; }}
  .alert h3 {{ margin:0 0 .5rem 0; color:#fca5a5; }}
  table {{ width:100%; border-collapse:collapse; background:var(--card); border:1px solid var(--border); border-radius:10px; overflow:hidden; }}
  th,td {{ text-align:left; padding:.75rem 1rem; border-bottom:1px solid var(--border); font-size:.9rem; }}
  th {{ color:var(--muted); font-size:.75rem; text-transform:uppercase; letter-spacing:.05em; }}
  .sev {{ padding:.2rem .55rem; border-radius:6px; font-size:.75rem; font-weight:700; }}
  .sev-critical {{ background:#7f1d1d; color:#fecaca; }}
  .sev-high {{ background:#7c2d12; color:#fed7aa; }}
  .sev-medium {{ background:#713f12; color:#fef08a; }}
  .sev-low {{ background:#1e3a8a; color:#bfdbfe; }}
  .empty {{ text-align:center; color:#10b981; padding:2rem; }}
  footer {{ margin-top:1.5rem; color:var(--muted); font-size:.8rem; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>AegisGate Security Report</h1>
      <div style="color:var(--muted);font-size:.85rem;">Generated {html.escape(summary['generated_at'])}</div>
    </div>
    <span class="badge">{status}</span>
  </header>
  <div class="grid">
    <div class="card"><div class="label">Risk Score</div><div class="val">{summary['risk_score']} / {summary['max_risk_score']}</div></div>
    <div class="card"><div class="label">Active Findings</div><div class="val">{summary['counts']['active']}</div></div>
    <div class="card"><div class="label">Waived</div><div class="val">{summary['counts']['waived']}</div></div>
    <div class="card"><div class="label">Expired Waivers</div><div class="val">{summary['counts']['expired_waivers']}</div></div>
  </div>
  {reasons_block}
  <table>
    <thead><tr><th>Severity</th><th>Tool</th><th>Rule / CVE</th><th>Location</th><th>Message</th><th>Risk</th></tr></thead>
    <tbody>{table_body}</tbody>
  </table>
  <footer>
    AegisGate ASPM Evidence Report &bull; Semgrep + Trivy + Gitleaks + pip-audit + Pipeline Audit + Dep Firewall + Live Probe<br/>
    Compliance Controls: <strong>OWASP Top 10 (A03/A06/A07/A08)</strong> &bull; <strong>NIST SSDF (PW.4, PW.7, RV.1)</strong> &bull; <strong>SOC 2 CC7.1</strong>
  </footer>
</div>
</body>
</html>"""


def render_markdown(summary: dict) -> str:
    icon = "PASS" if summary["status"] == "PASS" else "FAIL"
    lines = [
        f"## AegisGate Security Gate: **{icon}**",
        "",
        f"| Metric | Value |",
        f"|---|---|",
        f"| Risk Score | `{summary['risk_score']} / {summary['max_risk_score']}` |",
        f"| Active Findings | `{summary['counts']['active']}` |",
        f"| Waived (time-boxed) | `{summary['counts']['waived']}` |",
        f"| Expired Waivers | `{summary['counts']['expired_waivers']}` |",
        "",
    ]
    if summary.get("blocking_reasons"):
        lines.append("### Blocking Reasons")
        lines.extend(f"- {r}" for r in summary["blocking_reasons"])
    return "\n".join(lines) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", default="reports/security-summary.json")
    ap.add_argument("--html", default="reports/security-report.html")
    ap.add_argument("--md", default="reports/security-summary.md")
    args = ap.parse_args()

    summary = json.loads(Path(args.input).read_text(encoding="utf-8"))
    Path(args.html).write_text(render_html(summary), encoding="utf-8")
    Path(args.md).write_text(render_markdown(summary), encoding="utf-8")
    print(f"[AegisGate] Report written: {args.html} and {args.md}")


if __name__ == "__main__":
    main()
