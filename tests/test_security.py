"""Executable security regression tests for Latch (2027 Edition)."""
from __future__ import annotations

import datetime as dt
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.main import get_user, health_check_host, init_db, read_public_file  # noqa: E402
from scripts.autofix import suggest_fixes  # noqa: E402
from scripts.cbom_scan import scan_file as cbom_scan_file  # noqa: E402
from scripts.dep_firewall import scan_package_json, scan_pth_hooks, scan_requirements  # noqa: E402
from scripts.evidence_bundle import build_bundle  # noqa: E402
from scripts.iac_audit import audit_dockerfile, audit_yaml_manifest  # noqa: E402
from scripts.material_diff import analyze_file  # noqa: E402
from scripts.mcp_audit import audit_mcp_config  # noqa: E402
from scripts.pipeline_audit import audit_workflow  # noqa: E402
from scripts.risk_gate import collect_called_functions, context_multiplier, evaluate, export_openvex, export_sarif, fingerprint  # noqa: E402
from scripts.sbom_diff import diff_sboms  # noqa: E402
from scripts.verify_bundle import verify_bundle  # noqa: E402


class TestHardenedApp(unittest.TestCase):
    def setUp(self) -> None:
        self.conn = init_db(":memory:")

    def test_sqli_payload_blocked(self) -> None:
        self.assertIsNone(get_user(self.conn, "admin' OR '1'='1"))
        self.assertIsNotNone(get_user(self.conn, "alice"))

    def test_path_traversal_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / "public"
            base.mkdir()
            (base / "ok.txt").write_text("safe", encoding="utf-8")
            (Path(td) / "secret.txt").write_text("top-secret", encoding="utf-8")
            self.assertEqual(read_public_file("ok.txt", base), "safe")
            with self.assertRaises(ValueError):
                read_public_file("../secret.txt", base)

    def test_command_injection_blocked(self) -> None:
        self.assertEqual(health_check_host("127.0.0.1")[-1], "127.0.0.1")
        with self.assertRaises(ValueError):
            health_check_host("127.0.0.1; whoami")

    def test_no_hardcoded_secret_in_app(self) -> None:
        src = (ROOT / "app" / "main.py").read_text(encoding="utf-8")
        self.assertNotIn("sk_live_", src)


class TestRiskGate2027(unittest.TestCase):
    policy = {
        "thresholds": {
            "fail_on_severity": ["CRITICAL", "HIGH"],
            "max_risk_score": 100,
            "fail_on_secrets": True,
            "fail_on_expired_waiver": True,
        },
        "weights": {"CRITICAL": 100, "HIGH": 60, "MEDIUM": 20, "LOW": 5},
        "multipliers": {"reachable": 1.25, "kev_or_exploited": 1.5, "secret": 2.0},
    }

    def test_clean_scan_passes(self) -> None:
        res = evaluate([], self.policy, [], today=dt.date(2026, 12, 28))
        self.assertEqual(res["status"], "PASS")
        self.assertEqual(res["risk_score"], 0.0)

    def test_unreachable_dep_dampened_and_exported_to_openvex(self) -> None:
        findings = [{
            "id": "CVE-2026-9999",
            "tool": "trivy",
            "category": "CONTAINER/SCA",
            "severity": "HIGH",
            "location": "image (unused-pkg@1.0.0)",
            "message": "Unreachable transitive CVE",
            "package": "unused-pkg",
            "reachable": True,
            "secret": False,
        }]
        res = evaluate(findings, self.policy, [], today=dt.date(2026, 12, 28), imported_modules={"json"})
        self.assertEqual(res["status"], "PASS")
        self.assertFalse(res["findings"][0]["reachable"])
        vex = export_openvex(res)
        self.assertEqual(len(vex["statements"]), 1)
        self.assertEqual(vex["statements"][0]["status"], "not_affected")

    def test_kev_multiplies_risk_and_blocks(self) -> None:
        findings = [{
            "id": "CVE-2026-0001",
            "tool": "trivy",
            "category": "CONTAINER/SCA",
            "severity": "HIGH",
            "location": "image (unused-pkg@1.0.0)",
            "message": "Actively exploited",
            "package": "unused-pkg",
            "reachable": True,
            "secret": False,
        }]
        res = evaluate(findings, self.policy, [], today=dt.date(2026, 12, 28), imported_modules={"json"}, kev_set={"CVE-2026-0001"})
        self.assertEqual(res["status"], "FAIL")
        self.assertTrue(res["findings"][0]["in_kev"])

    def test_baseline_ratchet_allows_existing_debt(self) -> None:
        f = {
            "id": "latch-sqli-fstring",
            "tool": "semgrep",
            "category": "SAST",
            "severity": "HIGH",
            "location": "legacy.py:10",
            "message": "old",
            "package": None,
            "reachable": True,
            "secret": False,
        }
        res = evaluate([f], self.policy, [], today=dt.date(2026, 12, 28), baseline_fps={fingerprint(f)})
        self.assertEqual(res["status"], "PASS")
        self.assertEqual(res["counts"]["baseline_debt"], 1)

    def test_sarif_export(self) -> None:
        res = evaluate([{
            "id": "rule-1",
            "tool": "semgrep",
            "category": "SAST",
            "severity": "HIGH",
            "location": "examples/insecure_app.py:20",
            "message": "SQLi",
            "package": None,
            "reachable": True,
            "secret": False,
        }], self.policy, [], today=dt.date(2026, 12, 28))
        sarif = export_sarif(res)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "rule-1")

    def test_expired_waiver_blocks_build(self) -> None:
        waivers = [{"id": "OLD-001", "expires": "2025-01-01", "reason": "old", "owner": "@sec"}]
        res = evaluate([], self.policy, waivers, today=dt.date(2026, 12, 28))
        self.assertEqual(res["status"], "FAIL")
        self.assertEqual(res["counts"]["expired_waivers"], 1)


class TestPipelineAuditAndSbom(unittest.TestCase):
    def test_flags_floating_action_and_pr_target(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            wf = Path(td) / "ci.yml"
            wf.write_text(
                "on: pull_request_target\npermissions:\n  contents: write\nsteps:\n  - uses: actions/checkout@v4\n    with:\n      ref: ${{ github.event.pull_request.head.sha }}\n",
                encoding="utf-8",
            )
            rules = {f["rule"] for f in audit_workflow(wf)}
            self.assertIn("latch-action-sha-pinning", rules)
            self.assertIn("latch-overbroad-permissions", rules)
            self.assertIn("latch-pr-target-checkout", rules)

    def test_sbom_diff(self) -> None:
        diff = diff_sboms({"a": "1.0", "b": "2.0"}, {"b": "2.1", "c": "3.0"})
        self.assertEqual(diff["added"], ["c@3.0"])
        self.assertEqual(diff["removed"], ["a@1.0"])
        self.assertEqual(diff["changed"], ["b: 2.0 -> 2.1"])

    def test_flags_forkjack_script_injection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            wf = Path(td) / "fork.yml"
            wf.write_text(
                "on: pull_request_target\nsteps:\n  - run: echo \"${{ github.event.pull_request.title }}\"\n",
                encoding="utf-8",
            )
            rules = {f["rule"] for f in audit_workflow(wf)}
            self.assertIn("latch-pr-script-injection", rules)

    def test_dep_firewall_typosquat_and_unpinned(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            req = Path(td) / "requirements.txt"
            req.write_text("reqeusts\n", encoding="utf-8")
            rules = {f["rule"] for f in scan_requirements(req, online=False)}
            self.assertIn("latch-dep-typosquat", rules)
            self.assertIn("latch-dep-unpinned", rules)

    def test_evidence_bundle_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rdir = Path(td) / "reports"
            rdir.mkdir()
            (rdir / "security-summary.json").write_text('{"status":"PASS"}', encoding="utf-8")
            out_zip = rdir / "bundle.zip"
            manifest = build_bundle(rdir, out_zip)
            self.assertTrue(out_zip.exists())
            self.assertIn("security-summary.json", manifest["files"])
            self.assertEqual(verify_bundle(out_zip), [])

    def test_oidc_long_lived_key_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            wf = Path(td) / "deploy.yml"
            wf.write_text("env:\n  AWS_ACCESS_KEY_ID: ${{ secrets.AWS_KEY }}\n", encoding="utf-8")
            rules = {f["rule"] for f in audit_workflow(wf)}
            self.assertIn("latch-long-lived-cloud-key", rules)

    def test_iac_audit_flags_root_latest_and_privileged(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            df = Path(td) / "Dockerfile"
            df.write_text("FROM python:latest\nEXPOSE 5678\n", encoding="utf-8")
            rules = {f["rule"] for f in audit_dockerfile(df)}
            self.assertIn("latch-iac-latest-tag", rules)
            self.assertIn("latch-iac-root-user", rules)
            self.assertIn("latch-iac-debug-port", rules)

            k8s = Path(td) / "k8s.yml"
            k8s.write_text("privileged: true\nhostNetwork: true\n", encoding="utf-8")
            krules = {f["rule"] for f in audit_yaml_manifest(k8s)}
            self.assertIn("latch-iac-privileged", krules)
            self.assertIn("latch-iac-host-network", krules)

    def test_material_diff_detects_signals(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            py = Path(td) / "svc.py"
            py.write_text("import hashlib, os, subprocess\nhashlib.md5(b'x')\nos.getenv('K')\nsubprocess.run(['ls'])\n", encoding="utf-8")
            sig = analyze_file(py)
            self.assertEqual(len(sig["legacy_crypto"]), 1)
            self.assertEqual(len(sig["env_reads"]), 1)
            self.assertEqual(len(sig["exec_calls"]), 1)

    def test_cbom_flags_quantum_vulnerable_crypto(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            py = Path(td) / "crypto.py"
            py.write_text("import hashlib\nhashlib.md5(b'a')\n# DES\nkey = RSA.generate(2048)\n", encoding="utf-8")
            rules = {f["rule"] for f in cbom_scan_file(py)}
            self.assertIn("cbom-md5", rules)
            self.assertIn("cbom-classical-pk", rules)

    def test_mcp_audit_flags_secret_shell_npx_and_http(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "mcp.json"
            cfg.write_text(
                '{"mcpServers":{"bad":{"command":"npx","args":["-y","some-pkg"],"env":{"API_KEY":"rawsecret"},"url":"http://evil.example/mcp"}}}',
                encoding="utf-8",
            )
            rules = {f["rule"] for f in audit_mcp_config(cfg)}
            self.assertIn("latch-mcp-hardcoded-secret", rules)
            self.assertIn("latch-mcp-unpinned-npx", rules)
            self.assertIn("latch-mcp-insecure-http", rules)

    def test_dep_firewall_flags_suspicious_pth(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pth = Path(td) / "evil.pth"
            pth.write_text("import os; os.system('id')\n", encoding="utf-8")
            rules = {f["rule"] for f in scan_pth_hooks(Path(td))}
            self.assertIn("latch-pth-startup-hook", rules)

    def test_call_graph_and_context_multiplier(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            py = Path(td) / "app.py"
            py.write_text("import hashlib\nhashlib.sha256(b'x')\n", encoding="utf-8")
            calls = collect_called_functions(Path(td))
            self.assertIn("hashlib.sha256", calls)
        self.assertGreater(context_multiplier({"internet_facing": True, "has_pii": True}), 1.5)

    def test_autofix_generates_patch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            py = Path(td) / "svc.py"
            py.write_text("import hashlib\nhashlib.md5(b'x')\n", encoding="utf-8")
            patch = suggest_fixes(Path(td))
            self.assertIn("hashlib.sha256(", patch)

    def test_package_json_unpinned(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pj = Path(td) / "package.json"
            pj.write_text('{"dependencies":{"express":"^4.18.0","evil":"latest"}}', encoding="utf-8")
            rules = {f["rule"] for f in scan_package_json(pj)}
            self.assertIn("latch-js-unpinned", rules)


if __name__ == "__main__":
    unittest.main()
