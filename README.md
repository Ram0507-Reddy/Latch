# Latch — Security CI/CD Gate

> *A mechanical door latch: either it clicks shut or the build stays blocked.*

A modern, zero-bloat GitHub Actions security gate that bridges **penetration testing** and **application security engineering**.

## What It Solves (Why Standard CI/CD Pipelines Fail)
1. **Alert fatigue** → `scripts/risk_gate.py` normalizes Semgrep, Trivy, Gitleaks, and `pip-audit` findings into one risk-weighted score instead of raw alert counts.
2. **Permanent "ignore" comments** → `.aegis/waivers.json` enforces **time-boxed expiring waivers**; expired waivers automatically fail the build.
3. **Disconnected pentesting & CI** → `tests/test_security.py` runs executable exploit-regression tests (SQLi, path traversal, command injection, secret check) on every push.
4. **Fragmented reports** → `scripts/report.py` outputs a single dark-mode HTML dashboard (`reports/security-report.html`), Markdown Job Summary, and machine-readable JSON.
5. **Supply-chain blindness** → Generates a CycloneDX SBOM (`reports/sbom.cdx.json`) alongside Trivy container scanning and uploads all evidence as a CI artifact.

## Project Structure
```text
aegis-gate/
├── .github/workflows/security-gate.yml   # Full CI/CD security pipeline
├── .aegis/
│   ├── policy.json                       # Risk weights & failure thresholds
│   ├── waivers.json                      # Time-boxed expiring waivers
│   └── semgrep-rules.yml                 # Custom SAST rules (SQLi, CMDi, secrets)
├── .gitleaks.toml                        # Secret scanning rules
├── app/main.py                           # Hardened demo app (PASSES pipeline)
├── examples/insecure_app.py              # Deliberately vulnerable twin (FAILS pipeline)
├── scripts/
│   ├── risk_gate.py                      # Risk-weighted policy engine
│   └── report.py                         # Unified HTML + Markdown report generator
├── tests/test_security.py                # Executable security regression tests
├── Dockerfile                            # Non-root hardened container image
└── requirements.txt
```

## Quick Start (Local Verification)
```bash
python -m unittest discover -s tests -p "test_*.py" -v
python scripts/risk_gate.py --out reports/security-summary.json
python scripts/report.py --input reports/security-summary.json
```

## Before / After Proof
Trigger the workflow manually (**Actions → AegisGate Security CI/CD Pipeline → Run workflow**) with:
- `scan_insecure_demo = true` → scans `examples/insecure_app.py`, detects SQLi, command injection, and hardcoded secret, **fails the build**, and attaches the report.
- `scan_insecure_demo = false` → scans hardened `app/main.py`, passes all checks, and attaches the clean report + SBOM.
