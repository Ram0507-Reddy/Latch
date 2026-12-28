# Latch — Security CI/CD Gate

> *A mechanical door latch: either it clicks shut or the build stays blocked.*

**Latch** is a zero-bloat, stdlib-first **Application Security Posture Management (ASPM) & CI/CD Security Gate** for GitHub Actions. It bridges **penetration testing** and **application security engineering** by replacing noisy multi-scanner sprawl with a single risk-weighted policy gate, supply-chain self-defense, exploitability triage, and audit-ready evidence.

---

## Why Latch Exists (Problems It Solves)

| Common CI/CD Security Problem | How Latch Solves It |
|---|---|
| **Alert fatigue** from raw CVE counts | `scripts/risk_gate.py` normalizes Semgrep, Trivy, Gitleaks, `pip-audit`, and `pipeline_audit` findings into **one risk-weighted score** using severity, reachability, and exploitability multipliers. |
| **Unreachable transitive CVEs blocking builds** | **Python AST reachability** (`ast` module) parses imports in `app/` and dampens unimported packages (`0.25x`), auto-exporting them to **OpenVEX** as `not_affected`. |
| **No real exploitability signal** | Optional live **CISA KEV** + **FIRST EPSS** enrichment (`--enrich`, offline-safe) amplifies actively exploited CVEs and dampens near-zero-probability ones. |
| **Permanent "ignore" comments** | `.latch/waivers.json` enforces **time-boxed expiring waivers**. Expired waivers automatically fail the build. |
| **CI/CD pipeline supply-chain attacks** | `scripts/pipeline_audit.py` detects floating action tags (enforcing 40-char commit SHAs), overbroad `permissions:`, `pull_request_target` / `workflow_run` misuse, and ForkJack script-injection (`${{ github.event.pull_request.* }}`). |
| **Malicious packages running during `pip install`** | `scripts/dep_firewall.py` runs **pre-install** to catch typosquatting (`difflib`), unpinned versions, missing `--hash=sha256`, and packages published `<72h` ago (PyPI JSON API). |
| **Legacy repos turning off security gates** | **Diff-aware PR ratchet** (`--baseline`) tracks existing debt separately and blocks net-new high-risk findings. |
| **Disconnected pentesting & CI** | `tests/test_security.py` runs executable exploit-regression tests, and `scripts/live_probe.py` probes the running container for security headers and live SQLi / path traversal rejection. |
| **Fragmented audit evidence** | Generates a dark-mode **HTML report**, **Markdown Job Summary**, **SARIF 2.1.0** (inline GitHub Code Scanning), **OpenVEX v0.2.0**, **CycloneDX SBOM + diff**, and a SHA-256 **Evidence Bundle** (`zip`) mapped to **OWASP Top 10**, **NIST SSDF**, and **SOC 2 CC7.1**. |
| **AI-era / agentic readiness** | Includes custom Semgrep guardrails for LLM anti-patterns (`verify=False`, `eval`/`exec`, `pickle`, wildcard CORS `*`) and a stdio JSON-RPC **MCP server** (`scripts/mcp_server.py`). |

---

## How It Works

```text
Push / PR / Manual Dispatch
  │
  ├─ 1. Pipeline Self-Defense    ── scripts/pipeline_audit.py   (SHA-pinning, perms, ForkJack)
  ├─ 2. Pre-Install Dep Firewall ── scripts/dep_firewall.py     (typosquat, pins, hashes, 72h age)
  ├─ 3. SAST + AI Guardrails     ── Semgrep (.latch/semgrep-rules.yml + p/python)
  ├─ 4. Secret Scanning          ── Gitleaks (.gitleaks.toml)
  ├─ 5. Dependency SCA           ── pip-audit (requirements.txt)
  ├─ 6. Container Build & Scan   ── Docker (non-root) + Trivy CLI (--ignore-unfixed)
  ├─ 7. SBOM + Diff + SLSA       ── Trivy CycloneDX + sbom_diff.py + actions/attest-build-provenance
  ├─ 8. Exploit Regression Tests ── unittest (tests/test_security.py)
  ├─ 9. Risk-Weighted Gate       ── scripts/risk_gate.py (KEV + EPSS + AST + Waivers + Ratchet)
  └─ 10. Evidence & Reporting    ── report.py (HTML/MD) + OpenVEX + SARIF (Code Scanning) + ZIP Bundle
```

---

## Verified Results (2026-12-28)

### Local Test Suite & Live Internet Checks
- **Unit & Regression Tests:** `python -m unittest discover -s tests -p "test_*.py" -v` → **24/24 PASS** (`0.140s`)
  - Hardened app blocks SQLi, path traversal, command injection, and has no hardcoded secrets.
  - Risk gate dampens unreachable deps (exported to OpenVEX), blocks KEV CVEs, respects baseline ratchet, exports SARIF 2.1.0, and fails on expired waivers.
  - Pipeline auditor detects floating action tags, overbroad permissions, `pull_request_target` checkouts, and ForkJack script injection.
  - Dependency firewall detects typosquats and unpinned versions.
  - Evidence bundle creates a valid SHA-256 `manifest.json`.
- **CISA KEV (live):** Fetched **1,867** exploited CVEs; `CVE-2021-44228` (Log4Shell) detected (`True`).
- **FIRST EPSS (live):** `CVE-2021-44228` exploit probability returned **`0.99999`**.
- **PyPI Cooldown (live):** Verified `requests==2.32.3` release age `>= 72h` (`True`).
- **Live Dynamic Probe:** Ran `app/main.py` on `127.0.0.1:18080` → `/health` `200` (`X-Content-Type-Options: nosniff`), SQLi payload `404`, path traversal `403` (**PASS**).
- **Fuzz Smoke Gate:** `python scripts/fuzz_smoke.py` caught a real `UnicodeEncodeError` crash on surrogate `\ud800` in `get_user()`, fixed in `app/main.py`, and now passes **13/13 adversarial payloads × 3 boundaries** (**PASS**).
- **Evidence Bundle:** Packaged **8 files** with **SHA-384** manifest integrity hashes into `reports/latch-evidence-bundle.zip` and verified via `scripts/verify_bundle.py`.

### External Benchmark (`simplest-sast-vulnerable`, 2026-12-28)
Combined `iac_audit.py` + `cbom_scan.py` + `dep_firewall.py` outputs evaluated by `scripts/risk_gate.py`:
- **Verdict:** **`FAIL`** — **Risk Score: `200.0 / 100.0`**
- **Blocking findings:** `HIGH latch-iac-root-user` (`75.0 pts`), `HIGH cbom-md5` (`75.0 pts`)
- **Other findings:** `MEDIUM latch-iac-latest-tag` (`25.0 pts`), 4× `LOW latch-dep-missing-hash` (`6.2 pts` each)
- **AST reachability catch (Lesson Learned):** Running against an unseen repo exposed a real-world PyPI alias gap (`pyyaml`→`yaml`, `psycopg2-binary`→`psycopg2`) that unit tests alone missed. Fixed with an offline-safe `IMPORT_ALIASES` map in `scripts/risk_gate.py` so all 4 imported packages accurately report `reachable=True` (future upgrade: `importlib.metadata.packages_distributions()` when packages are installed).
- **`PySASTBench` (4,019 entries):** `cbom_scan.py` → **40 findings** (`cbom-md5`: 24, `cbom-sha1`: 9, `cbom-legacy-cipher`: 4, `cbom-classical-pk`: 2, `cbom-legacy-tls`: 1); `material_diff.py` → **150 AST signals** (0 crashes).
- **`python-insecure-app` (33 files):** **`FAIL` — `250.0 / 100.0`** (3× `HIGH latch-iac-root-user`, 1× `MEDIUM latch-iac-latest-tag`).
- **`pipeline_audit.py` enforcement test (`--warn-only` OFF):** **4/4** intentionally broken YAMLs (`@v4` floating tag, `contents: write`, `pull_request_target` head checkout, ForkJack script injection) exited non-zero (`1`).

### GitHub Actions CI/CD Run
- **SARIF Upload:** Successfully uploaded and processed by **GitHub Code Scanning** (`github/codeql-action/upload-sarif@v4`).
- **Trivy CLI:** Installed directly from `aquasecurity/trivy` (resilient against deleted/hijacked action tags) with `--ignore-unfixed --severity CRITICAL,HIGH`.
- **Before / After Proof:**
  - `scan_insecure_demo = false` → scans hardened `app/main.py` (**PASS**)
  - `scan_insecure_demo = true` → scans deliberately vulnerable `examples/insecure_app.py` (SQLi, command injection, path traversal, fake `sk_live_` secret) (**FAIL**)

---

## Project Structure

```text
Latch/
├── .github/
│   ├── CODEOWNERS                        # Requires owner review on workflows, policies, waivers
│   └── workflows/security-gate.yml       # Full CI/CD security pipeline
├── .latch/
│   ├── policy.json                       # Risk weights & failure thresholds
│   ├── waivers.json                      # Time-boxed expiring waivers
│   └── semgrep-rules.yml                 # Custom SAST + AI-era guardrail rules
├── .gitleaks.toml                        # Secret scanning rules
├── app/main.py                           # Hardened stdlib HTTP app (PASSES gate)
├── examples/insecure_app.py              # Deliberately vulnerable twin (FAILS gate)
├── scripts/
│   ├── risk_gate.py                      # Risk-weighted policy engine (KEV/EPSS/AST/OpenVEX/SARIF)
│   ├── pipeline_audit.py                 # CI/CD self-defense (SHA-pinning, perms, ForkJack)
│   ├── dep_firewall.py                   # Pre-install dependency firewall
│   ├── live_probe.py                     # Dynamic runtime HTTP security probe
│   ├── sbom_diff.py                      # CycloneDX SBOM Added/Removed/Upgraded diff
│   ├── evidence_bundle.py                # SHA-384 audit-ready zip evidence bundle
│   ├── verify_bundle.py                  # Deploy-time SHA-384/SHA-256 bundle verifier
│   ├── iac_audit.py                      # Dockerfile / Compose / K8s hardening audit
│   ├── material_diff.py                  # AST material change detector (exec/net/env/crypto)
│   ├── cbom_scan.py                      # Post-quantum CBOM scanner (ML-KEM/ML-DSA/SLH-DSA)
│   ├── mcp_audit.py                      # MCP & AI agent config auditor
│   ├── fuzz_smoke.py                     # Differential/fuzz smoke gate (13 payloads x 3 boundaries)
│   ├── autofix.py                        # Unified-diff remediation patch generator
│   ├── verify_secrets.py                 # Opt-in read-only token liveness checker
│   ├── report.py                         # Dark-mode HTML + Markdown report (OWASP/NIST/SOC 2)
│   └── mcp_server.py                     # Stdio JSON-RPC MCP wrapper for coding agents
├── tests/test_security.py                # 24 executable security regression tests
├── Dockerfile                            # Non-root hardened container image
└── requirements.txt
```

---

## Quick Start (Local)

```bash
# 1. Run all 24 security regression tests
python -m unittest discover -s tests -p "test_*.py" -v

# 2. Run pre-install dependency firewall & pipeline self-defense audit
python scripts/dep_firewall.py --requirements requirements.txt --out reports/dep-firewall.json
python scripts/pipeline_audit.py --dir .github/workflows --out reports/pipeline-audit.json --warn-only

# 3. Evaluate risk gate (outputs JSON, OpenVEX, SARIF)
python scripts/risk_gate.py --enrich --out reports/security-summary.json --openvex reports/openvex.json --sarif reports/latch.sarif

# 4. Generate HTML/Markdown report & SHA-256 evidence bundle
python scripts/report.py --input reports/security-summary.json
python scripts/evidence_bundle.py --reports-dir reports --out reports/latch-evidence-bundle.zip
```

---

## Threat Model & Limitations

- **AST reachability** inspects static `import` / `from ... import` statements in `app/`; dynamic imports (`__import__`, `importlib.import_module`) are not traced.
- **Offline fallback:** When CISA KEV, FIRST EPSS, or PyPI JSON APIs are unreachable, enrichment degrades gracefully to static policy weights without failing the run.
- **SHA pinning:** `pipeline_audit.py` currently runs in advisory (`--warn-only`) mode in CI until third-party GitHub Action tags are pinned to 40-char commit SHAs.

