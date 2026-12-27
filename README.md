# Enterprise Identity Perimeter Defense & Secure Appliance Architecture Capstone Project

![CI Status](https://github.com/CyberProjects341/enterprise-identity-perimeter-defense-oag-capstone/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/Python-3.11-blue)
![Backend](https://img.shields.io/badge/Flask-Full--Stack%20Lab-lightgrey)
![CVE](https://img.shields.io/badge/CVE-2026--115547-critical)
![CVSS](https://img.shields.io/badge/CVSS%20v3.1-9.1-red)

A full-stack defensive cybersecurity capstone project modeling, testing, detecting, and auditing **CVE-2026-115547**—a critical (**CVSS v3.1 9.1**) input validation and command execution flaw in **Okta Access Gateway (OAG)** versions prior to `2026.10.2`.

> **Safety & Ethics Notice:** This repository contains **zero exploit payloads** and performs **no real OS command execution**. It uses a safe local Flask backend, JSON APIs, and a browser dashboard (`app/templates/index.html`) to simulate RBAC enforcement, input allowlisting, JSONL telemetry, Sigma detection, and patch compliance auditing.

---

## Executive Summary

Identity and Access Management (IAM) edge appliances sit at the center of enterprise authentication. **CVE-2026-115547** highlights a control-plane risk: even when an attacker already has authenticated administrative access to the OAG Admin Console, weak input validation (`CWE-20` / `CWE-94`) on configuration values can allow crafted input to reach command-processing paths under the OAG service account.

| Field | Value |
| :--- | :--- |
| **CVE ID** | CVE-2026-115547 |
| **Affected Versions** | Okta Access Gateway `< 2026.10.2` (note: `2026.9.1` is **not** patched for this advisory) |
| **Minimum Patched Version** | `2026.10.2` or later |
| **CVSS v3.1 Score** | `9.1` (Critical) |
| **CWE Classifications** | `CWE-20` (Improper Input Validation), `CWE-94` (Improper Control of Code Generation) |
| **Privilege Precondition** | Authenticated Administrator (`Admin Console`) |
| **Execution Context** | OAG service account (not confirmed root access) |

---

## The 5 Ws of This Project

* **Who:** Built by **Karthik Shankar Prasad** (Honours Bachelor of Information Sciences in Cybersecurity, Sheridan College) as a portfolio-grade SOC / IAM / Detection Engineering capstone aimed at entry-level SOC Analyst, Security Analyst, and Co-op reviewers.
* **What:** A full-stack Flask web application and SecOps toolkit that contrasts a legacy OAG simulator (`2026.9.1`) against a patched validator (`2026.10.2+`), emits JSONL audit telemetry, provides a Sigma rule and CLI alert scanner, audits appliance patch compliance, and runs automated `pytest` + GitHub Actions CI checks.
* **When:** Developed in **December 2026**, following the October 2026 disclosure/reporting of **CVE-2026-115547**.
* **Where:** Executed locally on Windows 11 (`C:\Projects\...`) with a browser dashboard at `http://127.0.0.1:5050`, and published to GitHub under `CyberProjects341`.
* **Why:** To demonstrate end-to-end defensive engineering—moving beyond reading a CVE advisory to proving RBAC boundaries, preventing string-based version-check bugs, generating SIEM-ready detections, and automating regression testing.

---

## Project Architecture

```text
Browser ([http://127.0.0.1:5050](http://127.0.0.1:5050))
   │
   ├──► GET  /              ──► app/templates/index.html (Interactive SOC/OAG Console)
   ├──► POST /admin/config  ──► RBAC (X-OAG-Role) + Tuple Version Gate (>= 2026.10.2)
   ├──► GET  /api/alerts    ──► Reads logs/oag_audit.jsonl (Live Telemetry)
   └──► GET  /api/audit     ──► Inventory Patch Compliance Report
                                        │
                                        ▼
                            logs/oag_audit.jsonl (git-ignored)
                                        │
                    ┌───────────────────┴───────────────────┐
                    ▼                                       ▼
     detection/detect_cve_2026_115547.py      detection/oag_cve_2026_115547.yml
            (CLI Alert Scanner)                     (SIEM Sigma Rule)


            Challenges Faced & How They Were Solved
String vs. Tuple Version Comparison Bug (2026.9.1 vs 2026.10.2)

Challenge: Early string comparison (version >= "2026.10.2") evaluated "2026.9.1" as patched because '9' > '1', causing test_legacy_version_flags_cve to fail with 400 instead of 200.

Solution: Added parse_version() to convert dot-separated version strings into integer tuples ((2026, 10, 2)) before comparing against the minimum patched release.

PowerShell PATH & Nested Folder Execution Errors

Challenge: Running pytest -v failed when Scripts wasn't on PATH, and running a test file from an outer directory caused ModuleNotFoundError: No module named 'app'.

Solution: Standardized execution from the repository root using explicit interpreter invocation (& $py -m pytest -v) and documented a session PATH override.

First-Push Git State & Remote Configuration

Challenge: Attempting git push -u origin main before creating a local commit triggered src refspec main does not match any, and leaving a placeholder remote URL prevented pushing to CyberProjects341.

Solution: Set origin to the actual CyberProjects341 repository URL, staged and committed all files on main, and pushed with upstream tracking.

Cloud-Sync Friction & Repository Hygiene

Challenge: Working inside cloud-synced drives can complicate .git and dependency directories, and audit logs (logs/*.jsonl) should not pollute version control.

Solution: Kept the active project on C:\Projects\... and configured .gitignore to exclude venv/, __pycache__/, .pytest_cache/, and logs/*.jsonl.

Safe Simulation Without Exploit Risk

Challenge: Demonstrating a command-execution flaw in a public GitHub repo without shipping dangerous payloads or executing arbitrary OS commands.

Solution: Modeled CWE-20 / CWE-94 via regex risk classification, structured JSONL audit events, and allowlist rejection (400 Bad Request).

## File-by-File Guide

| Path | Role | Key Details |
| :--- | :--- | :--- |
| `app/oag_simulator.py` | Flask backend & REST API | Serves `/` (dashboard), `/health`, `POST /admin/config` (RBAC + allowlist + safe simulation), `GET /api/alerts`, and `GET /api/audit`; writes UTC JSONL logs. |
| `app/templates/index.html` | Full-stack frontend UI | Single-file dark-mode SOC console with Safe/Crafted presets, live API response viewer, patch audit table, and telemetry feed. |
| `detection/detect_cve_2026_115547.py` | CLI log analyzer | Scans `logs/oag_audit.jsonl`, assigns `CRITICAL` / `HIGH` severity, prints JSON alerts, and exits `1` on critical findings. |
| `detection/oag_cve_2026_115547.yml` | Sigma detection rule | SIEM rule mapped to `attack.execution`, `attack.t1059`, and `cve.2026.115547` for suspicious Admin Console events/indicators. |
| `scripts/check_oag_patch.py` | Patch compliance auditor | Compares sample OAG appliance versions against `2026.10.2`, highlights public console exposure, and exits `1` if vulnerable hosts exist. |
| `tests/test_oag_lab.py` | Automated test suite | Uses Flask `test_client()` and `pytest` to verify `403` RBAC denial, `2026.9.1` risk flagging, `2026.10.2` blocking, valid config updates, and audit counts. |
| `.github/workflows/ci.yml` | GitHub Actions CI | Runs on `push`/PR to `main`: installs dependencies, executes `pytest -v`, validates Sigma YAML keys, and runs the patch check. |
| `requirements.txt` | Python dependencies | Pins core runtime/test packages (`flask`, `pytest`, `requests`; install `pyyaml` for local YAML validation). |
| `.gitignore` | Git ignore rules | Excludes virtual environments, bytecode caches, `pytest` cache, and generated `logs/*.jsonl` files. |
| `docs/` | Supplementary notes | Optional folder for architecture diagrams, risk matrices, or presentation slides. |
```[cite: 1]

How to Execute Every File & All Commands

1. Navigate & Set Python Interpreter (PowerShell)

cd "C:\Projects\Enterprise Identity Perimeter Defense & Secure Appliance Architecture Project\oag-cve-2026-115547-capstone"
$py = "C:\Users\Karth\AppData\Local\Programs\Python\Python311\python.exe"

2. Install Dependencies (First-Time Setup)

& $py -m pip install --upgrade pip
& $py -m pip install -r requirements.txt pyyaml

3. Run Automated Tests (tests/test_oag_lab.py)

& $py -m pytest -v

4. Run Patch Compliance Audit (scripts/check_oag_patch.py)

& $py scripts/check_oag_patch.py

5. Run Detection Scanner (detection/detect_cve_2026_115547.py)

& $py detection/detect_cve_2026_115547.py

6. Validate Sigma Rule YAML (detection/oag_cve_2026_115547.yml)

& $py -c "import yaml, pathlib; data = yaml.safe_load(pathlib.Path('detection/oag_cve_2026_115547.yml').read_text(encoding='utf-8')); assert {'title','id','logsource','detection','level'}.issubset(data.keys()); print('Sigma rule valid')"

7. Launch the Full-Stack Web App (app/oag_simulator.py + app/templates/index.html).

& $py app/oag_simulator.py

Then open http://127.0.0.1:5050 in your browser to test requests and watch /api/alerts and /api/audit update.

8. Optional API Smoke Tests (in a second PowerShell terminal)

Invoke-RestMethod -Uri "[http://127.0.0.1:5050/health?version=2026.10.2](http://127.0.0.1:5050/health?version=2026.10.2)"
Invoke-RestMethod -Uri "[http://127.0.0.1:5050/api/audit](http://127.0.0.1:5050/api/audit)"
Invoke-RestMethod -Uri "[http://127.0.0.1:5050/api/alerts](http://127.0.0.1:5050/api/alerts)"

9. Stage, Commit, and Push to GitHub

git remote set-url origin [https://github.com/CyberProjects341/YOUR_REPO_NAME.git](https://github.com/CyberProjects341/YOUR_REPO_NAME.git)
git status
git add -A
git commit -m "Build full-stack OAG CVE-2026-115547 capstone with CI"
git branch -M main
git push -u origin main

Remediation & Hardening Recommendations
Upgrade all OAG appliances to 2026.10.2 or later (no separate workaround is listed in the advisory).

Restrict Admin Console reachability behind VPNs, bastion hosts, or IP allowlists.

Enforce MFA, least-privilege RBAC, and session monitoring on privileged accounts.

Scope OAG service-account permissions strictly to required operations and forward audit logs to your SIEM.

References
Cyber Security News Advisory Coverage (Oct 23, 2026): https://cybersecuritynews.com/okta-access-gateway-flaw/

Okta Security Advisory Portal: CVE-2026-115547 (OAG < 2026.10.2)

Author
Karthik Shankar Prasad — Honours Bachelor of Information Sciences (Cybersecurity), Sheridan College
