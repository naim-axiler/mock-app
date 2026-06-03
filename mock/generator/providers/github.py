"""GitHub provider generator.

GitHub data is consumed as a file upload (not via Mockoon API).
Output goes to mock/reports/github-alerts.json.
"""
import json
import os
from typing import Any, Dict, List
from ..enterprise_model import ENTERPRISE


def generate() -> Dict[str, Any]:
    e = ENTERPRISE

    # ------------------------------------------------------------------
    # Code Scanning (CodeQL) — correlates with SAST findings
    # ------------------------------------------------------------------
    code_scanning: List[Dict[str, Any]] = []
    for i, f in enumerate(e.sast_findings):
        code_scanning.append({
            "number": i + 1,
            "created_at": "2026-04-15T10:00:00Z",
            "updated_at": "2026-05-20T14:00:00Z",
            "state": f.status,
            "fixed_at": None,
            "dismissed_at": None,
            "dismissed_reason": None,
            "dismissed_comment": None,
            "rule": {
                "id": f.rule_name.split(".")[-1],
                "severity": "error" if f.severity in ("critical", "high") else "warning",
                "description": f.message,
                "full_description": f.message,
                "tags": ["security", f"external/cwe/{f.cwe.lower().replace('cwe-', 'cwe-')}"]
            },
            "tool": {
                "name": "CodeQL",
                "version": "2.15.0"
            },
            "most_recent_instance": {
                "ref": "refs/heads/main",
                "analysis_key": ".github/workflows/codeql.yml:analyze",
                "environment": "",
                "category": ".github/workflows/codeql.yml:analyze",
                "state": "open",
                "commit_sha": "abc123def456789012345678901234567890abcd",
                "message": {
                    "text": f.message
                },
                "location": {
                    "path": f.file_path,
                    "start_line": f.line_start,
                    "end_line": f.line_end,
                    "start_column": f.column_start,
                    "end_column": f.column_end
                },
                "classifications": ["security"]
            },
            "instances_url": f"https://github.com/acme-corp/{f.repo}/security/code-scanning/{i+1}/instances",
            "html_url": f"https://github.com/acme-corp/{f.repo}/security/code-scanning/{i+1}"
        })

    # ------------------------------------------------------------------
    # Dependabot — correlates with SCA/CVE findings
    # ------------------------------------------------------------------
    dependabot: List[Dict[str, Any]] = []
    for i, cve in enumerate(e.cves):
        dependabot.append({
            "number": i + 1,
            "created_at": "2026-04-22T04:59:00Z",
            "updated_at": "2026-05-25T16:00:00Z",
            "state": "open",
            "dismissed_at": None,
            "dismissed_reason": None,
            "dismissed_comment": None,
            "fixed_at": None,
            "auto_dismissed_at": None,
            "dependency": {
                "package": {
                    "ecosystem": cve.ecosystem,
                    "name": cve.package
                },
                "manifest_path": f"{cve.repo}/package.json" if cve.ecosystem in ("npm",) else f"{cve.repo}/requirements.txt" if cve.ecosystem == "pypi" else f"{cve.repo}/pom.xml" if cve.ecosystem == "maven" else f"{cve.repo}/go.mod",
                "scope": "runtime"
            },
            "security_advisory": {
                "ghsa_id": f"GHSA-{cve.cve_id.lower().replace('-', '')[:8]}",
                "cve_id": cve.cve_id,
                "summary": f"{cve.package} {cve.version}: {cve.cve_id}",
                "description": cve.description,
                "severity": cve.severity,
                "cvss": {
                    "vector_string": f"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    "score": cve.cvss_score
                },
                "cwes": [
                    {
                        "cwe_id": cve.cwe,
                        "name": f"{cve.cwe} weakness"
                    }
                ],
                "references": [
                    {
                        "url": f"https://nvd.nist.gov/vuln/detail/{cve.cve_id}"
                    }
                ],
                "published_at": "2026-03-20T06:00:00Z",
                "updated_at": "2026-05-25T16:00:00Z",
                "withdrawn_at": None
            },
            "security_vulnerability": {
                "package": {
                    "ecosystem": cve.ecosystem,
                    "name": cve.package
                },
                "severity": cve.severity,
                "vulnerable_version_range": f"<= {cve.version}",
                "first_patched_version": {
                    "identifier": cve.fixed_version
                }
            },
            "url": f"https://api.github.com/repos/acme-corp/{cve.repo}/dependabot/alerts/{i+1}",
            "html_url": f"https://github.com/acme-corp/{cve.repo}/security/dependabot/{i+1}"
        })

    # ------------------------------------------------------------------
    # Secret Scanning — correlates with GitGuardian secrets
    # ------------------------------------------------------------------
    secret_scanning: List[Dict[str, Any]] = []
    for i, sec in enumerate(e.secret_leaks):
        secret_scanning.append({
            "number": i + 1,
            "created_at": "2026-04-15T10:00:00Z",
            "updated_at": "2026-05-20T14:00:00Z",
            "state": "open" if sec.status == "TRIGGERED" else "resolved",
            "resolution": None if sec.status == "TRIGGERED" else "revoked",
            "resolved_at": None,
            "secret_type": sec.detector_name,
            "secret_type_display_name": sec.detector_display,
            "validity": sec.validity,
            "html_url": f"https://github.com/acme-corp/{sec.repo}/security/secret-scanning/{i+1}",
            "locations": [
                {
                    "type": "commit",
                    "details": {
                        "path": sec.file_path,
                        "start_line": sec.line_start,
                        "end_line": sec.line_end,
                        "start_column": 1,
                        "end_column": 64,
                        "blob_sha": sec.commit_sha,
                        "commit_sha": sec.commit_sha,
                        "commit_url": f"https://github.com/acme-corp/{sec.repo}/commit/{sec.commit_sha}"
                    }
                }
            ]
        })

    return {
        "code_scanning": code_scanning,
        "dependabot": dependabot,
        "secret_scanning": secret_scanning
    }


def write_report(payload: Dict[str, Any]):
    """Write combined report to mock/reports/github-alerts.json"""
    script_dir = os.path.dirname(os.path.abspath(__file__))
    report_path = os.path.join(script_dir, "..", "..", "..", "mock", "reports", "github-alerts.json")
    os.makedirs(os.path.dirname(report_path), exist_ok=True)
    with open(report_path, "w") as f:
        f.write(json.dumps(payload, indent=2))
    print(f"  wrote {report_path}")


def write_mockoon_files(payload: Dict[str, Any]):
    """Write 3 separate array files for Mockoon endpoints."""
    script_dir = os.path.dirname(os.path.abspath(__file__))
    out_dir = os.path.join(script_dir, "..", "..", "..", "mockoon", "generated")
    os.makedirs(out_dir, exist_ok=True)

    for key in ("code_scanning", "dependabot", "secret_scanning"):
        path = os.path.join(out_dir, f"github_{key}.json")
        with open(path, "w") as f:
            f.write(json.dumps(payload[key], indent=2))
        print(f"  wrote {path}")
