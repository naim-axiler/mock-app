"""Snyk provider generator."""
import json
from typing import Any, Dict, List
from ..enterprise_model import ENTERPRISE


def generate() -> str:
    e = ENTERPRISE
    issues: List[Dict[str, Any]] = []

    # SCA issues from CVE inventory
    for cve in e.cves:
        issues.append({
            "id": f"snyk-sca-{cve.cve_id.lower().replace('-', '')}",
            "type": "issue",
            "attributes": {
                "title": f"{cve.package} {cve.version}: {cve.cve_id}",
                "description": cve.description,
                "severity": cve.severity,
                "status": "open",
                "issue_type": "sca",
                "created_at": "2026-03-20T06:00:00Z",
                "updated_at": "2026-05-25T16:00:00Z",
                "cwe": [cve.cwe],
                "cve": cve.cve_id,
                "coordinates": [{"package": cve.package, "version": cve.version}],
                "scan_item": {"id": f"{cve.repo}-project"}
            }
        })

    # SAST issues from SAST findings
    for finding in e.sast_findings:
        issues.append({
            "id": f"snyk-sast-{finding.id}",
            "type": "issue",
            "attributes": {
                "title": finding.message,
                "description": finding.message,
                "severity": finding.severity,
                "status": finding.status,
                "issue_type": "sast",
                "created_at": "2026-04-15T10:00:00Z",
                "updated_at": "2026-05-20T14:00:00Z",
                "cwe": [finding.cwe],
                "coordinates": [{
                    "file": finding.file_path,
                    "line_start": finding.line_start,
                    "line_end": finding.line_end
                }],
                "scan_item": {"id": f"{finding.repo}-project"}
            }
        })

    # Container issues
    issues.append({
        "id": "snyk-container-001",
        "type": "issue",
        "attributes": {
            "title": "OpenSSL certificate validation bypass in container",
            "description": "The container image contains an outdated OpenSSL version that fails to properly validate TLS certificates.",
            "severity": "high",
            "status": "open",
            "issue_type": "container",
            "created_at": "2026-03-10T03:00:00Z",
            "updated_at": "2026-05-17T08:00:00Z",
            "cwe": ["CWE-295"],
            "cve": "CVE-2023-0286",
            "coordinates": [{"file": "Dockerfile", "line_start": 8, "line_end": 12}],
            "scan_item": {"id": "payment-service-project"}
        }
    })

    return json.dumps({"data": issues, "links": {"next": None}}, indent=2)
