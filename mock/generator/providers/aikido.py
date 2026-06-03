"""Aikido provider generator."""
import json
from typing import Any, Dict, List
from ..enterprise_model import ENTERPRISE


def generate() -> str:
    e = ENTERPRISE
    issues: List[Dict[str, Any]] = []

    # SCA issues
    for cve in e.cves:
        issues.append({
            "affected_file": f"{cve.repo}/package.json",
            "affected_package": cve.package,
            "closed_at": "",
            "cve_id": cve.cve_id,
            "cwe_classes": [cve.cwe],
            "first_detected_at": "2026-04-22T04:59:00Z",
            "id": f"ak-sca-{cve.cve_id.lower().replace('-', '')}",
            "rule": f"{cve.package} vulnerability: {cve.cve_id}",
            "rule_id": cve.cwe,
            "severity": cve.severity,
            "severity_score": cve.cvss_score,
            "start_line": 10,
            "status": "open"
        })

    # SAST issues
    for f in e.sast_findings:
        issues.append({
            "affected_file": f.file_path,
            "affected_package": "",
            "closed_at": "",
            "cve_id": "",
            "cwe_classes": [f.cwe],
            "first_detected_at": "2026-04-15T04:59:00Z",
            "id": f"ak-sast-{f.id}",
            "rule": f.message,
            "rule_id": f.cwe,
            "severity": f.severity,
            "severity_score": 7.5 if f.severity == "high" else 5.0,
            "start_line": f.line_start,
            "status": f.status
        })

    return json.dumps({"issues": issues}, indent=2)
