"""Corgea provider generator."""
import json
from typing import Any, Dict, List
from ..enterprise_model import ENTERPRISE


def generate_sast() -> str:
    e = ENTERPRISE
    issues: List[Dict[str, Any]] = []

    for f in e.sast_findings:
        issues.append({
            "classification": {"name": f.message},
            "created_at": "2026-04-15T04:59:00Z",
            "id": f"corgea-sast-{f.id}",
            "location": {
                "file": f.file_path,
                "line_number": f.line_start
            },
            "status": f.status,
            "urgency": f.severity
        })

    return json.dumps({"issues": issues}, indent=2)


def generate_sca() -> str:
    e = ENTERPRISE
    issues: List[Dict[str, Any]] = []

    for cve in e.cves:
        issues.append({
            "created_at": "2026-04-22T04:59:00Z",
            "cve": cve.cve_id,
            "id": f"corgea-sca-{cve.cve_id.lower().replace('-', '')}",
            "package": {
                "ecosystem": cve.ecosystem,
                "name": cve.package,
                "version": cve.version
            },
            "severity": cve.severity,
            "status": "open"
        })

    return json.dumps({"issues": issues, "total": len(issues)}, indent=2)
