"""Socket provider generator."""
import json
from typing import Any, Dict, List
from ..enterprise_model import ENTERPRISE


def generate() -> str:
    e = ENTERPRISE
    items: List[Dict[str, Any]] = []

    for cve in e.cves:
        items.append({
            "createdAt": "2026-05-07T04:59:00Z",
            "key": f"socket-cve-{cve.package}",
            "locations": [{"artifact": {"name": cve.package, "version": cve.version}}],
            "severity": cve.severity,
            "status": "open",
            "title": f"{cve.cve_id} in {cve.package}",
            "type": "cve",
            "vulnerability": {
                "cveId": cve.cve_id,
                "cvssScore": cve.cvss_score,
                "cweIds": [cve.cwe]
            }
        })

    # Add a malware alert
    items.append({
        "createdAt": "2026-05-17T04:59:00Z",
        "key": "socket-malicious",
        "locations": [{"artifact": {"name": "suspicious-pkg", "version": "1.0.0"}}],
        "severity": "critical",
        "status": "open",
        "title": "Potentially malicious package detected in payment-service",
        "type": "malware",
        "vulnerability": {"cveId": "", "cvssScore": 0, "cweIds": []}
    })

    return json.dumps({"endCursor": "", "items": items}, indent=2)
