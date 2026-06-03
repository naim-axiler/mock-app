"""Probely provider generator."""
import json
from typing import Any, Dict, List
from ..enterprise_model import ENTERPRISE


def generate_findings() -> str:
    e = ENTERPRISE
    results: List[Dict[str, Any]] = []

    for d in e.dast_findings:
        results.append({
            "cvss_score": d.cvss_score,
            "definition": {
                "cwe_id": d.cwe_id,
                "name": d.cwe_name
            },
            "id": f"probely-{d.id}",
            "last_found": "2026-05-25T04:59:00Z",
            "method": d.method,
            "severity": {"critical": 40, "high": 30, "medium": 20, "low": 10}.get(d.severity, 20),
            "state": d.state,
            "url": d.url
        })

    return json.dumps({"count": len(results), "results": results}, indent=2)
