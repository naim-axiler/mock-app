"""Generic vendor provider generator."""
import json
from typing import Any, Dict, List
from ..enterprise_model import ENTERPRISE


def generate() -> str:
    e = ENTERPRISE
    items: List[Dict[str, Any]] = []

    for i, d in enumerate(e.dast_findings[:5]):
        items.append({
            "id": f"generic-{i}",
            "title": d.title,
            "severity": d.severity,
            "status": d.state,
            "cve": f"CVE-2024-{1000 + i}",
            "cwe": f"CWE-{d.cwe_id}",
            "rule_id": f"generic-rule-{i}",
            "asset": d.url,
            "package": "",
            "version": "",
            "ecosystem": "",
            "url": d.url
        })

    return json.dumps({"items": items}, indent=2)
