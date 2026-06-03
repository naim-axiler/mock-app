"""StackHawk provider generator."""
import json
from typing import Any, Dict, List
from ..enterprise_model import ENTERPRISE


def generate() -> str:
    e = ENTERPRISE
    items: List[Dict[str, Any]] = []

    for i, d in enumerate(e.dast_findings):
        items.append({
            "asset": d.url,
            "cve": f"CVE-2024-{1000 + i}",
            "cwe": f"CWE-{d.cwe_id}",
            "ecosystem": "",
            "id": f"hawk-{i:04d}",
            "package": "",
            "rule_id": f"hawk-rule-{d.cwe_id}",
            "severity": d.severity,
            "status": d.state,
            "title": d.title,
            "url": d.url,
            "version": ""
        })

    return json.dumps({"items": items, "next": None}, indent=2)
