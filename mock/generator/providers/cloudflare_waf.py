"""Cloudflare WAF provider generator."""
import json
from typing import Any, Dict, List
from ..enterprise_model import ENTERPRISE


def generate() -> str:
    e = ENTERPRISE
    items: List[Dict[str, Any]] = []

    for i, w in enumerate(e.waf_blocks):
        items.append({
            "id": f"cf-waf-{i}",
            "title": f"{w.attack_type} blocked on {w.url}",
            "severity": w.severity.lower(),
            "status": "open",
            "cve": "",
            "cwe": "",
            "rule_id": w.rule_id,
            "asset": w.url,
            "package": "",
            "version": "",
            "ecosystem": "",
            "url": w.url
        })

    return json.dumps({"items": items}, indent=2)
