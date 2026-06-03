"""Barracuda WAAS provider generator."""
import json
from typing import Any, Dict, List
from ..enterprise_model import ENTERPRISE


def generate_logs() -> str:
    e = ENTERPRISE
    items: List[Dict[str, Any]] = []

    for w in e.waf_blocks:
        items.append({
            "Action": w.action,
            "AttackType": w.attack_type,
            "ClientIP": w.client_ip,
            "Method": w.method,
            "RuleID": w.rule_id,
            "Severity": w.severity,
            "URL": w.url,
            "UniqueID": w.id
        })

    return json.dumps({"items": items}, indent=2)


def generate_events() -> str:
    e = ENTERPRISE
    items: List[Dict[str, Any]] = []

    for i, w in enumerate(e.waf_blocks[:5]):
        items.append({
            "id": f"barracuda-{i}",
            "title": f"{w.attack_type} detected on {w.url}",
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
