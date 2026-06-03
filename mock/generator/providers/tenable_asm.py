"""Tenable ASM provider generator."""
import json
from typing import Any, Dict, List
from ..enterprise_model import ENTERPRISE


def generate_inventory_post() -> str:
    e = ENTERPRISE
    assets: List[Dict[str, Any]] = []

    for a in e.asm_assets:
        assets.append({
            "bd.domain": a.domain,
            "bd.ip_address": a.ip,
            "bd.severity_ranking": a.severity_ranking,
            "bd.tenable_was_findings": a.was_findings,
            "hash": a.hash_id,
            "wpscan.vulnerabilities": a.wpscan_vulns
        })

    return json.dumps({"assets": assets, "total": len(assets)}, indent=2)


def generate_inventory_get() -> str:
    e = ENTERPRISE
    items: List[Dict[str, Any]] = []

    for a in e.asm_assets:
        items.append({
            "id": a.hash_id,
            "title": f"External asset: {a.domain}",
            "severity": ["info", "low", "medium", "high", "critical"][a.severity_ranking - 1] if a.severity_ranking <= 5 else "medium",
            "status": "open",
            "cve": "",
            "cwe": "",
            "rule_id": "asm-external-asset",
            "asset": a.domain,
            "package": "",
            "version": "",
            "ecosystem": "",
            "url": f"https://{a.domain}"
        })

    return json.dumps({"items": items}, indent=2)
