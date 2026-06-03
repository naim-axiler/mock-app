"""Tenable VM provider generator."""
import json
from typing import Any, Dict, List
from ..enterprise_model import ENTERPRISE


def generate_items() -> str:
    e = ENTERPRISE
    items: List[Dict[str, Any]] = []

    for vf in e.vm_findings:
        items.append({
            "id": vf.id,
            "title": vf.plugin_name,
            "severity": ["info", "low", "medium", "high", "critical"][int(vf.severity)],
            "status": vf.state.lower(),
            "cve": vf.cves[0] if vf.cves else "",
            "cwe": "",
            "rule_id": str(vf.plugin_id),
            "asset": vf.asset_fqdn,
            "package": "",
            "version": "",
            "ecosystem": "",
            "url": ""
        })

    return json.dumps({"items": items}, indent=2)


def generate_chunks() -> str:
    e = ENTERPRISE
    chunks: List[Dict[str, Any]] = []

    for vf in e.vm_findings:
        chunks.append({
            "asset": {
                "fqdn": vf.asset_fqdn,
                "hostname": vf.asset_name,
                "ipv4": vf.asset_ip,
                "uuid": vf.asset_uuid
            },
            "finding_id": vf.id,
            "first_found": "2026-04-27T04:59:00Z",
            "last_found": "2026-05-25T04:59:00Z",
            "plugin": {
                "cve": vf.cves,
                "id": vf.plugin_id,
                "name": vf.plugin_name
            },
            "severity": vf.severity,
            "state": vf.state
        })

    return json.dumps(chunks, indent=2)
