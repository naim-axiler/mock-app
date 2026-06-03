"""Detectify provider generator."""
import json
from typing import Any, Dict, List
from ..enterprise_model import ENTERPRISE


def generate_breaches() -> str:
    e = ENTERPRISE
    items: List[Dict[str, Any]] = []

    breaches = [
        ("det-breach-1", "asset-admin-acme", "admin.acme.local", "Exposed admin panel", "policy-exposed-admin", "HIGH"),
        ("det-breach-2", "asset-app-acme", "app.acme.local", "Open directory listing", "policy-open-directory", "MEDIUM"),
        ("det-breach-3", "asset-api-acme", "api.acme.local", "Missing security headers", "policy-missing-headers", "LOW"),
        ("det-breach-4", "asset-api-acme", "api.acme.local", "SSL/TLS misconfiguration", "policy-ssl-misconfig", "CRITICAL"),
        ("det-breach-5", "asset-staging-acme", "staging.acme.local", "Subdomain takeover risk", "policy-subdomain-takeover", "HIGH"),
    ]

    for b_id, asset_id, asset_name, policy_name, policy_id, sev in breaches:
        items.append({
            "active": True,
            "asset_id": asset_id,
            "asset_name": asset_name,
            "first_seen_at": "2026-05-17T04:59:00Z",
            "id": b_id,
            "policy_id": policy_id,
            "policy_name": policy_name,
            "severity": sev,
            "status": "NEW",
            "status_updated_at": "2026-05-17T04:59:00Z"
        })

    return json.dumps({"items": items}, indent=2)


def generate_findings() -> str:
    e = ENTERPRISE
    findings: List[Dict[str, Any]] = []

    for i, d in enumerate(e.dast_findings[:5]):
        findings.append({
            "id": f"detectify-{i}",
            "title": d.title,
            "severity": d.severity,
            "status": d.state,
            "cve": "",
            "cwe": f"CWE-{d.cwe_id}",
            "rule_id": f"detectify-rule-{d.cwe_id}",
            "asset": d.url,
            "package": "",
            "version": "",
            "ecosystem": "",
            "url": d.url
        })

    return json.dumps({"findings": findings}, indent=2)


def generate_assets() -> str:
    e = ENTERPRISE
    findings: List[Dict[str, Any]] = []

    for a in e.asm_assets[:3]:
        findings.append({
            "id": f"detectify-asset-{a.hash_id}",
            "title": f"Asset: {a.domain}",
            "severity": "medium",
            "status": "open",
            "cve": "",
            "cwe": "",
            "rule_id": "detectify-asset",
            "asset": a.domain,
            "package": "",
            "version": "",
            "ecosystem": "",
            "url": f"https://{a.domain}"
        })

    return json.dumps({"findings": findings}, indent=2)
