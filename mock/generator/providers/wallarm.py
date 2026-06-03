"""Wallarm provider generator."""
import json
from typing import Any, Dict, List
from ..enterprise_model import ENTERPRISE


def generate_attacks() -> str:
    e = ENTERPRISE
    data: Dict[str, List[Any]] = {
        "attackid": [],
        "domain": [],
        "first_time": [],
        "last_time": [],
        "method": [],
        "path": [],
        "threat": [],
        "type": []
    }

    type_map = {
        "SQL Injection": "sqli",
        "Cross-Site Scripting": "xss",
        "Path Traversal": "ptrav",
        "Remote Code Execution": "rce",
        "Server-Side Request Forgery": "ssrf",
        "Information Disclosure": "lfi",
        "LDAP Injection": "ldapi",
        "Command Injection": "cmdi",
    }

    base_time = 1779857940
    for i, w in enumerate(e.waf_blocks):
        data["attackid"].append(w.id)
        data["domain"].append(w.url.replace("https://", "").split("/")[0])
        data["first_time"].append(base_time - (i * 3600))
        data["last_time"].append(base_time - (i * 1800))
        data["method"].append(w.method)
        data["path"].append("/" + "/".join(w.url.split("/")[3:]) if len(w.url.split("/")) > 3 else "/")
        data["threat"].append(round({"critical": 9.0, "high": 7.5, "medium": 5.5, "low": 3.5}.get(w.severity, 5.0), 1))
        data["type"].append(type_map.get(w.attack_type, "other"))

    return json.dumps(data, indent=2)


def generate_hits() -> str:
    e = ENTERPRISE
    items: List[Dict[str, Any]] = []

    for i, w in enumerate(e.waf_blocks):
        items.append({
            "id": f"wallarm-{i}",
            "title": f"{w.attack_type} hit on {w.url}",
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
