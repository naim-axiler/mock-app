"""Black Duck provider generator."""
import json
from typing import Any, Dict, List
from ..enterprise_model import ENTERPRISE


def generate_columns() -> str:
    return json.dumps({
        "columns": [
            {"id": "cid", "label": "CID", "name": "CID"},
            {"id": "checker", "label": "Checker", "name": "Checker"},
            {"id": "displayImpact", "label": "Impact", "name": "DisplayImpact"},
            {"id": "displayComponent", "label": "Component", "name": "DisplayComponent"},
            {"id": "status", "label": "Status", "name": "Status"}
        ]
    }, indent=2)


def generate_search() -> str:
    e = ENTERPRISE
    rows: List[List[str]] = []

    for i, f in enumerate(e.sast_findings[:5]):
        impact = "High" if f.severity in ("critical", "high") else "Medium"
        rows.append([
            f"bd-{i+1}",
            f.rule_name.split(".")[-1].upper(),
            impact,
            f"{f.repo}/{f.file_path}",
            f.status
        ])

    return json.dumps({
        "columns": ["cid", "checker", "displayImpact", "displayComponent", "status"],
        "rows": rows
    }, indent=2)


def generate_issues() -> str:
    e = ENTERPRISE
    items: List[Dict[str, Any]] = []

    for i, f in enumerate(e.sast_findings[:5]):
        items.append({
            "id": f"blackduck-{i}",
            "title": f.message,
            "severity": f.severity,
            "status": f.status,
            "cve": "",
            "cwe": f.cwe,
            "rule_id": f.rule_name,
            "asset": f.repo,
            "package": "",
            "version": "",
            "ecosystem": "",
            "url": f"https://github.com/acme-corp/{f.repo}"
        })

    return json.dumps({"items": items}, indent=2)
