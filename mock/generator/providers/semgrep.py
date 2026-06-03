"""Semgrep provider generator."""
import json
from typing import Any, Dict, List
from ..enterprise_model import ENTERPRISE


def generate() -> str:
    e = ENTERPRISE
    findings: List[Dict[str, Any]] = []

    for f in e.sast_findings:
        findings.append({
            "id": f"semgrep-{f.id}",
            "severity": f.severity.upper(),
            "status": f.status,
            "confidence": f.confidence,
            "created_at": "2026-04-14T11:00:00Z",
            "rule_name": f.rule_name,
            "rule_message": f.message,
            "rule": {
                "category": "security",
                "cwe_names": [f"{f.cwe}: {f.message.split(' ')[0]} ..."]
            },
            "location": {
                "file_path": f.file_path,
                "line": f.line_start,
                "column": f.column_start,
                "end_line": f.line_end,
                "end_column": f.column_end
            },
            "repository": {
                "name": f.repo,
                "url": f"https://github.com/acme-corp/{f.repo}"
            },
            "line_of_code_url": f"https://github.com/acme-corp/{f.repo}/blob/main/{f.file_path}#L{f.line_start}"
        })

    return json.dumps({"findings": findings}, indent=2)
