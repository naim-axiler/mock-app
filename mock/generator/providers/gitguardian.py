"""GitGuardian provider generator."""
import json
from typing import Any, Dict, List
from ..enterprise_model import ENTERPRISE


def generate() -> str:
    e = ENTERPRISE
    incidents: List[Dict[str, Any]] = []

    for sec in e.secret_leaks:
        incidents.append({
            "id": sec.id,
            "detector": {
                "name": sec.detector_name,
                "display_name": sec.detector_display,
                "category": sec.category,
                "family": sec.family
            },
            "secret_id": int(sec.id.split("-")[-1]) + 1000,
            "secret_hash": sec.commit_sha[:40],
            "gitguardian_url": f"https://dashboard.gitguardian.com/incidents/{sec.id}",
            "status": sec.status,
            "severity": sec.severity,
            "validity": sec.validity,
            "triggered_at": "2026-04-15T10:00:00Z",
            "resolved_at": None,
            "ignored_at": None,
            "occurrences_count": 1,
            "occurrences": [
                {
                    "id": f"{sec.id}-occ-1",
                    "filepath": sec.file_path,
                    "line_start": sec.line_start,
                    "line_end": sec.line_end,
                    "commit_sha": sec.commit_sha,
                    "author_name": sec.author_name,
                    "author_info": sec.author_email,
                    "presence": "present",
                    "source": {
                        "id": f"src-{sec.repo}",
                        "url": f"https://github.com/acme-corp/{sec.repo}",
                        "full_name": f"acme-corp/{sec.repo}",
                        "type": "github",
                        "health": "safe"
                    }
                }
            ]
        })

    return json.dumps(incidents, indent=2)
