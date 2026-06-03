"""Tenable Identity provider generator."""
import json
from typing import Any, Dict, List
from ..enterprise_model import ENTERPRISE


def generate_profiles() -> str:
    return json.dumps([{"id": 1, "name": "Default"}], indent=2)


def generate_deviances() -> str:
    e = ENTERPRISE
    deviances: List[Dict[str, Any]] = []

    for d in e.ad_deviances:
        attrs = [{"name": k, "value": v} for k, v in d.description_replacements.items()]
        deviances.append({
            "adObjectId": d.ad_object_id,
            "attributes": attrs,
            "checkerId": d.checker_id,
            "description": {
                "replacements": d.description_replacements,
                "template": d.description_template
            },
            "eventDate": d.event_date,
            "id": d.id,
            "profileId": d.profile_id
        })

    return json.dumps({"_embedded": {"deviance": deviances}}, indent=2)


def generate_attacks() -> str:
    e = ENTERPRISE
    attacks: List[Dict[str, Any]] = []

    for a in e.ad_attacks:
        attacks.append({
            "attackTypeId": a.attack_type_id,
            "date": a.date,
            "dc": a.dc,
            "destination": {
                "hostname": a.dest_hostname,
                "ip": a.dest_ip,
                "type": a.dest_type
            },
            "directoryId": a.directory_id,
            "id": a.id,
            "isClosed": a.is_closed,
            "source": {
                "hostname": a.source_hostname,
                "ip": a.source_ip,
                "type": a.source_type
            },
            "vector": {
                "template": a.vector_template
            }
        })

    return json.dumps(attacks, indent=2)
