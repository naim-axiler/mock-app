"""Wiz provider generator — produces vulnFindings, configurationFindings, and issues."""
import json
from typing import Any, Dict, List
from ..enterprise_model import ENTERPRISE


def _asset_for_repo(repo_name: str):
    mapping = {
        "payment-service": "payment-api-prod",
        "web-frontend": "web-frontend-prod",
        "customer-api": "payment-api-prod",
        "admin-panel": "admin-panel-prod",
        "analytics-platform": "analytics-prod",
    }
    return mapping.get(repo_name, "payment-api-prod")


def _asset_data(asset_name: str):
    for a in ENTERPRISE.aws_assets:
        if a.name == asset_name:
            return {
                "id": f"asset-{a.name}",
                "type": "VIRTUAL_MACHINE",
                "name": a.name,
                "region": a.region,
                "cloudPlatform": "AWS",
                "providerUniqueId": a.id
            }
    return {"id": "asset-unknown", "type": "VIRTUAL_MACHINE", "name": asset_name, "region": "us-east-1", "cloudPlatform": "AWS", "providerUniqueId": "i-unknown"}


def generate_vulnerability_findings() -> str:
    e = ENTERPRISE
    nodes: List[Dict[str, Any]] = []

    for cve in e.cves:
        asset_name = _asset_for_repo(cve.repo)
        nodes.append({
            "id": f"wiz-vuln-{cve.cve_id.lower().replace('-', '')}",
            "name": f"{cve.package} {cve.version}: {cve.cve_id}",
            "CVEDescription": f"{cve.cve_id}: {cve.description}",
            "CVSSSeverity": cve.severity,
            "status": "open",
            "description": cve.description,
            "remediation": f"Upgrade {cve.package} to {cve.fixed_version} or later.",
            "portalUrl": f"https://wiz.io/findings/wiz-vuln-{cve.cve_id.lower().replace('-', '')}",
            "link": f"https://nvd.nist.gov/vuln/detail/{cve.cve_id}",
            "vulnerableAsset": _asset_data(asset_name),
            "packageName": cve.package,
            "packageVersion": cve.version,
            "score": cve.cvss_score,
            "exploitabilityScore": round(cve.cvss_score * 0.4, 1),
            "impactScore": round(cve.cvss_score * 0.6, 1),
            "fixedVersion": cve.fixed_version,
            "vendorSeverity": cve.severity,
            "vendorSeverityV2": cve.severity,
            "vulnerabilityExternalId": cve.cve_id,
            "vulnerabilityLink": f"https://nvd.nist.gov/vuln/detail/{cve.cve_id}",
            "cloudProvider": "AWS",
            "source": "wiz",
            "createdAt": "2026-03-20T06:00:00Z",
            "updatedAt": "2026-05-25T16:00:00Z"
        })

    return json.dumps({
        "data": {
            "vulnerabilityFindings": {
                "nodes": nodes,
                "pageInfo": {"hasNextPage": False, "endCursor": ""}
            }
        }
    }, indent=2)


def generate_configuration_findings() -> str:
    e = ENTERPRISE
    nodes: List[Dict[str, Any]] = []

    for cfg in e.cloud_misconfigs:
        nodes.append({
            "cloudProvider": "AWS",
            "configurationExternalId": f"CIS-{cfg.resource_type.lower().replace('_', '-')}-{cfg.id.split('-')[-1]}",
            "createdAt": "2026-03-23T21:45:37Z",
            "description": cfg.description,
            "detailedReport": f"https://wiz.io/findings/{cfg.id}",
            "entitySnapshot": {
                "id": f"entity-{cfg.id}",
                "name": cfg.resource_name,
                "type": cfg.resource_type
            },
            "evidence": cfg.description,
            "frameworkName": cfg.framework,
            "frameworkVersion": cfg.framework_version,
            "id": cfg.id,
            "name": cfg.name,
            "project": {"id": "proj-acme-prod", "name": "acme-prod"},
            "remediation": f"Remediate {cfg.name} by updating the affected resource configuration.",
            "resource": {
                "id": f"res-{cfg.id}",
                "name": cfg.resource_name,
                "region": "us-east-1",
                "type": cfg.resource_type
            },
            "result": cfg.result,
            "ruleDescription": cfg.description,
            "ruleName": cfg.name,
            "severity": cfg.severity,
            "source": "wiz",
            "status": cfg.status,
            "subscription": {"id": "sub-acme", "name": "acme-subscription"},
            "updatedAt": "2026-05-12T00:45:37Z",
            "vendorSeverity": cfg.severity,
            "vendorSeverityV2": cfg.severity
        })

    return json.dumps({
        "data": {
            "configurationFindings": {
                "nodes": nodes,
                "pageInfo": {"hasNextPage": False, "endCursor": ""}
            }
        }
    }, indent=2)


def generate_issues() -> str:
    e = ENTERPRISE
    nodes: List[Dict[str, Any]] = []

    issue_types = ["TOXIC_COMBINATION", "ACCESS_PATH", "THREAT"]
    for i, cfg in enumerate(e.cloud_misconfigs[:8]):
        nodes.append({
            "cloudProvider": "AWS",
            "control": {
                "id": f"ctrl-{cfg.id}",
                "name": cfg.name
            },
            "createdAt": "2026-03-23T21:45:37Z",
            "description": cfg.description,
            "detailedReport": f"https://wiz.io/findings/{cfg.id}",
            "entitySnapshot": {
                "id": f"entity-{cfg.id}",
                "name": cfg.resource_name,
                "type": cfg.resource_type
            },
            "id": f"wiz-issue-{cfg.id}",
            "issueType": issue_types[i % len(issue_types)],
            "name": cfg.name,
            "project": {"id": "proj-acme-prod", "name": "acme-prod"},
            "remediation": f"Remediate {cfg.name} by updating the affected resource configuration.",
            "resolutionReason": "",
            "resource": {
                "id": f"res-{cfg.id}",
                "name": cfg.resource_name,
                "region": "us-east-1",
                "type": cfg.resource_type
            },
            "securityScore": 50 + (i * 5) % 50,
            "severity": cfg.severity,
            "slaDays": 30,
            "slaRemainingDays": 15 - i,
            "source": "wiz",
            "status": cfg.status,
            "subscription": {"id": "sub-acme", "name": "acme-subscription"},
            "updatedAt": "2026-05-12T00:45:37Z",
            "vendorSeverity": cfg.severity,
            "vendorSeverityV2": cfg.severity
        })

    return json.dumps({
        "data": {
            "issues": {
                "nodes": nodes,
                "pageInfo": {"hasNextPage": False, "endCursor": ""}
            }
        }
    }, indent=2)
