#!/usr/bin/env python3
"""
Update all Mockoon environment files to:
1. Remove generic mock routes (added by fix_mockoon_environments.py)
2. Update realistic routes to use generated JSON files
3. Ensure no inline generic data remains

Usage:
    cd mock
    python generator/update_environments.py
"""

import json
import os
import shutil
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(SCRIPT_DIR)
ENV_DIR = os.path.join(ROOT_DIR, "..", "mockoon", "environments")

# Route patterns that are generic / injected by fix_mockoon_environments.py
GENERIC_ROUTE_ENDPOINTS = {
    "public/v1/issues/export",      # aikido generic
    "api/v1/issues",                # corgea generic
    "v3/profiles/{id}/findings",    # detectify generic
    "v3/assets",                    # detectify generic
    "api/v1/targets/{id}/findings", # probely generic
    "graphql",                      # cloudflare_waf generic (GET handled separately)
    "api/inventory/v1/inventory",   # tenable_asm generic
    "api/v2/issues",                # blackduck generic
    "vulns/export",                 # tenable_vm generic
    "v1/objects/hits",              # wallarm generic
}

# Health / auth endpoints to ALWAYS preserve
PRESERVE_ENDPOINTS = {
    "", "health", "api/v1/ping", "oauth/token",
    "rest/orgs", "api/v1/deployments",
    "v1/health", "v1/sources", "v1/secret_detectors",
    "v1/incidents/secrets", "v1/occurrences/secrets",
    "v1/incidents/secrets/:incidentId/leaks", "v1/secrets/:secretId",
    "api_login", "v4/waasapi/api_login",
    "api/profiles", "api/profiles/1/attacks",
    "api/deviances/changed",
    "inventory",
    "orgs/demo/alerts", "orgs/mocisoc/alerts", "orgs/healthcheck/alerts",
    "api/v1/findings/sample-webhook",
}


def load_env(path: str) -> dict:
    with open(path, "r") as f:
        return json.load(f)


def save_env(path: str, data: dict):
    with open(path, "w") as f:
        json.dump(data, f, indent=2)


def is_generic_route(route: dict) -> bool:
    ep = route.get("endpoint", "")
    # Check for obvious generic route IDs from fix_mockoon_environments.py
    rid = route.get("uuid", "")
    if rid.startswith("route-") and "resp" not in rid:
        # These are the route IDs created by fix_mockoon_environments.py
        return True
    if ep in GENERIC_ROUTE_ENDPOINTS:
        return True
    # Check inline body for generic patterns
    for resp in route.get("responses", []):
        body = resp.get("body", "")
        if isinstance(body, str) and "Mock " in body and "app-0.example.com" in body:
            return True
        if isinstance(body, str) and "CVE-2024-1000" in body:
            return True
    return False


def update_route_file_path(route: dict, new_path: str):
    for resp in route.get("responses", []):
        resp["body"] = ""
        resp["bodyType"] = "FILE"
        resp["filePath"] = new_path
        resp["sendFileAsBody"] = False


def process_environment(name: str, updates: dict):
    path = os.path.join(ENV_DIR, f"{name}.json")
    if not os.path.exists(path):
        print(f"  SKIP: {path} not found")
        return

    env = load_env(path)
    original_routes = env.get("routes", [])
    new_routes = []
    changed = False

    for route in original_routes:
        ep = route.get("endpoint", "")
        rid = route.get("uuid", "")

        # Always preserve auth/health/ping routes
        if ep in PRESERVE_ENDPOINTS or rid.startswith("e100000") and ep in {"", "health"}:
            new_routes.append(route)
            continue

        # Remove generic routes
        if is_generic_route(route):
            print(f"  REMOVE generic route: {ep} ({rid})")
            changed = True
            continue

        # Update file paths for realistic routes
        if ep in updates:
            print(f"  UPDATE route: {ep} -> {updates[ep]}")
            update_route_file_path(route, updates[ep])
            changed = True

        new_routes.append(route)

    env["routes"] = new_routes
    save_env(path, env)
    print(f"  SAVED: {path} ({len(original_routes)} -> {len(new_routes)} routes)")


def main():
    if not os.path.isdir(ENV_DIR):
        print(f"Environment directory not found: {ENV_DIR}")
        sys.exit(1)

    # Backup
    backup_dir = ENV_DIR + ".bak"
    if os.path.exists(backup_dir):
        shutil.rmtree(backup_dir)
    shutil.copytree(ENV_DIR, backup_dir)
    print(f"Backed up environments to {backup_dir}")
    print()

    updates = {
        "snyk": {
            "rest/orgs/:orgId/issues": "/mock/generated/snyk.json"
        },
        "semgrep": {
            "api/v1/deployments/:deploymentSlug/findings": "/mock/generated/semgrep.json"
        },
        "wiz": {
            "graphql": "/mock/generated/wiz_vulnerabilityFindings.json"
        },
        "gitguardian": {
            "v1/incidents/secrets": "/mock/generated/gitguardian.json"
        },
        "aikido": {
            "issues/export": "/mock/generated/aikido.json"
        },
        "corgea": {
            "issues": "/mock/generated/corgea_sast.json",
            "issues/sca": "/mock/generated/corgea_sca.json"
        },
        "blackduck": {
            "issues/columns": "/mock/generated/blackduck_columns.json",
            "issues/search": "/mock/generated/blackduck_search.json",
            "api/v2/issues/columns": "/mock/generated/blackduck_columns.json",
            "api/v2/issues/search": "/mock/generated/blackduck_search.json"
        },
        "socket": {
            "orgs/demo/alerts": "/mock/generated/socket.json",
            "orgs/mocisoc/alerts": "/mock/generated/socket.json"
        },
        "tenable_vm": {
            "vulns/export/mock-export-001/chunks/0": "/mock/generated/tenable_vm_chunks.json"
        },
        "tenable_asm": {
            "inventory": "/mock/generated/tenable_asm_inventory.json"
        },
        "tenable_identity": {
            "api/profiles": "/mock/generated/tenable_identity_profiles.json",
            "api/deviances/changed": "/mock/generated/tenable_identity_deviances.json",
            "api/profiles/1/attacks": "/mock/generated/tenable_identity_attacks.json"
        },
        "detectify": {
            "rest/v3/breaches": "/mock/generated/detectify_breaches.json",
            "v3/profiles/:id/findings": "/mock/generated/detectify_findings.json",
            "v3/assets": "/mock/generated/detectify_assets.json"
        },
        "probely": {
            "findings/": "/mock/generated/probely.json"
        },
        "stackhawk": {
            "api/v1/findings": "/mock/generated/stackhawk.json"
        },
        "barracuda_waas": {
            "applications/demo/logs/": "/mock/generated/barracuda_logs.json",
            "v4/waasapi/applications/demo/logs/": "/mock/generated/barracuda_logs.json",
            "v2/applications/:id/events": "/mock/generated/barracuda_events.json",
            "v4/waasapi/applications/:id/events": "/mock/generated/barracuda_events.json"
        },
        "cloudflare_waf": {
            "graphql": "/mock/generated/cloudflare_waf.json"
        },
        "wallarm": {
            "v1/objects/attack": "/mock/generated/wallarm_attacks.json",
            "v1/objects/hits": "/mock/generated/wallarm_hits.json"
        },
        "generic": {
            "api/v1/findings": "/mock/generated/generic.json",
            "findings": "/mock/generated/generic.json"
        }
    }

    for name, route_updates in updates.items():
        print(f"[{name}]")
        process_environment(name, route_updates)
        print()

    print("Done! All environments updated.")
    print(f"Original environments backed up to: {backup_dir}")


if __name__ == "__main__":
    main()
