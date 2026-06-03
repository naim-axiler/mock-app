#!/usr/bin/env python3
"""
Orchestrator: generates all provider JSON files from the ACME Corp enterprise model.

Usage:
    cd mock
    python generator/generate_all.py
"""

import os
import sys

# Ensure mock/ is on path so imports work
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(SCRIPT_DIR)
sys.path.insert(0, ROOT_DIR)

from generator.providers import (
    snyk, semgrep, wiz, gitguardian, aikido,
    corgea, blackduck, socket, tenable_vm, tenable_asm,
    tenable_identity, detectify, probely, stackhawk,
    barracuda_waas, cloudflare_waf, wallarm, generic,
    github
)

OUTPUT_DIR = os.path.join(ROOT_DIR, "..", "mockoon", "generated")


def ensure_dir():
    os.makedirs(OUTPUT_DIR, exist_ok=True)


def write(filename: str, content: str):
    path = os.path.join(OUTPUT_DIR, filename)
    with open(path, "w") as f:
        f.write(content)
    print(f"  wrote {path}")


def main():
    ensure_dir()
    print("Generating ACME Corp unified mock data...")
    print(f"Output directory: {OUTPUT_DIR}")
    print()

    # Snyk
    print("[snyk]")
    write("snyk.json", snyk.generate())

    # Semgrep
    print("[semgrep]")
    write("semgrep.json", semgrep.generate())

    # Wiz (3 files)
    print("[wiz]")
    write("wiz_vulnerabilityFindings.json", wiz.generate_vulnerability_findings())
    write("wiz_configurationFindings.json", wiz.generate_configuration_findings())
    write("wiz_issues.json", wiz.generate_issues())

    # GitGuardian
    print("[gitguardian]")
    write("gitguardian.json", gitguardian.generate())

    # Aikido
    print("[aikido]")
    write("aikido.json", aikido.generate())

    # Corgea
    print("[corgea]")
    write("corgea_sast.json", corgea.generate_sast())
    write("corgea_sca.json", corgea.generate_sca())

    # Black Duck
    print("[blackduck]")
    write("blackduck_columns.json", blackduck.generate_columns())
    write("blackduck_search.json", blackduck.generate_search())
    write("blackduck_issues.json", blackduck.generate_issues())

    # Socket
    print("[socket]")
    write("socket.json", socket.generate())

    # Tenable VM
    print("[tenable_vm]")
    write("tenable_vm.json", tenable_vm.generate_items())
    write("tenable_vm_chunks.json", tenable_vm.generate_chunks())

    # Tenable ASM
    print("[tenable_asm]")
    write("tenable_asm_inventory.json", tenable_asm.generate_inventory_post())
    write("tenable_asm_items.json", tenable_asm.generate_inventory_get())

    # Tenable Identity
    print("[tenable_identity]")
    write("tenable_identity_profiles.json", tenable_identity.generate_profiles())
    write("tenable_identity_deviances.json", tenable_identity.generate_deviances())
    write("tenable_identity_attacks.json", tenable_identity.generate_attacks())

    # Detectify
    print("[detectify]")
    write("detectify_breaches.json", detectify.generate_breaches())
    write("detectify_findings.json", detectify.generate_findings())
    write("detectify_assets.json", detectify.generate_assets())

    # Probely
    print("[probely]")
    write("probely.json", probely.generate_findings())

    # StackHawk
    print("[stackhawk]")
    write("stackhawk.json", stackhawk.generate())

    # Barracuda WAAS
    print("[barracuda_waas]")
    write("barracuda_logs.json", barracuda_waas.generate_logs())
    write("barracuda_events.json", barracuda_waas.generate_events())

    # Cloudflare WAF
    print("[cloudflare_waf]")
    write("cloudflare_waf.json", cloudflare_waf.generate())

    # Wallarm
    print("[wallarm]")
    write("wallarm_attacks.json", wallarm.generate_attacks())
    write("wallarm_hits.json", wallarm.generate_hits())

    # Generic
    print("[generic]")
    write("generic.json", generic.generate())

    # GitHub (file-based report + Mockoon API)
    print("[github]")
    gh = github.generate()
    github.write_report(gh)
    github.write_mockoon_files(gh)

    print()
    print("Done! All mock data generated.")


if __name__ == "__main__":
    main()
