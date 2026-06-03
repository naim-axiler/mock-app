# ACME Corp Unified Mock Data

This directory contains **unified, correlated mock data** for the ACME Corp vulnerable enterprise simulation. All data is generated from a single source of truth (`mock/generator/enterprise_model.py`) to ensure cross-tool correlation.

## Architecture

```
mock/
├── generator/
│   ├── enterprise_model.py      # ACME Corp universe (assets, CVEs, repos, AD, etc.)
│   ├── generate_all.py          # Generates all provider JSON files
│   ├── update_environments.py   # Updates Mockoon environments to use generated files
│   └── providers/
│       ├── snyk.py
│       ├── semgrep.py
│       ├── wiz.py
│       ├── gitguardian.py
│       ├── aikido.py
│       ├── corgea.py
│       ├── blackduck.py
│       ├── socket.py
│       ├── tenable_vm.py
│       ├── tenable_asm.py
│       ├── tenable_identity.py
│       ├── detectify.py
│       ├── probely.py
│       ├── stackhawk.py
│       ├── barracuda_waas.py
│       ├── cloudflare_waf.py
│       ├── wallarm.py
│       └── generic.py
├── generated/                   # All JSON output files
└── environments/                # Mockoon environment files
```

## Enterprise Context

**ACME Corp** (`acme.local`) is a simulated vulnerable enterprise with:

- **Products**: ACME Connect (customer portal), ACME Pay (payment API), ACME Desk (admin panel), ACME Insight (analytics)
- **Repositories**: `payment-service`, `web-frontend`, `customer-api`, `admin-panel`, `analytics-platform`
- **AWS Environment**: 5 VPCs (prod, dev, staging, shared, security) in `us-east-1`
- **Active Directory**: Domain `acme.local` with users, service accounts, and intentional weaknesses
- **CI/CD**: Jenkins, Git repositories
- **Attack Surface**: Web vulns, API vulns, cloud misconfigs, secrets, AD attacks

## Correlation Matrix

| Layer | Providers | Shared Attributes |
|-------|-----------|-------------------|
| **SCA** | Snyk, Wiz Vulns, Socket, Corgea SCA, Aikido | Same CVEs, same packages/versions, same repos |
| **SAST** | Semgrep, Snyk SAST, Corgea SAST, Aikido, Black Duck | Same CWEs, same file paths, same repos |
| **Secrets** | GitGuardian | Same secrets, same file paths, same commit authors |
| **DAST** | Detectify, Probely, StackHawk | Same URLs, same vulnerability classes |
| **WAF** | Barracuda, Cloudflare, Wallarm | Same blocked attacks, same URLs/methods |
| **CSPM** | Wiz Config, Wiz Issues | Same AWS resources, same misconfigurations |
| **VM** | Tenable VM | Same CVEs on same hosts |
| **ASM** | Tenable ASM | Same external assets (domains, IPs) |
| **Identity** | Tenable Identity | Same AD weaknesses and attacks |

### Example Correlations

**CVE-2021-44228 (Log4j)** appears in:
- Snyk: `snyk-sca-cve202144228`
- Wiz: `wiz-vuln-cve202144228` on `payment-api-prod`
- Socket: `socket-cve-log4j-core`
- Corgea SCA: `corgea-sca-cve202144228`
- Aikido: `ak-sca-cve202144228`
- Tenable VM: `tenable-vuln-001` on `payment-api-prod`

**SQL Injection in `payment-service/src/handlers/payment.go:45-67`** appears in:
- Semgrep: `semgrep-sast-sqli-001`
- Snyk SAST: `snyk-sast-sast-sqli-001`
- Corgea SAST: `corgea-sast-sast-sqli-001`

**AWS Access Key in `payment-service/config/database.yml:12-14`** appears in:
- GitGuardian: `sec-aws-001`
- Semgrep hardcoded creds finding

## Regenerating Data

```bash
cd mock
python3 generator/generate_all.py
python3 generator/update_environments.py
```

## Setup Instructions

### Step 1: Start Mockoon

```bash
cd mockoon
./start.sh
```

### Step 2: Configure Integrations

| Integration | Base URL | Port |
|------------|----------|------|
| Snyk | `http://localhost:3001` | 3001 |
| Semgrep | `http://localhost:3002` | 3002 |
| Corgea | `http://localhost:3003` | 3003 |
| Aikido | `http://localhost:3004` | 3004 |
| Black Duck | `http://localhost:3005` | 3005 |
| Socket | `http://localhost:3006` | 3006 |
| Tenable VM | `http://localhost:3007` | 3007 |
| Probely | `http://localhost:3008` | 3008 |
| Detectify | `http://localhost:3009` | 3009 |
| StackHawk | `http://localhost:3010` | 3010 |
| Wiz | `http://localhost:3011` | 3011 |
| Cloudflare WAF | `http://localhost:3012` | 3012 |
| Barracuda WAAS | `http://localhost:3013` | 3013 |
| Wallarm | `http://localhost:3014` | 3014 |
| Tenable ASM | `http://localhost:3015` | 3015 |
| GitGuardian | `http://localhost:3016` | 3016 |
| Tenable Identity | `http://localhost:3017` | 3017 |

### Step 3: Run Integration Ingest

Trigger integration runs. The correlation engine will automatically link findings that share CVEs, CWEs, or resources.

## Restoring Original Environments

```bash
cd mockoon
rm -rf environments
mv environments.bak environments
```
