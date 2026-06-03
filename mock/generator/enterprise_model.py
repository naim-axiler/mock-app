"""
ACME Corp Enterprise Model — Single Source of Truth for Mock Data Generation.

This module defines the entire ACME Corp vulnerable enterprise environment
as Python dataclasses. All provider generators import from here to ensure
perfect cross-tool correlation.
"""

from dataclasses import dataclass, field
from typing import List, Optional, Dict, Any
from datetime import datetime, timezone


def iso_now(days_ago: int = 0) -> str:
    """Return an ISO timestamp relative to now."""
    from datetime import timedelta
    dt = datetime.now(timezone.utc) - timedelta(days=days_ago)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


# =============================================================================
# Network
# =============================================================================

@dataclass
class VPC:
    name: str
    cidr: str
    purpose: str


@dataclass
class Subnet:
    name: str
    cidr: str
    vpc_name: str
    kind: str  # public, app, db, management


@dataclass
class Network:
    region: str = "us-east-1"
    vpcs: List[VPC] = field(default_factory=list)
    subnets: List[Subnet] = field(default_factory=list)


# =============================================================================
# Repositories & Products
# =============================================================================

@dataclass
class Repository:
    name: str
    org: str
    language: str
    framework: str
    database: str
    product: str
    url: str


@dataclass
class Product:
    name: str
    slug: str
    environments: List[str]
    urls: Dict[str, str]  # env -> hostname
    repos: List[str] = field(default_factory=list)


# =============================================================================
# AWS Assets
# =============================================================================

@dataclass
class AWSAsset:
    id: str
    name: str
    asset_type: str
    vpc: str
    subnet: str
    ip: str
    region: str = "us-east-1"
    env: str = "prod"
    fqdn: str = ""
    tags: Dict[str, str] = field(default_factory=dict)


@dataclass
class S3Bucket:
    name: str
    env: str
    issues: List[str] = field(default_factory=list)


@dataclass
class LambdaFunction:
    name: str
    env: str
    runtime: str
    issues: List[str] = field(default_factory=list)


# =============================================================================
# Active Directory
# =============================================================================

@dataclass
class ADUser:
    username: str
    email: str
    groups: List[str]
    password_never_expires: bool = False
    last_logon_days_ago: int = 0


@dataclass
class ADServiceAccount:
    name: str
    spn: Optional[str] = None
    password_never_expires: bool = True
    groups: List[str] = field(default_factory=list)


@dataclass
class ADDomain:
    domain: str
    netbios: str
    dc_hostname: str
    dc_ip: str
    users: List[ADUser] = field(default_factory=list)
    service_accounts: List[ADServiceAccount] = field(default_factory=list)
    groups: List[str] = field(default_factory=list)
    password_policy_min_length: int = 6


# =============================================================================
# Vulnerabilities
# =============================================================================

@dataclass
class CVE:
    cve_id: str
    package: str
    version: str
    ecosystem: str
    cwe: str
    severity: str
    cvss_score: float
    description: str
    fixed_version: str
    repo: str


@dataclass
class SASTFinding:
    id: str
    rule_name: str
    message: str
    severity: str
    confidence: str
    cwe: str
    repo: str
    file_path: str
    line_start: int
    line_end: int
    column_start: int
    column_end: int
    status: str = "open"


@dataclass
class SecretLeak:
    id: str
    detector_name: str
    detector_display: str
    category: str
    family: str
    severity: str
    validity: str
    repo: str
    file_path: str
    line_start: int
    line_end: int
    commit_sha: str
    author_name: str
    author_email: str
    status: str = "TRIGGERED"


@dataclass
class CloudMisconfig:
    id: str
    name: str
    description: str
    severity: str
    resource_type: str
    resource_name: str
    resource_id: str
    framework: str
    framework_version: str
    status: str = "open"
    result: str = "FAIL"


@dataclass
class DASTFinding:
    id: str
    title: str
    severity: str
    cwe_id: str
    cwe_name: str
    url: str
    method: str
    cvss_score: float
    state: str = "open"


@dataclass
class WAFBlock:
    id: str
    attack_type: str
    severity: str
    url: str
    method: str
    client_ip: str
    action: str
    rule_id: str


@dataclass
class VMFinding:
    id: str
    plugin_id: int
    plugin_name: str
    severity: str  # 0-4 mapping
    state: str
    asset_name: str
    asset_fqdn: str
    asset_ip: str
    asset_uuid: str
    cves: List[str] = field(default_factory=list)


@dataclass
class ASMAsset:
    domain: str
    ip: str
    severity_ranking: int
    was_findings: int
    wpscan_vulns: int
    hash_id: str


@dataclass
class ADDeviance:
    id: int
    ad_object_id: int
    checker_id: int
    description_template: str
    description_replacements: Dict[str, str]
    event_date: str
    profile_id: int = 1


@dataclass
class ADAttack:
    id: int
    attack_type_id: int
    date: str
    dc: str
    source_hostname: str
    source_ip: str
    source_type: str
    dest_hostname: str
    dest_ip: str
    dest_type: str
    is_closed: bool
    vector_template: str
    directory_id: int = 1


# =============================================================================
# Enterprise Builder
# =============================================================================

class Enterprise:
    """The full ACME Corp enterprise environment."""

    def __init__(self):
        self.network = self._build_network()
        self.repos = self._build_repos()
        self.products = self._build_products()
        self.aws_assets = self._build_aws_assets()
        self.s3_buckets = self._build_s3_buckets()
        self.lambda_functions = self._build_lambda_functions()
        self.ad_domain = self._build_ad_domain()
        self.cves = self._build_cves()
        self.sast_findings = self._build_sast_findings()
        self.secret_leaks = self._build_secret_leaks()
        self.cloud_misconfigs = self._build_cloud_misconfigs()
        self.dast_findings = self._build_dast_findings()
        self.waf_blocks = self._build_waf_blocks()
        self.vm_findings = self._build_vm_findings()
        self.asm_assets = self._build_asm_assets()
        self.ad_deviances = self._build_ad_deviances()
        self.ad_attacks = self._build_ad_attacks()

    # ------------------------------------------------------------------
    # Network
    # ------------------------------------------------------------------
    def _build_network(self) -> Network:
        vpcs = [
            VPC("acme-prod-vpc", "10.10.0.0/16", "production"),
            VPC("acme-dev-vpc", "10.20.0.0/16", "development"),
            VPC("acme-staging-vpc", "10.30.0.0/16", "staging"),
            VPC("acme-shared-vpc", "10.40.0.0/16", "shared_services"),
            VPC("acme-security-vpc", "10.50.0.0/16", "security"),
        ]
        subnets = [
            Subnet("prod-public-a", "10.10.1.0/24", "acme-prod-vpc", "public"),
            Subnet("prod-public-b", "10.10.2.0/24", "acme-prod-vpc", "public"),
            Subnet("prod-app-a", "10.10.11.0/24", "acme-prod-vpc", "app"),
            Subnet("prod-app-b", "10.10.12.0/24", "acme-prod-vpc", "app"),
            Subnet("prod-db-a", "10.10.21.0/24", "acme-prod-vpc", "db"),
            Subnet("prod-db-b", "10.10.22.0/24", "acme-prod-vpc", "db"),
            Subnet("prod-mgmt", "10.10.100.0/24", "acme-prod-vpc", "management"),
            Subnet("dev-public-a", "10.20.1.0/24", "acme-dev-vpc", "public"),
            Subnet("dev-app-a", "10.20.11.0/24", "acme-dev-vpc", "app"),
            Subnet("dev-db-a", "10.20.21.0/24", "acme-dev-vpc", "db"),
            Subnet("staging-public-a", "10.30.1.0/24", "acme-staging-vpc", "public"),
            Subnet("staging-app-a", "10.30.11.0/24", "acme-staging-vpc", "app"),
            Subnet("staging-db-a", "10.30.21.0/24", "acme-staging-vpc", "db"),
            Subnet("shared-app-a", "10.40.11.0/24", "acme-shared-vpc", "app"),
            Subnet("shared-mgmt", "10.40.100.0/24", "acme-shared-vpc", "management"),
            Subnet("sec-mgmt", "10.50.100.0/24", "acme-security-vpc", "management"),
        ]
        return Network(region="us-east-1", vpcs=vpcs, subnets=subnets)

    # ------------------------------------------------------------------
    # Repositories
    # ------------------------------------------------------------------
    def _build_repos(self) -> List[Repository]:
        return [
            Repository("payment-service", "acme-corp", "go", "gin", "postgresql",
                       "ACME Pay", "https://github.com/acme-corp/payment-service"),
            Repository("web-frontend", "acme-corp", "javascript", "react", "",
                       "ACME Connect", "https://github.com/acme-corp/web-frontend"),
            Repository("customer-api", "acme-corp", "javascript", "express", "postgresql",
                       "ACME Connect", "https://github.com/acme-corp/customer-api"),
            Repository("admin-panel", "acme-corp", "python", "flask", "postgresql",
                       "ACME Desk", "https://github.com/acme-corp/admin-panel"),
            Repository("analytics-platform", "acme-corp", "python", "airflow", "postgresql",
                       "ACME Insight", "https://github.com/acme-corp/analytics-platform"),
        ]

    # ------------------------------------------------------------------
    # Products
    # ------------------------------------------------------------------
    def _build_products(self) -> List[Product]:
        return [
            Product("ACME Connect", "customer-portal",
                    ["dev", "staging", "prod"],
                    {"dev": "dev.customer.acme.local",
                     "staging": "staging.customer.acme.local",
                     "prod": "customer.acme.local"},
                    ["web-frontend", "customer-api"]),
            Product("ACME Pay", "payment-api",
                    ["dev", "staging", "prod"],
                    {"dev": "dev.api.payments.acme.local",
                     "staging": "staging.api.payments.acme.local",
                     "prod": "api.payments.acme.local"},
                    ["payment-service"]),
            Product("ACME Desk", "admin-panel",
                    ["dev", "staging", "prod"],
                    {"dev": "dev.admin.acme.local",
                     "staging": "staging.admin.acme.local",
                     "prod": "admin.acme.local"},
                    ["admin-panel"]),
            Product("ACME Insight", "analytics",
                    ["dev", "staging", "prod"],
                    {"dev": "dev.analytics.acme.local",
                     "staging": "staging.analytics.acme.local",
                     "prod": "analytics.acme.local"},
                    ["analytics-platform"]),
        ]

    # ------------------------------------------------------------------
    # AWS Assets
    # ------------------------------------------------------------------
    def _build_aws_assets(self) -> List[AWSAsset]:
        assets = [
            # Prod
            AWSAsset("i-0abc123def4567890", "payment-api-prod", "EC2",
                     "acme-prod-vpc", "prod-app-a", "10.10.11.10",
                     env="prod", fqdn="payment-api-prod.acme.local",
                     tags={"Product": "ACME Pay", "Environment": "prod"}),
            AWSAsset("i-0def789abc0123456", "web-frontend-prod", "EC2",
                     "acme-prod-vpc", "prod-app-a", "10.10.11.11",
                     env="prod", fqdn="web-frontend-prod.acme.local",
                     tags={"Product": "ACME Connect", "Environment": "prod"}),
            AWSAsset("i-0fed654cba3210987", "admin-panel-prod", "EC2",
                     "acme-prod-vpc", "prod-app-b", "10.10.12.10",
                     env="prod", fqdn="admin-panel-prod.acme.local",
                     tags={"Product": "ACME Desk", "Environment": "prod"}),
            AWSAsset("i-0a1b2c3d4e5f67890", "analytics-prod", "EC2",
                     "acme-prod-vpc", "prod-app-b", "10.10.12.11",
                     env="prod", fqdn="analytics-prod.acme.local",
                     tags={"Product": "ACME Insight", "Environment": "prod"}),
            # Shared
            AWSAsset("i-0shared001", "jenkins01", "EC2",
                     "acme-shared-vpc", "shared-app-a", "10.40.11.10",
                     env="shared", fqdn="jenkins01.acme.local",
                     tags={"Product": "CI/CD", "Environment": "shared"}),
            AWSAsset("i-0shared002", "bastion01", "EC2",
                     "acme-shared-vpc", "shared-app-a", "10.40.11.11",
                     env="shared", fqdn="bastion01.acme.local",
                     tags={"Product": "Infrastructure", "Environment": "shared"}),
            AWSAsset("i-0shared003", "git01", "EC2",
                     "acme-shared-vpc", "shared-app-a", "10.40.11.12",
                     env="shared", fqdn="git01.acme.local",
                     tags={"Product": "CI/CD", "Environment": "shared"}),
            AWSAsset("i-0shared004", "dc01", "EC2",
                     "acme-shared-vpc", "shared-mgmt", "10.40.10.10",
                     env="shared", fqdn="dc01.acme.local",
                     tags={"Product": "AD", "Environment": "shared"}),
            # Dev
            AWSAsset("i-0dev001", "payment-api-dev", "EC2",
                     "acme-dev-vpc", "dev-app-a", "10.20.11.10",
                     env="dev", fqdn="payment-api-dev.acme.local",
                     tags={"Product": "ACME Pay", "Environment": "dev"}),
            AWSAsset("i-0dev002", "web-frontend-dev", "EC2",
                     "acme-dev-vpc", "dev-app-a", "10.20.11.11",
                     env="dev", fqdn="web-frontend-dev.acme.local",
                     tags={"Product": "ACME Connect", "Environment": "dev"}),
            # RDS
            AWSAsset("db-prod-001", "acme-prod-postgres", "RDS",
                     "acme-prod-vpc", "prod-db-a", "10.10.21.10",
                     env="prod", fqdn="acme-prod-postgres.acme.local",
                     tags={"Product": "Shared", "Environment": "prod"}),
            AWSAsset("db-dev-001", "acme-dev-postgres", "RDS",
                     "acme-dev-vpc", "dev-db-a", "10.20.21.10",
                     env="dev", fqdn="acme-dev-postgres.acme.local",
                     tags={"Product": "Shared", "Environment": "dev"}),
            AWSAsset("db-staging-001", "acme-staging-mysql", "RDS",
                     "acme-staging-vpc", "staging-db-a", "10.30.21.10",
                     env="staging", fqdn="acme-staging-mysql.acme.local",
                     tags={"Product": "Shared", "Environment": "staging"}),
            # EKS
            AWSAsset("eks-prod-001", "acme-prod-eks", "EKS",
                     "acme-prod-vpc", "prod-app-a", "10.10.11.20",
                     env="prod", fqdn="acme-prod-eks.acme.local",
                     tags={"Product": "ACME Connect", "Environment": "prod"}),
        ]
        return assets

    # ------------------------------------------------------------------
    # S3 Buckets
    # ------------------------------------------------------------------
    def _build_s3_buckets(self) -> List[S3Bucket]:
        return [
            S3Bucket("acme-prod-invoices", "prod",
                     ["public-read bucket policy", "no versioning", "no MFA delete"]),
            S3Bucket("acme-dev-artifacts", "dev",
                     ["public-list objects", "overly broad IAM policy"]),
            S3Bucket("acme-backups", "prod",
                     ["unencrypted at rest", "old database dumps present"]),
            S3Bucket("acme-data-lake", "prod",
                     ["PII in raw data", "overly broad bucket policy"]),
            S3Bucket("acme-staging-logs", "staging",
                     ["logs contain JWTs", "weak lifecycle policy"]),
        ]

    # ------------------------------------------------------------------
    # Lambda Functions
    # ------------------------------------------------------------------
    def _build_lambda_functions(self) -> List[LambdaFunction]:
        return [
            LambdaFunction("invoice-generator", "prod", "python3.11",
                           ["env vars contain AWS credentials"]),
            LambdaFunction("payment-webhook-handler", "prod", "python3.11",
                           ["env vars contain Stripe API key", "overprivileged execution role"]),
            LambdaFunction("slack-alert-forwarder", "prod", "python3.11",
                           ["env vars contain Slack webhook URL"]),
            LambdaFunction("s3-file-processor", "prod", "python3.11",
                           ["command injection in filename handler"]),
        ]

    # ------------------------------------------------------------------
    # Active Directory
    # ------------------------------------------------------------------
    def _build_ad_domain(self) -> ADDomain:
        users = [
            ADUser("alice.dev", "alice.dev@acme.local",
                   ["Developers", "AWS ReadOnly"], last_logon_days_ago=2),
            ADUser("bob.admin", "bob.admin@acme.local",
                   ["Domain Admins", "Cloud Admins"], last_logon_days_ago=1),
            ADUser("charlie.soc", "charlie.soc@acme.local",
                   ["Security Team", "AWS ReadOnly"], last_logon_days_ago=5),
            ADUser("david.dbadmin", "david.dbadmin@acme.local",
                   ["Database Admins"], last_logon_days_ago=90),
        ]
        svc_accts = [
            ADServiceAccount("svc_jenkins",
                             spn="HTTP/jenkins01.acme.local",
                             groups=["Jenkins Admins"]),
            ADServiceAccount("svc_backup", groups=["AWS PowerUsers"]),
            ADServiceAccount("svc_sql", groups=["Database Admins"]),
            ADServiceAccount("svc_payment_api",
                             spn="HTTP/payment-api-prod.acme.local",
                             groups=["Developers", "AWS ReadOnly"]),
        ]
        groups = [
            "Domain Admins", "Cloud Admins", "Developers", "Security Team",
            "Database Admins", "Helpdesk", "Product Admins", "Jenkins Admins",
            "AWS ReadOnly", "AWS PowerUsers"
        ]
        return ADDomain(
            domain="acme.local",
            netbios="ACME",
            dc_hostname="dc01.acme.local",
            dc_ip="10.40.10.10",
            users=users,
            service_accounts=svc_accts,
            groups=groups,
            password_policy_min_length=6
        )

    # ------------------------------------------------------------------
    # CVE Inventory
    # ------------------------------------------------------------------
    def _build_cves(self) -> List[CVE]:
        return [
            CVE("CVE-2021-44228", "log4j-core", "2.14.0", "maven",
                "CWE-502", "critical", 9.8,
                "Apache Log4j remote code execution via JNDI lookup.",
                "2.17.1", "payment-service"),
            CVE("CVE-2022-22965", "express", "4.18.1", "npm",
                "CWE-89", "high", 8.2,
                "SQL injection in Express.js query parser when processing nested parameters.",
                "4.18.3", "customer-api"),
            CVE("CVE-2021-45046", "react-dom", "17.0.1", "npm",
                "CWE-79", "medium", 6.5,
                "XSS in React DOM when user data passed to dangerouslySetInnerHTML.",
                "17.0.2", "web-frontend"),
            CVE("CVE-2023-0286", "openssl", "1.1.1k", "native",
                "CWE-295", "high", 7.5,
                "OpenSSL fails to properly validate TLS certificates.",
                "1.1.1n", "payment-service"),
            CVE("CVE-2023-38408", "multer", "1.4.2", "npm",
                "CWE-22", "critical", 9.1,
                "Path traversal in file upload handler allowing directory traversal.",
                "1.4.4", "customer-api"),
            CVE("CVE-2023-4911", "glibc", "2.35", "native",
                "CWE-787", "high", 7.8,
                "Buffer overflow in glibc dynamic loader via malicious LD_PRELOAD.",
                "2.36", "admin-panel"),
            CVE("CVE-2024-21733", "tomcat-embed-core", "9.0.65", "maven",
                "CWE-20", "medium", 5.3,
                "Improper input validation in Tomcat HTTP request parsing.",
                "9.0.70", "analytics-platform"),
        ]

    # ------------------------------------------------------------------
    # SAST Findings
    # ------------------------------------------------------------------
    def _build_sast_findings(self) -> List[SASTFinding]:
        return [
            SASTFinding("sast-sqli-001",
                        "go.lang.security.audit.sqli.sqli",
                        "User-controlled data used in SQL query without parameterization",
                        "high", "high", "CWE-89",
                        "payment-service", "src/handlers/payment.go", 45, 67, 12, 45,
                        status="open"),
            SASTFinding("sast-xss-001",
                        "javascript.react.security.audit.xss.dangerously-set-inner-html",
                        "User input rendered directly into HTML without sanitization",
                        "high", "medium", "CWE-79",
                        "web-frontend", "src/components/UserProfile.jsx", 23, 41, 8, 42,
                        status="open"),
            SASTFinding("sast-hardcoded-001",
                        "go.lang.security.audit.hardcoded-credentials",
                        "Hardcoded database password in configuration file",
                        "medium", "high", "CWE-798",
                        "payment-service", "config/database.yml", 12, 14, 1, 64,
                        status="open"),
            SASTFinding("sast-traversal-001",
                        "go.lang.security.audit.path-traversal",
                        "Path parameter used in file system access without validation",
                        "medium", "medium", "CWE-22",
                        "payment-service", "src/handlers/payment.go", 120, 135, 18, 52,
                        status="open"),
            SASTFinding("sast-deser-001",
                        "java.lang.security.audit.deserialization",
                        "Untrusted data deserialization detected in payment processing",
                        "critical", "high", "CWE-502",
                        "payment-service", "src/handlers/payment.go", 200, 215, 5, 38,
                        status="open"),
            SASTFinding("sast-ssrf-001",
                        "javascript.lang.security.audit.ssrf.request",
                        "Server-side request forgery via user-controlled URL",
                        "high", "high", "CWE-918",
                        "customer-api", "src/services/proxy.js", 34, 52, 10, 45,
                        status="open"),
            SASTFinding("sast-jwt-001",
                        "javascript.lang.security.audit.jwt.weak-secret",
                        "Weak JWT signing key allows token forgery",
                        "medium", "medium", "CWE-798",
                        "customer-api", "src/utils/auth.js", 88, 95, 15, 42,
                        status="open"),
            SASTFinding("sast-idor-001",
                        "go.lang.security.audit.idor.url-param",
                        "Insecure direct object reference via URL parameter",
                        "medium", "medium", "CWE-639",
                        "payment-service", "src/handlers/payment.go", 250, 265, 8, 35,
                        status="open"),
        ]

    # ------------------------------------------------------------------
    # Secret Leaks
    # ------------------------------------------------------------------
    def _build_secret_leaks(self) -> List[SecretLeak]:
        return [
            SecretLeak("sec-aws-001", "aws_access_key_id", "AWS Access Key ID",
                       "cloud_provider", "aws", "high", "valid",
                       "payment-service", "config/database.yml", 12, 14,
                       "abc123def456789012345678901234567890abcd",
                       "alice.dev", "alice.dev@acme.local"),
            SecretLeak("sec-stripe-001", "stripe_api_key", "Stripe API Key",
                       "payment", "stripe", "critical", "valid",
                       "payment-service", "src/handlers/payment.go", 45, 47,
                       "1234567890abcdef1234567890abcdef12345678",
                       "alice.dev", "alice.dev@acme.local"),
            SecretLeak("sec-slack-001", "slack_incoming_webhook_url", "Slack Webhook URL",
                       "messaging", "slack", "medium", "unknown",
                       "web-frontend", "src/components/UserProfile.jsx", 8, 10,
                       "abcdef1234567890abcdef1234567890abcdef12",
                       "alice.dev", "alice.dev@acme.local"),
            SecretLeak("sec-ghpat-001", "github_personal_access_token", "GitHub PAT",
                       "version_control", "github", "high", "valid",
                       "payment-service", ".github/workflows/deploy.yml", 22, 24,
                       "f0e1d2c3b4a59687766554433221100998877665",
                       "bob.admin", "bob.admin@acme.local"),
            SecretLeak("sec-jwt-001", "generic_api_key", "JWT Secret",
                       "api", "generic", "high", "valid",
                       "customer-api", "src/utils/auth.js", 15, 17,
                       "def789abc1234567890123456789012345678901",
                       "alice.dev", "alice.dev@acme.local"),
        ]

    # ------------------------------------------------------------------
    # Cloud Misconfigurations
    # ------------------------------------------------------------------
    def _build_cloud_misconfigs(self) -> List[CloudMisconfig]:
        return [
            CloudMisconfig("cfg-001", "S3 Bucket Public Read Access",
                           "S3 bucket acme-prod-invoices has a bucket policy allowing public read access to sensitive invoice data.",
                           "high", "S3_BUCKET", "acme-prod-invoices", "arn:aws:s3:::acme-prod-invoices",
                           "CIS", "1.5", status="open", result="FAIL"),
            CloudMisconfig("cfg-002", "Overprivileged IAM Policy",
                           "IAM role acme-dev-ec2-role has an inline policy with Action:* and Resource:* allowing full AWS access.",
                           "critical", "IAM_ROLE", "acme-dev-ec2-role", "arn:aws:iam::123456789012:role/acme-dev-ec2-role",
                           "CIS", "1.5", status="open", result="FAIL"),
            CloudMisconfig("cfg-003", "EKS Missing Network Policies",
                           "EKS cluster acme-prod-eks has no NetworkPolicies defined, allowing unrestricted pod-to-pod communication.",
                           "high", "EKS_CLUSTER", "acme-prod-eks", "arn:aws:eks:us-east-1:123456789012:cluster/acme-prod-eks",
                           "CIS", "1.5", status="open", result="FAIL"),
            CloudMisconfig("cfg-004", "RDS Publicly Accessible",
                           "RDS instance acme-dev-postgres is configured with publiclyAccessible=true and is reachable from the internet.",
                           "critical", "RDS_INSTANCE", "acme-dev-postgres", "arn:aws:rds:us-east-1:123456789012:db:acme-dev-postgres",
                           "CIS", "1.5", status="open", result="FAIL"),
            CloudMisconfig("cfg-005", "Lambda Environment Variables Contain Secrets",
                           "Lambda function payment-webhook-handler has environment variables containing hardcoded Stripe API keys.",
                           "high", "LAMBDA_FUNCTION", "payment-webhook-handler", "arn:aws:lambda:us-east-1:123456789012:function:payment-webhook-handler",
                           "CIS", "1.5", status="open", result="FAIL"),
            CloudMisconfig("cfg-006", "Security Group Allows SSH from 0.0.0.0/0",
                           "Security group sg-web-prod has an ingress rule allowing SSH (port 22) from 0.0.0.0/0.",
                           "high", "SECURITY_GROUP", "sg-web-prod", "arn:aws:ec2:us-east-1:123456789012:security-group/sg-web-prod",
                           "CIS", "1.5", status="open", result="FAIL"),
            CloudMisconfig("cfg-007", "EC2 IMDSv1 Enabled",
                           "EC2 instance jenkins01 does not require IMDSv2, allowing potential metadata service credential theft via SSRF.",
                           "high", "EC2_INSTANCE", "jenkins01", "arn:aws:ec2:us-east-1:123456789012:instance/i-0shared001",
                           "CIS", "1.5", status="open", result="FAIL"),
            CloudMisconfig("cfg-008", "S3 Bucket Missing MFA Delete",
                           "S3 bucket acme-prod-invoices does not have MFA delete enabled, allowing accidental or malicious deletion.",
                           "medium", "S3_BUCKET", "acme-prod-invoices", "arn:aws:s3:::acme-prod-invoices",
                           "CIS", "1.5", status="open", result="FAIL"),
            CloudMisconfig("cfg-009", "EKS Privileged Container",
                           "Pod analytics-worker in namespace analytics-prod runs with privileged: true and can access host resources.",
                           "critical", "KUBERNETES_POD", "analytics-worker", "arn:aws:eks:us-east-1:123456789012:pod/analytics-worker",
                           "CIS", "1.5", status="open", result="FAIL"),
            CloudMisconfig("cfg-010", "IAM Role Can Pass Any Role",
                           "IAM role ecs-task-role has iam:PassRole on * allowing privilege escalation via role assumption.",
                           "critical", "IAM_ROLE", "ecs-task-role", "arn:aws:iam::123456789012:role/ecs-task-role",
                           "CIS", "1.5", status="open", result="FAIL"),
        ]

    # ------------------------------------------------------------------
    # DAST Findings
    # ------------------------------------------------------------------
    def _build_dast_findings(self) -> List[DASTFinding]:
        return [
            DASTFinding("dast-001", "SQL Injection in Orders API", "critical", "89", "SQL Injection",
                        "https://api.payments.acme.local/v1/orders", "POST", 8.2),
            DASTFinding("dast-002", "Reflected XSS in User Profile", "high", "79", "Cross-Site Scripting",
                        "https://customer.acme.local/profile", "GET", 6.5),
            DASTFinding("dast-003", "Path Traversal in File Download", "high", "22", "Path Traversal",
                        "https://api.payments.acme.local/v1/files/download", "GET", 7.5),
            DASTFinding("dast-004", "Missing Authentication on Admin Users", "critical", "306", "Missing Authentication",
                        "https://admin.acme.local/users", "GET", 9.1),
            DASTFinding("dast-005", "SSRF in Proxy Endpoint", "high", "918", "Server-Side Request Forgery",
                        "https://api.payments.acme.local/v1/proxy", "POST", 8.0),
            DASTFinding("dast-006", "Information Disclosure via Stack Trace", "medium", "200", "Information Disclosure",
                        "https://api.payments.acme.local/v1/health", "GET", 5.3),
            DASTFinding("dast-007", "Missing CSRF Protection on Checkout", "medium", "352", "Missing CSRF Protection",
                        "https://customer.acme.local/checkout", "POST", 5.3),
            DASTFinding("dast-008", "Insecure Deserialization in Webhook", "critical", "502", "Deserialization of Untrusted Data",
                        "https://api.payments.acme.local/v1/webhooks", "POST", 9.8),
        ]

    # ------------------------------------------------------------------
    # WAF Blocks
    # ------------------------------------------------------------------
    def _build_waf_blocks(self) -> List[WAFBlock]:
        return [
            WAFBlock("waf-001", "SQL Injection", "high",
                     "https://api.payments.acme.local/v1/orders", "POST",
                     "192.168.100.50", "Block", "rule-sqli-001"),
            WAFBlock("waf-002", "Cross-Site Scripting", "medium",
                     "https://customer.acme.local/profile", "GET",
                     "192.168.100.51", "Block", "rule-xss-001"),
            WAFBlock("waf-003", "Path Traversal", "high",
                     "https://api.payments.acme.local/v1/files/download", "GET",
                     "192.168.100.52", "Block", "rule-traversal-001"),
            WAFBlock("waf-004", "Remote Code Execution", "critical",
                     "https://admin.acme.local/users", "GET",
                     "192.168.100.53", "Block", "rule-rce-001"),
            WAFBlock("waf-005", "Server-Side Request Forgery", "high",
                     "https://api.payments.acme.local/v1/proxy", "POST",
                     "192.168.100.54", "Block", "rule-ssrf-001"),
            WAFBlock("waf-006", "Information Disclosure", "low",
                     "https://api.payments.acme.local/v1/health", "GET",
                     "192.168.100.55", "Log", "rule-info-001"),
            WAFBlock("waf-007", "LDAP Injection", "high",
                     "https://admin.acme.local/auth", "POST",
                     "192.168.100.56", "Block", "rule-ldap-001"),
            WAFBlock("waf-008", "Command Injection", "critical",
                     "https://analytics.acme.local/api/run", "POST",
                     "192.168.100.57", "Block", "rule-cmdi-001"),
        ]

    # ------------------------------------------------------------------
    # VM Findings (Tenable VM)
    # ------------------------------------------------------------------
    def _build_vm_findings(self) -> List[VMFinding]:
        asset_map = {a.name: a for a in self.aws_assets}
        return [
            VMFinding("tenable-vuln-001", 10001, "CVE-2021-44228: Log4j RCE", "4", "OPEN",
                      "payment-api-prod", "payment-api-prod.acme.local", "10.10.11.10",
                      "asset-payment-prod", cves=["CVE-2021-44228"]),
            VMFinding("tenable-vuln-002", 10002, "SSL Certificate Expired", "3", "OPEN",
                      "web-frontend-prod", "web-frontend-prod.acme.local", "10.10.11.11",
                      "asset-frontend-prod"),
            VMFinding("tenable-vuln-003", 10003, "Missing Critical Patch - MS24-001", "4", "OPEN",
                      "acme-prod-postgres", "acme-prod-postgres.acme.local", "10.10.21.10",
                      "asset-db-prod", cves=["CVE-2023-4911"]),
            VMFinding("tenable-vuln-004", 10004, "Weak SSH Configuration", "3", "OPEN",
                      "bastion01", "bastion01.acme.local", "10.40.11.11",
                      "asset-bastion"),
            VMFinding("tenable-vuln-005", 10005, "OpenSSL Certificate Validation Bypass", "3", "OPEN",
                      "payment-api-prod", "payment-api-prod.acme.local", "10.10.11.10",
                      "asset-payment-prod", cves=["CVE-2023-0286"]),
            VMFinding("tenable-vuln-006", 10006, "Tomcat Input Validation Weakness", "2", "OPEN",
                      "analytics-prod", "analytics-prod.acme.local", "10.10.12.11",
                      "asset-analytics-prod", cves=["CVE-2024-21733"]),
        ]

    # ------------------------------------------------------------------
    # ASM Assets (Tenable ASM)
    # ------------------------------------------------------------------
    def _build_asm_assets(self) -> List[ASMAsset]:
        return [
            ASMAsset("api.payments.acme.local", "10.10.11.10", 4, 3, 2, "asset-asm-001"),
            ASMAsset("customer.acme.local", "10.10.11.11", 3, 2, 1, "asset-asm-002"),
            ASMAsset("admin.acme.local", "10.10.12.10", 5, 4, 3, "asset-asm-003"),
            ASMAsset("staging.customer.acme.local", "10.30.11.11", 2, 1, 0, "asset-asm-004"),
            ASMAsset("analytics.acme.local", "10.10.12.11", 1, 0, 0, "asset-asm-005"),
        ]

    # ------------------------------------------------------------------
    # AD Deviances (Tenable Identity)
    # ------------------------------------------------------------------
    def _build_ad_deviances(self) -> List[ADDeviance]:
        return [
            ADDeviance(1, 1001, 101,
                       "Weak password policy: minimum length is {minLength}",
                       {"minLength": "6"},
                       iso_now(days_ago=17)),
            ADDeviance(2, 1002, 102,
                       "Account {account} has password never expires",
                       {"account": "svc_payment_api"},
                       iso_now(days_ago=12)),
            ADDeviance(3, 1003, 103,
                       "Dormant account: {account} has not logged in for {days} days",
                       {"account": "david.dbadmin@acme.local", "days": "90"},
                       iso_now(days_ago=22)),
            ADDeviance(4, 1004, 104,
                       "Account {account} has excessive local admin rights",
                       {"account": "alice.dev@acme.local"},
                       iso_now(days_ago=8)),
            ADDeviance(5, 1005, 105,
                       "Service account {account} has unconstrained delegation",
                       {"account": "svc_jenkins@acme.local"},
                       iso_now(days_ago=5)),
        ]

    # ------------------------------------------------------------------
    # AD Attacks (Tenable Identity)
    # ------------------------------------------------------------------
    def _build_ad_attacks(self) -> List[ADAttack]:
        return [
            ADAttack(1, 201, iso_now(days_ago=3),
                     "dc01.acme.local",
                     "attacker-pc", "10.40.11.50", "workstation",
                     "dc01.acme.local", "10.40.10.10", "domain_controller",
                     False,
                     "Kerberoasting attack detected from {source}",
                     directory_id=1),
            ADAttack(2, 202, iso_now(days_ago=7),
                     "dc01.acme.local",
                     "external-host", "192.168.100.10", "unknown",
                     "dc01.acme.local", "10.40.10.10", "domain_controller",
                     True,
                     "Brute force login attempt against {account}",
                     directory_id=1),
            ADAttack(3, 203, iso_now(days_ago=1),
                     "dc01.acme.local",
                     "jenkins01", "10.40.11.10", "server",
                     "dc01.acme.local", "10.40.10.10", "domain_controller",
                     False,
                     "DCSync attack attempt from {source}",
                     directory_id=1),
        ]


# =============================================================================
# Singleton instance
# =============================================================================

ENTERPRISE = Enterprise()
