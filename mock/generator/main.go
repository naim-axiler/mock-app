package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// Enterprise Context — shared across all security tools
// ---------------------------------------------------------------------------

const (
	orgName    = "acme-corp"
	domain     = "acme.com"
	awsAccount = "123456789012"
	awsRegion  = "us-east-1"
)

var (
	// Code repositories
	repos = []repoInfo{
		{Name: "payment-service", Lang: "go", URL: "https://github.com/acme-corp/payment-service"},
		{Name: "customer-api", Lang: "nodejs", URL: "https://github.com/acme-corp/customer-api"},
		{Name: "web-frontend", Lang: "javascript", URL: "https://github.com/acme-corp/web-frontend"},
		{Name: "infra-terraform", Lang: "hcl", URL: "https://github.com/acme-corp/infra-terraform"},
	}

	// Web applications
	webApps = []webAppInfo{
		{Name: "api.acme.com", Host: "https://api.acme.com", Type: "api"},
		{Name: "app.acme.com", Host: "https://app.acme.com", Type: "web"},
		{Name: "admin.acme.com", Host: "https://admin.acme.com", Type: "admin"},
	}

	// Cloud assets
	cloudAssets = []cloudAsset{
		{ID: "i-0abc123def4567890", Name: "payment-service-prod", Type: "VIRTUAL_MACHINE", Region: "us-east-1", CloudPlatform: "AWS"},
		{ID: "i-0xyz987uvw6543210", Name: "customer-api-prod", Type: "VIRTUAL_MACHINE", Region: "us-east-1", CloudPlatform: "AWS"},
		{ID: "i-0mno345pqr6789012", Name: "web-frontend-prod", Type: "VIRTUAL_MACHINE", Region: "us-east-1", CloudPlatform: "AWS"},
		{ID: "arn:aws:s3:::acme-public-assets", Name: "acme-public-assets", Type: "BUCKET", Region: "us-east-1", CloudPlatform: "AWS"},
		{ID: "arn:aws:s3:::acme-customer-data", Name: "acme-customer-data", Type: "BUCKET", Region: "us-east-1", CloudPlatform: "AWS"},
		{ID: "arn:aws:lambda:us-east-1:" + awsAccount + ":function:process-payment", Name: "process-payment", Type: "SERVERLESS_FUNCTION", Region: "us-east-1", CloudPlatform: "AWS"},
		{ID: "arn:aws:rds:us-east-1:" + awsAccount + ":db:acme-prod-db", Name: "acme-prod-db", Type: "DATABASE", Region: "us-east-1", CloudPlatform: "AWS"},
	}

	// Shared CVEs for correlation across tools
	sharedCVEs = []cveInfo{
		{ID: "CVE-2024-1234", Title: "Log4j-like RCE in Java logging framework", Severity: "critical", CVSS: 9.8, CWE: "CWE-502", Package: "log4j-core", Version: "2.14.0", Ecosystem: "maven"},
		{ID: "CVE-2024-5678", Title: "SQL Injection in Express.js query parser", Severity: "high", CVSS: 8.2, CWE: "CWE-89", Package: "express", Version: "4.18.1", Ecosystem: "npm"},
		{ID: "CVE-2024-9012", Title: "XSS vulnerability in React DOM rendering", Severity: "medium", CVSS: 6.5, CWE: "CWE-79", Package: "react-dom", Version: "17.0.1", Ecosystem: "npm"},
		{ID: "CVE-2024-3456", Title: "Information disclosure via verbose error messages", Severity: "low", CVSS: 3.2, CWE: "CWE-200", Package: "django", Version: "3.2.0", Ecosystem: "pypi"},
		{ID: "CVE-2024-7890", Title: "Path traversal in file upload handler", Severity: "critical", CVSS: 9.1, CWE: "CWE-22", Package: "multer", Version: "1.4.2", Ecosystem: "npm"},
		{ID: "CVE-2024-4321", Title: "Hardcoded AWS credentials in source code", Severity: "high", CVSS: 7.5, CWE: "CWE-798", Package: "", Version: "", Ecosystem: ""},
		{ID: "CVE-2024-2468", Title: "Insecure deserialization in Python pickle", Severity: "medium", CVSS: 5.3, CWE: "CWE-502", Package: "pickle", Version: "builtin", Ecosystem: "pypi"},
		{ID: "CVE-2024-1357", Title: "Missing Content-Security-Policy header", Severity: "low", CVSS: 2.8, CWE: "CWE-693", Package: "", Version: "", Ecosystem: ""},
	}

	// Shared SAST findings for correlation
	sharedSAST = []sastFinding{
		{Rule: "sql-injection", CWE: "CWE-89", Title: "SQL Injection in database query", File: "payment-service/internal/db/queries.go", Line: 42, Severity: "high", Repo: "payment-service"},
		{Rule: "xss-reflected", CWE: "CWE-79", Title: "Reflected Cross-Site Scripting", File: "web-frontend/src/components/UserProfile.jsx", Line: 87, Severity: "medium", Repo: "web-frontend"},
		{Rule: "hardcoded-credentials", CWE: "CWE-798", Title: "Hardcoded database password", File: "customer-api/config/database.js", Line: 15, Severity: "critical", Repo: "customer-api"},
		{Rule: "path-traversal", CWE: "CWE-22", Title: "Path traversal in file upload", File: "customer-api/routes/upload.js", Line: 23, Severity: "high", Repo: "customer-api"},
		{Rule: "insecure-deserialization", CWE: "CWE-502", Title: "Insecure deserialization of user data", File: "payment-service/internal/handlers/webhook.go", Line: 156, Severity: "medium", Repo: "payment-service"},
		{Rule: "missing-auth", CWE: "CWE-306", Title: "Missing authentication on admin endpoint", File: "customer-api/routes/admin.js", Line: 8, Severity: "critical", Repo: "customer-api"},
		{Rule: "csrf-missing", CWE: "CWE-352", Title: "Missing CSRF protection on form submission", File: "web-frontend/src/pages/Checkout.jsx", Line: 112, Severity: "medium", Repo: "web-frontend"},
		{Rule: "info-disclosure", CWE: "CWE-200", Title: "Stack trace exposed in error response", File: "payment-service/internal/middleware/error.go", Line: 34, Severity: "low", Repo: "payment-service"},
	}

	// Shared DAST findings
	sharedDAST = []dastFinding{
		{Title: "SQL Injection", CWE: "CWE-89", Path: "/api/v1/orders", Method: "POST", Severity: "high", Host: "https://api.acme.com"},
		{Title: "Cross-Site Scripting (XSS)", CWE: "CWE-79", Path: "/profile", Method: "GET", Severity: "medium", Host: "https://app.acme.com"},
		{Title: "Path Traversal", CWE: "CWE-22", Path: "/api/v1/files/download", Method: "GET", Severity: "high", Host: "https://api.acme.com"},
		{Title: "Missing Authentication", CWE: "CWE-306", Path: "/admin/users", Method: "GET", Severity: "critical", Host: "https://admin.acme.com"},
		{Title: "Information Disclosure", CWE: "CWE-200", Path: "/api/v1/health", Method: "GET", Severity: "low", Host: "https://api.acme.com"},
		{Title: "CSRF Vulnerability", CWE: "CWE-352", Path: "/checkout", Method: "POST", Severity: "medium", Host: "https://app.acme.com"},
	}

	// Shared secrets
	sharedSecrets = []secretFinding{
		{Type: "aws_access_key_id", DisplayName: "AWS Access Key ID", File: "customer-api/config/aws.js", LineStart: 3, LineEnd: 3, Repo: "customer-api"},
		{Type: "slack_bot_token", DisplayName: "Slack Bot Token", File: "payment-service/internal/notifications/slack.go", LineStart: 12, LineEnd: 12, Repo: "payment-service"},
		{Type: "database_password", DisplayName: "Database Password", File: "customer-api/.env.production", LineStart: 5, LineEnd: 5, Repo: "customer-api"},
		{Type: "stripe_api_key", DisplayName: "Stripe API Key", File: "payment-service/internal/payments/stripe.go", LineStart: 8, LineEnd: 8, Repo: "payment-service"},
	}

	// Shared cloud misconfigurations
	sharedMisconfigs = []misconfigFinding{
		{Title: "S3 bucket allows public read access", Severity: "critical", Resource: "acme-public-assets", ResourceType: "BUCKET", Framework: "CIS AWS v1.5", Rule: "s3-bucket-public-read-prohibited"},
		{Title: "Security group allows unrestricted SSH access", Severity: "high", Resource: "payment-service-prod-sg", ResourceType: "SECURITY_GROUP", Framework: "CIS AWS v1.5", Rule: "restricted-ssh"},
		{Title: "RDS database not encrypted at rest", Severity: "high", Resource: "acme-prod-db", ResourceType: "DATABASE", Framework: "CIS AWS v1.5", Rule: "rds-encryption-enabled"},
		{Title: "Lambda function has overly permissive IAM role", Severity: "medium", Resource: "process-payment", ResourceType: "SERVERLESS_FUNCTION", Framework: "CIS AWS v1.5", Rule: "lambda-permission"},
		{Title: "S3 bucket versioning not enabled", Severity: "low", Resource: "acme-customer-data", ResourceType: "BUCKET", Framework: "CIS AWS v1.5", Rule: "s3-bucket-versioning-enabled"},
	}

	// Shared WAF events
	sharedWAF = []wafEvent{
		{Rule: "SQL Injection", Action: "block", Method: "POST", Host: "api.acme.com", Path: "/api/v1/orders", Severity: "high"},
		{Rule: "Cross-Site Scripting", Action: "block", Method: "GET", Host: "app.acme.com", Path: "/profile", Severity: "medium"},
		{Rule: "Path Traversal", Action: "block", Method: "GET", Host: "api.acme.com", Path: "/api/v1/files/download", Severity: "high"},
		{Rule: "Rate Limiting", Action: "challenge", Method: "POST", Host: "api.acme.com", Path: "/api/v1/auth/login", Severity: "medium"},
		{Rule: "Bot Detection", Action: "block", Method: "GET", Host: "admin.acme.com", Path: "/admin/users", Severity: "low"},
	}
)

type repoInfo struct {
	Name string
	Lang string
	URL  string
}

type webAppInfo struct {
	Name string
	Host string
	Type string
}

type cloudAsset struct {
	ID            string
	Name          string
	Type          string
	Region        string
	CloudPlatform string
}

type cveInfo struct {
	ID        string
	Title     string
	Severity  string
	CVSS      float64
	CWE       string
	Package   string
	Version   string
	Ecosystem string
}

type sastFinding struct {
	Rule     string
	CWE      string
	Title    string
	File     string
	Line     int
	Severity string
	Repo     string
}

type dastFinding struct {
	Title    string
	CWE      string
	Path     string
	Method   string
	Severity string
	Host     string
}

type secretFinding struct {
	Type        string
	DisplayName string
	File        string
	LineStart   int
	LineEnd     int
	Repo        string
}

type misconfigFinding struct {
	Title        string
	Severity     string
	Resource     string
	ResourceType string
	Framework    string
	Rule         string
}

type wafEvent struct {
	Rule     string
	Action   string
	Method   string
	Host     string
	Path     string
	Severity string
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func mustMarshal(v interface{}) []byte {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		panic(err)
	}
	return b
}

func mustWrite(path string, data []byte) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		panic(err)
	}
	if err := os.WriteFile(path, data, 0644); err != nil {
		panic(err)
	}
	fmt.Println("  wrote:", path)
}

func rootDir() string {
	// Assume running from repo root or mock/generator/
	wd, _ := os.Getwd()
	if filepath.Base(wd) == "generator" {
		return filepath.Join(wd, "..", "..")
	}
	return wd
}

func nowRFC3339() string {
	return time.Now().UTC().Format(time.RFC3339)
}

func daysAgo(days int) string {
	return time.Now().UTC().Add(-time.Duration(days) * 24 * time.Hour).Format(time.RFC3339)
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

func main() {
	root := rootDir()
	fmt.Println("Generating correlated mock data for enterprise:", orgName)
	fmt.Println("Output root:", root)

	genSnyk(root)
	genSemgrep(root)
	genStackhawk(root)
	genWiz(root)
	genGitGuardian(root)
	genAikido(root)
	genCorgea(root)
	genDetectify(root)
	genProbely(root)
	genSocket(root)
	genCloudflareWAF(root)
	genWallarm(root)
	genBarracudaWaaS(root)
	genBlackduck(root)
	genTenableASM(root)
	genTenableIdentity(root)
	genTenableVM(root)
	genTrivy(root)
	genSARIF(root)
	genGeneric(root)
	genGitHub(root)

	fmt.Println("\nAll mock data generated successfully!")
}

// ---------------------------------------------------------------------------
// 1. SNYK
// ---------------------------------------------------------------------------

func genSnyk(root string) {
	fmt.Println("\n[snyk] generating...")

	var issues []map[string]interface{}

	// SCA findings — correlated CVEs
	for i, cve := range sharedCVEs {
		if cve.Package == "" {
			continue
		}
		item := map[string]interface{}{
			"id":   fmt.Sprintf("snyk-sca-%d", i),
			"type": "issue",
			"attributes": map[string]interface{}{
				"title":       cve.Title,
				"description": fmt.Sprintf("%s affects %s@%s. Upgrade to a patched version.", cve.Title, cve.Package, cve.Version),
				"severity":    cve.Severity,
				"status":      "open",
				"issue_type":  "sca",
				"created_at":  daysAgo(30 + i*5),
				"updated_at":  daysAgo(2 + i),
				"cwe":         []string{cve.CWE},
				"cve":         cve.ID,
				"coordinates": []map[string]interface{}{
					{
						"package": cve.Package,
						"version": cve.Version,
					},
				},
				"scan_item": map[string]interface{}{"id": repos[i%len(repos)].Name},
			},
		}
		issues = append(issues, item)
	}

	// SAST findings — correlated with sharedSAST
	for i, sast := range sharedSAST {
		status := "open"
		if i%3 == 0 {
			status = "resolved"
		}
		item := map[string]interface{}{
			"id":   fmt.Sprintf("snyk-sast-%d", i),
			"type": "issue",
			"attributes": map[string]interface{}{
				"title":       sast.Title,
				"description": fmt.Sprintf("%s detected in %s", sast.Title, sast.File),
				"severity":    sast.Severity,
				"status":      status,
				"issue_type":  "sast",
				"created_at":  daysAgo(45 + i*3),
				"updated_at":  daysAgo(i),
				"cwe":         []string{sast.CWE},
				"coordinates": []map[string]interface{}{
					{
						"file":       sast.File,
						"line_start": sast.Line,
						"line_end":   sast.Line + 5,
					},
				},
				"scan_item": map[string]interface{}{"id": sast.Repo},
			},
		}
		issues = append(issues, item)
	}

	// Container findings
	containerCVEs := []struct {
		cve   string
		sev   string
		pkg   string
		asset string
	}{
		{"CVE-2024-1234", "critical", "log4j-core", "payment-service-prod"},
		{"CVE-2024-5678", "high", "express", "customer-api-prod"},
		{"CVE-2024-9012", "medium", "react-dom", "web-frontend-prod"},
	}
	for i, c := range containerCVEs {
		item := map[string]interface{}{
			"id":   fmt.Sprintf("snyk-container-%d", i),
			"type": "issue",
			"attributes": map[string]interface{}{
				"title":       fmt.Sprintf("%s in container image", c.cve),
				"description": fmt.Sprintf("Container image for %s contains %s", c.asset, c.cve),
				"severity":    c.sev,
				"status":      "open",
				"issue_type":  "container",
				"created_at":  daysAgo(20 + i*2),
				"updated_at":  daysAgo(i),
				"cve":         c.cve,
				"scan_item":   map[string]interface{}{"id": c.asset},
			},
		}
		issues = append(issues, item)
	}

	// IaC findings
	iacFindings := []struct {
		title    string
		sev      string
		cwe      string
		resource string
	}{
		{"S3 bucket lacks encryption at rest", "high", "CWE-311", "acme-customer-data"},
		{"Security group allows all inbound traffic", "critical", "CWE-284", "payment-service-prod-sg"},
		{"RDS instance has public access enabled", "critical", "CWE-284", "acme-prod-db"},
	}
	for i, iac := range iacFindings {
		item := map[string]interface{}{
			"id":   fmt.Sprintf("snyk-iac-%d", i),
			"type": "issue",
			"attributes": map[string]interface{}{
				"title":       iac.title,
				"description": fmt.Sprintf("Infrastructure as Code misconfiguration: %s", iac.title),
				"severity":    iac.sev,
				"status":      "open",
				"issue_type":  "iac",
				"created_at":  daysAgo(15 + i*4),
				"updated_at":  daysAgo(i),
				"cwe":         []string{iac.cwe},
				"scan_item":   map[string]interface{}{"id": "infra-terraform"},
			},
		}
		issues = append(issues, item)
	}

	payload := map[string]interface{}{
		"data": issues,
		"links": map[string]interface{}{
			"next": "",
		},
	}

	path := filepath.Join(root, "mock", "mockoon", "generated", "snyk.json")
	mustWrite(path, mustMarshal(payload))
}

// ---------------------------------------------------------------------------
// 2. SEMGREP
// ---------------------------------------------------------------------------

func genSemgrep(root string) {
	fmt.Println("[semgrep] generating...")

	var findings []map[string]interface{}
	for i, sast := range sharedSAST {
		status := "open"
		if i%3 == 0 {
			status = "fixed"
		}
		f := map[string]interface{}{
			"id":            fmt.Sprintf("semgrep-%d", i),
			"severity":      sast.Severity,
			"status":        status,
			"confidence":    "high",
			"created_at":    daysAgo(40 + i*3),
			"rule_name":     sast.Rule,
			"rule_message":  sast.Title,
			"line_of_code_url": fmt.Sprintf("https://github.com/acme-corp/%s/blob/main/%s#L%d", sast.Repo, sast.File, sast.Line),
			"location": map[string]interface{}{
				"file_path": sast.File,
				"line":      sast.Line,
				"column":    1,
			},
			"repository": map[string]interface{}{
				"name": sast.Repo,
				"url":  fmt.Sprintf("https://github.com/acme-corp/%s", sast.Repo),
			},
			"rule": map[string]interface{}{
				"category":  "security",
				"cwe_names": []string{strings.TrimPrefix(sast.CWE, "CWE-")},
			},
		}
		findings = append(findings, f)
	}

	// Add some Semgrep-specific supply chain findings
	scFindings := []struct {
		pkg      string
		version  string
		cve      string
		severity string
	}{
		{"lodash", "4.17.20", "CVE-2021-23337", "high"},
		{"axios", "0.21.0", "CVE-2021-3749", "medium"},
		{"minimist", "1.2.5", "CVE-2021-44906", "low"},
	}
	for i, sc := range scFindings {
		f := map[string]interface{}{
			"id":           fmt.Sprintf("semgrep-sc-%d", i),
			"severity":     sc.severity,
			"status":       "open",
			"confidence":   "high",
			"created_at":   daysAgo(25 + i*5),
			"rule_name":    "supply-chain-vuln",
			"rule_message": fmt.Sprintf("Known vulnerability %s in %s@%s", sc.cve, sc.pkg, sc.version),
			"location": map[string]interface{}{
				"file_path": fmt.Sprintf("%s/package-lock.json", repos[i%len(repos)].Name),
				"line":      100 + i*10,
				"column":    1,
			},
			"repository": map[string]interface{}{
				"name": repos[i%len(repos)].Name,
				"url":  repos[i%len(repos)].URL,
			},
			"rule": map[string]interface{}{
				"category":  "supply-chain",
				"cwe_names": []string{},
			},
		}
		findings = append(findings, f)
	}

	payload := map[string]interface{}{"findings": findings}
	path := filepath.Join(root, "mock", "mockoon", "generated", "semgrep.json")
	mustWrite(path, mustMarshal(payload))
}

// ---------------------------------------------------------------------------
// 3. STACKHAWK
// ---------------------------------------------------------------------------

func genStackhawk(root string) {
	fmt.Println("[stackhawk] generating...")

	var findings []map[string]interface{}
	pluginIDs := []string{"40012", "40014", "40016", "40018", "40020", "40022"}
	for i, dast := range sharedDAST {
		status := "NEW"
		if i%2 == 0 {
			status = "FALSE_POSITIVE"
		}
		f := map[string]interface{}{
			"pluginId":   pluginIDs[i%len(pluginIDs)],
			"pluginName": dast.Title,
			"category":   "Injection",
			"severity":   strings.Title(dast.Severity),
			"host":       dast.Host,
			"paths": []map[string]interface{}{
				{
					"path":    dast.Path,
					"method":  dast.Method,
					"status":  status,
					"pathURL": dast.Host + dast.Path,
				},
			},
			"totalCount": 1,
			"findingURL": fmt.Sprintf("https://app.stackhawk.com/scans/acme-%s/finding/%s", dast.Host, pluginIDs[i%len(pluginIDs)]),
		}
		findings = append(findings, f)
	}

	payload := map[string]interface{}{
		"service": "StackHawk",
		"scanCompleted": map[string]interface{}{
			"scan": map[string]interface{}{
				"id":          "acme-scan-001",
				"status":      "COMPLETED",
				"application": orgName,
			},
			"findings": findings,
		},
	}

	path := filepath.Join(root, "mock", "mockoon", "generated", "stackhawk.json")
	mustWrite(path, mustMarshal(payload))
}

// ---------------------------------------------------------------------------
// 4. WIZ
// ---------------------------------------------------------------------------

func genWiz(root string) {
	fmt.Println("[wiz] generating...")

	// Vulnerability findings
	var vulnNodes []map[string]interface{}
	for i, cve := range sharedCVEs {
		if cve.Package == "" {
			continue
		}
		asset := cloudAssets[i%len(cloudAssets)]
		node := map[string]interface{}{
			"id":                      fmt.Sprintf("wiz-vuln-%d", i),
			"name":                    cve.ID,
			"CVEDescription":          cve.Title,
			"CVSSSeverity":            strings.ToUpper(cve.Severity),
			"status":                  "OPEN",
			"description":             cve.Title,
			"remediation":             fmt.Sprintf("Upgrade %s to a patched version", cve.Package),
			"portalUrl":               fmt.Sprintf("https://app.wiz.io/findings/%s", cve.ID),
			"score":                   cve.CVSS,
			"vulnerabilityExternalId": cve.ID,
			"packageName":             cve.Package,
			"packageVersion":          cve.Version,
			"fixedVersion":            fmt.Sprintf("%s-patched", cve.Version),
			"exploitabilityScore":     cve.CVSS * 0.7,
			"impactScore":             cve.CVSS * 0.8,
			"createdAt":               daysAgo(30 + i*5),
			"updatedAt":               daysAgo(2 + i),
			"vulnerableAsset": map[string]interface{}{
				"id":            asset.ID,
				"type":          asset.Type,
				"name":          asset.Name,
				"region":        asset.Region,
				"cloudPlatform": asset.CloudPlatform,
				"providerUniqueId": asset.ID,
			},
		}
		vulnNodes = append(vulnNodes, node)
	}

	vulnPayload := map[string]interface{}{
		"data": map[string]interface{}{
			"vulnerabilityFindings": map[string]interface{}{
				"nodes": vulnNodes,
				"pageInfo": map[string]interface{}{
					"hasNextPage": false,
					"endCursor":   "",
				},
			},
		},
	}
	mustWrite(filepath.Join(root, "mock", "mockoon", "generated", "wiz_vulnerabilityFindings.json"), mustMarshal(vulnPayload))

	// Configuration findings
	var configNodes []map[string]interface{}
	for i, mc := range sharedMisconfigs {
		asset := cloudAssets[i%len(cloudAssets)]
		node := map[string]interface{}{
			"id":               fmt.Sprintf("wiz-config-%d", i),
			"severity":         strings.ToUpper(mc.Severity),
			"result":           "FAILED",
			"remediation":      fmt.Sprintf("Fix %s on %s", mc.Title, mc.Resource),
			"firstSeenAt":      daysAgo(60 + i*5),
			"frameworkName":    "CIS AWS",
			"frameworkVersion": "v1.5",
			"createdAt":        daysAgo(60 + i*5),
			"updatedAt":        daysAgo(i),
			"resource": map[string]interface{}{
				"id":     asset.ID,
				"name":   mc.Resource,
				"type":   mc.ResourceType,
				"region": awsRegion,
			},
			"rule": map[string]interface{}{
				"id":          mc.Rule,
				"name":        mc.Title,
				"description": mc.Title,
			},
		}
		configNodes = append(configNodes, node)
	}

	configPayload := map[string]interface{}{
		"data": map[string]interface{}{
			"configurationFindings": map[string]interface{}{
				"nodes": configNodes,
				"pageInfo": map[string]interface{}{
					"hasNextPage": false,
					"endCursor":   "",
				},
			},
		},
	}
	mustWrite(filepath.Join(root, "mock", "mockoon", "generated", "wiz_configurationFindings.json"), mustMarshal(configPayload))

	// Issues
	var issueNodes []map[string]interface{}
	issueData := []struct {
		title        string
		severity     string
		issueType    string
		resource     string
		resourceType string
	}{
		{"Unencrypted database snapshot", "HIGH", "DATA_PROTECTION", "acme-prod-db", "DATABASE"},
		{"Overly permissive IAM policy", "CRITICAL", "IAM", "process-payment-role", "IAM_ROLE"},
		{"Publicly exposed storage bucket", "CRITICAL", "EXPOSURE", "acme-public-assets", "BUCKET"},
		{"Missing MFA on root account", "HIGH", "IAM", "root", "IAM_USER"},
		{"Outdated SSL/TLS policy on load balancer", "MEDIUM", "NETWORK", "acme-lb-prod", "LOAD_BALANCER"},
	}
	for i, iss := range issueData {
		node := map[string]interface{}{
			"id":               fmt.Sprintf("wiz-issue-%d", i),
			"severity":         iss.severity,
			"status":           "OPEN",
			"createdAt":        daysAgo(50 + i*5),
			"updatedAt":        daysAgo(i),
			"issueType":        iss.issueType,
			"securityScore":    75.0 - float64(i)*5,
			"slaDays":          30,
			"slaRemainingDays": 15 - i,
			"remediation":      fmt.Sprintf("Address %s on %s", iss.title, iss.resource),
			"control": map[string]interface{}{
				"id":          fmt.Sprintf("ctrl-%d", i),
				"name":        iss.title,
				"description": iss.title,
			},
			"project": map[string]interface{}{
				"id":   "acme-prod-project",
				"name": "acme-prod",
			},
			"resource": map[string]interface{}{
				"id":     fmt.Sprintf("res-%d", i),
				"name":   iss.resource,
				"type":   iss.resourceType,
				"region": awsRegion,
			},
		}
		issueNodes = append(issueNodes, node)
	}

	issuePayload := map[string]interface{}{
		"data": map[string]interface{}{
			"issues": map[string]interface{}{
				"nodes": issueNodes,
				"pageInfo": map[string]interface{}{
					"hasNextPage": false,
					"endCursor":   "",
				},
			},
		},
	}
	mustWrite(filepath.Join(root, "mock", "mockoon", "generated", "wiz_issues.json"), mustMarshal(issuePayload))
}

// ---------------------------------------------------------------------------
// 5. GITGUARDIAN
// ---------------------------------------------------------------------------

func genGitGuardian(root string) {
	fmt.Println("[gitguardian] generating...")

	var incidents []map[string]interface{}
	for i, secret := range sharedSecrets {
		status := "TRIGGERED"
		if i%2 == 0 {
			status = "RESOLVED"
		}
		inc := map[string]interface{}{
			"id": i + 1,
			"date": daysAgo(20 + i*3),
			"detector": map[string]interface{}{
				"name":        secret.Type,
				"display_name": secret.DisplayName,
				"nature":        "specific",
				"family":        "api",
			},
			"severity": "high",
			"status":   status,
			"occurrences": []map[string]interface{}{
				{
					"source": map[string]interface{}{
						"id":        i + 100,
						"type":      "github",
						"url":       fmt.Sprintf("https://github.com/acme-corp/%s", secret.Repo),
						"full_name": fmt.Sprintf("acme-corp/%s", secret.Repo),
					},
					"file_path":   secret.File,
					"line_start":  secret.LineStart,
					"line_end":    secret.LineEnd,
					"commit_sha":  fmt.Sprintf("abc%ddef1234567890abcdef1234567890abcd", i),
					"author_name": "dev-team@acme.com",
					"presence":    "present",
				},
			},
		}
		incidents = append(incidents, inc)
	}

	payload := map[string]interface{}{
		"incidents": incidents,
		"cursor":    "",
	}

	path := filepath.Join(root, "mock", "mockoon", "generated", "gitguardian.json")
	mustWrite(path, mustMarshal(payload))
}

// ---------------------------------------------------------------------------
// 6. AIKIDO
// ---------------------------------------------------------------------------

func genAikido(root string) {
	fmt.Println("[aikido] generating...")

	var issues []map[string]interface{}

	// CVE-based issues
	for i, cve := range sharedCVEs {
		if cve.Package == "" {
			continue
		}
		status := "open"
		if i%3 == 0 {
			status = "closed"
		}
		iss := map[string]interface{}{
			"id":                fmt.Sprintf("ak-%d", i),
			"rule":              cve.Title,
			"rule_id":           cve.CWE,
			"status":            status,
			"severity":          cve.Severity,
			"severity_score":    cve.CVSS,
			"cve_id":            cve.ID,
			"cwe_classes":       []string{cve.CWE},
			"first_detected_at": daysAgo(35 + i*5),
			"closed_at":         "",
			"affected_package":  cve.Package,
			"affected_file":     fmt.Sprintf("%s/package.json", repos[i%len(repos)].Name),
			"start_line":        10 + i*3,
		}
		if status == "closed" {
			iss["closed_at"] = daysAgo(5 + i)
		}
		issues = append(issues, iss)
	}

	// SAST issues
	for i, sast := range sharedSAST {
		status := "open"
		if i%4 == 0 {
			status = "closed"
		}
		iss := map[string]interface{}{
			"id":                fmt.Sprintf("ak-sast-%d", i),
			"rule":              sast.Title,
			"rule_id":           sast.CWE,
			"status":            status,
			"severity":          sast.Severity,
			"severity_score":    8.0 - float64(i),
			"cve_id":            "",
			"cwe_classes":       []string{sast.CWE},
			"first_detected_at": daysAgo(40 + i*3),
			"closed_at":         "",
			"affected_package":  "",
			"affected_file":     sast.File,
			"start_line":        sast.Line,
		}
		if status == "closed" {
			iss["closed_at"] = daysAgo(3 + i)
		}
		issues = append(issues, iss)
	}

	payload := map[string]interface{}{"issues": issues}

	// Update inline body in environment file
	envPath := filepath.Join(root, "mock", "mockoon", "environments", "aikido.json")
	updateInlineBody(envPath, "issues/export", string(mustMarshal(payload)))
}

// ---------------------------------------------------------------------------
// 7. CORGEA
// ---------------------------------------------------------------------------

func genCorgea(root string) {
	fmt.Println("[corgea] generating...")

	// SAST issues
	var sastIssues []map[string]interface{}
	for i, sast := range sharedSAST {
		status := "open"
		if i%3 == 0 {
			status = "fixed"
		}
		iss := map[string]interface{}{
			"id":     fmt.Sprintf("corgea-sast-%d", i),
			"status": status,
			"urgency": sast.Severity,
			"created_at": daysAgo(40 + i*3),
			"classification": map[string]interface{}{
				"name": sast.Title,
			},
			"location": map[string]interface{}{
				"file":        sast.File,
				"line_number": sast.Line,
			},
		}
		sastIssues = append(sastIssues, iss)
	}

	sastPayload := map[string]interface{}{
		"issues": sastIssues,
		"total":  len(sastIssues),
	}

	// SCA issues
	var scaIssues []map[string]interface{}
	for i, cve := range sharedCVEs {
		if cve.Package == "" {
			continue
		}
		status := "open"
		if i%2 == 0 {
			status = "fixed"
		}
		iss := map[string]interface{}{
			"id":       fmt.Sprintf("corgea-sca-%d", i),
			"severity": cve.Severity,
			"status":   status,
			"cve":      cve.ID,
			"created_at": daysAgo(30 + i*5),
			"package": map[string]interface{}{
				"name":      cve.Package,
				"version":   cve.Version,
				"ecosystem": cve.Ecosystem,
			},
		}
		scaIssues = append(scaIssues, iss)
	}

	scaPayload := map[string]interface{}{
		"issues": scaIssues,
		"total":  len(scaIssues),
	}

	// Update environment file
	envPath := filepath.Join(root, "mock", "mockoon", "environments", "corgea.json")
	updateInlineBody(envPath, "issues", string(mustMarshal(sastPayload)))
	updateInlineBody(envPath, "issues/sca", string(mustMarshal(scaPayload)))
}

// ---------------------------------------------------------------------------
// 8. DETECTIFY
// ---------------------------------------------------------------------------

func genDetectify(root string) {
	fmt.Println("[detectify] generating...")

	breaches := []map[string]interface{}{
		{
			"id":              "det-breach-1",
			"policy_id":       "policy-exposed-admin",
			"policy_name":     "Exposed admin panel",
			"asset_id":        "asset-admin-acme",
			"asset_name":      "admin.acme.com",
			"severity":        "HIGH",
			"active":          true,
			"status":          "NEW",
			"status_updated_at": daysAgo(10),
			"first_seen_at":   daysAgo(10),
		},
		{
			"id":              "det-breach-2",
			"policy_id":       "policy-open-directory",
			"policy_name":     "Open directory listing",
			"asset_id":        "asset-app-acme",
			"asset_name":      "app.acme.com",
			"severity":        "MEDIUM",
			"active":          true,
			"status":          "NEW",
			"status_updated_at": daysAgo(15),
			"first_seen_at":   daysAgo(15),
		},
		{
			"id":              "det-breach-3",
			"policy_id":       "policy-missing-headers",
			"policy_name":     "Missing security headers",
			"asset_id":        "asset-api-acme",
			"asset_name":      "api.acme.com",
			"severity":        "LOW",
			"active":          true,
			"status":          "REGRESSION",
			"status_updated_at": daysAgo(5),
			"first_seen_at":   daysAgo(30),
		},
		{
			"id":              "det-breach-4",
			"policy_id":       "policy-ssl-misconfig",
			"policy_name":     "SSL/TLS misconfiguration",
			"asset_id":        "asset-api-acme",
			"asset_name":      "api.acme.com",
			"severity":        "CRITICAL",
			"active":          true,
			"status":          "NEW",
			"status_updated_at": daysAgo(2),
			"first_seen_at":   daysAgo(2),
		},
		{
			"id":              "det-breach-5",
			"policy_id":       "policy-subdomain-takeover",
			"policy_name":     "Subdomain takeover possible",
			"asset_id":        "asset-staging-acme",
			"asset_name":      "staging.acme.com",
			"severity":        "HIGH",
			"active":          true,
			"status":          "NEW",
			"status_updated_at": daysAgo(7),
			"first_seen_at":   daysAgo(7),
		},
	}

	payload := map[string]interface{}{
		"items": breaches,
	}

	envPath := filepath.Join(root, "mock", "mockoon", "environments", "detectify.json")
	updateInlineBody(envPath, "rest/v3/breaches", string(mustMarshal(payload)))
}

// ---------------------------------------------------------------------------
// 9. PROBELY
// ---------------------------------------------------------------------------

func genProbely(root string) {
	fmt.Println("[probely] generating...")

	findings := []map[string]interface{}{
		{
			"id":     "probely-xss-1",
			"url":    "https://app.acme.com/profile",
			"method": "get",
			"severity": 30,
			"state":  "open",
			"cvss_score": 6.5,
			"last_found": daysAgo(5),
			"definition": map[string]interface{}{
				"name":   "Cross-Site Scripting (XSS)",
				"cwe_id": "79",
			},
		},
		{
			"id":     "probely-sqli-1",
			"url":    "https://api.acme.com/v1/orders",
			"method": "post",
			"severity": 30,
			"state":  "open",
			"cvss_score": 8.2,
			"last_found": daysAgo(3),
			"definition": map[string]interface{}{
				"name":   "SQL Injection",
				"cwe_id": "89",
			},
		},
		{
			"id":     "probely-info-1",
			"url":    "https://api.acme.com/v1/health",
			"method": "get",
			"severity": 10,
			"state":  "open",
			"cvss_score": 3.2,
			"last_found": daysAgo(8),
			"definition": map[string]interface{}{
				"name":   "Information Disclosure",
				"cwe_id": "200",
			},
		},
		{
			"id":     "probely-csrf-1",
			"url":    "https://app.acme.com/checkout",
			"method": "post",
			"severity": 20,
			"state":  "open",
			"cvss_score": 5.3,
			"last_found": daysAgo(6),
			"definition": map[string]interface{}{
				"name":   "Missing CSRF Protection",
				"cwe_id": "352",
			},
		},
		{
			"id":     "probely-auth-1",
			"url":    "https://admin.acme.com/users",
			"method": "get",
			"severity": 40,
			"state":  "open",
			"cvss_score": 9.1,
			"last_found": daysAgo(2),
			"definition": map[string]interface{}{
				"name":   "Missing Authentication",
				"cwe_id": "306",
			},
		},
	}

	payload := map[string]interface{}{
		"count":   len(findings),
		"results": findings,
	}

	envPath := filepath.Join(root, "mock", "mockoon", "environments", "probely.json")
	updateInlineBody(envPath, "findings/", string(mustMarshal(payload)))
}

// ---------------------------------------------------------------------------
// 10. SOCKET
// ---------------------------------------------------------------------------

func genSocket(root string) {
	fmt.Println("[socket] generating...")

	alerts := []map[string]interface{}{
		{
			"key":      "socket-cve-lodash",
			"type":     "cve",
			"title":    "CVE-2024-1234 in lodash",
			"severity": "critical",
			"status":   "open",
			"createdAt": daysAgo(20),
			"vulnerability": map[string]interface{}{
				"cveId":    "CVE-2024-1234",
				"cweIds":   []string{"CWE-502"},
				"cvssScore": 9.8,
			},
			"locations": []map[string]interface{}{
				{
					"artifact": map[string]interface{}{
						"name":    "lodash",
						"version": "4.17.20",
					},
				},
			},
		},
		{
			"key":      "socket-cve-express",
			"type":     "cve",
			"title":    "CVE-2024-5678 in express",
			"severity": "high",
			"status":   "open",
			"createdAt": daysAgo(25),
			"vulnerability": map[string]interface{}{
				"cveId":    "CVE-2024-5678",
				"cweIds":   []string{"CWE-89"},
				"cvssScore": 8.2,
			},
			"locations": []map[string]interface{}{
				{
					"artifact": map[string]interface{}{
						"name":    "express",
						"version": "4.18.1",
					},
				},
			},
		},
		{
			"key":      "socket-malicious",
			"type":     "malware",
			"title":    "Potentially malicious package detected",
			"severity": "critical",
			"status":   "open",
			"createdAt": daysAgo(10),
			"vulnerability": map[string]interface{}{
				"cveId":    "",
				"cweIds":   []string{},
				"cvssScore": 0,
			},
			"locations": []map[string]interface{}{
				{
					"artifact": map[string]interface{}{
						"name":    "suspicious-pkg",
						"version": "1.0.0",
					},
				},
			},
		},
		{
			"key":      "socket-outdated",
			"type":     "outdated",
			"title":    "Outdated dependency with known vulnerabilities",
			"severity": "medium",
			"status":   "open",
			"createdAt": daysAgo(30),
			"vulnerability": map[string]interface{}{
				"cveId":    "CVE-2024-9012",
				"cweIds":   []string{"CWE-79"},
				"cvssScore": 6.5,
			},
			"locations": []map[string]interface{}{
				{
					"artifact": map[string]interface{}{
						"name":    "react-dom",
						"version": "17.0.1",
					},
				},
			},
		},
	}

	payload := map[string]interface{}{
		"items":     alerts,
		"endCursor": "",
	}

	envPath := filepath.Join(root, "mock", "mockoon", "environments", "socket.json")
	updateInlineBody(envPath, "orgs/demo/alerts", string(mustMarshal(payload)))
}

// ---------------------------------------------------------------------------
// 11. CLOUDFLARE WAF
// ---------------------------------------------------------------------------

func genCloudflareWAF(root string) {
	fmt.Println("[cloudflare_waf] generating...")

	var events []map[string]interface{}
	for i, waf := range sharedWAF {
		events = append(events, map[string]interface{}{
			"action":                  waf.Action,
			"source":                  "waf",
			"rule_name":               waf.Rule,
			"clientRequestHTTPMethod": waf.Method,
			"clientRequestHTTPHost":   waf.Host,
			"clientRequestPath":       waf.Path,
			"clientRequestQuery":      "",
			"datetime":                daysAgo(i),
			"country":                 "US",
			"user_agent":              "Mozilla/5.0 (compatible; SecurityScanner/1.0)",
		})
	}

	payload := map[string]interface{}{
		"data": map[string]interface{}{
			"viewer": map[string]interface{}{
				"zones": []map[string]interface{}{
					{
						"firewallEventsAdaptive": events,
					},
				},
			},
		},
	}

	envPath := filepath.Join(root, "mock", "mockoon", "environments", "cloudflare_waf.json")
	updateInlineBody(envPath, "graphql", string(mustMarshal(payload)))
}

// ---------------------------------------------------------------------------
// 12. WALLARM
// ---------------------------------------------------------------------------

func genWallarm(root string) {
	fmt.Println("[wallarm] generating...")

	attackTypes := []string{"sqli", "xss", "ptrav", "rce", "lfi"}
	payload := map[string]interface{}{
		"attackid":   []interface{}{},
		"type":       []string{},
		"domain":     []string{},
		"path":       []string{},
		"method":     []string{},
		"threat":     []interface{}{},
		"first_time": []interface{}{},
		"last_time":  []interface{}{},
	}

	for i, waf := range sharedWAF {
		payload["attackid"] = append(payload["attackid"].([]interface{}), fmt.Sprintf("wallarm-attack-%d", i))
		payload["type"] = append(payload["type"].([]string), attackTypes[i%len(attackTypes)])
		payload["domain"] = append(payload["domain"].([]string), waf.Host)
		payload["path"] = append(payload["path"].([]string), waf.Path)
		payload["method"] = append(payload["method"].([]string), waf.Method)
		payload["threat"] = append(payload["threat"].([]interface{}), 7.5-float64(i))
		payload["first_time"] = append(payload["first_time"].([]interface{}), time.Now().UTC().Add(-time.Duration(24+i)*time.Hour).Unix())
		payload["last_time"] = append(payload["last_time"].([]interface{}), time.Now().UTC().Add(-time.Duration(i)*time.Hour).Unix())
	}

	envPath := filepath.Join(root, "mock", "mockoon", "environments", "wallarm.json")
	updateInlineBody(envPath, "v1/objects/attack", string(mustMarshal(payload)))
}

// ---------------------------------------------------------------------------
// 13. BARRACUDA WAAS
// ---------------------------------------------------------------------------

func genBarracudaWaaS(root string) {
	fmt.Println("[barracuda_waas] generating...")

	logs := []map[string]interface{}{
		{
			"UniqueID":   "barr-001",
			"Severity":   "High",
			"AttackType": "SQL Injection",
			"URL":        "https://api.acme.com/api/v1/orders",
			"Method":     "POST",
			"RuleID":     "rule-sqli",
			"Action":     "Block",
			"ClientIP":   "192.168.1.100",
		},
		{
			"UniqueID":   "barr-002",
			"Severity":   "Medium",
			"AttackType": "Cross-Site Scripting",
			"URL":        "https://app.acme.com/profile",
			"Method":     "GET",
			"RuleID":     "rule-xss",
			"Action":     "Block",
			"ClientIP":   "192.168.1.101",
		},
		{
			"UniqueID":   "barr-003",
			"Severity":   "High",
			"AttackType": "Path Traversal",
			"URL":        "https://api.acme.com/api/v1/files/download",
			"Method":     "GET",
			"RuleID":     "rule-traversal",
			"Action":     "Block",
			"ClientIP":   "192.168.1.102",
		},
		{
			"UniqueID":   "barr-004",
			"Severity":   "Critical",
			"AttackType": "Remote Code Execution",
			"URL":        "https://admin.acme.com/admin/users",
			"Method":     "GET",
			"RuleID":     "rule-rce",
			"Action":     "Block",
			"ClientIP":   "192.168.1.103",
		},
		{
			"UniqueID":   "barr-005",
			"Severity":   "Low",
			"AttackType": "Information Disclosure",
			"URL":        "https://api.acme.com/api/v1/health",
			"Method":     "GET",
			"RuleID":     "rule-info",
			"Action":     "Log",
			"ClientIP":   "192.168.1.104",
		},
	}

	payload := map[string]interface{}{
		"items": logs,
	}

	envPath := filepath.Join(root, "mock", "mockoon", "environments", "barracuda_waas.json")
	updateInlineBody(envPath, "applications/demo/logs/", string(mustMarshal(payload)))
}

// ---------------------------------------------------------------------------
// 14. BLACKDUCK
// ---------------------------------------------------------------------------

func genBlackduck(root string) {
	fmt.Println("[blackduck] generating...")

	columns := map[string]interface{}{
		"columns": []map[string]interface{}{
			{"id": "cid", "name": "CID", "label": "CID"},
			{"id": "checker", "name": "Checker", "label": "Checker"},
			{"id": "displayImpact", "name": "DisplayImpact", "label": "Impact"},
			{"id": "displayComponent", "name": "DisplayComponent", "label": "Component"},
			{"id": "status", "name": "Status", "label": "Status"},
		},
	}

	var rows [][]interface{}
	checkerNames := []string{"BUFFER_OVERFLOW", "NULL_POINTER", "RESOURCE_LEAK", "INTEGER_OVERFLOW", "UNINITIALIZED_VAR"}
	for i := 0; i < 5; i++ {
		severity := "High"
		if i%2 == 0 {
			severity = "Medium"
		}
		rows = append(rows, []interface{}{
			fmt.Sprintf("bd-%d", i),
			checkerNames[i],
			severity,
			fmt.Sprintf("payment-service/src/%s.c", checkerNames[i]),
			"open",
		})
	}

	searchPayload := map[string]interface{}{
		"columns": []string{"cid", "checker", "displayImpact", "displayComponent", "status"},
		"rows":    rows,
	}

	envPath := filepath.Join(root, "mock", "mockoon", "environments", "blackduck.json")
	updateInlineBody(envPath, "issues/columns", string(mustMarshal(columns)))
	updateInlineBody(envPath, "issues/search", string(mustMarshal(searchPayload)))
}

// ---------------------------------------------------------------------------
// 15. TENABLE ASM
// ---------------------------------------------------------------------------

func genTenableASM(root string) {
	fmt.Println("[tenable_asm] generating...")

	assets := []map[string]interface{}{
		{"hash": "asset-001", "bd.ip_address": "10.0.1.10", "bd.domain": "api.acme.com", "bd.severity_ranking": 4, "bd.tenable_was_findings": 3, "wpscan.vulnerabilities": 2},
		{"hash": "asset-002", "bd.ip_address": "10.0.1.11", "bd.domain": "app.acme.com", "bd.severity_ranking": 3, "bd.tenable_was_findings": 2, "wpscan.vulnerabilities": 1},
		{"hash": "asset-003", "bd.ip_address": "10.0.1.12", "bd.domain": "admin.acme.com", "bd.severity_ranking": 5, "bd.tenable_was_findings": 4, "wpscan.vulnerabilities": 3},
		{"hash": "asset-004", "bd.ip_address": "10.0.1.13", "bd.domain": "staging.acme.com", "bd.severity_ranking": 2, "bd.tenable_was_findings": 1, "wpscan.vulnerabilities": 0},
		{"hash": "asset-005", "bd.ip_address": "10.0.1.14", "bd.domain": "docs.acme.com", "bd.severity_ranking": 1, "bd.tenable_was_findings": 0, "wpscan.vulnerabilities": 0},
	}

	payload := map[string]interface{}{
		"assets": assets,
		"total":  float64(len(assets)),
	}

	envPath := filepath.Join(root, "mock", "mockoon", "environments", "tenable_asm.json")
	updateInlineBody(envPath, "inventory", string(mustMarshal(payload)))
}

// ---------------------------------------------------------------------------
// 16. TENABLE IDENTITY
// ---------------------------------------------------------------------------

func genTenableIdentity(root string) {
	fmt.Println("[tenable_identity] generating...")

	deviances := []map[string]interface{}{
		{
			"id":         1,
			"checkerId":  101,
			"profileId":  1,
			"adObjectId": 1001,
			"eventDate":  daysAgo(10),
			"description": map[string]interface{}{
				"template":     "Weak password policy: minimum length is {minLength}",
				"replacements": map[string]interface{}{"minLength": "6"},
			},
			"attributes": []map[string]interface{}{
				{"name": "policy_name", "value": "Default Domain Policy"},
				{"name": "min_length", "value": "6"},
			},
		},
		{
			"id":         2,
			"checkerId":  102,
			"profileId":  1,
			"adObjectId": 1002,
			"eventDate":  daysAgo(15),
			"description": map[string]interface{}{
				"template":     "Account {account} has password never expires",
				"replacements": map[string]interface{}{"account": "svc-payment-api"},
			},
			"attributes": []map[string]interface{}{
				{"name": "account", "value": "svc-payment-api"},
				{"name": "domain", "value": "acme.local"},
			},
		},
		{
			"id":         3,
			"checkerId":  103,
			"profileId":  1,
			"adObjectId": 1003,
			"eventDate":  daysAgo(5),
			"description": map[string]interface{}{
				"template":     "Dormant account: {account} has not logged in for {days} days",
				"replacements": map[string]interface{}{"account": "admin@acme.local", "days": "90"},
			},
			"attributes": []map[string]interface{}{
				{"name": "account", "value": "admin@acme.local"},
				{"name": "days", "value": "90"},
			},
		},
	}

	attacks := []map[string]interface{}{
		{
			"id":          1,
			"attackTypeId": 201,
			"directoryId":  1,
			"dc":           "dc1.acme.local",
			"date":         daysAgo(3),
			"isClosed":     false,
			"vector":       map[string]interface{}{"template": "Kerberoasting attack detected from {source}"},
			"source":       map[string]interface{}{"ip": "10.0.2.50", "hostname": "attacker-pc", "type": "workstation"},
			"destination":  map[string]interface{}{"ip": "10.0.1.5", "hostname": "dc1.acme.local", "type": "domain_controller"},
		},
		{
			"id":          2,
			"attackTypeId": 202,
			"directoryId":  1,
			"dc":           "dc1.acme.local",
			"date":         daysAgo(7),
			"isClosed":     true,
			"vector":       map[string]interface{}{"template": "Brute force login attempt against {account}"},
			"source":       map[string]interface{}{"ip": "192.168.100.10", "hostname": "external-host", "type": "unknown"},
			"destination":  map[string]interface{}{"ip": "10.0.1.5", "hostname": "dc1.acme.local", "type": "domain_controller"},
		},
	}

	deviancePayload := map[string]interface{}{"_embedded": map[string]interface{}{"deviance": deviances}}
	attackPayload := map[string]interface{}{"attacks": attacks}

	envPath := filepath.Join(root, "mock", "mockoon", "environments", "tenable_identity.json")
	updateInlineBody(envPath, "api/deviances/changed", string(mustMarshal(deviancePayload)))
	updateInlineBody(envPath, "api/profiles/1/attacks", string(mustMarshal(attackPayload)))
}

// ---------------------------------------------------------------------------
// 17. TENABLE VM
// ---------------------------------------------------------------------------

func genTenableVM(root string) {
	fmt.Println("[tenable_vm] generating...")

	exportPayload := map[string]interface{}{"export_uuid": "mock-export-001"}
	statusPayload := map[string]interface{}{
		"uuid":             "mock-export-001",
		"status":           "FINISHED",
		"chunks_available": []int{0},
	}

	vulns := []map[string]interface{}{
		{
			"finding_id": "tenable-vuln-001",
			"state":      "OPEN",
			"severity":   "4",
			"first_found": daysAgo(30),
			"last_found":  daysAgo(2),
			"plugin": map[string]interface{}{
				"id":   10001,
				"name": "CVE-2024-1234: Log4j RCE",
				"cve":  []string{"CVE-2024-1234"},
			},
			"asset": map[string]interface{}{
				"uuid":     "asset-payment-001",
				"ipv4":     "10.0.1.10",
				"fqdn":     "payment-service-prod.acme.local",
				"hostname": "payment-service-prod",
			},
		},
		{
			"finding_id": "tenable-vuln-002",
			"state":      "OPEN",
			"severity":   "3",
			"first_found": daysAgo(45),
			"last_found":  daysAgo(5),
			"plugin": map[string]interface{}{
				"id":   10002,
				"name": "SSL Certificate Expired",
				"cve":  []string{},
			},
			"asset": map[string]interface{}{
				"uuid":     "asset-api-001",
				"ipv4":     "10.0.1.11",
				"fqdn":     "api.acme.com",
				"hostname": "api.acme.com",
			},
		},
		{
			"finding_id": "tenable-vuln-003",
			"state":      "OPEN",
			"severity":   "4",
			"first_found": daysAgo(20),
			"last_found":  daysAgo(1),
			"plugin": map[string]interface{}{
				"id":   10003,
				"name": "Missing Critical Patch - MS24-001",
				"cve":  []string{"CVE-2024-9999"},
			},
			"asset": map[string]interface{}{
				"uuid":     "asset-db-001",
				"ipv4":     "10.0.1.20",
				"fqdn":     "acme-prod-db.acme.local",
				"hostname": "acme-prod-db",
			},
		},
		{
			"finding_id": "tenable-vuln-004",
			"state":      "OPEN",
			"severity":   "2",
			"first_found": daysAgo(60),
			"last_found":  daysAgo(10),
			"plugin": map[string]interface{}{
				"id":   10004,
				"name": "Telnet Service Detected",
				"cve":  []string{},
			},
			"asset": map[string]interface{}{
				"uuid":     "asset-frontend-001",
				"ipv4":     "10.0.1.12",
				"fqdn":     "web-frontend-prod.acme.local",
				"hostname": "web-frontend-prod",
			},
		},
		{
			"finding_id": "tenable-vuln-005",
			"state":      "OPEN",
			"severity":   "5",
			"first_found": daysAgo(15),
			"last_found":  daysAgo(15),
			"plugin": map[string]interface{}{
				"id":   10005,
				"name": "Remote Code Execution in Apache Struts",
				"cve":  []string{"CVE-2024-8888"},
			},
			"asset": map[string]interface{}{
				"uuid":     "asset-customer-001",
				"ipv4":     "10.0.1.13",
				"fqdn":     "customer-api-prod.acme.local",
				"hostname": "customer-api-prod",
			},
		},
	}

	// Tenable VM chunk is a raw array, not wrapped in an object
	chunkPayload := vulns

	envPath := filepath.Join(root, "mock", "mockoon", "environments", "tenable_vm.json")
	updateInlineBody(envPath, "vulns/export", string(mustMarshal(exportPayload)))
	updateInlineBody(envPath, "vulns/export/mock-export-1/status", string(mustMarshal(statusPayload)))
	updateInlineBody(envPath, "vulns/export/mock-export-1/chunks/0", string(mustMarshal(chunkPayload)))
}

// ---------------------------------------------------------------------------
// 18. TRIVY
// ---------------------------------------------------------------------------

func genTrivy(root string) {
	fmt.Println("[trivy] generating...")

	report := map[string]interface{}{
		"SchemaVersion": 2,
		"CreatedAt":     nowRFC3339(),
		"ArtifactName":  "acme-corp/payment-service:latest",
		"ArtifactType":  "container_image",
		"Results": []map[string]interface{}{
			{
				"Target": "acme-corp/payment-service:latest (debian 11.6)",
				"Class":  "os-pkgs",
				"Type":   "debian",
				"Vulnerabilities": []map[string]interface{}{
					{
						"VulnerabilityID":  "CVE-2024-1234",
						"PkgName":          "log4j-core",
						"InstalledVersion": "2.14.0",
						"FixedVersion":     "2.17.1",
						"Severity":         "CRITICAL",
						"Title":            "Log4j RCE vulnerability",
						"Description":      "A remote code execution vulnerability exists in Apache Log4j",
						"CweIDs":           []string{"CWE-502"},
						"PrimaryURL":       "https://nvd.nist.gov/vuln/detail/CVE-2024-1234",
					},
					{
						"VulnerabilityID":  "CVE-2024-5678",
						"PkgName":          "express",
						"InstalledVersion": "4.18.1",
						"FixedVersion":     "4.18.3",
						"Severity":         "HIGH",
						"Title":            "SQL Injection in Express.js",
						"Description":      "Query parser vulnerability allows SQL injection",
						"CweIDs":           []string{"CWE-89"},
						"PrimaryURL":       "https://nvd.nist.gov/vuln/detail/CVE-2024-5678",
					},
				},
			},
			{
				"Target": "infra-terraform/main.tf",
				"Class":  "config",
				"Type":   "terraform",
				"Misconfigurations": []map[string]interface{}{
					{
						"ID":          "AVD-AWS-0089",
						"Title":       "S3 bucket allows public read access",
						"Description": "The S3 bucket acme-public-assets has a bucket policy that allows public read access",
						"Severity":    "CRITICAL",
						"Resolution":  "Remove the public read policy from the S3 bucket",
						"PrimaryURL":  "https://avd.aquasec.com/misconfig/avd-aws-0089",
					},
					{
						"ID":          "AVD-AWS-0090",
						"Title":       "RDS database not encrypted at rest",
						"Description": "The RDS instance acme-prod-db does not have encryption enabled",
						"Severity":    "HIGH",
						"Resolution":  "Enable encryption at rest for the RDS instance",
						"PrimaryURL":  "https://avd.aquasec.com/misconfig/avd-aws-0090",
					},
				},
			},
		},
	}

	path := filepath.Join(root, "mock", "reports", "trivy-report.json")
	mustWrite(path, mustMarshal(report))
}

// ---------------------------------------------------------------------------
// 19. SARIF
// ---------------------------------------------------------------------------

func genSARIF(root string) {
	fmt.Println("[sarif] generating...")

	report := map[string]interface{}{
		"runs": []map[string]interface{}{
			{
				"tool": map[string]interface{}{
					"driver": map[string]interface{}{
						"name": "codeql",
						"rules": []map[string]interface{}{
							{
								"id": "cs/sql-injection",
								"relationships": []map[string]interface{}{
									{"target": map[string]interface{}{"id": "CWE-89"}},
								},
							},
							{
								"id": "js/xss",
								"relationships": []map[string]interface{}{
									{"target": map[string]interface{}{"id": "CWE-79"}},
								},
							},
							{
								"id": "go/hardcoded-credentials",
								"relationships": []map[string]interface{}{
									{"target": map[string]interface{}{"id": "CWE-798"}},
								},
							},
						},
					},
				},
				"results": []map[string]interface{}{
					{
						"ruleId": "cs/sql-injection",
						"message": map[string]interface{}{"text": "User-controlled data is used in a SQL query without parameterization"},
						"level":  "error",
						"locations": []map[string]interface{}{
							{
								"physicalLocation": map[string]interface{}{
									"artifactLocation": map[string]interface{}{"uri": "payment-service/internal/db/queries.go"},
									"region":           map[string]interface{}{"startLine": 42, "endLine": 47},
								},
							},
						},
					},
					{
						"ruleId": "js/xss",
						"message": map[string]interface{}{"text": "User input is rendered directly into HTML without escaping"},
						"level":  "warning",
						"locations": []map[string]interface{}{
							{
								"physicalLocation": map[string]interface{}{
									"artifactLocation": map[string]interface{}{"uri": "web-frontend/src/components/UserProfile.jsx"},
									"region":           map[string]interface{}{"startLine": 87, "endLine": 92},
								},
							},
						},
					},
					{
						"ruleId": "go/hardcoded-credentials",
						"message": map[string]interface{}{"text": "Hardcoded database password detected in source code"},
						"level":  "error",
						"locations": []map[string]interface{}{
							{
								"physicalLocation": map[string]interface{}{
									"artifactLocation": map[string]interface{}{"uri": "customer-api/config/database.js"},
									"region":           map[string]interface{}{"startLine": 15, "endLine": 15},
								},
							},
						},
					},
				},
			},
		},
	}

	path := filepath.Join(root, "mock", "reports", "sarif-report.json")
	mustWrite(path, mustMarshal(report))
}

// ---------------------------------------------------------------------------
// 20. GENERIC
// ---------------------------------------------------------------------------

func genGeneric(root string) {
	fmt.Println("[generic] generating...")

	items := []map[string]interface{}{
		{
			"id":        "generic-001",
			"title":     "SQL Injection in payment API",
			"severity":  "high",
			"status":    "open",
			"cve":       "CVE-2024-5678",
			"cwe":       "CWE-89",
			"asset":     "https://api.acme.com/v1/orders",
			"package":   "express",
			"version":   "4.18.1",
			"ecosystem": "npm",
		},
		{
			"id":        "generic-002",
			"title":     "Cross-site scripting in user profile",
			"severity":  "medium",
			"status":    "open",
			"cve":       "CVE-2024-9012",
			"cwe":       "CWE-79",
			"asset":     "https://app.acme.com/profile",
			"package":   "react-dom",
			"version":   "17.0.1",
			"ecosystem": "npm",
		},
		{
			"id":        "generic-003",
			"title":     "Log4j RCE vulnerability",
			"severity":  "critical",
			"status":    "open",
			"cve":       "CVE-2024-1234",
			"cwe":       "CWE-502",
			"asset":     "payment-service-prod",
			"package":   "log4j-core",
			"version":   "2.14.0",
			"ecosystem": "maven",
		},
		{
			"id":       "generic-004",
			"title":    "Missing authentication on admin endpoint",
			"severity": "critical",
			"status":   "open",
			"cve":      "",
			"cwe":      "CWE-306",
			"asset":    "https://admin.acme.com/users",
		},
		{
			"id":       "generic-005",
			"title":    "Information disclosure via stack trace",
			"severity": "low",
			"status":   "open",
			"cve":      "",
			"cwe":      "CWE-200",
			"asset":    "https://api.acme.com/v1/health",
		},
	}

	payload := map[string]interface{}{
		"items": items,
		"next":  nil,
	}

	path := filepath.Join(root, "mock", "mockoon", "seed", "generic_vuln_list.json")
	mustWrite(path, mustMarshal(payload))
}

// ---------------------------------------------------------------------------
// 21. GITHUB
// ---------------------------------------------------------------------------

func genGitHub(root string) {
	fmt.Println("[github] generating...")

	// Dependabot alerts
	var dependabot []map[string]interface{}
	for i, cve := range sharedCVEs {
		if cve.Package == "" {
			continue
		}
		repo := repos[i%len(repos)]
		alert := map[string]interface{}{
			"number": i + 1,
			"state":  "open",
			"dependency": map[string]interface{}{
				"package": map[string]interface{}{"name": cve.Package},
			},
			"security_advisory": map[string]interface{}{
				"ghsa_id":     fmt.Sprintf("GHSA-%d", i),
				"cve_id":      cve.ID,
				"summary":     cve.Title,
				"description": fmt.Sprintf("%s affects %s@%s", cve.Title, cve.Package, cve.Version),
				"severity":    cve.Severity,
				"cvss":        map[string]interface{}{"score": cve.CVSS, "version": "3.1"},
			},
			"created_at": daysAgo(30 + i*5),
			"html_url":   fmt.Sprintf("https://github.com/acme-corp/%s/security/dependabot/%d", repo.Name, i+1),
		}
		dependabot = append(dependabot, alert)
	}

	// Code scanning alerts
	codeScanning := []map[string]interface{}{
		{
			"number": 1,
			"rule": map[string]interface{}{
				"id":               "cs/sql-injection",
				"severity":         "error",
				"description":      "SQL Injection",
				"full_description": "User-controlled data is used in a SQL query without parameterization",
				"tags":             []string{"security", "external/cwe/cwe-89"},
			},
			"most_recent_instance": map[string]interface{}{
				"message": map[string]interface{}{"text": "User-controlled data is used in a SQL query"},
				"location": map[string]interface{}{
					"path": "internal/db/queries.go",
				},
			},
			"state":     "open",
			"html_url":  "https://github.com/acme-corp/payment-service/security/code-scanning/1",
			"created_at": daysAgo(45),
			"tool":      map[string]interface{}{"name": "CodeQL"},
		},
		{
			"number": 2,
			"rule": map[string]interface{}{
				"id":               "js/xss",
				"severity":         "warning",
				"description":      "Cross-Site Scripting",
				"full_description": "User input rendered directly into HTML",
				"tags":             []string{"security", "external/cwe/cwe-79"},
			},
			"most_recent_instance": map[string]interface{}{
				"message": map[string]interface{}{"text": "User input rendered directly into HTML"},
				"location": map[string]interface{}{
					"path": "src/components/UserProfile.jsx",
				},
			},
			"state":     "open",
			"html_url":  "https://github.com/acme-corp/web-frontend/security/code-scanning/2",
			"created_at": daysAgo(40),
			"tool":      map[string]interface{}{"name": "CodeQL"},
		},
		{
			"number": 3,
			"rule": map[string]interface{}{
				"id":               "go/hardcoded-credentials",
				"severity":         "error",
				"description":      "Hardcoded Credentials",
				"full_description": "Hardcoded password detected in configuration",
				"tags":             []string{"security", "external/cwe/cwe-798"},
			},
			"most_recent_instance": map[string]interface{}{
				"message": map[string]interface{}{"text": "Hardcoded password detected in configuration file"},
				"location": map[string]interface{}{
					"path": "config/database.js",
				},
			},
			"state":     "open",
			"html_url":  "https://github.com/acme-corp/customer-api/security/code-scanning/3",
			"created_at": daysAgo(35),
			"tool":      map[string]interface{}{"name": "CodeQL"},
		},
	}

	// Secret scanning alerts
	secretScanning := []map[string]interface{}{
		{
			"number":                1,
			"state":                 "open",
			"secret_type":           "aws_access_key_id",
			"secret_type_display_name": "AWS Access Key ID",
			"html_url":              "https://github.com/acme-corp/customer-api/security/secret-scanning/1",
			"created_at":            daysAgo(20),
			"resolution":            "",
		},
		{
			"number":                2,
			"state":                 "open",
			"secret_type":           "slack_bot_token",
			"secret_type_display_name": "Slack Bot Token",
			"html_url":              "https://github.com/acme-corp/payment-service/security/secret-scanning/2",
			"created_at":            daysAgo(25),
			"resolution":            "",
		},
		{
			"number":                3,
			"state":                 "resolved",
			"secret_type":           "stripe_api_key",
			"secret_type_display_name": "Stripe API Key",
			"html_url":              "https://github.com/acme-corp/payment-service/security/secret-scanning/3",
			"created_at":            daysAgo(30),
			"resolution":            "revoked",
		},
	}

	payload := map[string]interface{}{
		"dependabot":    dependabot,
		"code_scanning": codeScanning,
		"secret_scanning": secretScanning,
	}

	path := filepath.Join(root, "mock", "reports", "github-alerts.json")
	mustWrite(path, mustMarshal(payload))
}

// ---------------------------------------------------------------------------
// Helper: update inline body in mockoon environment file
// ---------------------------------------------------------------------------

func updateInlineBody(envPath, endpoint, newBody string) {
	data, err := os.ReadFile(envPath)
	if err != nil {
		if os.IsNotExist(err) {
			fmt.Printf("  warning: %s not found, skipping\n", envPath)
			return
		}
		panic(err)
	}

	var env map[string]interface{}
	if err := json.Unmarshal(data, &env); err != nil {
		panic(err)
	}

	routes, ok := env["routes"].([]interface{})
	if !ok {
		fmt.Printf("  warning: no routes in %s\n", envPath)
		return
	}

	updated := false
	for _, r := range routes {
		route, ok := r.(map[string]interface{})
		if !ok {
			continue
		}
		if route["endpoint"] != endpoint {
			continue
		}
		responses, ok := route["responses"].([]interface{})
		if !ok {
			continue
		}
		for _, resp := range responses {
			response, ok := resp.(map[string]interface{})
			if !ok {
				continue
			}
			response["body"] = newBody
			response["bodyType"] = "INLINE"
			response["filePath"] = ""
			updated = true
		}
	}

	if !updated {
		fmt.Printf("  warning: endpoint %s not found in %s\n", endpoint, envPath)
		return
	}

	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(envPath, out, 0644); err != nil {
		panic(err)
	}
	fmt.Printf("  updated: %s -> %s\n", envPath, endpoint)
}
