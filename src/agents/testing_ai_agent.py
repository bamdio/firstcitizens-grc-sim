"""
FirstCitizens National Bank — Security Testing AI Agent
========================================================
DISCLAIMER: Fictional simulation for training purposes only.

Demonstrates AI-orchestrated security testing across:
  - DAST (Dynamic Application Security Testing)
  - SAST (Static Application Security Testing)
  - Infrastructure penetration testing simulation
  - API security testing (OWASP API Top 10)
  - AWS cloud security posture testing
  - Red team scenario simulation
  - NIST SP 800-115 methodology alignment
"""

import json
import random
from datetime import datetime, timedelta
from dataclasses import dataclass, field
from typing import List, Dict, Optional
from enum import Enum


class TestType(str, Enum):
    DAST          = "DAST — Dynamic App Security Testing"
    SAST          = "SAST — Static Code Analysis"
    PENTEST       = "Infrastructure Penetration Test"
    API_SECURITY  = "API Security Testing"
    CLOUD_POSTURE = "Cloud Security Posture Review"
    RED_TEAM      = "Red Team Exercise"
    SOCIAL_ENG    = "Social Engineering Simulation"

class TestResult(str, Enum):
    PASS    = "Pass"
    FAIL    = "Fail"
    WARNING = "Warning"
    INFO    = "Informational"

class OWASPCategory(str, Enum):
    A01 = "A01:2021 — Broken Access Control"
    A02 = "A02:2021 — Cryptographic Failures"
    A03 = "A03:2021 — Injection"
    A04 = "A04:2021 — Insecure Design"
    A05 = "A05:2021 — Security Misconfiguration"
    A06 = "A06:2021 — Vulnerable & Outdated Components"
    A07 = "A07:2021 — Identification & Authentication Failures"
    A08 = "A08:2021 — Software & Data Integrity Failures"
    A09 = "A09:2021 — Security Logging & Monitoring Failures"
    A10 = "A10:2021 — Server-Side Request Forgery"


@dataclass
class TestFinding:
    finding_id:       str
    test_type:        TestType
    title:            str
    description:      str
    severity:         str
    result:           TestResult
    target:           str
    owasp_category:   Optional[str]
    nist_control:     str
    cvss_score:       Optional[float]
    proof_of_concept: str
    remediation:      str
    compliance_refs:  List[str]
    ai_detected:      bool = True
    false_positive:   bool = False

@dataclass
class TestEngagement:
    engagement_id:  str
    test_type:      TestType
    target_scope:   List[str]
    start_time:     datetime
    end_time:       datetime
    tester:         str
    findings:       List[TestFinding]
    methodology:    str
    ai_assisted:    bool = True

    @property
    def duration_hours(self):
        return round((self.end_time - self.start_time).seconds / 3600, 1)

    @property
    def pass_rate(self):
        total = len(self.findings)
        if total == 0: return 100.0
        passed = sum(1 for f in self.findings if f.result == TestResult.PASS)
        return round(passed / total * 100, 1)


# ─────────────────────────────────────────────────────
#  Test Scenario Library
# ─────────────────────────────────────────────────────

DAST_SCENARIOS = [
    {
        "title": "SQL Injection — Transaction Search Endpoint",
        "desc": "DAST tool detected SQL injection vector in /api/v2/transactions?account= parameter.",
        "severity": "Critical",
        "result": TestResult.FAIL,
        "target": "https://banking.fcnb-internal.com/api/v2/transactions",
        "owasp": OWASPCategory.A03.value,
        "nist": "NIST SI-10",
        "cvss": 9.8,
        "poc": "GET /api/v2/transactions?account=1' OR '1'='1 → Returns all account records (200 OK, 4,821 rows)",
        "remediation": "Implement parameterized queries/prepared statements. Deploy WAF rule blocking SQLi patterns.",
        "compliance": ["PCI-DSS 6.2.4", "ISO 27001 A.8.28", "OWASP ASVS V5"],
    },
    {
        "title": "Broken Object Level Authorization (BOLA) — Account API",
        "desc": "API allows authenticated user to access other customers' account data by incrementing account ID.",
        "severity": "Critical",
        "result": TestResult.FAIL,
        "target": "https://banking.fcnb-internal.com/api/v2/accounts/{id}",
        "owasp": OWASPCategory.A01.value,
        "nist": "NIST AC-3",
        "cvss": 8.8,
        "poc": "GET /api/v2/accounts/1000001 with JWT for account 1000002 → Returns account 1000001 data (IDOR confirmed)",
        "remediation": "Implement server-side object ownership verification. Map JWT sub claim to requested resource owner.",
        "compliance": ["PCI-DSS 7.2", "ISO 27001 A.5.15", "NIST AC-3", "OWASP API Top 10 API1:2023"],
    },
    {
        "title": "Sensitive Data Exposure — Account Numbers in API Response",
        "desc": "API returns full 16-digit PAN in plaintext in JSON response body.",
        "severity": "Critical",
        "result": TestResult.FAIL,
        "target": "https://banking.fcnb-internal.com/api/v2/cards",
        "owasp": OWASPCategory.A02.value,
        "nist": "NIST SC-28",
        "cvss": 7.5,
        "poc": "GET /api/v2/cards → Response: {\"pan\": \"4532-1234-5678-9012\", ...} — PAN returned unmasked",
        "remediation": "Mask PAN to last 4 digits in all API responses. Implement tokenization (PCI DSS requirement).",
        "compliance": ["PCI-DSS 3.4.1", "ISO 27001 A.8.10", "NIST SC-28"],
    },
    {
        "title": "Content Security Policy (CSP) Missing — Online Banking Portal",
        "desc": "Online banking portal lacks Content-Security-Policy header, enabling XSS attack vectors.",
        "severity": "Medium",
        "result": TestResult.FAIL,
        "target": "https://banking.fcnb.com",
        "owasp": OWASPCategory.A05.value,
        "nist": "NIST SI-10",
        "cvss": 6.1,
        "poc": "HTTP response headers: no Content-Security-Policy, no X-Frame-Options, no Referrer-Policy",
        "remediation": "Implement strict CSP header. Add X-Frame-Options: DENY. Configure security headers via CloudFront response policies.",
        "compliance": ["OWASP ASVS V14.4", "ISO 27001 A.8.26", "PCI-DSS 6.4.1"],
    },
    {
        "title": "Authentication — Login Endpoint Lacks Rate Limiting",
        "desc": "No rate limiting on /auth/login allows brute-force credential stuffing attacks.",
        "severity": "High",
        "result": TestResult.FAIL,
        "target": "https://banking.fcnb.com/auth/login",
        "owasp": OWASPCategory.A07.value,
        "nist": "NIST IA-11",
        "cvss": 7.5,
        "poc": "Sent 1000 login attempts in 60 seconds — no lockout, no CAPTCHA, no IP blocking triggered",
        "remediation": "Implement AWS WAF rate limiting (100 req/min per IP). Add progressive lockout. Enable CAPTCHA after 5 failures.",
        "compliance": ["PCI-DSS 8.3.4", "ISO 27001 A.8.5", "NIST IA-5", "FFIEC Authentication Guidance"],
    },
    {
        "title": "Dependency Check — Outdated Log4j Library",
        "desc": "SAST scan identifies log4j-core 2.14.1 in classpath (Log4Shell vulnerable version).",
        "severity": "Critical",
        "result": TestResult.FAIL,
        "target": "CoreBanking-T24-Middleware JAR dependencies",
        "owasp": OWASPCategory.A06.value,
        "nist": "NIST SA-15",
        "cvss": 10.0,
        "poc": "pom.xml: <dependency>org.apache.logging.log4j:log4j-core:2.14.1</dependency> — CVE-2021-44228 confirmed",
        "remediation": "Upgrade log4j-core to 2.17.1+. Apply interim mitigation: set LOG4J_FORMAT_MSG_NO_LOOKUPS=true.",
        "compliance": ["NIST SI-2", "ISO 27001 A.8.8", "PCI-DSS 6.3.3", "COBIT APO12"],
    },
    {
        "title": "TLS Certificate Expiry — SWIFT Interface",
        "desc": "SWIFT messaging interface TLS certificate expires in 12 days — potential service disruption.",
        "severity": "High",
        "result": TestResult.WARNING,
        "target": "swift-gw.fcnb-internal.com:9443",
        "owasp": None,
        "nist": "NIST SC-8",
        "cvss": None,
        "poc": "openssl s_client -connect swift-gw.fcnb-internal.com:9443 → NotAfter: 12 days",
        "remediation": "Renew certificate immediately via FCNB PKI team. Implement auto-renewal via AWS Certificate Manager.",
        "compliance": ["ISO 27001 A.8.24", "PCI-DSS 4.2.1", "NIST SC-17"],
    },
    {
        "title": "CloudTrail Logging Gaps — Management Events",
        "desc": "AWS CloudTrail management events not logged in us-west-2 secondary region.",
        "severity": "Medium",
        "result": TestResult.FAIL,
        "target": "AWS Account 123456789 — us-west-2",
        "owasp": OWASPCategory.A09.value,
        "nist": "NIST AU-2",
        "cvss": 5.0,
        "poc": "AWS Config rule cloud-trail-enabled: NON_COMPLIANT for us-west-2. No management event trail configured.",
        "remediation": "Enable CloudTrail organization trail covering all regions. Route to centralized S3 + CloudWatch Logs.",
        "compliance": ["ISO 27001 A.8.15", "PCI-DSS 10.2", "SOC 2 CC7.2", "NIST AU-2"],
    },
]

RED_TEAM_SCENARIOS = [
    {
        "title": "Phishing Campaign — CFO Targeted Spearphish",
        "desc": "Simulated spearphishing email targeting CFO with spoofed SWIFT transfer authorization.",
        "result": "3 of 12 employees clicked — CFO credentials harvested in simulation",
        "technique": "T1566.001 — Spearphishing Attachment",
        "severity": "Critical",
        "impact": "Potential BEC (Business Email Compromise) leading to fraudulent wire transfer",
        "mitigation": "Phishing-resistant MFA (FIDO2) for all C-suite. Enhanced security awareness. DMARC enforcement.",
        "nist": "NIST AT-2",
    },
    {
        "title": "Lateral Movement — Service Account Credential Abuse",
        "desc": "Red team used stolen service account to move laterally from DMZ to core banking VLAN.",
        "result": "FAILED — CrowdStrike detected lateral movement within 4 minutes. Alert escalated.",
        "technique": "T1550.002 — Pass the Hash",
        "severity": "High",
        "impact": "Attempted access to T24 core banking system — blocked by PAM solution",
        "mitigation": "Privileged Access Workstations (PAWs). JIT/JEA access controls. Network micro-segmentation.",
        "nist": "NIST AC-17",
    },
    {
        "title": "Ransomware Simulation — Encrypted Workstation",
        "desc": "Simulated ransomware deployment on isolated test workstation — measured detection/response time.",
        "result": "Detected in 8 minutes. Contained in 22 minutes. Recovery from backup: 1h 47min.",
        "technique": "T1486 — Data Encrypted for Impact",
        "severity": "High",
        "impact": "Workstation encrypted. Recovery within RTO (target: 4 hours). No data exfiltration confirmed.",
        "mitigation": "EDR response automation. Immutable backup validation. Incident playbook refinement.",
        "nist": "NIST IR-4",
    },
]


# ─────────────────────────────────────────────────────
#  Security Testing AI Agent
# ─────────────────────────────────────────────────────

class SecurityTestingAIAgent:
    """
    AI-orchestrated security testing agent.
    
    Automates DAST, SAST, API testing, cloud posture review,
    and red team scenario analysis. Generates NIST-aligned
    test reports with compliance cross-references.
    """

    def __init__(self):
        self.engagements: List[TestEngagement] = []

    def run_dast_assessment(self, target: str = "FCNB Online Banking Portal") -> TestEngagement:
        """Simulate a full DAST engagement."""
        print(f"\n[SecurityTestingAI] Running DAST assessment against {target}...")
        
        findings = []
        for s in DAST_SCENARIOS:
            f = TestFinding(
                finding_id      = f"TST-{random.randint(1000,9999)}",
                test_type       = TestType.DAST,
                title           = s["title"],
                description     = s["desc"],
                severity        = s["severity"],
                result          = s["result"],
                target          = s["target"],
                owasp_category  = s.get("owasp"),
                nist_control    = s["nist"],
                cvss_score      = s.get("cvss"),
                proof_of_concept= s["poc"],
                remediation     = s["remediation"],
                compliance_refs = s["compliance"],
            )
            findings.append(f)

        engagement = TestEngagement(
            engagement_id = f"ENG-DAST-{random.randint(10000,99999)}",
            test_type     = TestType.DAST,
            target_scope  = [target],
            start_time    = datetime.now() - timedelta(hours=6),
            end_time      = datetime.now(),
            tester        = "FCNB-SecurityTestingAI + Human Pen Tester (QA Review)",
            findings      = findings,
            methodology   = "OWASP Testing Guide v4.2 / NIST SP 800-115",
        )
        self.engagements.append(engagement)
        return engagement

    def run_red_team_assessment(self) -> None:
        """Print red team scenario results."""
        print(f"\n[SecurityTestingAI] Red Team Simulation Results:")
        print("─" * 65)
        for s in RED_TEAM_SCENARIOS:
            print(f"\n  🎯 [{s['severity']}] {s['title']}")
            print(f"     Technique: {s['technique']}")
            print(f"     Result:    {s['result']}")
            print(f"     Mitigation:{s['mitigation'][:70]}...")

    def generate_test_report(self, engagement: TestEngagement) -> str:
        """Generate AI-formatted test report."""
        crits = [f for f in engagement.findings if f.severity == "Critical"]
        highs = [f for f in engagement.findings if f.severity == "High"]
        fails = [f for f in engagement.findings if f.result == TestResult.FAIL]
        
        lines = [
            f"\n{'='*65}",
            f"  FIRSTCITIZENS NATIONAL BANK — SECURITY TEST REPORT",
            f"  Engagement: {engagement.engagement_id}",
            f"  Type:       {engagement.test_type.value}",
            f"  Tester:     {engagement.tester}",
            f"  Methodology:{engagement.methodology}",
            f"{'='*65}",
            f"\nSUMMARY",
            f"{'─'*65}",
            f"  Total Test Cases:  {len(engagement.findings)}",
            f"  Failed:            {len(fails)}  ({len(crits)} Critical, {len(highs)} High)",
            f"  Duration:          {engagement.duration_hours} hours",
            f"\nFAILED TEST CASES (Sorted by Severity)",
            f"{'─'*65}",
        ]

        for f in [x for x in engagement.findings if x.result == TestResult.FAIL]:
            lines.append(f"\n  [{f.severity}] {f.finding_id}: {f.title}")
            lines.append(f"   Target:     {f.target}")
            lines.append(f"   CVSS:       {f.cvss_score or 'N/A'}")
            lines.append(f"   OWASP:      {f.owasp_category or 'N/A'}")
            lines.append(f"   NIST:       {f.nist_control}")
            lines.append(f"   PoC:        {f.proof_of_concept[:80]}...")
            lines.append(f"   Fix:        {f.remediation[:80]}...")

        lines.append(f"\n  AI-Assisted: {engagement.ai_assisted} | Generated: {datetime.now().isoformat()}")
        return "\n".join(lines)

    def export_json(self, engagement: TestEngagement, path: str = "reports/test_report.json"):
        output = {
            "engagement_id": engagement.engagement_id,
            "test_type":     engagement.test_type.value,
            "methodology":   engagement.methodology,
            "ai_assisted":   True,
            "findings": [
                {
                    "id":          f.finding_id,
                    "title":       f.title,
                    "severity":    f.severity,
                    "result":      f.result.value,
                    "target":      f.target,
                    "owasp":       f.owasp_category,
                    "nist":        f.nist_control,
                    "cvss":        f.cvss_score,
                    "poc":         f.proof_of_concept,
                    "remediation": f.remediation,
                    "compliance":  f.compliance_refs,
                }
                for f in engagement.findings
            ]
        }
        with open(path, "w") as f:
            json.dump(output, f, indent=2)
        print(f"\n[SecurityTestingAI] Test report exported → {path}")


if __name__ == "__main__":
    agent = SecurityTestingAIAgent()
    engagement = agent.run_dast_assessment()
    agent.run_red_team_assessment()
    print(agent.generate_test_report(engagement))
    agent.export_json(engagement)
