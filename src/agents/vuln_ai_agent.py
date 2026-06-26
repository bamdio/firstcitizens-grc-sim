"""
FirstCitizens National Bank — AI Vulnerability Triage Agent
============================================================
DISCLAIMER: Fictional simulation for training purposes only.

This agent demonstrates how an AI system can:
1. Ingest vulnerability scan results from multiple sources
2. Triage and prioritize findings using CVSS + contextual scoring
3. Map vulnerabilities to NIST, ISO 27001, PCI-DSS controls
4. Generate remediation plans with ITIL Change Management integration
5. Track risk reduction metrics for COSO ERM reporting
"""

import json
import uuid
import random
from datetime import datetime, timedelta
from dataclasses import dataclass, field, asdict
from typing import List, Optional, Dict
from enum import Enum


# ─────────────────────────────────────────────
#  Enumerations
# ─────────────────────────────────────────────

class Severity(str, Enum):
    CRITICAL = "Critical"
    HIGH     = "High"
    MEDIUM   = "Medium"
    LOW      = "Low"
    INFO     = "Informational"

class RemediationStatus(str, Enum):
    OPEN          = "Open"
    IN_PROGRESS   = "In Progress"
    REMEDIATED    = "Remediated"
    RISK_ACCEPTED = "Risk Accepted"
    FALSE_POSITIVE= "False Positive"

class AssetType(str, Enum):
    CORE_BANKING   = "Core Banking System"
    CLOUD_WORKLOAD = "AWS Cloud Workload"
    NETWORK_DEVICE = "Network Device"
    ENDPOINT       = "Endpoint"
    WEB_APPLICATION= "Web Application"
    DATABASE       = "Database"
    API_GATEWAY    = "API Gateway"


# ─────────────────────────────────────────────
#  Data Models
# ─────────────────────────────────────────────

@dataclass
class Asset:
    asset_id:    str
    name:        str
    asset_type:  AssetType
    environment: str          # on-prem | aws-prod | aws-dev
    criticality: str          # Tier-1 | Tier-2 | Tier-3
    owner:       str
    tags:        Dict[str, str] = field(default_factory=dict)

@dataclass
class Vulnerability:
    vuln_id:          str
    cve_id:           Optional[str]
    title:            str
    description:      str
    cvss_score:       float
    cvss_vector:      str
    severity:         Severity
    asset:            Asset
    discovered_date:  datetime
    plugin_id:        str
    affected_package: Optional[str]
    evidence:         str
    
    # AI-enriched fields
    ai_priority_score:       float = 0.0
    exploitability_in_wild:  bool  = False
    lateral_movement_risk:   bool  = False
    data_exposure_risk:      bool  = False
    compliance_impact:       List[str] = field(default_factory=list)
    remediation_effort_hrs:  int   = 0
    recommended_action:      str   = ""
    
    # Tracking
    status:           RemediationStatus = RemediationStatus.OPEN
    assigned_to:      str = ""
    itil_change_id:   str = ""
    remediated_date:  Optional[datetime] = None

@dataclass
class ScanReport:
    scan_id:         str
    scan_type:       str
    scanner:         str
    scan_date:       datetime
    targets_scanned: int
    vulnerabilities: List[Vulnerability]
    
    @property
    def critical_count(self): return sum(1 for v in self.vulnerabilities if v.severity == Severity.CRITICAL)
    @property
    def high_count(self):     return sum(1 for v in self.vulnerabilities if v.severity == Severity.HIGH)
    @property
    def medium_count(self):   return sum(1 for v in self.vulnerabilities if v.severity == Severity.MEDIUM)
    @property
    def low_count(self):      return sum(1 for v in self.vulnerabilities if v.severity == Severity.LOW)


# ─────────────────────────────────────────────
#  Simulated Vulnerability Database
# ─────────────────────────────────────────────

SIMULATED_FINDINGS = [
    {
        "cve_id": "CVE-2024-21413",
        "title": "Microsoft Outlook RCE via Malicious Email Attachment",
        "description": "Improper validation of input in Outlook allows remote code execution via crafted email.",
        "cvss_score": 9.8,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "severity": Severity.CRITICAL,
        "exploitability_in_wild": True,
        "lateral_movement_risk": True,
        "data_exposure_risk": True,
        "compliance_impact": ["NIST SI-3", "ISO 27001 A.8.8", "PCI-DSS 6.3.3"],
        "affected_package": "Microsoft Outlook 2019",
        "remediation_effort_hrs": 4,
        "recommended_action": "Apply Microsoft patch MS24-0142 immediately. Enforce email attachment sandboxing via Defender for Office 365."
    },
    {
        "cve_id": "CVE-2024-3400",
        "title": "PAN-OS OS Command Injection in GlobalProtect VPN",
        "description": "Unauthenticated OS command injection in Palo Alto Networks GlobalProtect feature.",
        "cvss_score": 10.0,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        "severity": Severity.CRITICAL,
        "exploitability_in_wild": True,
        "lateral_movement_risk": True,
        "data_exposure_risk": True,
        "compliance_impact": ["NIST SC-7", "ISO 27001 A.8.22", "PCI-DSS 1.3", "FFIEC CAT"],
        "affected_package": "PAN-OS 11.1.x < 11.1.2-h3",
        "remediation_effort_hrs": 8,
        "recommended_action": "Upgrade to PAN-OS 11.1.2-h3 or later. Apply temp mitigation per Palo Alto advisory PA-2024-0005."
    },
    {
        "cve_id": "CVE-2023-44487",
        "title": "HTTP/2 Rapid Reset Attack (DDoS Amplification)",
        "description": "HTTP/2 protocol flaw enables state-exhaustion DDoS at unprecedented scale.",
        "cvss_score": 7.5,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
        "severity": Severity.HIGH,
        "exploitability_in_wild": True,
        "lateral_movement_risk": False,
        "data_exposure_risk": False,
        "compliance_impact": ["NIST SC-5", "ISO 27001 A.8.6", "COBIT DSS04"],
        "affected_package": "nginx < 1.25.3 | Apache HTTPD < 2.4.58",
        "remediation_effort_hrs": 6,
        "recommended_action": "Patch web servers, enable AWS Shield Advanced, configure WAF HTTP/2 rate limiting rules."
    },
    {
        "cve_id": "CVE-2024-23897",
        "title": "Jenkins Arbitrary File Read via CLI",
        "description": "An unauthenticated attacker can read arbitrary files on the Jenkins controller filesystem.",
        "cvss_score": 9.8,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "severity": Severity.CRITICAL,
        "exploitability_in_wild": True,
        "lateral_movement_risk": True,
        "data_exposure_risk": True,
        "compliance_impact": ["NIST SA-11", "ISO 27001 A.8.25", "PCI-DSS 6.2.4"],
        "affected_package": "Jenkins core < 2.442",
        "remediation_effort_hrs": 3,
        "recommended_action": "Upgrade Jenkins to 2.442+. Disable CLI access via HTTP if not required. Rotate all CI/CD secrets immediately."
    },
    {
        "cve_id": None,
        "title": "AWS S3 Bucket with Public Read Access — PCI Data Scope",
        "description": "S3 bucket 'fcnb-statements-prod' has public read ACL enabled and contains customer statement PDFs.",
        "cvss_score": 8.6,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
        "severity": Severity.CRITICAL,
        "exploitability_in_wild": False,
        "lateral_movement_risk": False,
        "data_exposure_risk": True,
        "compliance_impact": ["PCI-DSS 3.4", "NIST AC-3", "ISO 27001 A.5.15", "SOC2 CC6.1", "FFIEC CAT"],
        "affected_package": "AWS S3 — fcnb-statements-prod",
        "remediation_effort_hrs": 2,
        "recommended_action": "Immediately set bucket to private. Enable Macie scan. Investigate access logs for data exfiltration. Notify DPO per incident procedure."
    },
    {
        "cve_id": "CVE-2024-1709",
        "title": "ConnectWise ScreenConnect Authentication Bypass",
        "description": "Authentication bypass in ConnectWise ScreenConnect allowing unauthenticated access to admin functions.",
        "cvss_score": 10.0,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        "severity": Severity.CRITICAL,
        "exploitability_in_wild": True,
        "lateral_movement_risk": True,
        "data_exposure_risk": True,
        "compliance_impact": ["NIST AC-17", "ISO 27001 A.8.5", "PCI-DSS 8.2"],
        "affected_package": "ConnectWise ScreenConnect < 23.9.8",
        "remediation_effort_hrs": 4,
        "recommended_action": "Upgrade to 23.9.8 immediately. Audit all remote sessions. Reset all service account credentials."
    },
    {
        "cve_id": None,
        "title": "Outdated TLS 1.0/1.1 Enabled on Core Banking API Endpoint",
        "description": "Core banking API endpoint /api/v1/transactions accepts TLS 1.0 connections, enabling POODLE/BEAST attacks.",
        "cvss_score": 6.5,
        "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "severity": Severity.MEDIUM,
        "exploitability_in_wild": False,
        "lateral_movement_risk": False,
        "data_exposure_risk": True,
        "compliance_impact": ["PCI-DSS 4.2.1", "NIST SC-8", "ISO 27001 A.8.24"],
        "affected_package": "Temenos T24 API Gateway",
        "remediation_effort_hrs": 8,
        "recommended_action": "Disable TLS 1.0/1.1 in T24 configuration. Enforce TLS 1.2+ with approved cipher suites only. Coordinate change with vendor."
    },
    {
        "cve_id": "CVE-2024-4577",
        "title": "PHP CGI Argument Injection",
        "description": "PHP CGI argument injection vulnerability on Windows servers allowing RCE.",
        "cvss_score": 9.8,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "severity": Severity.CRITICAL,
        "exploitability_in_wild": True,
        "lateral_movement_risk": True,
        "data_exposure_risk": False,
        "compliance_impact": ["NIST SI-2", "ISO 27001 A.8.8", "COBIT APO12"],
        "affected_package": "PHP < 8.1.29, 8.2.20, 8.3.8",
        "remediation_effort_hrs": 3,
        "recommended_action": "Upgrade PHP immediately. As temporary mitigation, add URL rewrite rule to block malicious patterns."
    },
]


# ─────────────────────────────────────────────
#  Asset Registry
# ─────────────────────────────────────────────

ASSET_REGISTRY = [
    Asset("AST-001", "CoreBanking-T24-Prod",        AssetType.CORE_BANKING,    "on-prem",   "Tier-1", "Core Banking Team",    {"pci_scope": "yes", "sox_scope": "yes"}),
    Asset("AST-002", "FCNB-VPN-PaloAlto-01",        AssetType.NETWORK_DEVICE,  "on-prem",   "Tier-1", "Network Team",         {"pci_scope": "yes"}),
    Asset("AST-003", "AWS-API-Gateway-Prod",         AssetType.API_GATEWAY,     "aws-prod",  "Tier-1", "Cloud Security Team",  {"pci_scope": "yes", "aws_account": "123456789"}),
    Asset("AST-004", "FCNB-Jenkins-CICD",            AssetType.WEB_APPLICATION, "on-prem",   "Tier-2", "DevOps Team",          {"pci_scope": "no"}),
    Asset("AST-005", "AWS-S3-fcnb-statements-prod",  AssetType.CLOUD_WORKLOAD,  "aws-prod",  "Tier-1", "Cloud Security Team",  {"pci_scope": "yes", "contains_pii": "yes"}),
    Asset("AST-006", "ScreenConnect-SupportServer",  AssetType.ENDPOINT,        "on-prem",   "Tier-2", "IT Help Desk",         {}),
    Asset("AST-007", "CoreBanking-API-Endpoint",     AssetType.API_GATEWAY,     "on-prem",   "Tier-1", "Core Banking Team",    {"pci_scope": "yes"}),
    Asset("AST-008", "FCNB-WebPortal-PHP",           AssetType.WEB_APPLICATION, "aws-prod",  "Tier-2", "Digital Team",         {"pci_scope": "yes"}),
]


# ─────────────────────────────────────────────
#  AI Vulnerability Triage Agent
# ─────────────────────────────────────────────

class AIVulnerabilityTriageAgent:
    """
    AI-powered vulnerability management agent.
    
    Simulates an LLM-orchestrated agent that:
    - Ingests multi-source scan data (Tenable, Qualys, AWS Inspector, custom)
    - Applies contextual risk scoring beyond raw CVSS
    - Auto-maps to compliance frameworks
    - Generates prioritized remediation plans
    - Creates ITIL change requests for tracked remediation
    """

    MTTR_TARGETS = {
        Severity.CRITICAL: 24,    # hours
        Severity.HIGH:     72,
        Severity.MEDIUM:   720,   # 30 days
        Severity.LOW:      2160,  # 90 days
        Severity.INFO:     8760,  # 1 year
    }

    def __init__(self, agent_name: str = "FCNB-VulnAI-Agent-v2"):
        self.agent_name = agent_name
        self.scan_history: List[ScanReport] = []
        self.vulnerability_db: List[Vulnerability] = []
        self.ai_accuracy_log: List[Dict] = []

    # ── Scan Ingestion ──────────────────────────────────────────────

    def ingest_scan(self, scanner: str = "Simulated-Tenable.io") -> ScanReport:
        """Ingest a vulnerability scan and return enriched report."""
        print(f"\n[{self.agent_name}] Ingesting scan from {scanner}...")
        
        vulns = []
        assets = random.sample(ASSET_REGISTRY, min(len(ASSET_REGISTRY), len(SIMULATED_FINDINGS)))
        
        for i, finding in enumerate(SIMULATED_FINDINGS):
            asset = assets[i % len(assets)]
            vuln = Vulnerability(
                vuln_id          = f"FCNB-VLN-{str(uuid.uuid4())[:8].upper()}",
                cve_id           = finding["cve_id"],
                title            = finding["title"],
                description      = finding["description"],
                cvss_score       = finding["cvss_score"],
                cvss_vector      = finding["cvss_vector"],
                severity         = finding["severity"],
                asset            = asset,
                discovered_date  = datetime.now() - timedelta(hours=random.randint(1, 72)),
                plugin_id        = f"PLG-{random.randint(10000, 99999)}",
                affected_package = finding["affected_package"],
                evidence         = f"Scanner confirmed presence on {asset.name} at {datetime.now().isoformat()}",
                exploitability_in_wild = finding["exploitability_in_wild"],
                lateral_movement_risk  = finding["lateral_movement_risk"],
                data_exposure_risk     = finding["data_exposure_risk"],
                compliance_impact      = finding["compliance_impact"],
                remediation_effort_hrs = finding["remediation_effort_hrs"],
                recommended_action     = finding["recommended_action"],
            )
            vuln.ai_priority_score = self._calculate_ai_priority(vuln)
            vulns.append(vuln)
        
        report = ScanReport(
            scan_id         = f"SCN-{str(uuid.uuid4())[:8].upper()}",
            scan_type       = "Authenticated Network + Cloud Posture",
            scanner         = scanner,
            scan_date       = datetime.now(),
            targets_scanned = len(ASSET_REGISTRY),
            vulnerabilities = sorted(vulns, key=lambda v: v.ai_priority_score, reverse=True),
        )
        
        self.scan_history.append(report)
        self.vulnerability_db.extend(report.vulnerabilities)
        print(f"[{self.agent_name}] Scan complete: {len(vulns)} findings across {report.targets_scanned} assets.")
        return report

    # ── AI Priority Scoring ─────────────────────────────────────────

    def _calculate_ai_priority(self, vuln: Vulnerability) -> float:
        """
        Contextual AI priority score (0–100) beyond raw CVSS.
        
        Factors:
        - CVSS base score (weighted 40%)
        - Asset criticality (Tier-1 = high weight)
        - Exploitability in the wild (bonus multiplier)
        - Lateral movement potential
        - Data exposure risk (PII/PCI data)
        - PCI/SOX scope of affected asset
        - Compliance framework impact count
        """
        score = vuln.cvss_score * 4.0  # base: 0–40 pts

        # Asset criticality weight
        criticality_map = {"Tier-1": 25, "Tier-2": 15, "Tier-3": 5}
        score += criticality_map.get(vuln.asset.criticality, 5)

        # Threat intelligence modifiers
        if vuln.exploitability_in_wild:  score += 15
        if vuln.lateral_movement_risk:   score += 10
        if vuln.data_exposure_risk:      score += 10

        # Compliance scope penalty
        if vuln.asset.tags.get("pci_scope") == "yes": score += 5
        if vuln.asset.tags.get("sox_scope") == "yes": score += 5
        if vuln.asset.tags.get("contains_pii") == "yes": score += 5

        # Compliance control impact
        score += min(len(vuln.compliance_impact) * 2, 10)

        return min(round(score, 1), 100.0)

    # ── Auto-Assignment & ITIL Integration ─────────────────────────

    def auto_assign_and_ticket(self, report: ScanReport):
        """Auto-assign vulnerabilities and create ITIL change requests."""
        print(f"\n[{self.agent_name}] Auto-assigning findings and creating ITIL tickets...")
        
        assignment_matrix = {
            AssetType.CORE_BANKING:   "CoreBanking.SecurityTeam@fcnb.internal",
            AssetType.CLOUD_WORKLOAD: "CloudSecurity@fcnb.internal",
            AssetType.NETWORK_DEVICE: "NetworkSecurity@fcnb.internal",
            AssetType.WEB_APPLICATION:"AppSecurity@fcnb.internal",
            AssetType.DATABASE:       "DataSecurity@fcnb.internal",
            AssetType.API_GATEWAY:    "APITeam.Security@fcnb.internal",
            AssetType.ENDPOINT:       "EndpointSecurity@fcnb.internal",
        }

        for vuln in report.vulnerabilities:
            vuln.assigned_to = assignment_matrix.get(vuln.asset.asset_type, "GRC.Security@fcnb.internal")
            if vuln.severity in [Severity.CRITICAL, Severity.HIGH]:
                vuln.itil_change_id = f"CHG-FCNB-{random.randint(10000, 99999)}"
                print(f"  ↳ [{vuln.severity.value}] {vuln.title[:55]:<55} → {vuln.itil_change_id} → {vuln.assigned_to.split('@')[0]}")

    # ── Reporting ───────────────────────────────────────────────────

    def generate_executive_summary(self, report: ScanReport) -> str:
        """Generate AI-written executive summary."""
        crit = report.critical_count
        high = report.high_count
        med  = report.medium_count
        low  = report.low_count
        total_risk = sum(v.ai_priority_score for v in report.vulnerabilities)

        top_3 = report.vulnerabilities[:3]
        top_findings = "\n".join(
            f"  {i+1}. [{v.severity.value}] {v.title} (AI Score: {v.ai_priority_score}) — Asset: {v.asset.name}"
            for i, v in enumerate(top_3)
        )

        pci_impacted = sum(1 for v in report.vulnerabilities if "PCI-DSS" in str(v.compliance_impact))
        exploitable  = sum(1 for v in report.vulnerabilities if v.exploitability_in_wild)

        return f"""
╔══════════════════════════════════════════════════════════════════════╗
║     FIRSTCITIZENS NATIONAL BANK — AI VULNERABILITY ASSESSMENT       ║
║     Scan ID: {report.scan_id:<10}  Date: {report.scan_date.strftime('%Y-%m-%d %H:%M')}            ║
╚══════════════════════════════════════════════════════════════════════╝

EXECUTIVE SUMMARY
─────────────────
Total Findings:   {len(report.vulnerabilities)} across {report.targets_scanned} assets
Critical:         {crit}  │  High: {high}  │  Medium: {med}  │  Low: {low}
Aggregate Risk:   {total_risk:.1f} (AI composite score)
Actively Exploited in Wild:  {exploitable} findings
PCI-DSS Impacted:            {pci_impacted} findings

TOP PRIORITY FINDINGS (AI-Ranked)
──────────────────────────────────
{top_findings}

AI AGENT ACTIONS TAKEN
───────────────────────
✅ All {crit} critical findings auto-assigned with ITIL change requests
✅ Compliance impact mapped to NIST, ISO 27001, PCI-DSS, COBIT
✅ Remediation plans generated with effort estimates
✅ MTTR targets set: Critical={self.MTTR_TARGETS[Severity.CRITICAL]}h / High={self.MTTR_TARGETS[Severity.HIGH]}h / Medium={self.MTTR_TARGETS[Severity.MEDIUM]//24}d

COMPLIANCE ALERTS
─────────────────
⚠  {pci_impacted} finding(s) impact PCI-DSS v4.0 — escalation required to CISO
⚠  {crit} finding(s) trigger ITIL Major Incident threshold (CVSS ≥ 9.0 + Tier-1 asset)
⚠  AI detected {exploitable} actively exploited CVEs — threat intel confirms in-wild usage

Generated by: {self.agent_name}
Timestamp:    {datetime.now().isoformat()}
"""

    def export_to_json(self, report: ScanReport, path: str = "reports/scan_report.json"):
        """Export full scan report to JSON for SIEM/GRC platform ingestion."""
        output = {
            "scan_metadata": {
                "scan_id":         report.scan_id,
                "scanner":         report.scanner,
                "scan_date":       report.scan_date.isoformat(),
                "targets_scanned": report.targets_scanned,
                "agent":           self.agent_name,
            },
            "summary": {
                "critical": report.critical_count,
                "high":     report.high_count,
                "medium":   report.medium_count,
                "low":      report.low_count,
                "total":    len(report.vulnerabilities),
            },
            "vulnerabilities": [
                {
                    "vuln_id":                v.vuln_id,
                    "cve_id":                 v.cve_id,
                    "title":                  v.title,
                    "severity":               v.severity.value,
                    "cvss_score":             v.cvss_score,
                    "ai_priority_score":      v.ai_priority_score,
                    "asset":                  v.asset.name,
                    "asset_type":             v.asset.asset_type.value,
                    "environment":            v.asset.environment,
                    "exploitable_in_wild":    v.exploitability_in_wild,
                    "lateral_movement_risk":  v.lateral_movement_risk,
                    "data_exposure_risk":     v.data_exposure_risk,
                    "compliance_impact":      v.compliance_impact,
                    "recommended_action":     v.recommended_action,
                    "assigned_to":            v.assigned_to,
                    "itil_change_id":         v.itil_change_id,
                    "status":                 v.status.value,
                }
                for v in report.vulnerabilities
            ]
        }
        with open(path, "w") as f:
            json.dump(output, f, indent=2)
        print(f"\n[{self.agent_name}] Report exported → {path}")


# ─────────────────────────────────────────────
#  Main Simulation Runner
# ─────────────────────────────────────────────

if __name__ == "__main__":
    print("=" * 70)
    print("  FIRSTCITIZENS NATIONAL BANK — AI VULNERABILITY TRIAGE SIMULATION")
    print("  [TRAINING SIMULATION — NOT REAL BANK DATA]")
    print("=" * 70)

    agent = AIVulnerabilityTriageAgent()
    
    # Step 1: Ingest scan
    report = agent.ingest_scan(scanner="Tenable.io + AWS Inspector + Custom DAST")
    
    # Step 2: Auto-assign and ITIL ticketing
    agent.auto_assign_and_ticket(report)
    
    # Step 3: Executive summary
    print(agent.generate_executive_summary(report))
    
    # Step 4: Export
    agent.export_to_json(report, "reports/scan_report.json")
    
    print("\n✅ Simulation complete. Review reports/scan_report.json for full output.")
    print("   Integrate with ServiceNow GRC / RSA Archer for enterprise workflow.\n")
