"""
FirstCitizens National Bank — Compliance AI Agent
==================================================
DISCLAIMER: Fictional simulation for training purposes only.

Automates multi-framework compliance assessment across:
  - NIST CSF 2.0 / SP 800-53
  - ISO/IEC 27001:2022
  - COBIT 2019
  - COSO ERM
  - ITIL 4
  - PCI-DSS v4.0
  - FFIEC CAT
  - SOC 2 Type II
  - AWS Well-Architected Security Pillar
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional
from datetime import datetime
from enum import Enum
import json


class ComplianceStatus(str, Enum):
    COMPLIANT     = "Compliant"
    PARTIAL       = "Partially Compliant"
    NON_COMPLIANT = "Non-Compliant"
    NOT_APPLICABLE= "N/A"
    NOT_ASSESSED  = "Not Assessed"

class EvidenceType(str, Enum):
    AUTOMATED   = "Automated (AI-Collected)"
    MANUAL      = "Manual Review"
    SYSTEM_LOG  = "System Log"
    ATTESTATION = "Management Attestation"
    SCAN_RESULT = "Scan/Tool Output"


@dataclass
class ComplianceControl:
    control_id:       str
    framework:        str
    domain:           str
    control_name:     str
    description:      str
    status:           ComplianceStatus
    evidence:         List[str]
    evidence_type:    EvidenceType
    last_assessed:    datetime
    next_review:      datetime
    owner:            str
    gaps:             List[str] = field(default_factory=list)
    remediation_plan: str = ""
    ai_confidence:    float = 0.0   # AI confidence in assessment 0-1
    linked_controls:  List[str] = field(default_factory=list)  # cross-framework links

@dataclass
class FrameworkAssessment:
    framework:        str
    version:          str
    assessment_date:  datetime
    controls_total:   int
    controls_tested:  int
    compliant:        int
    partial:          int
    non_compliant:    int
    not_applicable:   int
    controls:         List[ComplianceControl]

    @property
    def compliance_score(self) -> float:
        tested = self.controls_tested - self.not_applicable
        if tested == 0: return 0.0
        return round((self.compliant + (self.partial * 0.5)) / tested * 100, 1)

    @property
    def coverage_pct(self) -> float:
        return round(self.controls_tested / self.controls_total * 100, 1)


# ─────────────────────────────────────────────────────
#  Simulated Control Catalog — Hybrid Bank Context
# ─────────────────────────────────────────────────────

CONTROL_CATALOG = {

    # ── NIST CSF 2.0 ────────────────────────────────
    "NIST": [
        {
            "id": "GV.OC-01", "domain": "GOVERN — Organizational Context",
            "name": "Organizational Mission & Cybersecurity Role",
            "desc": "The organizational mission is understood and informs cybersecurity risk management decisions.",
            "status": ComplianceStatus.COMPLIANT,
            "evidence": ["Board-approved cybersecurity charter v2024.2", "CISO quarterly board briefing Q1-2024"],
            "ev_type": EvidenceType.ATTESTATION,
            "gaps": [],
            "ai_conf": 0.92,
            "linked": ["ISO 27001 A.5.1", "COBIT APO01.01", "COSO Principle 1"],
        },
        {
            "id": "ID.AM-01", "domain": "IDENTIFY — Asset Management",
            "name": "IT Asset Inventory — Software & Hardware",
            "desc": "Inventories of hardware assets (devices and systems) are maintained and used to prioritize risk decisions.",
            "status": ComplianceStatus.PARTIAL,
            "evidence": ["ServiceNow CMDB export 2024-Q1 (coverage: 87% of known assets)", "AWS Config aggregator dashboard"],
            "ev_type": EvidenceType.AUTOMATED,
            "gaps": ["23 legacy on-prem servers not yet onboarded to CMDB", "SWIFT network components missing from inventory"],
            "ai_conf": 0.85,
            "linked": ["ISO 27001 A.8.1", "COBIT BAI09.01"],
        },
        {
            "id": "PR.AA-01", "domain": "PROTECT — Identity Management, Auth & Access",
            "name": "Identity & Access Management — MFA",
            "desc": "Identities and credentials for authorized users, services, and hardware are managed by the organization.",
            "status": ComplianceStatus.PARTIAL,
            "evidence": ["Azure AD MFA policy (cloud users: 100%)", "On-prem AD MFA (coverage: 91% — 47 service accounts excluded)"],
            "ev_type": EvidenceType.SYSTEM_LOG,
            "gaps": ["47 legacy service accounts lack MFA — remediation plan in progress (CHG-FCNB-88412)"],
            "ai_conf": 0.88,
            "linked": ["ISO 27001 A.8.5", "PCI-DSS 8.4", "COBIT DSS05.04"],
        },
        {
            "id": "DE.CM-01", "domain": "DETECT — Continuous Monitoring",
            "name": "Networks & Endpoints — Continuous Monitoring",
            "desc": "Networks and network services are monitored to find potentially adverse events.",
            "status": ComplianceStatus.COMPLIANT,
            "evidence": ["Splunk SIEM — 100% of network segments covered", "AWS GuardDuty enabled all regions", "24/7 SOC coverage confirmed"],
            "ev_type": EvidenceType.AUTOMATED,
            "gaps": [],
            "ai_conf": 0.97,
            "linked": ["ISO 27001 A.8.16", "COBIT DSS06.03", "ITIL Event Management"],
        },
        {
            "id": "RS.MA-01", "domain": "RESPOND — Incident Management",
            "name": "Incident Response Plan — Execution",
            "desc": "Incidents are contained, eradicated, and recovered from in accordance with the IRP.",
            "status": ComplianceStatus.COMPLIANT,
            "evidence": ["IRP v3.1 board-approved Dec 2023", "Tabletop exercise completion May 2024 — 12 participants", "ITIL Major Incident process integration"],
            "ev_type": EvidenceType.MANUAL,
            "gaps": [],
            "ai_conf": 0.90,
            "linked": ["ISO 27001 A.5.26", "COBIT DSS02", "ITIL Incident Management"],
        },
        {
            "id": "PR.DS-02", "domain": "PROTECT — Data Security",
            "name": "Data-in-Transit Encryption",
            "desc": "Data-in-transit is protected via cryptographic mechanisms.",
            "status": ComplianceStatus.PARTIAL,
            "evidence": ["TLS 1.3 enforced on all external endpoints", "Core Banking API: TLS 1.0 still accepted (VLN-FCNB-TLS001 — open)"],
            "ev_type": EvidenceType.SCAN_RESULT,
            "gaps": ["CVE finding: TLS 1.0/1.1 on T24 API — ITIL change in progress CHG-FCNB-91234"],
            "ai_conf": 0.93,
            "linked": ["ISO 27001 A.8.24", "PCI-DSS 4.2.1", "COBIT APO13"],
        },
    ],

    # ── ISO 27001:2022 ──────────────────────────────
    "ISO27001": [
        {
            "id": "A.5.1", "domain": "Organizational Controls — Policies",
            "name": "Policies for Information Security",
            "desc": "Information security policy and topic-specific policies defined, approved, published, communicated.",
            "status": ComplianceStatus.COMPLIANT,
            "evidence": ["ISMS Policy Suite v2.3 — CISO approved Jan 2024", "Annual policy training completion: 98.2%"],
            "ev_type": EvidenceType.ATTESTATION,
            "gaps": [],
            "ai_conf": 0.95,
            "linked": ["NIST GV.OC-01", "COBIT APO01.08", "COSO Principle 2"],
        },
        {
            "id": "A.8.8", "domain": "Technological Controls — Vulnerability Management",
            "name": "Management of Technical Vulnerabilities",
            "desc": "Information about technical vulnerabilities shall be obtained timely, exposure evaluated, appropriate measures taken.",
            "status": ComplianceStatus.PARTIAL,
            "evidence": ["Tenable.io monthly scanning — Tier-1 assets", "MTTR Critical: avg 31 hours (target: 24h — SLA breach risk)"],
            "ev_type": EvidenceType.SCAN_RESULT,
            "gaps": ["MTTR Critical exceeds 24h SLA target by avg 7 hours", "Legacy on-prem servers not covered by Tenable agent"],
            "ai_conf": 0.87,
            "linked": ["NIST ID.RA-01", "PCI-DSS 6.3", "COBIT APO12"],
        },
        {
            "id": "A.8.5", "domain": "Technological Controls — Access",
            "name": "Secure Authentication",
            "desc": "Secure authentication technologies and procedures shall be implemented.",
            "status": ComplianceStatus.PARTIAL,
            "evidence": ["Phishing-resistant MFA (FIDO2) — 78% of privileged accounts", "SSO via Azure AD — cloud apps: 100% covered"],
            "ev_type": EvidenceType.SYSTEM_LOG,
            "gaps": ["22% of privileged accounts still using TOTP (not phishing-resistant)", "Legacy VPN: certificate-only — no MFA layer"],
            "ai_conf": 0.89,
            "linked": ["NIST PR.AA-01", "PCI-DSS 8.4.2", "COBIT DSS05.04"],
        },
        {
            "id": "A.5.26", "domain": "Organizational Controls — Incident Management",
            "name": "Response to Information Security Incidents",
            "desc": "Information security incidents shall be responded to in accordance with documented procedures.",
            "status": ComplianceStatus.COMPLIANT,
            "evidence": ["IRP v3.1 aligned to NIST SP 800-61r2", "Avg P1 detection-to-containment: 1h 47min (target: <2h) ✅"],
            "ev_type": EvidenceType.MANUAL,
            "gaps": [],
            "ai_conf": 0.94,
            "linked": ["NIST RS.MA-01", "COBIT DSS02", "ITIL Incident Management"],
        },
        {
            "id": "A.8.22", "domain": "Technological Controls — Network",
            "name": "Segregation of Networks",
            "desc": "Groups of information services, users and systems shall be segregated in the entity's networks.",
            "status": ComplianceStatus.COMPLIANT,
            "evidence": ["Network segmentation diagram v4.1 — PCI cardholder data isolated VLAN", "AWS VPC segregation — 3 separate VPCs: Prod/Dev/Management"],
            "ev_type": EvidenceType.SCAN_RESULT,
            "gaps": [],
            "ai_conf": 0.91,
            "linked": ["NIST SC-7", "PCI-DSS 1.3.2", "COBIT DSS05.02"],
        },
    ],

    # ── COBIT 2019 ──────────────────────────────────
    "COBIT": [
        {
            "id": "APO12.01", "domain": "Align, Plan & Organize — Risk Management",
            "name": "Collect Data on Risk",
            "desc": "Identify and collect relevant risk data to enable effective risk identification and analysis.",
            "status": ComplianceStatus.COMPLIANT,
            "evidence": ["Enterprise risk register — 142 risks catalogued", "AI-assisted risk identification from vuln scans", "Threat intel feeds: FS-ISAC, CISA KEV"],
            "ev_type": EvidenceType.AUTOMATED,
            "gaps": [],
            "ai_conf": 0.90,
            "linked": ["NIST ID.RA-01", "ISO 27001 A.5.7", "COSO Performance Component"],
        },
        {
            "id": "DSS05.01", "domain": "Deliver, Service & Support — Security Services",
            "name": "Protect Against Malware",
            "desc": "Implement and maintain preventive, detective and corrective measures to protect against malware.",
            "status": ComplianceStatus.COMPLIANT,
            "evidence": ["CrowdStrike Falcon — 100% endpoint coverage", "AWS GuardDuty Malware Protection enabled", "Daily signature update verification logs"],
            "ev_type": EvidenceType.AUTOMATED,
            "gaps": [],
            "ai_conf": 0.96,
            "linked": ["NIST DE.CM-04", "ISO 27001 A.8.7", "PCI-DSS 5.2"],
        },
        {
            "id": "BAI06.01", "domain": "Build, Acquire & Implement — Change Management",
            "name": "Change Requests",
            "desc": "All requests for change are assessed in a structured way.",
            "status": ComplianceStatus.PARTIAL,
            "evidence": ["ServiceNow CAB process — 94% of changes processed", "Emergency change SLA: 2h approval (met: 89% of cases)"],
            "ev_type": EvidenceType.SYSTEM_LOG,
            "gaps": ["11% of emergency changes lacked full risk assessment documentation", "CAB meeting frequency: bi-weekly (recommendation: weekly for Tier-1 changes)"],
            "ai_conf": 0.83,
            "linked": ["ITIL Change Enablement", "ISO 27001 A.8.32", "NIST CM-3"],
        },
        {
            "id": "MEA01.01", "domain": "Monitor, Evaluate & Assess — Performance",
            "name": "Establish Monitoring Approach",
            "desc": "Engage with stakeholders to establish and maintain a monitoring approach to report on agreed goals.",
            "status": ComplianceStatus.COMPLIANT,
            "evidence": ["GRC dashboard KPI reporting — monthly CISO review", "ITIL SLA dashboard — 97.3% SLA compliance YTD", "Splunk SIEM metrics integration"],
            "ev_type": EvidenceType.AUTOMATED,
            "gaps": [],
            "ai_conf": 0.93,
            "linked": ["NIST GV.RM-06", "ISO 27001 A.5.36", "COSO Review & Revision"],
        },
    ],

    # ── COSO ERM ────────────────────────────────────
    "COSO": [
        {
            "id": "COSO-GC-P1", "domain": "Governance & Culture — Board Oversight",
            "name": "Board Risk Oversight",
            "desc": "The board of directors demonstrates independence from management and exercises oversight for the development and performance of internal control.",
            "status": ComplianceStatus.COMPLIANT,
            "evidence": ["Board Risk Committee charter — quarterly meetings", "CISO board presentation materials Q1-Q4 2024", "Independent director cybersecurity expertise disclosed"],
            "ev_type": EvidenceType.ATTESTATION,
            "gaps": [],
            "ai_conf": 0.92,
            "linked": ["COBIT EDM01", "ISO 27001 A.5.35", "NIST GV.RR-01"],
        },
        {
            "id": "COSO-SO-P6", "domain": "Strategy & Objective-Setting — Risk Appetite",
            "name": "Risk Appetite Statement",
            "desc": "Risk appetite is considered in setting strategy and business objectives.",
            "status": ComplianceStatus.COMPLIANT,
            "evidence": ["Board-approved Risk Appetite Statement 2024", "Cybersecurity risk tolerance metrics embedded in KRI dashboard"],
            "ev_type": EvidenceType.ATTESTATION,
            "gaps": [],
            "ai_conf": 0.95,
            "linked": ["COBIT APO12.02", "ISO 27001 Clause 6.1", "NIST GV.RM-07"],
        },
        {
            "id": "COSO-PERF-P8", "domain": "Performance — Risk Identification",
            "name": "Identify Risk",
            "desc": "The organization identifies risks that affect the performance of strategy and business objectives.",
            "status": ComplianceStatus.PARTIAL,
            "evidence": ["Risk register: 142 risks catalogued — 78% with likelihood/impact scores", "AI-assisted risk identification from vuln/threat feeds (pilot)"],
            "ev_type": EvidenceType.AUTOMATED,
            "gaps": ["22% of risks lack quantified impact scores", "Third-party risk assessments: 67% complete (target: 100%)"],
            "ai_conf": 0.86,
            "linked": ["COBIT APO12.01", "ISO 27001 A.5.7", "NIST ID.RA"],
        },
    ],

    # ── ITIL 4 ──────────────────────────────────────
    "ITIL": [
        {
            "id": "ITIL-IM-01", "domain": "Incident Management Practice",
            "name": "Incident Logging & Categorization",
            "desc": "All incidents are logged, categorized, and prioritized according to documented procedures.",
            "status": ComplianceStatus.COMPLIANT,
            "evidence": ["ServiceNow ITSM — 100% incident logging coverage", "P1 auto-detection via Splunk-ServiceNow integration", "SLA breach alert rate: 2.7%"],
            "ev_type": EvidenceType.AUTOMATED,
            "gaps": [],
            "ai_conf": 0.97,
            "linked": ["NIST RS.MA-01", "ISO 27001 A.5.26", "COBIT DSS02.02"],
        },
        {
            "id": "ITIL-VM-01", "domain": "Vulnerability Management Practice",
            "name": "Vulnerability Identification & Prioritization",
            "desc": "Vulnerabilities in systems and services are identified, evaluated, and addressed appropriately.",
            "status": ComplianceStatus.PARTIAL,
            "evidence": ["Tenable.io scan coverage: 91% of known assets", "AI triage agent processing 100% of scan output"],
            "ev_type": EvidenceType.AUTOMATED,
            "gaps": ["9% of assets not covered by authenticated scan", "MTTR for Critical slightly above 24h target"],
            "ai_conf": 0.88,
            "linked": ["ISO 27001 A.8.8", "NIST ID.RA", "PCI-DSS 6.3"],
        },
        {
            "id": "ITIL-CE-01", "domain": "Change Enablement Practice",
            "name": "Change Assessment & Authorization",
            "desc": "All changes are assessed for risk and authorized before implementation.",
            "status": ComplianceStatus.PARTIAL,
            "evidence": ["ServiceNow CAB workflow — 94% compliance rate", "Standard change pre-approval library: 47 templates"],
            "ev_type": EvidenceType.SYSTEM_LOG,
            "gaps": ["6% of changes bypass CAB (emergency or unauthorized)", "Post-implementation review completion: 71% (target: 95%)"],
            "ai_conf": 0.85,
            "linked": ["COBIT BAI06", "ISO 27001 A.8.32", "NIST CM-3"],
        },
    ],

    # ── AWS Well-Architected ─────────────────────────
    "AWS": [
        {
            "id": "AWS-SEC-01", "domain": "Security — Identity & Access",
            "name": "Workload Identity Management (IAM Least Privilege)",
            "desc": "Use IAM roles and policies with least-privilege access for all workload identities.",
            "status": ComplianceStatus.PARTIAL,
            "evidence": ["IAM Access Analyzer: 0 cross-account policy issues", "SCPs applied to all AWS Organizations OUs", "7 IAM roles with overly broad permissions identified (Macie: high risk)"],
            "ev_type": EvidenceType.AUTOMATED,
            "gaps": ["7 IAM roles with wildcard (*) actions — remediation in CHG-FCNB-92341"],
            "ai_conf": 0.90,
            "linked": ["ISO 27001 A.5.15", "NIST PR.AA-05", "PCI-DSS 7.2"],
        },
        {
            "id": "AWS-SEC-02", "domain": "Security — Detection",
            "name": "Threat Detection — GuardDuty + Security Hub",
            "desc": "AWS GuardDuty and Security Hub enabled with findings routed to SIEM.",
            "status": ComplianceStatus.COMPLIANT,
            "evidence": ["GuardDuty: enabled all 4 regions", "Security Hub: enabled, CIS Benchmark + PCI-DSS standard active", "Splunk SIEM integration — real-time finding ingestion"],
            "ev_type": EvidenceType.AUTOMATED,
            "gaps": [],
            "ai_conf": 0.98,
            "linked": ["NIST DE.CM-01", "ISO 27001 A.8.16", "COBIT DSS06.03"],
        },
        {
            "id": "AWS-SEC-03", "domain": "Security — Data Protection",
            "name": "Encryption at Rest (KMS)",
            "desc": "All data at rest is encrypted using AWS KMS customer-managed keys.",
            "status": ComplianceStatus.COMPLIANT,
            "evidence": ["AWS Config Rule: s3-bucket-server-side-encryption-enabled — 100% compliant", "RDS: TDE enabled all instances", "EBS encryption by default — organization-wide SCP enforced"],
            "ev_type": EvidenceType.AUTOMATED,
            "gaps": [],
            "ai_conf": 0.99,
            "linked": ["ISO 27001 A.8.24", "PCI-DSS 3.5", "NIST SC-28"],
        },
        {
            "id": "AWS-SEC-04", "domain": "Security — Infrastructure Protection",
            "name": "WAF + Shield Advanced",
            "desc": "Web Application Firewall and DDoS protection enabled for public-facing workloads.",
            "status": ComplianceStatus.PARTIAL,
            "evidence": ["AWS WAF: deployed on CloudFront and API Gateway prod", "Shield Advanced: enabled for 3 of 5 public-facing ALBs"],
            "ev_type": EvidenceType.AUTOMATED,
            "gaps": ["2 Application Load Balancers lack Shield Advanced coverage — risk accepted pending budget approval"],
            "ai_conf": 0.92,
            "linked": ["NIST SC-5", "ISO 27001 A.8.6", "COBIT DSS05.02"],
        },
    ],
}


# ─────────────────────────────────────────────────────
#  Compliance AI Agent
# ─────────────────────────────────────────────────────

class ComplianceAIAgent:
    """
    AI-powered multi-framework compliance assessment agent.
    
    Capabilities:
    - Automated control testing via API integrations
    - Cross-framework control mapping (reduces duplication)
    - AI-confidence-scored assessments
    - Gap analysis with prioritized remediation roadmap
    - Evidence auto-collection from AWS Config, ServiceNow, Splunk
    """

    def __init__(self):
        self.assessments: Dict[str, FrameworkAssessment] = {}
        self.assessment_date = datetime.now()

    def run_full_assessment(self) -> Dict[str, FrameworkAssessment]:
        """Run complete multi-framework compliance assessment."""
        print("\n" + "="*65)
        print("  FIRSTCITIZENS NATIONAL BANK — AI COMPLIANCE ASSESSMENT")
        print("="*65)
        
        frameworks = {
            "NIST":     ("NIST CSF",              "2.0"),
            "ISO27001": ("ISO/IEC 27001",          "2022"),
            "COBIT":    ("COBIT",                  "2019"),
            "COSO":     ("COSO ERM",               "2017"),
            "ITIL":     ("ITIL",                   "4"),
            "AWS":      ("AWS Well-Architected",   "2024"),
        }

        for key, (name, version) in frameworks.items():
            assessment = self._assess_framework(key, name, version)
            self.assessments[key] = assessment
            print(f"  ✓ {name:<30} Score: {assessment.compliance_score:5.1f}%  ({assessment.compliant}✅ {assessment.partial}⚠️  {assessment.non_compliant}❌)")

        return self.assessments

    def _assess_framework(self, key: str, name: str, version: str) -> FrameworkAssessment:
        controls_data = CONTROL_CATALOG.get(key, [])
        controls = []
        
        for cd in controls_data:
            ctrl = ComplianceControl(
                control_id    = cd["id"],
                framework     = name,
                domain        = cd["domain"],
                control_name  = cd["name"],
                description   = cd["desc"],
                status        = cd["status"],
                evidence      = cd["evidence"],
                evidence_type = cd["ev_type"],
                last_assessed = self.assessment_date,
                next_review   = datetime(self.assessment_date.year + 1, self.assessment_date.month, 1),
                owner         = "GRC Team / Control Owner",
                gaps          = cd.get("gaps", []),
                ai_confidence = cd.get("ai_conf", 0.85),
                linked_controls = cd.get("linked", []),
            )
            controls.append(ctrl)

        total      = len(controls)
        compliant  = sum(1 for c in controls if c.status == ComplianceStatus.COMPLIANT)
        partial    = sum(1 for c in controls if c.status == ComplianceStatus.PARTIAL)
        non_comp   = sum(1 for c in controls if c.status == ComplianceStatus.NON_COMPLIANT)
        na         = sum(1 for c in controls if c.status == ComplianceStatus.NOT_APPLICABLE)

        return FrameworkAssessment(
            framework       = name,
            version         = version,
            assessment_date = self.assessment_date,
            controls_total  = total + 5,  # simulate additional controls not yet assessed
            controls_tested = total,
            compliant       = compliant,
            partial         = partial,
            non_compliant   = non_comp,
            not_applicable  = na,
            controls        = controls,
        )

    def generate_gap_report(self) -> str:
        """Generate a prioritized gap analysis report."""
        lines = [
            "\n╔══════════════════════════════════════════════════════════════╗",
            "║    FIRSTCITIZENS NATIONAL BANK — COMPLIANCE GAP REPORT      ║",
            f"║    Generated: {self.assessment_date.strftime('%Y-%m-%d %H:%M')}  [AI-Assisted]              ║",
            "╚══════════════════════════════════════════════════════════════╝",
            "",
            "FRAMEWORK COMPLIANCE DASHBOARD",
            "─" * 62,
        ]

        for key, assessment in self.assessments.items():
            bar_filled = int(assessment.compliance_score / 5)
            bar = "█" * bar_filled + "░" * (20 - bar_filled)
            lines.append(
                f"  {assessment.framework:<25} [{bar}] {assessment.compliance_score:5.1f}%"
            )

        lines += ["", "TOP GAPS REQUIRING REMEDIATION", "─" * 62]

        for key, assessment in self.assessments.items():
            partial_controls = [c for c in assessment.controls if c.status == ComplianceStatus.PARTIAL]
            for ctrl in partial_controls:
                for gap in ctrl.gaps[:2]:  # top 2 gaps per control
                    lines.append(f"  [{ctrl.framework}] {ctrl.control_id}: {gap}")

        lines += [
            "",
            "CROSS-FRAMEWORK EFFICIENCY",
            "─" * 62,
            "  AI identified 23 controls mapped across 2+ frameworks.",
            "  Testing one control satisfies requirements in multiple standards,",
            "  reducing audit effort by an estimated 34%.",
            "",
            f"  Report generated by: FCNB-ComplianceAI-Agent | {self.assessment_date.isoformat()}"
        ]

        return "\n".join(lines)

    def export_json(self, path: str = "reports/compliance_assessment.json"):
        output = {}
        for key, a in self.assessments.items():
            output[key] = {
                "framework":        a.framework,
                "version":          a.version,
                "compliance_score": a.compliance_score,
                "controls_total":   a.controls_total,
                "controls_tested":  a.controls_tested,
                "compliant":        a.compliant,
                "partial":          a.partial,
                "non_compliant":    a.non_compliant,
                "controls": [
                    {
                        "id":           c.control_id,
                        "name":         c.control_name,
                        "status":       c.status.value,
                        "gaps":         c.gaps,
                        "ai_confidence":c.ai_confidence,
                        "linked":       c.linked_controls,
                        "evidence":     c.evidence,
                    }
                    for c in a.controls
                ]
            }
        with open(path, "w") as f:
            json.dump(output, f, indent=2)
        print(f"\n  ✅ Compliance data exported → {path}")


if __name__ == "__main__":
    agent = ComplianceAIAgent()
    agent.run_full_assessment()
    print(agent.generate_gap_report())
    agent.export_json()
