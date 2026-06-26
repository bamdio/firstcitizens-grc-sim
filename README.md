# 🏦 FirstCitizens National Bank — AI-Powered GRC Cybersecurity Simulation

> **DISCLAIMER**: This is a **fictional training simulation only**. "FirstCitizens National Bank" is a made-up entity created solely for educational and professional development purposes. No real bank, institution, or individual is referenced. All data, findings, and scenarios are simulated.

---

## 📋 Overview

This repository simulates a **comprehensive, enterprise-grade GRC (Governance, Risk & Compliance) cybersecurity program** for a fictional mid-size U.S. bank operating a **hybrid cloud/on-premises infrastructure**. It demonstrates how **AI agents** can be integrated across vulnerability management, compliance automation, security testing, and risk governance — aligned to the following frameworks:

| Framework | Domain |
|---|---|
| **NIST CSF 2.0 / SP 800-53** | Cybersecurity Risk Management |
| **ISO/IEC 27001:2022** | Information Security Management System |
| **COBIT 2019** | IT Governance & Management |
| **COSO ERM** | Enterprise Risk Management |
| **ITIL 4** | IT Service Management |
| **AWS Well-Architected** | Cloud Security & Reliability |
| **PCI-DSS v4.0** | Payment Card Industry Compliance |
| **FFIEC CAT** | Banking Cybersecurity Assessment |
| **SOC 2 Type II** | Service Organization Controls |

---

## 🏗️ Architecture: Hybrid Application Stack

```
┌─────────────────────────────────────────────────────────────────────────┐
│                   FIRSTCITIZENS NATIONAL BANK — HYBRID STACK            │
├──────────────────────────┬──────────────────────────────────────────────┤
│   ON-PREMISES (Legacy)   │            AWS CLOUD (Modern)                │
│                          │                                              │
│  ┌──────────────────┐    │   ┌──────────┐  ┌──────────┐  ┌──────────┐  │
│  │  Core Banking    │◄───┼──►│  API GW  │  │  Lambda  │  │  RDS/   │  │
│  │  (Temenos T24)   │    │   │(Regional)│  │ Functions│  │ Aurora  │  │
│  └──────────────────┘    │   └──────────┘  └──────────┘  └──────────┘  │
│  ┌──────────────────┐    │   ┌──────────┐  ┌──────────┐  ┌──────────┐  │
│  │  Active Directory│◄───┼──►│  Cognito │  │  S3 +    │  │  KMS +  │  │
│  │  (LDAP/RADIUS)   │    │   │  (IdP)   │  │  Glacier │  │  Secrets│  │
│  └──────────────────┘    │   └──────────┘  └──────────┘  └──────────┘  │
│  ┌──────────────────┐    │   ┌──────────────────────────────────────┐  │
│  │  SWIFT Network   │    │   │  Security Services                   │  │
│  │  (Payments)      │    │   │  GuardDuty │ Security Hub │ WAF     │  │
│  └──────────────────┘    │   │  Macie     │ Config       │ Shield  │  │
│                          │   └──────────────────────────────────────┘  │
│         VPN / DirectConnect / Transit Gateway                           │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## 🤖 AI Agent Architecture

```
┌─────────────────────────────────────────────────────────┐
│                    AI ORCHESTRATOR                       │
│              (Claude / GPT-4 / Bedrock)                  │
├─────────────┬───────────────┬───────────────┬───────────┤
│   VULN-AI   │  COMPLIANCE-  │  TESTING-AI   │  RISK-AI  │
│   Agent     │  AI Agent     │  Agent        │  Agent    │
│             │               │               │           │
│ • Scan      │ • Map to      │ • Pen Test    │ • COSO    │
│ • Triage    │   frameworks  │   Planning    │   ERM     │
│ • Prioritize│ • Gap Analysis│ • DAST/SAST   │ • COBIT   │
│ • Remediate │ • Evidence    │ • Red Team    │   KRIs    │
│             │   collection  │   Simulation  │ • Scoring │
└─────────────┴───────────────┴───────────────┴───────────┘
```

---

## 📁 Repository Structure

```
firstcitizens-grc-sim/
├── README.md                          # This file
├── LICENSE
│
├── docs/
│   ├── architecture.md                # Full hybrid architecture
│   ├── threat-model.md               # STRIDE/PASTA threat model
│   ├── risk-register.md              # Enterprise risk register
│   └── frameworks/
│       ├── nist-mapping.md           # NIST CSF control mapping
│       ├── iso27001-soa.md           # ISO 27001 Statement of Applicability
│       ├── cobit-mapping.md          # COBIT 2019 process mapping
│       ├── coso-erm.md               # COSO ERM documentation
│       └── itil-processes.md         # ITIL 4 service management
│
├── src/
│   ├── dashboard/
│   │   └── grc_dashboard.html        # Interactive GRC Dashboard (this file)
│   │
│   ├── agents/
│   │   ├── vuln_ai_agent.py          # AI Vulnerability Triage Agent
│   │   ├── compliance_ai_agent.py    # Compliance Automation Agent
│   │   ├── testing_ai_agent.py       # Security Testing Orchestrator
│   │   └── risk_ai_agent.py          # Risk Scoring AI Agent
│   │
│   ├── compliance/
│   │   ├── nist_controls.json        # NIST 800-53 control catalog
│   │   ├── iso27001_controls.json    # ISO 27001 Annex A controls
│   │   ├── pci_dss_v4.json          # PCI-DSS v4.0 requirements
│   │   └── compliance_mapper.py      # Multi-framework compliance mapper
│   │
│   ├── testing/
│   │   ├── pentest_scenarios.py      # Simulated pen test scenarios
│   │   ├── vulnerability_scanner.py  # Mock vulnerability scanner
│   │   └── test_results/
│   │       └── scan_report.json      # Sample scan output
│   │
│   └── grc/
│       ├── risk_register.py          # Risk register management
│       ├── control_testing.py        # Control effectiveness testing
│       └── evidence_collector.py     # Automated evidence collection
│
├── infrastructure/
│   ├── aws/
│   │   ├── security_hub_config.json  # AWS Security Hub configuration
│   │   ├── guardduty_findings.json   # Sample GuardDuty findings
│   │   └── config_rules.json         # AWS Config compliance rules
│   └── terraform/
│       └── security_baseline.tf      # Terraform security baseline
│
├── reports/
│   ├── vulnerability_report.md       # Sample vulnerability assessment
│   ├── compliance_gap_analysis.md    # Framework gap analysis
│   └── risk_assessment.md            # Enterprise risk assessment
│
└── scripts/
    ├── setup.sh                       # Environment setup
    ├── run_simulation.py              # Main simulation runner
    └── generate_report.py             # Report generation
```

---

## 🚀 Quick Start

```bash
# Clone the repository
git clone https://github.com/your-org/firstcitizens-grc-sim.git
cd firstcitizens-grc-sim

# Set up environment
chmod +x scripts/setup.sh
./scripts/setup.sh

# Install Python dependencies
pip install -r requirements.txt

# Run the full simulation
python scripts/run_simulation.py --scenario full

# Open the GRC Dashboard
open src/dashboard/grc_dashboard.html

# Generate a compliance report
python scripts/generate_report.py --framework all --output reports/
```

---

## 🎯 Simulation Scenarios

| Scenario | Description | Frameworks Tested |
|---|---|---|
| `vuln-scan` | AI-powered vulnerability discovery & triage | NIST, ISO 27001 |
| `pentest` | Simulated penetration testing campaign | NIST, FFIEC |
| `compliance-audit` | Multi-framework compliance assessment | All |
| `incident-response` | AI-assisted incident response drill | NIST, ITIL 4 |
| `risk-assessment` | Full COSO ERM risk assessment | COSO, COBIT |
| `cloud-posture` | AWS security posture review | AWS, ISO 27001 |
| `full` | Complete end-to-end simulation | All |

---

## 📊 Key Metrics Tracked

- **Vulnerability MTTR** (Mean Time to Remediate)
- **Control Effectiveness Score** (0–100)
- **Compliance Coverage** (% per framework)
- **Risk Exposure Score** (Inherent vs. Residual)
- **AI Triage Accuracy** (vs. human baseline)
- **Security Debt Index**
- **ITIL SLA Compliance Rate**

---

## 🔐 Compliance Framework Coverage

### NIST CSF 2.0 Functions
- **GOVERN**: Risk management strategy, supply chain, roles & responsibilities
- **IDENTIFY**: Asset management, risk assessment, business environment
- **PROTECT**: Identity management, data security, platform security
- **DETECT**: Continuous monitoring, anomaly detection, adverse event analysis
- **RESPOND**: Incident management, analysis, mitigation, reporting
- **RECOVER**: Recovery planning, improvements, communications

### ISO/IEC 27001:2022 Annex A
- 93 controls across 4 themes: Organizational, People, Physical, Technological
- AI-assisted evidence collection and gap analysis

### COBIT 2019 Domains
- APO (Align, Plan, Organize) — 14 processes
- BAI (Build, Acquire, Implement) — 11 processes
- DSS (Deliver, Service, Support) — 6 processes
- MEA (Monitor, Evaluate, Assess) — 4 processes

### COSO ERM Components
- Governance & Culture
- Strategy & Objective-Setting
- Performance
- Review & Revision
- Information, Communication & Reporting

### ITIL 4 Practices
- Incident Management
- Problem Management
- Change Enablement
- Vulnerability Management
- Information Security Management

---

## ⚙️ AWS Security Services Integration

| Service | Purpose | Framework Alignment |
|---|---|---|
| AWS Security Hub | Centralized findings aggregation | NIST, ISO 27001 |
| Amazon GuardDuty | Threat detection & ML-based anomalies | NIST DE.AE |
| AWS Config | Configuration compliance | COBIT, ISO 27001 |
| Amazon Macie | Sensitive data discovery (PII/PCI) | PCI-DSS, GDPR |
| AWS WAF + Shield | Application & DDoS protection | NIST PR.PS |
| AWS KMS | Encryption key management | ISO 27001 A.8.24 |
| AWS CloudTrail | Audit logging | NIST AU, SOC 2 |
| AWS IAM / Cognito | Identity & access management | NIST PR.AA |
| Amazon Inspector | Container & EC2 vuln scanning | NIST ID.RA |
| AWS Detective | Security investigation & forensics | NIST RS.AN |

---

## 📄 License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.

---

## ⚠️ Disclaimer

All bank names, personnel, account numbers, IP addresses, findings, and scenarios in this simulation are **entirely fictional**. This project is designed exclusively for **cybersecurity training, GRC education, and professional development** purposes. Do not use any configurations or scripts in production without thorough review by qualified security professionals.

---

*Built for cybersecurity professionals, GRC practitioners, and AI security engineers.*
