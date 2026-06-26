#!/usr/bin/env python3
"""
FirstCitizens National Bank — GRC Simulation Runner
====================================================
DISCLAIMER: Fictional simulation for training purposes only.

Orchestrates the full AI-powered GRC simulation:
  1. Vulnerability triage (AI Agent)
  2. Compliance assessment (AI Agent)
  3. Security testing (AI Agent)
  4. Risk scoring & COSO ERM
  5. Report generation

Usage:
    python scripts/run_simulation.py --scenario full
    python scripts/run_simulation.py --scenario vuln-scan
    python scripts/run_simulation.py --scenario compliance-audit
"""

import sys
import os
import json
import argparse
from datetime import datetime

# Adjust path for local imports
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

def run_vulnerability_simulation():
    from src.agents.vuln_ai_agent import AIVulnerabilityTriageAgent
    agent = AIVulnerabilityTriageAgent()
    report = agent.ingest_scan(scanner="Tenable.io + AWS Inspector + Custom DAST")
    agent.auto_assign_and_ticket(report)
    print(agent.generate_executive_summary(report))
    os.makedirs("reports", exist_ok=True)
    agent.export_to_json(report, "reports/scan_report.json")
    return report

def run_compliance_simulation():
    from src.agents.compliance_ai_agent import ComplianceAIAgent
    agent = ComplianceAIAgent()
    agent.run_full_assessment()
    print(agent.generate_gap_report())
    os.makedirs("reports", exist_ok=True)
    agent.export_json("reports/compliance_assessment.json")
    return agent.assessments

def run_testing_simulation():
    from src.agents.testing_ai_agent import SecurityTestingAIAgent
    agent = SecurityTestingAIAgent()
    engagement = agent.run_dast_assessment("FCNB Online Banking Portal + Core Banking API")
    agent.run_red_team_assessment()
    print(agent.generate_test_report(engagement))
    os.makedirs("reports", exist_ok=True)
    agent.export_json(engagement, "reports/test_report.json")
    return engagement

def run_full_simulation():
    print("\n" + "█"*70)
    print("█  FIRSTCITIZENS NATIONAL BANK — FULL GRC AI SIMULATION             █")
    print("█  [TRAINING SIMULATION ONLY — NO REAL BANK DATA]                   █")
    print("█"*70)
    print(f"\n  Simulation started: {datetime.now().isoformat()}")
    print(f"  Frameworks: NIST CSF 2.0 | ISO 27001 | COBIT | COSO | ITIL 4 | AWS\n")

    print("\n" + "─"*70)
    print("  MODULE 1 OF 3: AI VULNERABILITY TRIAGE")
    print("─"*70)
    vuln_report = run_vulnerability_simulation()

    print("\n" + "─"*70)
    print("  MODULE 2 OF 3: AI COMPLIANCE ASSESSMENT")
    print("─"*70)
    compliance_data = run_compliance_simulation()

    print("\n" + "─"*70)
    print("  MODULE 3 OF 3: SECURITY TESTING")
    print("─"*70)
    test_engagement = run_testing_simulation()

    # Final summary
    print("\n" + "█"*70)
    print("  SIMULATION COMPLETE — SUMMARY")
    print("█"*70)
    print(f"\n  Vulnerabilities Found:    {len(vuln_report.vulnerabilities)}")
    print(f"  Critical Findings:        {vuln_report.critical_count}")
    print(f"  Frameworks Assessed:      {len(compliance_data)}")
    avg_score = sum(a.compliance_score for a in compliance_data.values()) / len(compliance_data)
    print(f"  Avg Compliance Score:     {avg_score:.1f}%")
    print(f"  Security Test Findings:   {len(test_engagement.findings)}")
    print(f"\n  Reports written to:       ./reports/")
    print(f"  Open the dashboard:       src/dashboard/grc_dashboard.html")
    print(f"\n  Simulation ended:         {datetime.now().isoformat()}")
    print("█"*70 + "\n")

def main():
    parser = argparse.ArgumentParser(
        description="FirstCitizens National Bank GRC Simulation Runner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Scenarios:
  full              Run all simulation modules
  vuln-scan         Run vulnerability scanning only
  compliance-audit  Run compliance assessment only
  security-test     Run security testing only
        """
    )
    parser.add_argument(
        "--scenario",
        choices=["full", "vuln-scan", "compliance-audit", "security-test"],
        default="full",
        help="Simulation scenario to run (default: full)"
    )
    args = parser.parse_args()

    scenario_map = {
        "full":             run_full_simulation,
        "vuln-scan":        run_vulnerability_simulation,
        "compliance-audit": run_compliance_simulation,
        "security-test":    run_testing_simulation,
    }
    scenario_map[args.scenario]()

if __name__ == "__main__":
    main()
