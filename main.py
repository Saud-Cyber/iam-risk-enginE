import json
from dashboard_generator import generate_dashboard
from checks.smart_privilege_check import calculate_privilege_exposure
from mock_connector import get_mock_iam_data
from checks.root_check import check_root_account
from checks.escalation_check import check_privilege_escalation
from checks.cis_compliance import calculate_cis_compliance
from checks.password_policy_check import check_password_policy
from checks.wildcard_check import check_wildcard_policy
from checks.old_key_check import check_old_access_keys
from checks.admin_check import check_admin_users
from checks.mfa_check import check_mfa
from checks.key_intelligence import analyze_access_keys
from checks.policy_risk import analyze_policy_risk
from checks.org_kpi import calculate_org_kpis
from checks.mfa_intelligence import analyze_mfa_intelligence
from checks.attack_graph import build_attack_paths
from risk_engine import calculate_risk

def main():
    print("[+] Running IAM Risk Scan (Simulation Mode)...")

    iam_data = get_mock_iam_data()

    attack_paths = build_attack_paths(iam_data)
    with open("reports/attack_paths.json", "w") as f:
         json.dump(attack_paths, f, indent=4)
    admin_findings = check_admin_users(iam_data)
    mfa_findings = check_mfa(iam_data)
    wildcard_findings = check_wildcard_policy(iam_data)
    oldkey_findings = check_old_access_keys(iam_data)
    root_findings = check_root_account(iam_data)
    escalation_findings = check_privilege_escalation(iam_data)
    password_findings = check_password_policy(iam_data)
    smart_findings = calculate_privilege_exposure(iam_data)
    key_findings = analyze_access_keys(iam_data)
    policy_findings = analyze_policy_risk(iam_data)
    mfa_intel_findings = analyze_mfa_intelligence(iam_data)

    all_findings = (
        admin_findings
        + mfa_findings
        + wildcard_findings
        + oldkey_findings
        + root_findings
        + escalation_findings
        + password_findings
        + smart_findings
        + key_findings
        + policy_findings
        + mfa_intel_findings
        )
    
    risk_report = calculate_risk(all_findings)
    org_kpis = calculate_org_kpis(iam_data, risk_report)
    cis_report = calculate_cis_compliance(iam_data, all_findings)

    with open("reports/report.json", "w") as f:
        json.dump(risk_report, f, indent=4)

    generate_dashboard(cis_report,org_kpis,attack_paths)
    print("[✓] Scan Complete. Report Generated.")

    

def run_scan():
    main()

if __name__ == "__main__":
    main()