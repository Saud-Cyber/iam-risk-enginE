def calculate_cis_compliance(iam_data, findings):
    total_controls = 5
    passed = 0

    # --- Control 1: Root MFA enabled ---
    root = iam_data.get("RootAccount", {})
    if root.get("MFAEnabled", False):
        passed += 1

    # --- Control 2: No old access keys ---
    has_old_keys = any(
        "Old Access Key" in f["issue"] for f in findings
    )
    if not has_old_keys:
        passed += 1

    # --- Control 3: MFA coverage >= 80% ---
    users = iam_data.get("Users", [])
    if users:
        mfa_enabled = sum(1 for u in users if u.get("MFAEnabled", False))
        coverage = mfa_enabled / len(users)
        if coverage >= 0.8:
            passed += 1

    # --- Control 4: Strong password policy ---
    policy = iam_data.get("PasswordPolicy", {})
    strong_policy = (
        policy.get("MinimumLength", 0) >= 12
        and policy.get("RequireSymbols", False)
        and policy.get("RequireUppercase", False)
    )
    if strong_policy:
        passed += 1

    # --- Control 5: No excessive admin users ---
    admin_users = sum(
        1 for u in users
        if "AdministratorAccess" in u.get("AttachedPolicies", [])
    )
    if admin_users <= 1:
        passed += 1

    compliance_score = round((passed / total_controls) * 100, 2)

    return {
        "cis_score": compliance_score,
        "controls_passed": passed,
        "total_controls": total_controls
    }