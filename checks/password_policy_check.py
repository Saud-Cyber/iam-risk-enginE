def check_password_policy(iam_data):
    findings = []

    policy = iam_data.get("PasswordPolicy", {})

    weak = False

    if policy.get("MinimumLength", 0) < 12:
        weak = True
    if not policy.get("RequireSymbols", False):
        weak = True
    if not policy.get("RequireUppercase", False):
        weak = True

    if weak:
        findings.append({
            "user": "ACCOUNT_POLICY",
            "issue": "Weak Password Policy",
            "weight": 25
        })

    return findings