def check_mfa(iam_data):
    findings = []

    for user in iam_data["Users"]:
        if not user["MFAEnabled"]:
            findings.append({
                "user": user["UserName"],
                "issue": "MFA Not Enabled",
                "weight": 20
            })

    return findings