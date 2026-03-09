def check_admin_users(iam_data):
    findings = []

    for user in iam_data["Users"]:
        if "AdministratorAccess" in user["AttachedPolicies"]:
            findings.append({
                "user": user["UserName"],
                "issue": "AdministratorAccess Attached",
                "weight": 35
            })

    return findings