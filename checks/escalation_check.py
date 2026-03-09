def check_privilege_escalation(iam_data):
    findings = []

    for user in iam_data["Users"]:
        if user.get("CanPrivilegeEscalate", False):
            findings.append({
                "user": user["UserName"],
                "issue": "Possible Privilege Escalation Path",
                "weight": 40
            })

    return findings