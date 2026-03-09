def check_wildcard_policy(iam_data):
    findings = []

    for user in iam_data["Users"]:
        if user.get("HasWildcardPolicy", False):
            findings.append({
                "user": user["UserName"],
                "issue": "Wildcard Policy Detected",
                "weight": 30
            })

    return findings