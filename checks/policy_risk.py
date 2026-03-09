def analyze_policy_risk(iam_data):
    findings = []

    sensitive_actions = [
        "iam:*",
        "sts:AssumeRole",
        "iam:PassRole",
        "iam:AttachUserPolicy",
    ]

    for user in iam_data.get("Users", []):
        policies = user.get("AttachedPolicies", [])
        score = 0

        # ---- Admin policy ----
        if "AdministratorAccess" in policies:
            score += 40

        # ---- Wildcard policy flag ----
        if user.get("HasWildcardPolicy", False):
            score += 30

        # ---- Sensitive action simulation ----
        if user.get("CanPrivilegeEscalate", False):
            score += 25

        # ---- Policy breadth ----
        policy_count = user.get("PolicyCount", 0)
        if policy_count >= 5:
            score += 10
        elif policy_count >= 3:
            score += 5

        if score > 0:
            findings.append({
                "user": user["UserName"],
                "issue": f"Policy Risk Score = {score}",
                "weight": score
            })

    return findings