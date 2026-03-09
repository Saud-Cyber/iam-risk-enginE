def calculate_privilege_exposure(iam_data):
    findings = []

    for user in iam_data["Users"]:
        score = 0

        policies = user.get("AttachedPolicies", [])
        policy_count = user.get("PolicyCount", 0)

        # Admin access
        if "AdministratorAccess" in policies:
            score += 40

        # Wildcard risk
        if user.get("HasWildcardPolicy", False):
            score += 30

        # Privilege escalation risk
        if user.get("CanPrivilegeEscalate", False):
            score += 25

        # Too many policies (breadth risk)
        if policy_count >= 5:
            score += 10
        elif policy_count >= 3:
            score += 5

        # Small baseline for any permissions
        if policies and score == 0:
            score += 5

        # Cap the privilege score
        score = min(score, 60)

        if score > 0:
            findings.append({
                "user": user["UserName"],
                "issue": f"Privilege Exposure Score = {score}",
                "weight": score
            })

    return findings