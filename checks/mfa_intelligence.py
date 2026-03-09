def analyze_mfa_intelligence(iam_data):
    findings = []

    users = iam_data.get("Users", [])
    if not users:
        return findings

    high_priv_users = 0
    high_priv_without_mfa = 0

    for user in users:
        is_privileged = (
            "AdministratorAccess" in user.get("AttachedPolicies", [])
            or user.get("CanPrivilegeEscalate", False)
        )

        if is_privileged:
            high_priv_users += 1
            if not user.get("MFAEnabled", False):
                high_priv_without_mfa += 1

                findings.append({
                    "user": user["UserName"],
                    "issue": "Privileged User Without MFA",
                    "weight": 35
                })

    # ---- Org-level signal ----
    if high_priv_users > 0:
        ratio = high_priv_without_mfa / high_priv_users
        if ratio > 0.5:
            findings.append({
                "user": "ORG_SECURITY",
                "issue": "Poor MFA Coverage for Privileged Users",
                "weight": 30
            })

    return findings