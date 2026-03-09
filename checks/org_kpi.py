def calculate_org_kpis(iam_data, risk_report):
    users = iam_data.get("Users", [])
    total_users = len(users)

    if total_users == 0:
        return {}

    # ---- MFA coverage ----
    mfa_enabled = sum(1 for u in users if u.get("MFAEnabled", False))
    mfa_percent = round((mfa_enabled / total_users) * 100, 2)

    # ---- Admin users ----
    admin_users = sum(
        1 for u in users
        if "AdministratorAccess" in u.get("AttachedPolicies", [])
    )
    admin_percent = round((admin_users / total_users) * 100, 2)

    # ---- Old keys ----
    old_key_users = sum(
        1 for u in users
        for k in u.get("AccessKeys", [])
        if "2023" in k.get("CreateDate", "")
    )
    old_key_percent = round((old_key_users / total_users) * 100, 2)

    # ---- High risk identities ----
    high_risk = sum(
        1 for r in risk_report.values()
        if isinstance(r, dict) and r.get("level") in ["High", "Critical"]
    )

    # ---- Identity risk index ----
    scores = [
        r.get("score", 0)
        for r in risk_report.values()
        if isinstance(r, dict)
    ]
    avg_risk = round(sum(scores) / len(scores), 2) if scores else 0

    return {
        "mfa_percent": mfa_percent,
        "admin_percent": admin_percent,
        "old_key_percent": old_key_percent,
        "high_risk_identities": high_risk,
        "identity_risk_index": avg_risk,
    }