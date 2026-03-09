def check_root_account(iam_data):
    findings = []

    root = iam_data.get("RootAccount", {})

    if not root.get("MFAEnabled", True):
        findings.append({
            "user": "ROOT_ACCOUNT",
            "issue": "Root MFA Not Enabled",
            "weight": 50
        })

    if root.get("HasAccessKeys", False):
        findings.append({
            "user": "ROOT_ACCOUNT",
            "issue": "Root Has Access Keys",
            "weight": 60
        })

    return findings