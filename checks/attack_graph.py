def build_attack_paths(iam_data):
    paths = []

    for user in iam_data.get("Users", []):
        username = user["UserName"]

        # direct admin
        if "AdministratorAccess" in user.get("AttachedPolicies", []):
            paths.append({
                "source": username,
                "target": "AdminAccess",
                "type": "DirectAdmin"
            })

        # escalation path
        if user.get("CanPrivilegeEscalate", False):
            paths.append({
                "source": username,
                "target": "AdminAccess",
                "type": "PrivilegeEscalation"
            })

        # wildcard risk
        if user.get("HasWildcardPolicy", False):
            paths.append({
                "source": username,
                "target": "FullAccess",
                "type": "WildcardPolicy"
            })

    return paths