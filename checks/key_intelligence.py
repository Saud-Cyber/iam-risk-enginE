from datetime import datetime, timezone

def analyze_access_keys(iam_data):
    findings = []
    now = datetime.now(timezone.utc)

    for user in iam_data.get("Users", []):
        keys = user.get("AccessKeys", [])

        # ---- Multiple keys risk ----
        if len(keys) > 1:
            findings.append({
                "user": user["UserName"],
                "issue": "Multiple Active Access Keys",
                "weight": 10
            })

        for key in keys:
            created = datetime.fromisoformat(
                key["CreateDate"].replace("Z", "+00:00")
            )
            age_days = (now - created).days

            # ---- Age buckets ----
            if age_days > 180:
                weight = 25
            elif age_days > 120:
                weight = 20
            elif age_days > 90:
                weight = 15
            else:
                weight = 0

            if weight > 0:
                findings.append({
                    "user": user["UserName"],
                    "issue": f"Access Key Age Risk ({age_days} days)",
                    "weight": weight
                })

    return findings