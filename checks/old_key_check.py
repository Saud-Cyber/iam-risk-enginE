from datetime import datetime, timezone

def check_old_access_keys(iam_data):
    findings = []

    now = datetime.now(timezone.utc)

    for user in iam_data["Users"]:
        for key in user.get("AccessKeys", []):
            created = datetime.fromisoformat(
                key["CreateDate"].replace("Z", "+00:00")
            )
            age_days = (now - created).days

            if age_days > 90:
                findings.append({
                    "user": user["UserName"],
                    "issue": f"Old Access Key ({age_days} days)",
                    "weight": 15
                })

    return findings