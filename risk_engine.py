def calculate_risk(findings):
    user_scores = {}

    # -------- RAW SCORE AGGREGATION --------
    for item in findings:
        user = item['user']
        weight = item['weight']

        if user not in user_scores:
            user_scores[user] = 0

        user_scores[user] += weight

    # -------- NORMALIZATION --------
    MAX_SCORE = 200  # research tuning parameter

    classified = {}

    for user, raw_score in user_scores.items():
        normalized_score = min((raw_score / MAX_SCORE) * 100, 100)
        normalized_score = round(normalized_score, 2)

        # -------- RISK LEVELS (normalized) --------
        if normalized_score < 25:
            level = "Low"
        elif normalized_score < 50:
            level = "Medium"
        elif normalized_score < 75:
            level = "High"
        else:
            level = "Critical"

        signal_count = raw_score / 20
        confidence = min(round(0.5 + (signal_count * 0.05), 2), 0.95)

        classified[user] = {
            "raw_score": raw_score,
            "score": normalized_score,
            "confidence": confidence,
            "level": level
            }

    return classified