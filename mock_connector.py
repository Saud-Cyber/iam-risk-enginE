import json

def get_mock_iam_data():
    with open("data/mock_iam.json", "r") as f:
        return json.load(f)