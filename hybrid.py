import os

HERE = os.path.dirname(__file__)

RULE_SCORES = {"encoded_content":0.5, "hidden_content": 0.9}

def rule_score(result):
    if result["label"] == "benign":
        return 0.0

    return RULE_SCORES.get(result["matched_rule"], 1.0)