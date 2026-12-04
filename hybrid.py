import json
import os
from semantic import SemanticClassifier

HERE = os.path.dirname(__file__)

RULE_SCORES = {"encoded_content":0.5, "hidden_content": 0.9}

def rule_score(result):
    if result["label"] == "benign":
        return 0.0

    return RULE_SCORES.get(result["matched_rule"], 1.0)

def load_config():
    with open(os.path.join(HERE, "config.json"), "r") as f:
        return json.load(f)

def load_model():
    return SemanticClassifier.load(os.path.join(HERE, "model.json"))

def combine(rule, semantic, weight, threshold):
    final = weight * rule + (1 - weight) * semantic
    return final, final >= threshold

def scan(raw, input_type="plain_text", model=None, config=None):