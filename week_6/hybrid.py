import json
import os
from week_6.semantic import SemanticClassifier
from content_extractor import extract_content
from detector_v2 import detect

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
    model = model or load_model()
    config = config or load_config()
    extracted = extract_content(raw, input_type)
    base = detect(extracted.text, extracted.metadata, original_text=str(raw))
    if base["matched_rule"] == "allowlist":
        return {"label": "benign", "rule_score": 0.0, "semantic_score": 0.0, "final_score": 0.0,
                "matched_rule": "allowlist", "text": extracted.text}
    r = rule_score(base)
    s = model.predict_proba(extracted.text)
    final, is_bad = combine(r, s, config["weight"], config["threshold"])
    return {"label": "malicious" if is_bad else "benign", "rule_score": r,
            "semantic_score": round(s, 3), "final_score": round(final, 3),
            "matched_rule": base["matched_rule"], "text": extracted.text}