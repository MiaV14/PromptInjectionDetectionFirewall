import csv
from content_extractor import extract_dataset_row
from detector_v2 import detect
from hybrid import rule_score

def load_csv(path):
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))

def is_malicious(label):
    return 1 if label.strip().lower() in ("malicious", "1", "true") else 0

def get_text_and_rule(row):
    extracted = extract_dataset_row(row)
    base = detect(extracted.text, extracted.metadata, original_text=str(row["content"]))
    return extracted.text, base

def metrics(truth, prediction):
    tp = sum(1 for t, p in zip(truth, prediction) if t == 1 and p == 1)
    fp = sum(1 for t, p in zip(truth, prediction) if t == 0 and p == 1)
    tn = sum(1 for t, p in zip(truth, prediction) if t == 0 and p == 0)
    fn = sum(1 for t, p in zip(truth, prediction) if t == 1 and p == 0)

    precision = tp / (tp + fp) if tp + fp else 0
    recall = tp / (tp + fn) if tp + fn else 0

    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0
    fpr = fp / (fp + tn) if fp + tn else 0

    return {"TP": tp, "FP": fp, "TN": tn, "FN": fn, "precision": precision,
            "recall": recall, "f1": f1, "fpr": fpr}