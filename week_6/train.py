from utils import get_text_and_rule, is_malicious, load_csv, metrics
from hybrid import combine, rule_score
import json
from semantic import SemanticClassifier

train_rows = load_csv("data/train.csv")
val_rows = load_csv("data/validation_set.csv")

train_texts = [get_text_and_rule(r)[0] for r in train_rows]
train_labels = [is_malicious(r["label"]) for r in train_rows]

val_parts = [get_text_and_rule(r) for r in val_rows]
val_labels = [is_malicious(r["label"]) for r in val_rows]
val_rule_scores = [rule_score(base) for _, base in val_parts]

best = None
for smoothing in [0.1, 0.5, 1.0]:
    model = SemanticClassifier(smoothing)
    model.train(train_texts, train_labels)
    sem_scores = [model.predict_proba(text) for text, _ in val_parts]

    for weight in [0.3, 0.4, 0.5, 0.6, 0.7]:
        for threshold in [0.3, 0.35, 0.4, 0.45, 0.5, 0.55, 0.6]:
            if threshold > weight:
                continue
            preds = [int(combine(r, s, weight, threshold)[1]) for r, s in zip(val_rule_scores, sem_scores)]
            m = metrics(val_labels, preds)
            key = (m["f1"], -m["fpr"])
            if best is None or key > best["key"]:
                best = {"key": key, "smoothing": smoothing, "weight": weight,
                        "threshold": threshold, "metrics": m}

print("Best settings:", {k: v for k, v in best.items() if k not in ("key", "metrics")})
print("Validation F1 = %.3f, FPR = %.3f" % (best["metrics"]["f1"], best["metrics"]["fpr"]))

final = SemanticClassifier(best["smoothing"])
final.train(train_texts, train_labels)
final.save("model.json")
with open("config.json", "w") as f:
    json.dump({"smoothing": best["smoothing"], "weight": best["weight"],
               "threshold": best["threshold"]}, f, indent=2)
print("Saved model.json and config.json")