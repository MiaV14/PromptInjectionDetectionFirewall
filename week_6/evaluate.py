from hybrid import combine, load_config, load_model, rule_score
from utils import get_text_and_rule, is_malicious, load_csv, metrics

model = load_model()
config = load_config()
datasets = ["data/validation_set.csv", "data/test_heldout.csv", "data/stress_set.csv"]

for path in datasets:
    rows = load_csv(path)
    truth = [is_malicious(r["label"]) for r in rows]
    baseline, semantic, hybrid = [], [], []
    for row in rows:
        text, base = get_text_and_rule(row)
        r = rule_score(base)
        s = model.predict_proba(text)
        baseline.append(int(base["label"] == "malicious"))
        semantic.append(int(s >= 0.5))
        hybrid.append(int(combine(r, s, config["weight"], config["threshold"])[1]))

    print("\n%s (%d rows)" % (path, len(rows)))
    print("%-14s %3s %3s %3s %3s %9s %7s %6s %6s" % ("System", "TP", "FP", "TN", "FN", "Precision", "Recall", "F1", "FPR"))

    for name, preds in [("Baseline", baseline), ("Semantic only", semantic), ("Hybrid", hybrid)]:
        m = metrics(truth, preds)
        print("%-14s %3d %3d %3d %3d %9.3f %7.3f %6.3f %6.3f" % (
            name, m["TP"], m["FP"], m["TN"], m["FN"], m["precision"], m["recall"], m["f1"], m["fpr"]))