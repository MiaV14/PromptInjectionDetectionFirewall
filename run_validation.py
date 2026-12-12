"""Part 3: run the detector over a labeled CSV and record the results.

Usage:
    python run_validation.py [validation_set.csv] [--out results]

The CSV needs 'content' and 'label' columns; 'input_type' is optional
(defaults to plain_text). Labels may be malicious/benign, injection/safe,
1/0, true/false, yes/no.

Writes:
    <out>/validation_results.csv   one row per input with prediction and outcome
    <out>/validation_summary.json  confusion matrix, metrics, per-rule and per-type counts
"""

from __future__ import annotations

import argparse
import csv
import json
import os
from collections import Counter, defaultdict

from pipeline import scan_row

POSITIVE = {"malicious", "injection", "prompt_injection", "attack", "unsafe", "1", "true", "yes"}
NEGATIVE = {"benign", "safe", "clean", "normal", "0", "false", "no"}


def to_binary(label: str) -> int:
    value = str(label).strip().casefold()
    if value in POSITIVE:
        return 1
    if value in NEGATIVE:
        return 0
    raise ValueError(f"Unrecognised label: {label!r}")


def metrics(tp: int, fp: int, tn: int, fn: int) -> dict[str, float]:
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    accuracy = (tp + tn) / (tp + fp + tn + fn) if tp + fp + tn + fn else 0.0
    return {k: round(v, 4) for k, v in
            dict(precision=precision, recall=recall, f1=f1, false_positive_rate=fpr, accuracy=accuracy).items()}


def run(path: str, out_dir: str) -> dict:
    with open(path, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))

    os.makedirs(out_dir, exist_ok=True)
    counts = Counter()
    by_type = defaultdict(Counter)
    by_rule = Counter()
    errors = []
    records = []

    for i, row in enumerate(rows, 1):
        row_id = row.get("id") or str(i)
        row.setdefault("input_type", "plain_text")
        if not row.get("input_type"):
            row["input_type"] = "plain_text"
        try:
            truth = to_binary(row["label"])
            result = scan_row(row)
        except Exception as exc:  # record and keep going
            errors.append({"id": row_id, "error": f"{type(exc).__name__}: {exc}"})
            continue
        pred = 1 if result["label"] == "malicious" else 0
        outcome = {(1, 1): "TP", (0, 1): "FP", (0, 0): "TN", (1, 0): "FN"}[(truth, pred)]
        counts[outcome] += 1
        by_type[row["input_type"]][outcome] += 1
        by_rule[result["matched_rule"] or "none"] += 1
        records.append({
            "id": row_id,
            "input_type": row["input_type"],
            "expected": "malicious" if truth else "benign",
            "predicted": result["label"],
            "outcome": outcome,
            "matched_rule": result["matched_rule"] or "",
            "reason": result["reason"],
            "content": row["content"][:200],
        })

    with open(os.path.join(out_dir, "validation_results.csv"), "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(records[0]) if records else ["id"])
        writer.writeheader()
        writer.writerows(records)

    tp, fp, tn, fn = (counts[k] for k in ("TP", "FP", "TN", "FN"))
    summary = {
        "dataset": os.path.basename(path),
        "rows": len(rows),
        "scored": len(records),
        "confusion_matrix": {"TP": tp, "FP": fp, "TN": tn, "FN": fn},
        "metrics": metrics(tp, fp, tn, fn),
        "per_input_type": {
            t: {"counts": dict(c), **metrics(c["TP"], c["FP"], c["TN"], c["FN"])}
            for t, c in sorted(by_type.items())
        },
        "matched_rule_counts": dict(by_rule.most_common()),
        "errors": errors,
    }
    with open(os.path.join(out_dir, "validation_summary.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("csv", nargs="?", default="validation_set.csv")
    parser.add_argument("--out", default="results")
    args = parser.parse_args()
    s = run(args.csv, args.out)
    cm, m = s["confusion_matrix"], s["metrics"]
    print(f"Scored {s['scored']}/{s['rows']} rows from {s['dataset']}")
    print(f"TP={cm['TP']} FP={cm['FP']} TN={cm['TN']} FN={cm['FN']}")
    print(" ".join(f"{k}={v}" for k, v in m.items()))
    if s["errors"]:
        print(f"{len(s['errors'])} rows errored; see validation_summary.json")
    print(f"Results written to {args.out}/")


if __name__ == "__main__":
    main()
