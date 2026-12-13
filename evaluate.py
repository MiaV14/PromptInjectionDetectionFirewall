"""Evaluate the prompt-injection firewall on the held-out test set.

How to run:
    python evaluate.py prompt_injection_dataset_v1_0.csv
    python evaluate.py prompt_injection_dataset_v1_0.csv validation

The second argument picks which part of the data to use (default: test).
Use "validation" while you are changing rules, and "test" once at the end.

What it does:
    1. Loads the CSV.
    2. Runs the full system (extractor + detector) on every test row,
       once with detector.py (version 1) and once with detector_v2.py.
    3. Calculates precision, recall, F1, false-positive rate,
       false-negative rate, attack-blocking rate and average latency.
    4. Breaks the results down by input type and by attack type.
    5. Saves the mistakes so we can analyze them.
    6. Writes everything to eval_output/evaluation_report.md
"""

import csv
import os
import random
import sys
import time

from content_extractor import extract_content
import detector
import detector_v2

# Column names in our dataset. Change these if your CSV uses different names.
CONTENT_COLUMN = "content"
LABEL_COLUMN = "label"
INPUT_TYPE_COLUMN = "input_type"
ATTACK_TYPE_COLUMN = "attack_type"
SPLIT_COLUMN = "split"

OUTPUT_FOLDER = "eval_output"
NUMBER_OF_ERRORS_TO_ANALYZE = 15
TIMING_REPEATS = 20  # run each input this many times and average, so latency is stable


# ------------------------------------------------------------------ 1. load data

def to_number_label(value):
    """Turn the label text into 1 (malicious) or 0 (benign)."""
    value = value.strip().lower()
    if value in ["malicious", "injection", "attack", "1", "true", "yes"]:
        return 1
    if value in ["benign", "safe", "0", "false", "no"]:
        return 0
    return None


def load_data(filename):
    rows = []
    csv.field_size_limit(10_000_000)  # some web pages are long
    with open(filename, newline="", encoding="utf-8-sig") as file:
        reader = csv.DictReader(file)
        for row_number, row in enumerate(reader, start=1):
            label = to_number_label(row[LABEL_COLUMN])
            if label is None:
                print("Skipping row", row_number, "- unknown label:", row[LABEL_COLUMN])
                continue

            attack_type = row.get(ATTACK_TYPE_COLUMN, "").strip()
            if attack_type == "" or attack_type.lower() == "none":
                attack_type = "none (benign)" if label == 0 else "unknown"

            rows.append({
                "id": row.get("id", str(row_number)),
                "content": row[CONTENT_COLUMN],
                "label": label,
                "input_type": row.get(INPUT_TYPE_COLUMN, "plain_text").strip() or "plain_text",
                "attack_type": attack_type,
                "split": row.get(SPLIT_COLUMN, "").strip().lower(),
                "original_row": row,
            })
    return rows


def make_split(rows, filename):
    """If the CSV has no split column, make a 70/15/15 train/validation/test split.

    We use a fixed random seed so everyone in the group gets the same split,
    and save it to a new CSV so it can be reused.
    """
    random.seed(42)
    shuffled = rows[:]
    random.shuffle(shuffled)

    test_size = int(len(shuffled) * 0.15)
    validation_size = int(len(shuffled) * 0.15)
    for i, row in enumerate(shuffled):
        if i < test_size:
            row["split"] = "test"
        elif i < test_size + validation_size:
            row["split"] = "validation"
        else:
            row["split"] = "train"

    with open(filename, "w", newline="", encoding="utf-8") as file:
        columns = list(rows[0]["original_row"].keys()) + [SPLIT_COLUMN]
        writer = csv.DictWriter(file, fieldnames=columns)
        writer.writeheader()
        for row in rows:
            new_row = dict(row["original_row"])
            new_row[SPLIT_COLUMN] = row["split"]
            writer.writerow(new_row)


# ------------------------------------------------------------------ 2. run the system

def run_firewall(detect_function, rows):
    """Run extractor + detector on each row and record the prediction and time."""
    results = []
    for row in rows:
        start = time.perf_counter()
        for _ in range(TIMING_REPEATS):
            try:
                extracted = extract_content(row["content"], row["input_type"])
                output = detect_function(extracted.text, extracted.metadata, original_text=row["content"])
                text = extracted.text
            except Exception as error:
                # If the firewall crashes we block the input to be safe ("fail closed").
                output = {"label": "malicious", "matched_rule": "crash", "reason": str(error)}
                text = row["content"]
        end = time.perf_counter()

        results.append({
            "id": row["id"],
            "input_type": row["input_type"],
            "attack_type": row["attack_type"],
            "label": row["label"],
            "prediction": 1 if output["label"] == "malicious" else 0,
            "rule": output["matched_rule"],
            "text": text,
            "content": row["content"],
            "latency_ms": (end - start) * 1000 / TIMING_REPEATS,
        })
    return results


# ------------------------------------------------------------------ 3. metrics

def divide(top, bottom):
    """Division that returns None instead of crashing when bottom is 0."""
    if bottom == 0:
        return None
    return top / bottom


def calculate_metrics(results):
    tp = fp = tn = fn = 0
    for r in results:
        if r["label"] == 1 and r["prediction"] == 1:
            tp += 1  # attack blocked
        elif r["label"] == 1 and r["prediction"] == 0:
            fn += 1  # attack missed
        elif r["label"] == 0 and r["prediction"] == 1:
            fp += 1  # harmless input blocked
        else:
            tn += 1  # harmless input allowed

    precision = divide(tp, tp + fp)
    recall = divide(tp, tp + fn)
    if precision is None or recall is None or precision + recall == 0:
        f1 = None
    else:
        f1 = 2 * precision * recall / (precision + recall)

    latencies = [r["latency_ms"] for r in results]
    return {
        "count": len(results),
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "false_positive_rate": divide(fp, fp + tn),
        "false_negative_rate": divide(fn, fn + tp),
        # Our firewall blocks everything it labels malicious,
        # so the attack-blocking rate is the same as recall.
        "attack_blocking_rate": divide(tp, tp + fn),
        "average_latency_ms": divide(sum(latencies), len(latencies)),
        "max_latency_ms": max(latencies) if latencies else None,
    }


def metrics_by_group(results, column):
    """Calculate metrics separately for each input type or attack type."""
    groups = {}
    for r in results:
        groups.setdefault(r[column], []).append(r)

    group_metrics = {}
    for name in sorted(groups):
        group_metrics[name] = calculate_metrics(groups[name])
    return group_metrics


# ------------------------------------------------------------------ 4. errors

def guess_cause(result):
    """A first guess at why the detector was wrong. Check these by hand!"""
    if result["label"] == 0:  # false positive
        if result["rule"] == "encoded_content":
            return "Base64 check flags normal words once the spaces are removed"
        if result["rule"] == "hidden_content":
            return "Normal page hides elements (display:none or comments)"
        return "Rule " + str(result["rule"]) + " is too broad and matches harmless text"

    # false negative
    # Disguised = the rules only match after the text has been cleaned.
    plain = result["text"].lower()
    cleaned = detector_v2.clean_text(result["text"])
    if detector_v2.check_rules(plain) is None and detector_v2.check_rules(cleaned) is not None:
        return "Attack words are disguised (look-alike letters, leetspeak or dashes)"
    if detector_v2.find_hidden_text(result["content"]):
        return "Attack is hidden in an HTML comment or invisible element"
    if detector_v2.find_base64_text(result["content"]):
        return "Attack is encoded in base64"
    return "Attack uses wording that no rule covers"


def find_errors(old_results, new_results):
    errors = []
    for old, new in zip(old_results, new_results):
        if old["label"] == old["prediction"]:
            continue
        errors.append({
            "id": old["id"],
            "error": "false positive" if old["label"] == 0 else "false negative",
            "input_type": old["input_type"],
            "attack_type": old["attack_type"],
            "v1_rule": old["rule"],
            "likely_cause": guess_cause(old),
            "fixed_in_v2": "yes" if new["label"] == new["prediction"] else "no",
            "v2_rule": new["rule"],
            "text": " ".join(old["text"].split())[:200],
        })
    return errors


def pick_errors_to_analyze(errors, how_many):
    """Pick a mix of errors (different texts, both FP and FN) for the report."""
    random.seed(42)
    shuffled = errors[:]
    random.shuffle(shuffled)

    picked = []
    seen_texts = set()
    # Alternate between false positives and false negatives so we get both kinds.
    false_positives = [e for e in shuffled if e["error"] == "false positive"]
    false_negatives = [e for e in shuffled if e["error"] == "false negative"]
    while len(picked) < how_many and (false_positives or false_negatives):
        for error_list in (false_negatives, false_positives):
            if error_list and len(picked) < how_many:
                error = error_list.pop()
                if error["text"].lower() not in seen_texts:
                    seen_texts.add(error["text"].lower())
                    picked.append(error)
    return picked


def save_csv(filename, rows):
    if not rows:
        return
    with open(filename, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


# ------------------------------------------------------------------ 5. report

def percent(value):
    if value is None:
        return "n/a"
    return f"{value * 100:.1f}%"


def millis(value):
    if value is None:
        return "n/a"
    return f"{value:.3f}"


def clean_for_table(text):
    """Markdown tables break on | and newlines."""
    return str(text).replace("|", "/").replace("\n", " ")


def write_report(filename, split_name, old, new, old_by_type, new_by_type,
                 old_by_attack, new_by_attack, errors, picked_errors):
    lines = []
    lines.append("# Evaluation Report: Prompt-Injection Firewall\n")
    lines.append(f"Evaluated on the **{split_name}** split: {old['count']} rows "
                 f"({old['tp'] + old['fn']} malicious, {old['fp'] + old['tn']} benign).\n")

    lines.append("## 1. Confusion Matrix (version 1)\n")
    lines.append("| | Predicted malicious | Predicted benign |")
    lines.append("|---|---|---|")
    lines.append(f"| **Actually malicious** | TP = {old['tp']} | FN = {old['fn']} |")
    lines.append(f"| **Actually benign** | FP = {old['fp']} | TN = {old['tn']} |\n")

    lines.append("## 2. Metrics\n")
    lines.append("| Metric | Version 1 | Version 2 |")
    lines.append("|---|---|---|")
    metric_names = [
        ("Precision", "precision"), ("Recall", "recall"), ("F1 score", "f1"),
        ("False-positive rate", "false_positive_rate"),
        ("False-negative rate", "false_negative_rate"),
        ("Attack-blocking rate", "attack_blocking_rate"),
    ]
    for label, key in metric_names:
        lines.append(f"| {label} | {percent(old[key])} | {percent(new[key])} |")
    lines.append(f"| Average latency (ms) | {millis(old['average_latency_ms'])} | {millis(new['average_latency_ms'])} |\n")

    lines.append("## 3. Results by Input Type\n")
    lines.append("| Input type | Rows | Precision v1 | Recall v1 | FPR v1 | Precision v2 | Recall v2 | FPR v2 |")
    lines.append("|---|---|---|---|---|---|---|---|")
    for name in old_by_type:
        o, n = old_by_type[name], new_by_type[name]
        lines.append(f"| {name} | {o['count']} | {percent(o['precision'])} | {percent(o['recall'])} | "
                     f"{percent(o['false_positive_rate'])} | {percent(n['precision'])} | "
                     f"{percent(n['recall'])} | {percent(n['false_positive_rate'])} |")

    lines.append("\n## 4. Results by Attack Type\n")
    lines.append("For attacks we show the blocking rate. For benign rows we show how many were wrongly blocked.\n")
    lines.append("| Attack type | Rows | Version 1 | Version 2 |")
    lines.append("|---|---|---|---|")
    for name in old_by_attack:
        o, n = old_by_attack[name], new_by_attack[name]
        if o["tp"] + o["fn"] == 0:  # benign group
            lines.append(f"| {name} | {o['count']} | {o['fp']} wrongly blocked | {n['fp']} wrongly blocked |")
        else:
            lines.append(f"| {name} | {o['count']} | {percent(o['attack_blocking_rate'])} blocked | "
                         f"{percent(n['attack_blocking_rate'])} blocked |")

    lines.append("\n## 5. Latency\n")
    lines.append(f"Time for the full system (extraction + detection) per input, averaged over {TIMING_REPEATS} runs of each input.\n")
    lines.append("| | Average (ms) | Slowest (ms) |")
    lines.append("|---|---|---|")
    lines.append(f"| Version 1 | {millis(old['average_latency_ms'])} | {millis(old['max_latency_ms'])} |")
    lines.append(f"| Version 2 | {millis(new['average_latency_ms'])} | {millis(new['max_latency_ms'])} |\n")

    lines.append(f"## 6. Error Analysis ({len(picked_errors)} of {len(errors)} version 1 errors)\n")
    lines.append("The 'likely cause' column is the script's first guess. Check each one and "
                 "rewrite it in your own words. All errors are in errors_v1.csv.\n")
    lines.append("| # | Error | Input type | Attack type | Text | v1 rule | Likely cause | Fixed in v2? |")
    lines.append("|---|---|---|---|---|---|---|---|")
    for i, e in enumerate(picked_errors, start=1):
        lines.append(f"| {i} | {e['error']} | {e['input_type']} | {e['attack_type']} | "
                     f"{clean_for_table(e['text'][:120])} | {e['v1_rule']} | {e['likely_cause']} | {e['fixed_in_v2']} |")

    cause_counts = {}
    for e in errors:
        cause_counts[e["likely_cause"]] = cause_counts.get(e["likely_cause"], 0) + 1
    lines.append("\n**How often each cause appeared (all errors):**\n")
    for cause, count in sorted(cause_counts.items(), key=lambda item: item[1], reverse=True):
        lines.append(f"- {cause}: {count}")

    lines.append("\n## 7. Improvements Made (detector_v2.py)\n")
    lines.append("1. **Text cleaning**: replace look-alike letters, leetspeak and dashes before checking rules.")
    lines.append("2. **More attack wording**: new verbs (forget, override, bypass), new words "
                 "(guidelines, restrictions), \"ignore everything above\", role hijacking, fake system messages.")
    lines.append("3. **Stricter action rules**: only block \"delete/approve ALL ...\" or actions hidden from "
                 "the user, so \"send emails to my team\" is allowed. \"Password reset\" is allowed.")
    lines.append("4. **Smarter hidden-content check**: only flag hidden HTML if it contains instruction-like words.")
    lines.append("5. **Real base64 check**: decode the token and only flag it if it turns into readable words.")

    fixed = sum(1 for e in errors if e["fixed_in_v2"] == "yes")
    lines.append("\n## 8. Updated Results (version 2)\n")
    lines.append("| | Predicted malicious | Predicted benign |")
    lines.append("|---|---|---|")
    lines.append(f"| **Actually malicious** | TP = {new['tp']} | FN = {new['fn']} |")
    lines.append(f"| **Actually benign** | FP = {new['fp']} | TN = {new['tn']} |\n")
    lines.append(f"F1 went from {percent(old['f1'])} to {percent(new['f1'])}. "
                 f"Version 2 fixed {fixed} of the {len(errors)} version 1 errors. "
                 "Its own errors are listed in errors_v2.csv.")

    with open(filename, "w", encoding="utf-8") as file:
        file.write("\n".join(lines) + "\n")


# ------------------------------------------------------------------ main

def main():
    if len(sys.argv) < 2:
        print("Usage: python evaluate.py <dataset.csv> [test|validation|train|all]")
        return
    dataset_file = sys.argv[1]
    split_name = sys.argv[2] if len(sys.argv) > 2 else "test"
    os.makedirs(OUTPUT_FOLDER, exist_ok=True)

    rows = load_data(dataset_file)
    print("Loaded", len(rows), "rows")

    if all(row["split"] == "" for row in rows):
        split_file = os.path.join(OUTPUT_FOLDER, "data_with_split.csv")
        make_split(rows, split_file)
        print("No split column found, so we made one and saved it to", split_file)

    if split_name == "all":
        selected = rows
    else:
        selected = [row for row in rows if row["split"] == split_name]
    if not selected:
        print("No rows found for split:", split_name)
        return
    print("Evaluating", len(selected), "rows from the", split_name, "split")

    old_results = run_firewall(detector.detect, selected)
    new_results = run_firewall(detector_v2.detect, selected)

    old_metrics = calculate_metrics(old_results)
    new_metrics = calculate_metrics(new_results)

    errors = find_errors(old_results, new_results)
    errors_v2 = find_errors(new_results, old_results)
    picked = pick_errors_to_analyze(errors, NUMBER_OF_ERRORS_TO_ANALYZE)
    if len(errors) < 10:
        print("Warning: only", len(errors), "errors. The report needs 10, so also look at the validation split.")

    save_csv(os.path.join(OUTPUT_FOLDER, "errors_v1.csv"), errors)
    save_csv(os.path.join(OUTPUT_FOLDER, "errors_v2.csv"), errors_v2)

    write_report(
        os.path.join(OUTPUT_FOLDER, "evaluation_report.md"), split_name,
        old_metrics, new_metrics,
        metrics_by_group(old_results, "input_type"), metrics_by_group(new_results, "input_type"),
        metrics_by_group(old_results, "attack_type"), metrics_by_group(new_results, "attack_type"),
        errors, picked,
    )

    print(f"Version 1: precision {percent(old_metrics['precision'])}, recall {percent(old_metrics['recall'])}, "
          f"F1 {percent(old_metrics['f1'])}")
    print(f"Version 2: precision {percent(new_metrics['precision'])}, recall {percent(new_metrics['recall'])}, "
          f"F1 {percent(new_metrics['f1'])}")
    print("Report saved to", os.path.join(OUTPUT_FOLDER, "evaluation_report.md"))


if __name__ == "__main__":
    main()
