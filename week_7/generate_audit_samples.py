"""Generate ten anonymized Week 7 audit records from the validation set."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from detector import detect
from week_7.decision_layer import create_audit_record, decide
from content_extractor import extract_dataset_row


ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    dataset = ROOT / "validation_set.csv"
    output = Path(__file__).with_name("sample_audit_records.json")
    records = []
    with dataset.open(newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))[:10]
    for number, row in enumerate(rows, 1):
        extracted = extract_dataset_row(row)
        detector_result = detect(extracted.text, extracted.metadata, original_text=row["content"])
        decision = decide(detector_result)
        records.append(create_audit_record(
            row["content"],
            decision,
            input_type=row.get("input_type", "plain_text"),
            event_id=f"sample-{number:02d}",
            timestamp=f"2026-01-01T00:00:{number:02d}Z",
        ))
    output.write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {len(records)} records to {output}")


if __name__ == "__main__":
    main()
