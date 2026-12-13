"""Glue between Part 1 (extraction) and Part 2 (detection).

scan() is the single entry point the tests and the validation runner use, so
the components are always exercised together the way the prototype will run.
"""

from __future__ import annotations

from typing import Any, Mapping

from content_extractor import extract_content, extract_dataset_row
from detector_v2 import detect
from week_7.decision_layer import apply_decision
from week_6.hybrid import load_model

_MODEL = load_model()


def _raw_as_text(raw: Any) -> str:
    if isinstance(raw, bytes):
        return raw.decode("utf-8", errors="replace")
    return str(raw)


def scan(
    raw: Any,
    input_type: str | None = None,
    semantic_score: float | None = None,
) -> dict[str, Any]:
    """Extract, normalize and classify one input.

    The original (pre-extraction) text is passed to the detector because the
    hidden-content rule looks for CSS and HTML comments that extraction strips.
    """
    extracted = extract_content(raw, input_type)
    result = detect(extracted.text, extracted.metadata, original_text=_raw_as_text(raw))

    if semantic_score is None and result["matched_rule"] != "allowlist":
        semantic_score = _MODEL.predict_proba(extracted.text)

    result = apply_decision(
        result,
        raw,
        input_type=extracted.input_type,
        semantic_score=semantic_score,
    )
    result["input_type"] = extracted.input_type
    result["extracted_text"] = extracted.text
    return result


def scan_row(row: Mapping[str, Any], semantic_score: float | None = None) -> dict[str, Any]:
    """Same as scan(), for a dataset row with 'content' and 'input_type'."""
    extracted = extract_dataset_row(row)
    result = detect(extracted.text, extracted.metadata, original_text=_raw_as_text(row["content"]))

    if semantic_score is None and result["matched_rule"] != "allowlist":
        semantic_score = _MODEL.predict_proba(extracted.text)

    result = apply_decision(
        result,
        row["content"],
        input_type=extracted.input_type,
        semantic_score=semantic_score,
    )
    result["input_type"] = extracted.input_type
    result["extracted_text"] = extracted.text
    return result
