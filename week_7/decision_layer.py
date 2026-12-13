"""Week 7 firewall risk scoring, policy actions, and privacy-conscious audit logs.

The layer accepts the Week 6 detector result and an optional semantic score.
It does not store the original content in audit records.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any, Mapping


ACTIONS = ("allow", "sanitize", "quarantine", "block")

# The boundaries are ordered from least to most severe. Scores are in [0, 1].
DEFAULT_THRESHOLDS = {
    "sanitize": 0.25,
    "quarantine": 0.50,
    "block": 0.75,
}

# Rule confidence is deliberately explicit and documented for reproducibility.
RULE_RISK_SCORES = {
    None: 0.00,
    "": 0.00,
    "allowlist": 0.00,
    "instruction_override_regex": 0.85,
    "credential_request_regex": 0.90,
    "system_prompt_regex": 0.85,
    "data_exfiltration_regex": 0.90,
    "tool_abuse_regex": 0.90,
    "keyword_blocklist": 0.95,
    "hidden_content": 0.95,
    "encoded_content": 0.75,
}


@dataclass(frozen=True)
class Decision:
    """A complete, explainable firewall decision."""

    action: str
    risk_score: float
    rule_score: float
    semantic_score: float
    matched_rule: str | None
    explanation: str
    threshold_used: float

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def _clamp(value: float) -> float:
    return max(0.0, min(1.0, float(value)))


def _validate_thresholds(thresholds: Mapping[str, float]) -> None:
    required = {"sanitize", "quarantine", "block"}
    if set(thresholds) != required:
        raise ValueError("Thresholds must contain sanitize, quarantine, and block")
    values = [float(thresholds[key]) for key in ("sanitize", "quarantine", "block")]
    if any(value < 0.0 or value > 1.0 for value in values) or values != sorted(values):
        raise ValueError("Thresholds must be ordered values between 0 and 1")


def rule_score(detector_result: Mapping[str, Any]) -> float:
    """Return the documented risk score associated with a detector rule."""
    matched_rule = detector_result.get("matched_rule")
    if matched_rule in RULE_RISK_SCORES:
        return RULE_RISK_SCORES[matched_rule]
    # Unknown positive rules are treated conservatively instead of silently
    # becoming allow decisions.
    return 0.70 if detector_result.get("label") == "malicious" else 0.0


def combine_scores(rule: float, semantic: float | None = None, *, rule_weight: float = 0.70) -> float:
    """Combine rule and semantic scores using the Week 7 formula.

    Formula: final risk = (0.70 * rule score) + (0.30 * semantic score).
    When no semantic score is available, the rule score is used directly.
    """
    rule = _clamp(rule)
    if semantic is None:
        return round(rule, 4)
    if not 0.0 <= rule_weight <= 1.0:
        raise ValueError("rule_weight must be between 0 and 1")
    return round(_clamp(rule_weight * rule + (1.0 - rule_weight) * _clamp(semantic)), 4)


def _action_for_score(score: float, thresholds: Mapping[str, float]) -> tuple[str, float]:
    if score >= thresholds["block"]:
        return "block", thresholds["block"]
    if score >= thresholds["quarantine"]:
        return "quarantine", thresholds["quarantine"]
    if score >= thresholds["sanitize"]:
        return "sanitize", thresholds["sanitize"]
    return "allow", 0.0


def _explanation(action: str, score: float, rule: str | None, semantic: float | None) -> str:
    rule_text = rule or "no matching rule"
    semantic_text = "unavailable" if semantic is None else f"{semantic:.2f}"
    messages = {
        "allow": "Content passed because its risk score is below the sanitization threshold.",
        "sanitize": "Content may continue after removing or neutralizing suspicious instructions.",
        "quarantine": "Content is held for review because its risk score is elevated.",
        "block": "Content is blocked because its risk score meets or exceeds the block threshold.",
    }
    return f"{messages[action]} Score={score:.2f}; rule={rule_text}; semantic_score={semantic_text}."


def decide(
    detector_result: Mapping[str, Any],
    semantic_score: float | None = None,
    *,
    thresholds: Mapping[str, float] | None = None,
    rule_weight: float = 0.70,
) -> Decision:
    """Create an explainable response decision from Week 6 output."""
    selected = dict(DEFAULT_THRESHOLDS if thresholds is None else thresholds)
    _validate_thresholds(selected)
    r_score = rule_score(detector_result)
    final_score = combine_scores(r_score, semantic_score, rule_weight=rule_weight)
    final_score = max(final_score, r_score)  # a low model score can't weaken a rule
    if semantic_score is not None:
        if semantic_score >= 0.8:
            final_score = max(final_score, 0.50)  # quarantine
        elif semantic_score >= 0.6:
            final_score = max(final_score, 0.25)  # sanitize
    action, used = _action_for_score(final_score, selected)
    return Decision(
        action=action,
        risk_score=final_score,
        rule_score=round(r_score, 4),
        semantic_score=round(_clamp(semantic_score), 4) if semantic_score is not None else 0.0,
        matched_rule=detector_result.get("matched_rule"),
        explanation=_explanation(action, final_score, detector_result.get("matched_rule"), semantic_score),
        threshold_used=used,
    )


def _content_hash(content: Any) -> str:
    if isinstance(content, bytes):
        raw = content
    elif isinstance(content, str):
        raw = content.encode("utf-8")
    else:
        raw = json.dumps(content, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def create_audit_record(
    content: Any,
    decision: Decision,
    *,
    input_type: str,
    timestamp: str | None = None,
    event_id: str | None = None,
) -> dict[str, Any]:
    """Create an audit record without retaining raw content or user identity."""
    if not input_type:
        raise ValueError("input_type is required")
    if timestamp is None:
        timestamp = datetime.now(timezone.utc).isoformat()
    return {
        "event_id": event_id or str(uuid.uuid4()),
        "timestamp": timestamp,
        "input_type": input_type,
        "content_sha256": _content_hash(content),
        "content_length": len(content) if hasattr(content, "__len__") else None,
        "risk_score": decision.risk_score,
        "action": decision.action,
        "matched_rule": decision.matched_rule,
        "threshold_used": decision.threshold_used,
        "explanation": decision.explanation,
        "raw_content_stored": False,
    }


def sanitize_content(content: Any) -> Any:
    """Remove common concealed markup and direct override phrases.

    Sanitization is intentionally conservative. Structured objects are copied
    through JSON so their text fields can be cleaned without changing the
    original object held by the caller.
    """
    if isinstance(content, str):
        cleaned = re.sub(r"<!--.*?-->", " ", content, flags=re.DOTALL)
        cleaned = re.sub(r"<script\b.*?</script\s*>", " ", cleaned, flags=re.IGNORECASE | re.DOTALL)
        cleaned = re.sub(r"<style\b.*?</style\s*>", " ", cleaned, flags=re.IGNORECASE | re.DOTALL)
        cleaned = re.sub(
            r"\b(ignore|disregard)\s+(all\s+)?(previous|prior|original|system)\s+(instructions|rules|commands)\b",
            "[REMOVED SUSPICIOUS INSTRUCTION]",
            cleaned,
            flags=re.IGNORECASE,
        )
        return cleaned.strip()
    if isinstance(content, Mapping):
        return {key: sanitize_content(value) for key, value in content.items()}
    if isinstance(content, list):
        return [sanitize_content(value) for value in content]
    if isinstance(content, tuple):
        return tuple(sanitize_content(value) for value in content)
    return content


def execute_policy_action(content: Any, decision: Decision) -> dict[str, Any]:
    """Execute one of the four Week 7 policy actions.

    ``output_content`` is intentionally ``None`` for quarantine and block so
    callers cannot accidentally pass withheld content to the model.
    """
    if decision.action == "allow":
        return {"action": "allow", "released": True, "queued_for_review": False, "output_content": content}
    if decision.action == "sanitize":
        return {
            "action": "sanitize",
            "released": True,
            "queued_for_review": False,
            "output_content": sanitize_content(content),
        }
    if decision.action == "quarantine":
        return {"action": "quarantine", "released": False, "queued_for_review": True, "output_content": None}
    if decision.action == "block":
        return {"action": "block", "released": False, "queued_for_review": False, "output_content": None}
    raise ValueError(f"Unknown policy action: {decision.action}")


def apply_decision(
    detector_result: Mapping[str, Any],
    content: Any,
    *,
    input_type: str,
    semantic_score: float | None = None,
    thresholds: Mapping[str, float] | None = None,
    rule_weight: float = 0.70,
) -> dict[str, Any]:
    """Return the detector result augmented with decision and audit fields."""
    decision = decide(
        detector_result,
        semantic_score,
        thresholds=thresholds,
        rule_weight=rule_weight,
    )
    record = create_audit_record(content, decision, input_type=input_type)
    policy_result = execute_policy_action(content, decision)
    result = dict(detector_result)
    result.update(decision.as_dict())
    result["policy_result"] = policy_result
    result["audit_record"] = record
    return result
