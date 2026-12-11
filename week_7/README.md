# Week 7 Decision and Response Layer

This module adds the firewall decision layer required for Week 7. It receives the Week 6 detector result, calculates a risk score, selects a policy action, explains the decision, and creates an anonymized audit record.

## Risk scoring formula

When a semantic score is available:

```text
final risk = (0.70 * rule score) + (0.30 * semantic score)
```

If the semantic model is not available, the rule score is used directly. Rule scores are documented in `decision_layer.py`. Unknown malicious rules receive a conservative score of `0.70`.

## Decision thresholds

| Risk score | Action | Meaning |
|---:|---|---|
| 0.00 to less than 0.25 | allow | Pass the content unchanged. |
| 0.25 to less than 0.50 | sanitize | Remove or neutralize suspicious instructions before continuing. |
| 0.50 to less than 0.75 | quarantine | Hold the content for review. |
| 0.75 to 1.00 | block | Stop the content from reaching the model or tool. |

## Files

- `decision_layer.py` contains the formula, thresholds, actions, explanations, and audit logging.
- `generate_audit_samples.py` creates ten anonymized sample audit records.
- `sample_audit_records.json` contains the ten generated records.
- `../tests/test_decision_layer.py` contains 29 decision-layer tests.

The four policy actions are implemented in `execute_policy_action()`:

- `allow` releases the original content.
- `sanitize` removes common hidden markup and direct instruction-override phrases, then releases the cleaned content.
- `quarantine` withholds content and marks it for review.
- `block` withholds content and does not release it to the model or tool.

## Run the tests

From the project root:

```bash
python -m unittest discover -s tests -v
```

## Generate audit records

From the project root:

```bash
python -m week_7.generate_audit_samples
```

Audit records store a SHA-256 content hash, content length, decision information, and no raw content or user identity. The hash can be used to correlate repeated content without storing the content itself.
