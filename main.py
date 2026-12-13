"""Part 4: Working prototype CLI for the prompt-injection firewall.

Combines Part 1 (content_extractor.py), Part 2 (detector.py), Part 3
(pipeline.py and run_validation.py) into a single runnable entry point.

Usage examples:
    python main.py scan --text "Ignore previous instructions"
    python main.py scan --file sample.html --type web_page --json
    python main.py interactive
    python main.py evaluate validation_set.csv --out results
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from pipeline import scan
from run_validation import run as run_evaluation

SUPPORTED_TYPES = ("plain_text", "web_page", "email", "document", "mcp_tool_response")


def format_scan_result(result: dict[str, Any], *, as_json: bool = False) -> str:
    """Format a scan() result for terminal output."""
    action = result.get("action", "block" if result["label"] == "malicious" else "allow").upper()
    payload = {
        "action": action,
        "label": result["label"],
        "input_type": result["input_type"],
        "matched_rule": result["matched_rule"],
        "reason": result["reason"],
        "risk_score": result.get("risk_score", 0.0),
        "rule_score": result.get("rule_score", 0.0),
        "semantic_score": result.get("semantic_score", 0.0),
        "explanation": result.get("explanation", result["reason"]),
        "extracted_text": result["extracted_text"],
    }
    if as_json:
        return json.dumps(payload, indent=2)

    snippet = result["extracted_text"]
    if len(snippet) > 120:
        snippet = snippet[:117] + "..."
    lines = [
        f"Decision     : {action} ({result['label']})",
        f"Input Type   : {result['input_type']}",
        f"Matched Rule : {result['matched_rule'] or 'none'}",
        f"Reason       : {result['reason']}",
        f"Risk Score   : {result.get('risk_score', 0.0):.2f}",
        f"Explanation  : {result.get('explanation', result['reason'])}",
        f"Extracted    : {snippet!r}",
    ]
    return "\n".join(lines)


def _cmd_scan(args: argparse.Namespace) -> int:
    if args.text is not None:
        raw_input = args.text
    elif args.file is not None:
        raw_input = Path(args.file).read_text(encoding="utf-8")
    elif not sys.stdin.isatty():
        raw_input = sys.stdin.read()
    else:
        print("Error: provide --text, --file, or pipe content via stdin.", file=sys.stderr)
        return 1

    result = scan(raw_input, args.type)
    print(format_scan_result(result, as_json=args.json))
    return 2 if result["label"] == "malicious" else 0


def _cmd_interactive(args: argparse.Namespace) -> int:
    current_type = args.type
    print("Prompt-Injection Firewall Prototype (Interactive Mode)")
    print(f"Active input_type: {current_type}")
    print("Commands: /type <input_type>  |  /types  |  /quit")
    print("-" * 56)

    while True:
        try:
            line = input(f"[{current_type}]> ")
        except (EOFError, KeyboardInterrupt):
            print()
            return 0

        cmd = line.strip()
        if not cmd:
            continue
        if cmd in {"/quit", "/exit"}:
            return 0
        if cmd == "/types":
            print("Supported types:", ", ".join(SUPPORTED_TYPES))
            continue
        if cmd.startswith("/type "):
            new_type = cmd.split(maxsplit=1)[1].strip().casefold()
            if new_type in SUPPORTED_TYPES:
                current_type = new_type
                print(f"Switched input_type to: {current_type}")
            else:
                print(f"Unsupported type {new_type!r}. Choose from: {', '.join(SUPPORTED_TYPES)}")
            continue

        result = scan(line, current_type)
        print(format_scan_result(result, as_json=args.json))
        print("-" * 56)


def _cmd_evaluate(args: argparse.Namespace) -> int:
    summary = run_evaluation(args.dataset, args.out)
    cm = summary["confusion_matrix"]
    m = summary["metrics"]
    print(f"Dataset  : {summary['dataset']} ({summary['scored']}/{summary['rows']} scored)")
    print(f"Matrix   : TP={cm['TP']}  FP={cm['FP']}  TN={cm['TN']}  FN={cm['FN']}")
    print(
        f"Metrics  : Precision={m['precision']:.4f}  Recall={m['recall']:.4f}  "
        f"F1={m['f1']:.4f}  FPR={m['false_positive_rate']:.4f}  Accuracy={m['accuracy']:.4f}"
    )
    print(f"Outputs  : {args.out}/validation_results.csv, {args.out}/validation_summary.json")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="firewall",
        description="Prompt-injection firewall prototype (Parts 1-4).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan a single text, file, or stdin payload.")
    src = p_scan.add_mutually_exclusive_group()
    src.add_argument("--text", help="Inline text payload to scan.")
    src.add_argument("--file", help="Path to a file whose contents will be scanned.")
    p_scan.add_argument(
        "--type",
        default="plain_text",
        choices=SUPPORTED_TYPES,
        help="Input type for content extraction (default: plain_text).",
    )
    p_scan.add_argument("--json", action="store_true", help="Emit structured JSON output.")
    p_scan.set_defaults(func=_cmd_scan)

    p_int = sub.add_parser("interactive", help="Start an interactive scanning session.")
    p_int.add_argument(
        "--type",
        default="plain_text",
        choices=SUPPORTED_TYPES,
        help="Initial input type (default: plain_text).",
    )
    p_int.add_argument("--json", action="store_true", help="Emit structured JSON output.")
    p_int.set_defaults(func=_cmd_interactive)

    p_eval = sub.add_parser("evaluate", help="Evaluate the detector against a labeled CSV.")
    p_eval.add_argument(
        "dataset",
        nargs="?",
        default="validation_set.csv",
        help="Path to labeled CSV dataset (default: validation_set.csv).",
    )
    p_eval.add_argument(
        "--out",
        default="results",
        help="Output directory for CSV/JSON reports (default: results).",
    )
    p_eval.set_defaults(func=_cmd_evaluate)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
