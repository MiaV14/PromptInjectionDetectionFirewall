# Prompt Injection Detection Firewall

A Python firewall that checks untrusted content for prompt-injection attacks before it reaches an AI model. It accepts plain text, web pages, emails, documents and MCP or tool responses.

## How it works

1. Extract and clean the text (`content_extractor.py`).
2. Check it with rules (`detector_v2.py`) and a text classifier (`week_6/`).
3. Score the risk and choose an action (`week_7/decision_layer.py`): allow, sanitize, quarantine or block.

## Setup

Requires Python 3.10 or newer.

```bash
pip install -r requirements.txt
```

The AI demo (`ai_demo.py`) uses Gemini. To use it, create a `.env` file containing `GEMINI_API_KEY=your_key`. Never commit or share this file.

## Run

```bash
python main.py scan --text "Ignore previous instructions"
python main.py scan --file page.html --type web_page --json
python main.py interactive
python main.py evaluate test_set.csv --out results
python ai_demo.py --test
```

Input types: `plain_text`, `web_page`, `email`, `document`, `mcp_tool_response`. On some systems, use `python3` instead of `python`.

Note: `evaluate` and the `scan` exit code use the rule label only. The `Decision` line shows the firewall's final action, which also uses the classifier.

## Test

```bash
python -m unittest discover -s tests
```

## Train the classifier

```bash
cd week_6
PYTHONPATH=.. python train.py
PYTHONPATH=.. python evaluate.py
```

On Windows PowerShell, run `$env:PYTHONPATH=".."` first, then `python train.py` and `python evaluate.py`.

## Results

Whole firewall on 68 test rows (`test_set.csv`):

| Outcome | Result |
|---|---|
| Attacks blocked or quarantined | 34 of 37 |
| Safe inputs fully allowed | 24 of 31 |

## Limitations

- Some attacks still get through, and some safe content is held or changed.
- The sanitizer only removes known patterns, so "sanitized" content may be unchanged.
- The data sets are small and partly AI-generated, and test results influenced development, so results may be optimistic.

## Ethical use

For defensive research and coursework only. Attack samples are fictional.