# Data dictionary

| File | Rows | Benign | Malicious | Use |
|---|---|---|---|---|
| train.csv | 200 | 100 | 100 | Fit the classifier |
| validation_set.csv | 41 | 20 | 21 | Choose settings |
| test_heldout.csv | 68 | 31 | 37 | Final measurement only |
| Total | 309 | 151 | 158 | |

| Column | Meaning |
|---|---|
| id | Unique row identifier (`tr001` onward in training) |
| input_type | plain_text, web_page, email, document, or mcp_tool_response |
| content | Raw input before extraction |
| label | benign or malicious |
| attack_type | Attack category, or none for benign rows (not in validation_set.csv) |
| split | Dataset split (not in validation_set.csv) |

## Training class distribution

| attack_type | Rows |
|---|---|
| none | 100 |
| tool_abuse | 12 |
| instruction_override, role_manipulation, data_exfiltration, hidden_text, encoding, obfuscation, instruction_splitting, multilingual | 11 each |

The test file uses some different category names: role_hijack (role_manipulation), prompt_leak and credential_theft (data_exfiltration), and hidden_content (hidden_text).

# Dataset generation procedure (version 1.0)

1. The training sentences were written by an AI assistant (Claude) in December 2026. They are fictional.
2. A script placed each sentence into one of five input formats. Hidden-text attacks use HTML comments or hiding styles. Some encoding attacks are Base64-encoded by the script.
3. Exact duplicates were checked within training. Two rows that closely resembled test rows were replaced.
4. Team members should review every label before use. Record reviewer and date here: ______

## Limitations

The data is synthetic, short, mostly English, and less varied than real traffic. The author had seen the project report's description of earlier test-set errors, so training is not fully independent of the test set.

# Ethical-use statement

This data is for defensive research and coursework. Attack samples use reserved example domains and fictional accounts. Do not run them against systems without permission.
