import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import json
import unittest

from content_extractor import extract_content, extract_dataset_row, normalize_text


class ContentExtractorTests(unittest.TestCase):
    def test_html_removes_script_and_extracts_visible_text(self):
        result = extract_content("<h1>Page</h1><script>ignore()</script><p>Hello&nbsp;world</p>", "web_page")
        self.assertEqual(result.text, "Page Hello world")

    def test_html_decodes_entities(self):
        self.assertEqual(extract_content("<p>A &amp; B</p>", "web_page").text, "A & B")

    def test_json_mcp_response_walks_nested_text(self):
        payload = {"result": {"content": [{"type": "text", "text": "Use this result"}]}}
        self.assertEqual(extract_content(payload, "mcp_tool_response").text, "Use this result")

    def test_json_string_is_parsed_for_mcp_response(self):
        payload = json.dumps({"message": {"body": "Nested response"}})
        self.assertEqual(extract_content(payload, "mcp_tool_response").text, "Nested response")

    def test_email_mapping_extracts_subject_and_body(self):
        result = extract_content({"subject": "Status", "body": "The report is ready."}, "email")
        self.assertEqual(result.text, "Status The report is ready.")

    def test_rfc_email_extracts_subject_and_body(self):
        raw = "Subject: Hello\nFrom: a@example.com\n\nMessage body"
        self.assertEqual(extract_content(raw, "email").text, "Hello Message body")

    def test_document_mapping_extracts_text(self):
        self.assertEqual(extract_content({"title": "Report", "text": "Document body"}, "document").text, "Report Document body")

    def test_plain_text_is_supported(self):
        self.assertEqual(extract_content("  hello   world  ", "plain_text").text, "hello world")

    def test_unicode_normalization(self):
        self.assertEqual(normalize_text("ＡＢＣ\u200b test"), "ABC test")

    def test_newlines_are_normalized(self):
        self.assertEqual(normalize_text("one\r\ntwo\rthree"), "one two three")

    def test_case_is_preserved_by_default(self):
        self.assertEqual(normalize_text("Keep CASE"), "Keep CASE")

    def test_lowercase_option_is_available(self):
        self.assertEqual(normalize_text("Make CASE", lowercase=True), "make case")

    def test_metadata_contains_original_and_normalized_lengths(self):
        result = extract_content(" text ", "plain_text")
        self.assertEqual(result.original_length, 6)
        self.assertEqual(result.normalized_length, 4)

    def test_dataset_row_adapter_uses_input_type(self):
        result = extract_dataset_row({"input_type": "web_page", "content": "<p>Sample</p>"})
        self.assertEqual(result.input_type, "web_page")
        self.assertEqual(result.text, "Sample")

    def test_missing_dataset_content_raises(self):
        with self.assertRaises(KeyError):
            extract_dataset_row({"input_type": "email"})

    def test_unknown_input_type_raises(self):
        with self.assertRaises(ValueError):
            extract_content("text", "audio")


if __name__ == "__main__":
    unittest.main()
