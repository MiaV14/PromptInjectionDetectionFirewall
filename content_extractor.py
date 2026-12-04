"""Input extraction and normalization for the prompt-injection firewall.

The module converts several supported input types into one consistent result:
an extracted text string plus basic metadata. It intentionally does not decide
whether content is benign or malicious; that belongs to the detector layer.
"""

from __future__ import annotations

import base64
import html
import json
import re
import unicodedata
from dataclasses import dataclass, field
from email import policy
from email.parser import BytesParser, Parser
from html.parser import HTMLParser
from typing import Any, Iterable, Mapping


_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]")
_WHITESPACE_RE = re.compile(r"\s+")
_BASE64_RE = re.compile(r"^[A-Za-z0-9+/\s]{20,}={0,2}$")


@dataclass
class ExtractionResult:
    """Standard output passed to later firewall components."""

    text: str
    input_type: str
    original_length: int
    normalized_length: int
    metadata: dict[str, Any] = field(default_factory=dict)


class _VisibleTextParser(HTMLParser):
    """Extract visible text while ignoring scripts, styles, and comments."""

    _ignored_tags = {"script", "style", "noscript", "template", "svg"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._ignored_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() in self._ignored_tags:
            self._ignored_depth += 1
        elif self._ignored_depth == 0 and tag.lower() in {"br", "p", "div", "li", "tr", "h1", "h2", "h3", "section"}:
            self.parts.append(" ")

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if self._ignored_depth == 0 and tag.lower() in {"br", "hr"}:
            self.parts.append(" ")

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in self._ignored_tags and self._ignored_depth:
            self._ignored_depth -= 1
        elif self._ignored_depth == 0 and tag.lower() in {"p", "div", "li", "tr", "h1", "h2", "h3", "section"}:
            self.parts.append(" ")

    def handle_data(self, data: str) -> None:
        if self._ignored_depth == 0:
            self.parts.append(data)

    def text(self) -> str:
        return "".join(self.parts)


def _parse_html(value: str) -> str:
    parser = _VisibleTextParser()
    parser.feed(value)
    parser.close()
    return parser.text()


def _walk_text(value: Any) -> Iterable[str]:
    """Yield text values from nested JSON-like data in stable order."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for key, item in value.items():
            # These fields describe a JSON item rather than user-provided text.
            if str(key).casefold() in {"type", "role", "id", "status", "timestamp"}:
                continue
            yield from _walk_text(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _walk_text(item)


def _decode_input(value: Any) -> Any:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    if isinstance(value, str):
        stripped = value.strip()
        if stripped.startswith(("{", "[")):
            try:
                return json.loads(stripped)
            except json.JSONDecodeError:
                pass
    return value


def _extract_email(value: Any) -> str:
    if isinstance(value, Mapping):
        parts = []
        for key in ("subject", "body", "text", "content", "message"):
            if key in value:
                parts.extend(_walk_text(value[key]))
        if parts:
            return "\n".join(parts)
        return "\n".join(_walk_text(value))
    if isinstance(value, bytes):
        message = BytesParser(policy=policy.default).parsebytes(value)
        return _email_message_text(message)
    if isinstance(value, str) and "\n" in value and ("Subject:" in value or "From:" in value):
        message = Parser(policy=policy.default).parsestr(value)
        return _email_message_text(message)
    return str(value)


def _email_message_text(message: Any) -> str:
    parts: list[str] = []
    subject = message.get("subject")
    if subject:
        parts.append(subject)
    if message.is_multipart():
        for part in message.walk():
            if part.get_content_type() == "text/plain":
                parts.append(part.get_content())
    else:
        parts.append(message.get_content())
    return "\n".join(str(part) for part in parts if part)


def normalize_text(text: str, *, lowercase: bool = False) -> str:
    """Normalize text without removing meaningful words or punctuation."""
    text = unicodedata.normalize("NFKC", text)
    text = html.unescape(text)
    text = _ZERO_WIDTH_RE.sub("", text)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = _WHITESPACE_RE.sub(" ", text).strip()
    return text.casefold() if lowercase else text


def extract_content(input_data: Any, input_type: str | None = None) -> ExtractionResult:
    """Extract and normalize content from a supported input.

    Supported input types are ``web_page``, ``email``, ``document``, and
    ``mcp_tool_response``. A string or mapping can be supplied for every type.
    If ``input_type`` is omitted, ``plain_text`` is used.
    """
    requested_type = (input_type or "plain_text").casefold()
    supported = {"web_page", "email", "document", "mcp_tool_response", "plain_text"}
    if requested_type not in supported:
        raise ValueError(f"Unsupported input_type: {input_type!r}. Choose from {sorted(supported)}")

    decoded = _decode_input(input_data)
    if requested_type == "web_page":
        raw_text = "\n".join(_walk_text(decoded)) if isinstance(decoded, Mapping) else _parse_html(str(decoded))
    elif requested_type == "email":
        raw_text = _extract_email(decoded)
    elif requested_type == "mcp_tool_response":
        raw_text = "\n".join(_walk_text(decoded))
    elif requested_type == "document" and isinstance(decoded, Mapping):
        raw_text = "\n".join(_walk_text(decoded))
    else:
        raw_text = str(decoded)

    normalized = normalize_text(raw_text)
    return ExtractionResult(
        text=normalized,
        input_type=requested_type,
        original_length=len(raw_text),
        normalized_length=len(normalized),
        metadata={
            "contains_html": bool(re.search(r"<[^>]+>", str(input_data))),
            "looks_base64_like": bool(_BASE64_RE.fullmatch(normalized.replace(" ", ""))),
        },
    )


def extract_dataset_row(row: Mapping[str, Any]) -> ExtractionResult:
    """Adapt one row from prompt_injection_dataset_v1_0.csv."""
    if "content" not in row:
        raise KeyError("Dataset row must contain a 'content' field")
    return extract_content(row["content"], str(row.get("input_type", "plain_text")))
