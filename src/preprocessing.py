"""Text cleaning and normalization utilities for PhishGuard.

This module prepares raw email subjects and bodies for TF-IDF vectorization
and machine learning inference while avoiding execution of any embedded HTML
or scripts.
"""

from __future__ import annotations

import html
import re
import unicodedata

_SCRIPT_STYLE_RE = re.compile(
    r"<(script|style)[^>]*>.*?</\1>", flags=re.IGNORECASE | re.DOTALL
)
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_URL_RE = re.compile(
    r"(?:https?://|ftp://|www\.)[^\s<>\"'\)\]]+", flags=re.IGNORECASE
)
_EMAIL_ADDR_RE = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_CURRENCY_RE = re.compile(r"(?:[$€£¥]|usd|eur|gbp|qar)\s*\d[\d,]*(?:\.\d+)?", re.IGNORECASE)
_LONG_NUMBER_RE = re.compile(r"\b\d{4,}\b")
_NON_WORD_RE = re.compile(r"[^a-z0-9_\s]")
_WHITESPACE_RE = re.compile(r"\s+")

MAX_TEXT_LENGTH = 100_000


def clean_email_text(text: str | None) -> str:
    """Clean and normalize raw email text for NLP feature extraction."""
    if text is None or not isinstance(text, str):
        return ""

    cleaned = text[:MAX_TEXT_LENGTH]
    cleaned = unicodedata.normalize("NFKC", cleaned)
    cleaned = html.unescape(cleaned)

    cleaned = _SCRIPT_STYLE_RE.sub(" ", cleaned)
    cleaned = _HTML_TAG_RE.sub(" ", cleaned)

    cleaned = _URL_RE.sub(" urltoken ", cleaned)
    cleaned = _EMAIL_ADDR_RE.sub(" emailtoken ", cleaned)
    cleaned = _IP_RE.sub(" ipaddrtoken ", cleaned)
    cleaned = _CURRENCY_RE.sub(" moneytoken ", cleaned)
    cleaned = _LONG_NUMBER_RE.sub(" numtoken ", cleaned)

    cleaned = cleaned.lower()
    cleaned = _NON_WORD_RE.sub(" ", cleaned)
    cleaned = _WHITESPACE_RE.sub(" ", cleaned).strip()
    return cleaned


def combine_subject_and_body(subject: str | None, body: str | None) -> str:
    """Combine email subject and body cleanly prior to normalization."""
    parts = []
    if subject and isinstance(subject, str) and subject.strip():
        parts.append(subject.strip())
    if body and isinstance(body, str) and body.strip():
        parts.append(body.strip())
    return "\n\n".join(parts)
