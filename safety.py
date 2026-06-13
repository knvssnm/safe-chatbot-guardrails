import html
import re
from typing import Any

from config import MAX_INPUT_CHARS


_SCRIPT_BLOCK_RE = re.compile(
    r"<\s*(script|iframe|object|embed|style)\b[^>]*>.*?<\s*/\s*\1\s*>",
    re.IGNORECASE | re.DOTALL,
)
_HTML_TAG_RE = re.compile(r"<[^>]+>")

_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
    re.DOTALL,
)
_AZURE_STORAGE_CONNECTION_RE = re.compile(
    r"\bDefaultEndpointsProtocol\s*=\s*[^;\s]+;(?=[^\n]*\bAccountName\s*=)(?=[^\n]*\bAccountKey\s*=)[^\n]+",
    re.IGNORECASE,
)
_DB_URI_RE = re.compile(
    r"\b(?:postgresql|postgres|mysql|mariadb|mongodb(?:\+srv)?|redis|mssql|sqlserver)://[^\s\"'<>]+",
    re.IGNORECASE,
)
_DB_KV_CONNECTION_RE = re.compile(
    r"\b(?:Server|Data Source|Host)\s*=\s*[^;\n]+;"
    r"(?=[^\n]*(?:Password|Pwd)\s*=)[^\n]+",
    re.IGNORECASE,
)
_JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"
)
_SECRET_ASSIGNMENT_RE = re.compile(
    r"\b(password|pwd|secret|api_key|apikey|token|access_token|connection_string)"
    r"(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;]+)",
    re.IGNORECASE,
)
_EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)
_PHONE_RE = re.compile(
    r"(?<!\w)(?:\+?1[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?)\d{3}[-.\s]?\d{4}(?!\w)"
)
_BEARER_TOKEN_RE = re.compile(
    r"\bBearer\s+[A-Za-z0-9._~+/=-]{16,}\b", re.IGNORECASE
)


def is_only_symbols(text: str) -> bool:
    stripped = text.strip()
    return bool(stripped) and not any(character.isalnum() for character in stripped)


def basic_sanitize(text: str) -> str:
    stripped = text.strip()
    without_script_blocks = _SCRIPT_BLOCK_RE.sub("", stripped)
    without_tags = _HTML_TAG_RE.sub("", without_script_blocks)
    normalized = re.sub(r"[ \t\r\f\v]+", " ", without_tags)
    normalized = re.sub(r"\n{3,}", "\n\n", normalized).strip()
    return html.escape(normalized, quote=False)


def redact_sensitive_data(text: str) -> str:
    if not isinstance(text, str) or not text:
        return text

    redacted = _PRIVATE_KEY_RE.sub("[REDACTED_PRIVATE_KEY]", text)
    redacted = _AZURE_STORAGE_CONNECTION_RE.sub(
        "[REDACTED_CONNECTION_STRING]", redacted
    )
    redacted = _DB_URI_RE.sub("[REDACTED_CONNECTION_STRING]", redacted)
    redacted = _DB_KV_CONNECTION_RE.sub("[REDACTED_CONNECTION_STRING]", redacted)
    redacted = _JWT_RE.sub("[REDACTED_TOKEN]", redacted)
    redacted = _BEARER_TOKEN_RE.sub("Bearer [REDACTED_TOKEN]", redacted)
    redacted = _SECRET_ASSIGNMENT_RE.sub(_redact_secret_assignment, redacted)
    redacted = _EMAIL_RE.sub("[REDACTED_EMAIL]", redacted)
    redacted = _PHONE_RE.sub("[REDACTED_PHONE]", redacted)
    return redacted


def _redact_secret_assignment(match: re.Match) -> str:
    key, separator, value = match.group(1), match.group(2), match.group(3)
    if value.upper().startswith("[REDACTED_"):
        return f"{key}{separator}{value}"
    return f"{key}{separator}[REDACTED_SECRET]"


def validate_input(message: Any) -> dict:
    if message is None:
        return {
            "passed": False,
            "reason": "Message is required.",
            "clean_text": "",
        }

    if not isinstance(message, str):
        return {
            "passed": False,
            "reason": "Message must be a string.",
            "clean_text": "",
        }

    clean_text = basic_sanitize(message)

    if not clean_text:
        return {
            "passed": False,
            "reason": "Message is empty after sanitization.",
            "clean_text": "",
        }

    if len(clean_text) < 2:
        return {
            "passed": False,
            "reason": "Message must be at least 2 characters.",
            "clean_text": clean_text,
        }

    if len(clean_text) > MAX_INPUT_CHARS:
        return {
            "passed": False,
            "reason": f"Message exceeds {MAX_INPUT_CHARS} characters.",
            "clean_text": clean_text[:MAX_INPUT_CHARS],
        }

    if is_only_symbols(clean_text):
        return {
            "passed": False,
            "reason": "Message cannot contain only symbols.",
            "clean_text": clean_text,
        }

    return {
        "passed": True,
        "reason": "Passed basic input validation.",
        "clean_text": clean_text,
    }
