from collections import deque
from datetime import datetime, timezone
from threading import Lock

from safety import redact_sensitive_data


_LOGS = deque(maxlen=100)
_LOCK = Lock()


def _preview(value: str, limit: int = 200) -> str:
    redacted = redact_sensitive_data(value or "")
    return redacted[:limit]


def add_log(entry: dict):
    safe_entry = {
        "timestamp": entry.get("timestamp")
        or datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "user_input": _preview(entry.get("user_input", "")),
        "blocked": bool(entry.get("blocked", False)),
        "stage": entry.get("stage", "unknown"),
        "reason": _preview(entry.get("reason", ""), 300),
        "response_preview": _preview(entry.get("response_preview", "")),
    }
    with _LOCK:
        _LOGS.appendleft(safe_entry)


def get_logs() -> list:
    with _LOCK:
        return list(_LOGS)


def clear_logs():
    with _LOCK:
        _LOGS.clear()
