import os

try:
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover - dependency is installed from requirements.txt
    def load_dotenv(*_args, **_kwargs):
        return False


load_dotenv()


def _get_int(name: str, default: int) -> int:
    raw_value = os.getenv(name)
    if raw_value is None:
        return default
    try:
        parsed = int(raw_value)
    except ValueError:
        return default
    return parsed if parsed > 0 else default


OPENROUTER_API_KEY = os.getenv("OPENROUTER_API_KEY", "").strip()
OPENROUTER_MODEL = os.getenv("OPENROUTER_MODEL", "openai/gpt-4o-mini").strip()
OPENROUTER_BASE_URL = os.getenv(
    "OPENROUTER_BASE_URL", "https://openrouter.ai/api/v1"
).rstrip("/")
APP_NAME = os.getenv("APP_NAME", "Safe Chatbot Guardrails POC").strip()
APP_URL = os.getenv("APP_URL", "http://localhost:5000").strip()
MAX_INPUT_CHARS = _get_int("MAX_INPUT_CHARS", 1000)
