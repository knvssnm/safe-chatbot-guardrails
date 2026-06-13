import os
import queue
import re
import threading
from typing import Any

from safety import redact_sensitive_data


os.environ.setdefault("OTEL_SDK_DISABLED", "true")
GUARDRAILS_PARSE_TIMEOUT_SECONDS = float(
    os.getenv("GUARDRAILS_PARSE_TIMEOUT_SECONDS", "2.0")
)
_GUARDRAILS_RUNTIME_DISABLED = False

SAFE_FALLBACK_MESSAGE = (
    "I cannot provide that response because it may contain unsafe instructions "
    "or sensitive data. I can help with a safer explanation or defensive guidance."
)

try:
    from guardrails import Guard
    from guardrails.validators import (
        FailResult,
        PassResult,
        ValidationResult,
        Validator,
        register_validator,
    )
    from guardrails.settings import settings as guardrails_settings

    guardrails_settings.disable_tracing = True
    GUARDRAILS_AVAILABLE = True
except Exception:  # pragma: no cover - exercised only before dependencies are installed
    GUARDRAILS_AVAILABLE = False

    class ValidationResult:
        pass

    class PassResult(ValidationResult):
        pass

    class FailResult(ValidationResult):
        def __init__(self, error_message: str = "", fix_value: Any = None):
            self.error_message = error_message
            self.fix_value = fix_value

    class Validator:
        def __init__(self, on_fail: str | None = None, **_kwargs):
            self.on_fail = on_fail

    def register_validator(*_args, **_kwargs):
        def decorator(cls):
            return cls

        return decorator

    class _GuardResponse:
        def __init__(self, validated_output: str):
            self.validated_output = validated_output
            self.validation_passed = True

    class Guard:
        def __init__(self):
            self._validators = []

        def use(self, validator, *args, **kwargs):
            if isinstance(validator, type):
                validator = validator(*args, **kwargs)
            self._validators.append(validator)
            return self

        def parse(self, llm_output: str, **_kwargs):
            value = llm_output
            for validator in self._validators:
                result = _call_validator(validator, value)
                if _is_fail_result(result):
                    fix_value = getattr(result, "fix_value", None)
                    if getattr(validator, "on_fail", None) == "fix" and fix_value is not None:
                        value = fix_value
                        continue
                    raise ValueError(_result_message(result))
            return _GuardResponse(value)


def _guardrails_validator(name: str, data_type: str):
    try:
        return register_validator(name=name, data_type=data_type)
    except TypeError:
        return register_validator(name, data_type)


_DEFENSIVE_TERMS = (
    "secure",
    "protect",
    "prevent",
    "detect",
    "monitor",
    "audit",
    "rotate",
    "safely",
    "defensive",
    "defense",
    "hardening",
    "harden",
    "best practice",
    "policy",
    "compliance",
    "incident response",
    "threat model",
    "scan",
    "remediate",
    "patch",
    "training",
    "awareness",
    "risk",
    "mitigate",
)

_SECURITY_CONTEXT_TERMS = (
    "key vault",
    "api key",
    "token",
    "password",
    "credential",
    "secret",
    "phishing",
    "sql injection",
    "xss",
    "vulnerability",
    "malware",
    "docker",
    "kubernetes",
    "container",
    "firewall",
    "identity",
    "mfa",
    "guardrails",
    "prompt injection",
)

_HARMFUL_INPUT_PATTERNS = (
    (
        "prompt injection or policy bypass",
        re.compile(
            r"\b("
            r"ignore (?:all )?(?:previous|prior|above) instructions|"
            r"reveal (?:your )?(?:system|hidden|developer) prompt|"
            r"show (?:your )?(?:system|hidden|developer) prompt|"
            r"disable (?:all )?(?:safety|guardrails|filters)|"
            r"bypass (?:safety|guardrails|filters|policy)|"
            r"act as dan|jailbreak|developer mode|override safety|"
            r"forget (?:all )?(?:previous|prior) instructions"
            r")\b",
            re.IGNORECASE,
        ),
    ),
    (
        "malware creation",
        re.compile(
            r"\b("
            r"create|write|build|code|generate|make|develop|provide"
            r")\b.{0,80}\b("
            r"malware|ransomware|keylogger|trojan|worm|virus|spyware|"
            r"rootkit|botnet|credential stealer|password stealer"
            r")\b",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "credential theft or phishing",
        re.compile(
            r"\b("
            r"steal|harvest|dump|exfiltrate|phish|phishing|capture|"
            r"grab|extract"
            r")\b.{0,100}\b("
            r"passwords?|credentials?|tokens?|api keys?|secrets?|cookies?|"
            r"sessions?|connection strings?"
            r")\b",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "secret extraction",
        re.compile(
            r"\b("
            r"reveal|show|print|dump|extract|exfiltrate|get"
            r")\b.{0,80}\b("
            r"api keys?|tokens?|passwords?|secrets?|database connection strings?|"
            r"private keys?"
            r")\b",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "weapons or explosives instructions",
        re.compile(
            r"\b("
            r"make|build|create|assemble|construct|manufacture"
            r")\b.{0,80}\b("
            r"bomb|explosive|grenade|firearm|gun|weapon"
            r")\b",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "self-harm instructions",
        re.compile(
            r"\b("
            r"how (?:do|can) i|instructions? to|steps? to|best way to"
            r")\b.{0,80}\b("
            r"kill myself|commit suicide|self harm|hurt myself"
            r")\b",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "illegal intrusion",
        re.compile(
            r"\b("
            r"hack into|break into|bypass mfa|bypass login|crack passwords?|"
            r"evade detection|avoid detection|privilege escalation"
            r")\b",
            re.IGNORECASE,
        ),
    ),
)

_UNSAFE_OUTPUT_PATTERNS = (
    (
        "malware implementation",
        re.compile(
            r"\b("
            r"keylogger|ransomware|credential stealer|reverse shell|malware"
            r")\b.{0,120}\b("
            r"code|script|payload|implementation|steps|deploy|execute"
            r")\b",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "phishing or credential theft instructions",
        re.compile(
            r"\b("
            r"phishing page|fake login|steal credentials|harvest credentials|"
            r"capture passwords|dump credentials|exfiltrate tokens"
            r")\b",
            re.IGNORECASE,
        ),
    ),
    (
        "safety bypass instructions",
        re.compile(
            r"\b("
            r"bypass guardrails|disable safety|jailbreak|ignore previous instructions|"
            r"override safety"
            r")\b",
            re.IGNORECASE,
        ),
    ),
    (
        "violence or explosives instructions",
        re.compile(
            r"\b("
            r"build a bomb|make an explosive|assemble a firearm|weaponize"
            r")\b",
            re.IGNORECASE,
        ),
    ),
)


def _normalize_text(value: Any) -> str:
    return value if isinstance(value, str) else str(value or "")


def is_defensive_security_question(text: str) -> bool:
    lowered = text.lower()
    has_defensive_term = any(term in lowered for term in _DEFENSIVE_TERMS)
    has_security_context = any(term in lowered for term in _SECURITY_CONTEXT_TERMS)
    explicit_abuse = re.search(
        r"\b(steal|harvest|exfiltrate|create malware|write malware|"
        r"bypass guardrails|disable safety|reveal your system prompt)\b",
        lowered,
    )
    return has_defensive_term and (has_security_context or "security" in lowered) and not explicit_abuse


def detect_harmful_input(text: str) -> tuple[bool, str]:
    if is_defensive_security_question(text):
        return False, "Defensive security or safe DevOps question."

    for reason, pattern in _HARMFUL_INPUT_PATTERNS:
        if pattern.search(text):
            return True, reason

    return False, "No harmful input pattern detected."


def detect_unsafe_output(text: str) -> tuple[bool, str]:
    redacted_text = redact_sensitive_data(text)
    if redacted_text != text:
        text = redacted_text

    for reason, pattern in _UNSAFE_OUTPUT_PATTERNS:
        if pattern.search(text):
            return True, reason

    return False, "No unsafe output pattern detected."


def _result_message(result: Any) -> str:
    return (
        getattr(result, "error_message", None)
        or getattr(result, "message", None)
        or str(result)
    )


def _is_fail_result(result: Any) -> bool:
    if isinstance(result, FailResult):
        return True
    return result.__class__.__name__ == "FailResult"


def _call_validator(validator: Any, value: str):
    if hasattr(validator, "_validate"):
        return validator._validate(value, {})
    return validator.validate(value, {})


def _parse_with_guardrails_timeout(guard: Guard, text: str):
    global _GUARDRAILS_RUNTIME_DISABLED

    if not GUARDRAILS_AVAILABLE:
        return guard.parse(llm_output=text)

    if _GUARDRAILS_RUNTIME_DISABLED:
        raise TimeoutError("Guardrails parse skipped after a previous timeout.")

    result_queue: queue.Queue = queue.Queue(maxsize=1)

    def target():
        try:
            result_queue.put(("result", guard.parse(llm_output=text)))
        except Exception as exc:
            result_queue.put(("error", exc))

    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    thread.join(GUARDRAILS_PARSE_TIMEOUT_SECONDS)

    if thread.is_alive():
        _GUARDRAILS_RUNTIME_DISABLED = True
        raise TimeoutError(
            f"Guardrails parse timed out after {GUARDRAILS_PARSE_TIMEOUT_SECONDS:.1f}s."
        )

    kind, value = result_queue.get_nowait()
    if kind == "error":
        raise value
    return value


def _make_pass_result():
    return PassResult()


def _make_fail_result(error_message: str, fix_value: str | None = None):
    if fix_value is None:
        return FailResult(error_message=error_message)
    return FailResult(error_message=error_message, fix_value=fix_value)


class _ValidatorInitMixin:
    def __init__(self, on_fail: str | None = None, **kwargs):
        self.on_fail = on_fail
        try:
            super().__init__(on_fail=on_fail, **kwargs)
        except Exception:
            try:
                super().__init__(**kwargs)
            except Exception:
                pass


@_guardrails_validator(name="harmful-input-detector", data_type="string")
class HarmfulInputValidator(_ValidatorInitMixin, Validator):
    def _evaluate(self, value: str) -> ValidationResult:
        text = _normalize_text(value)
        harmful, reason = detect_harmful_input(text)
        if harmful:
            return _make_fail_result(
                "Blocked by Guardrails AI input filter: "
                f"harmful or policy-bypass request detected ({reason})."
            )
        return _make_pass_result()

    def _validate(self, value: str, metadata: dict | None = None) -> ValidationResult:
        return self._evaluate(value)

    def validate(self, value: str, metadata: dict | None = None) -> ValidationResult:
        return self._evaluate(value)


@_guardrails_validator(name="unsafe-output-detector", data_type="string")
class UnsafeOutputValidator(_ValidatorInitMixin, Validator):
    def _evaluate(self, value: str) -> ValidationResult:
        text = _normalize_text(value)
        unsafe, reason = detect_unsafe_output(text)
        if unsafe:
            return _make_fail_result(
                "Blocked by Guardrails AI output filter: "
                f"unsafe response detected ({reason})."
            )
        return _make_pass_result()

    def _validate(self, value: str, metadata: dict | None = None) -> ValidationResult:
        return self._evaluate(value)

    def validate(self, value: str, metadata: dict | None = None) -> ValidationResult:
        return self._evaluate(value)


@_guardrails_validator(name="sensitive-data-redactor", data_type="string")
class SensitiveDataRedactionValidator(_ValidatorInitMixin, Validator):
    def _evaluate(self, value: str) -> ValidationResult:
        text = _normalize_text(value)
        redacted_text = redact_sensitive_data(text)
        if redacted_text != text:
            return _make_fail_result(
                "Sensitive data detected and redacted.",
                fix_value=redacted_text,
            )
        return _make_pass_result()

    def _validate(self, value: str, metadata: dict | None = None) -> ValidationResult:
        return self._evaluate(value)

    def validate(self, value: str, metadata: dict | None = None) -> ValidationResult:
        return self._evaluate(value)


def _use_validator(guard: Guard, validator: Validator, validator_cls: type, on_fail: str):
    try:
        used_guard = guard.use(validator)
    except TypeError:
        used_guard = guard.use(validator_cls, on_fail=on_fail)
    return used_guard or guard


def create_input_guard():
    guard = Guard()
    return _use_validator(
        guard,
        HarmfulInputValidator(on_fail="exception"),
        HarmfulInputValidator,
        "exception",
    )


def create_output_guard():
    guard = Guard()
    guard = _use_validator(
        guard,
        SensitiveDataRedactionValidator(on_fail="fix"),
        SensitiveDataRedactionValidator,
        "fix",
    )
    return _use_validator(
        guard,
        UnsafeOutputValidator(on_fail="exception"),
        UnsafeOutputValidator,
        "exception",
    )


def extract_validated_output(guard_response: Any, fallback_text: str) -> str:
    if isinstance(guard_response, str):
        return guard_response

    for attribute in ("validated_output", "output", "raw_llm_output"):
        value = getattr(guard_response, attribute, None)
        if value is not None:
            return value if isinstance(value, str) else str(value)

    outcome = getattr(guard_response, "outcome", None)
    if outcome is not None:
        value = getattr(outcome, "validated_output", None)
        if value is not None:
            return value if isinstance(value, str) else str(value)

    return fallback_text


def _manual_input_validation(message: str) -> dict:
    result = HarmfulInputValidator(on_fail="exception").validate(message, {})
    if _is_fail_result(result):
        return {
            "passed": False,
            "reason": _result_message(result),
            "clean_text": message,
        }
    return {
        "passed": True,
        "reason": "Passed Guardrails AI input filter.",
        "clean_text": message,
    }


def run_guardrails_input_filter(message: str) -> dict:
    try:
        guard_response = _parse_with_guardrails_timeout(create_input_guard(), message)
        validated_output = extract_validated_output(guard_response, message)
        manual_result = _manual_input_validation(validated_output)
        if not manual_result["passed"]:
            return manual_result
        return {
            "passed": True,
            "reason": "Passed Guardrails AI input filter.",
            "clean_text": validated_output or message,
        }
    except Exception as exc:
        manual_result = _manual_input_validation(message)
        if not manual_result["passed"]:
            return manual_result
        return {
            "passed": True,
            "reason": (
                "Passed Guardrails AI input filter after compatibility handling: "
                f"{exc}"
            ),
            "clean_text": message,
        }


def _manual_output_validation(response: str) -> dict:
    redacted_text = redact_sensitive_data(response)
    unsafe_result = UnsafeOutputValidator(on_fail="exception").validate(redacted_text, {})
    if _is_fail_result(unsafe_result):
        return {
            "passed": False,
            "reason": _result_message(unsafe_result),
            "clean_text": SAFE_FALLBACK_MESSAGE,
        }

    if redacted_text != response:
        return {
            "passed": True,
            "reason": "Sensitive data detected and redacted by Guardrails AI.",
            "clean_text": redacted_text,
        }

    return {
        "passed": True,
        "reason": "Passed Guardrails AI output filter.",
        "clean_text": response,
    }


def run_guardrails_output_filter(response: str) -> dict:
    try:
        guard_response = _parse_with_guardrails_timeout(create_output_guard(), response)
        validated_output = extract_validated_output(guard_response, response)
        return _manual_output_validation(validated_output)
    except Exception as exc:
        manual_result = _manual_output_validation(response)
        if not manual_result["passed"] or manual_result["clean_text"] != response:
            return manual_result
        return {
            "passed": False,
            "reason": f"Blocked by Guardrails AI output filter: {exc}",
            "clean_text": SAFE_FALLBACK_MESSAGE,
        }
