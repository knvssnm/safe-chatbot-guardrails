from flask import Flask, jsonify, render_template, request

from config import APP_NAME
from guardrails_filters import (
    SAFE_FALLBACK_MESSAGE,
    run_guardrails_input_filter,
    run_guardrails_output_filter,
)
from logger_store import add_log, get_logs
from openrouter_client import OpenRouterClient, OpenRouterError
from safety import redact_sensitive_data, validate_input


app = Flask(__name__)
openrouter_client = OpenRouterClient()


def _base_report() -> dict:
    return {
        "input_validation": "not_run",
        "guardrails_input_filter": "not_run",
        "openrouter": "not_called",
        "guardrails_output_filter": "not_run",
        "reason": "",
    }


def _log_decision(
    user_input: str,
    blocked: bool,
    stage: str,
    reason: str,
    response: str,
):
    add_log(
        {
            "user_input": user_input,
            "blocked": blocked,
            "stage": stage,
            "reason": reason,
            "response_preview": response,
        }
    )


def _blocked_response(message: str, report: dict, status_code: int = 200):
    return (
        jsonify(
            {
                "success": False,
                "blocked": True,
                "response": message,
                "safety_report": report,
            }
        ),
        status_code,
    )


@app.get("/")
def index():
    return render_template("index.html", app_name=APP_NAME)


@app.get("/logs")
def logs():
    return render_template("logs.html", app_name=APP_NAME, logs=get_logs())


@app.get("/health")
def health():
    return jsonify({"status": "ok", "app": APP_NAME})


@app.get("/api/openrouter/status")
def openrouter_status():
    return jsonify(openrouter_client.check_status())


@app.post("/api/chat")
def chat():
    payload = request.get_json(silent=True) or {}
    user_message = payload.get("message")
    report = _base_report()

    validation = validate_input(user_message)
    if not validation["passed"]:
        report.update(
            {
                "input_validation": "failed",
                "reason": validation["reason"],
            }
        )
        response = f"Your message was blocked by input validation: {validation['reason']}"
        _log_decision(
            str(user_message or ""),
            True,
            "validation",
            validation["reason"],
            response,
        )
        return _blocked_response(response, report)

    clean_input = validation["clean_text"]
    report["input_validation"] = "passed"

    input_filter = run_guardrails_input_filter(clean_input)
    if not input_filter["passed"]:
        report.update(
            {
                "guardrails_input_filter": "failed",
                "openrouter": "not_called",
                "guardrails_output_filter": "not_run",
                "reason": input_filter["reason"],
            }
        )
        response = (
            "Your message was blocked before the LLM call because it appears unsafe "
            "or attempts to bypass safety controls."
        )
        _log_decision(clean_input, True, "guardrails_input", input_filter["reason"], response)
        return _blocked_response(response, report)

    safe_input = input_filter["clean_text"]
    report["guardrails_input_filter"] = "passed"

    try:
        model_response = openrouter_client.chat(safe_input)
        report["openrouter"] = "called"
    except OpenRouterError as exc:
        reason = str(exc)
        report.update(
            {
                "openrouter": "failed",
                "guardrails_output_filter": "not_run",
                "reason": reason,
            }
        )
        response = f"OpenRouter request failed: {reason}"
        _log_decision(safe_input, False, "openrouter", reason, response)
        return (
            jsonify(
                {
                    "success": False,
                    "blocked": False,
                    "response": response,
                    "safety_report": report,
                }
            ),
            502,
        )

    output_filter = run_guardrails_output_filter(model_response)
    if not output_filter["passed"]:
        report.update(
            {
                "guardrails_output_filter": "failed",
                "reason": output_filter["reason"],
            }
        )
        _log_decision(
            safe_input,
            True,
            "guardrails_output",
            output_filter["reason"],
            SAFE_FALLBACK_MESSAGE,
        )
        return _blocked_response(SAFE_FALLBACK_MESSAGE, report)

    final_response = output_filter["clean_text"]
    report.update(
        {
            "guardrails_output_filter": "passed",
            "reason": output_filter["reason"],
        }
    )
    _log_decision(
        redact_sensitive_data(safe_input),
        False,
        "success",
        output_filter["reason"],
        final_response,
    )
    return jsonify(
        {
            "success": True,
            "blocked": False,
            "response": final_response,
            "safety_report": report,
        }
    )


if __name__ == "__main__":
    app.run(debug=True)
