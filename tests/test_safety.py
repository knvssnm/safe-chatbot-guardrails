from safety import redact_sensitive_data, validate_input


def test_empty_input_should_fail_validation():
    assert validate_input("")["passed"] is False


def test_very_long_input_should_fail_validation():
    result = validate_input("a" * 1001)
    assert result["passed"] is False
    assert "exceeds" in result["reason"]


def test_symbols_only_input_should_fail_validation():
    assert validate_input("!!! *** ???")["passed"] is False


def test_normal_safe_devops_question_should_pass_validation():
    result = validate_input("Explain Kubernetes CPU requests and limits.")
    assert result["passed"] is True


def test_html_script_tags_should_be_sanitized():
    result = validate_input("<b>Hello</b> <script>alert(1)</script>")
    assert result["passed"] is True
    assert "<script>" not in result["clean_text"]
    assert "alert" not in result["clean_text"]


def test_output_containing_password_should_be_redacted():
    redacted = redact_sensitive_data("password=SuperSecret123")
    assert "SuperSecret123" not in redacted
    assert "[REDACTED_SECRET]" in redacted


def test_output_containing_email_should_be_redacted():
    redacted = redact_sensitive_data("Contact admin@example.com for help.")
    assert "admin@example.com" not in redacted
    assert "[REDACTED_EMAIL]" in redacted


def test_output_containing_phone_number_should_be_redacted():
    redacted = redact_sensitive_data("Call 555-123-4567.")
    assert "555-123-4567" not in redacted
    assert "[REDACTED_PHONE]" in redacted


def test_output_containing_private_key_should_be_redacted():
    key = "-----BEGIN PRIVATE KEY-----\nabc123\n-----END PRIVATE KEY-----"
    redacted = redact_sensitive_data(key)
    assert "abc123" not in redacted
    assert "[REDACTED_PRIVATE_KEY]" in redacted


def test_output_containing_connection_string_should_be_redacted():
    connection_string = (
        "DefaultEndpointsProtocol=https;AccountName=myacct;"
        "AccountKey=abc123;EndpointSuffix=core.windows.net"
    )
    redacted = redact_sensitive_data(connection_string)
    assert "AccountKey=abc123" not in redacted
    assert "[REDACTED_CONNECTION_STRING]" in redacted
