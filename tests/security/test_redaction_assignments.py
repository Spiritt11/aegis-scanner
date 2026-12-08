"""Redaction of `name = value` secrets: JSON/dict keys, Basic auth, `token`, and kept data flow.

Two sides of one rule. Secrets must not reach the LLM or a report (a miss leaks them), and
code that only *reads* a secret (`password = request.form["password"]`) must survive so the LLM
can still follow the data flow (LESSONS #28).
"""

from __future__ import annotations

import time
from collections.abc import Callable

import pytest

from aegis.domain.redact import redact, redact_preserving_lines

pytestmark = pytest.mark.security

_MASKERS = [redact, redact_preserving_lines]
_MASKER_IDS = ["redact", "redact_preserving_lines"]

# (sample, the part that must be gone after redaction)
_MUST_BE_MASKED = [
    pytest.param('{"password": "S3cr3t!pass"}', "S3cr3t!pass", id="json-password"),
    pytest.param("{'api_key': 'abcd1234efgh'}", "abcd1234efgh", id="dict-api-key"),
    pytest.param('{"client_secret" : "abcd-efgh-ijkl"}', "abcd-efgh-ijkl", id="json-space-colon"),
    pytest.param('{"auth_token": "abc123xyz789"}', "abc123xyz789", id="json-auth-token"),
    pytest.param('cfg["password"] = "S3cr3t!pass"', "S3cr3t!pass", id="subscript-assign"),
    pytest.param("cfg['db_password'] = 'S3cr3t!pass'", "S3cr3t!pass", id="subscript-single-quote"),
    pytest.param('token = "abcd1234efgh"', "abcd1234efgh", id="token-assign"),
    pytest.param('"token": "abcd1234efgh"', "abcd1234efgh", id="token-json"),
    pytest.param("csrf_token: 'Zm9vYmFyYmF6'", "Zm9vYmFyYmF6", id="token-prefixed"),
    pytest.param(
        "Authorization: Basic dXNlcjpwYXNzd29yZA==", "dXNlcjpwYXNzd29yZA", id="basic-header"
    ),
    pytest.param(
        'headers = {"Authorization": "Basic dXNlcjpwYXNzd29yZA=="}',
        "dXNlcjpwYXNzd29yZA",
        id="basic-dict-entry",
    ),
    pytest.param(
        "curl -H 'Authorization: Basic dXNlcjpwYXNzd29yZA=='",
        "dXNlcjpwYXNzd29yZA",
        id="basic-curl",
    ),
    pytest.param("export DB_PASSWORD=S3cr3t!pass", "S3cr3t!pass", id="env-literal"),
    pytest.param("api_key: abcd1234efgh", "abcd1234efgh", id="yaml-literal"),
    pytest.param("password=12345678", "12345678", id="numeric-password"),
    pytest.param("password: myplainpassword", "myplainpassword", id="plain-word"),
]

# Code that reads a secret from somewhere, or text that merely looks similar: left untouched.
_MUST_STAY = [
    pytest.param('password = request.form["password"]', id="subscript-source"),
    pytest.param('password = request.form.get("password")', id="method-call-source"),
    pytest.param("password = request.form['password']", id="subscript-single-quote"),
    pytest.param('secret = os.environ["APP_SECRET"]', id="environ-subscript"),
    pytest.param("db_password = get_password()", id="function-call"),
    pytest.param("api_key = settings.API_KEY", id="attribute-access"),
    pytest.param("const password = req.body.password;", id="js-attribute-access"),
    pytest.param("password = await ask_password()", id="await-call"),
    pytest.param("password: Optional[str] = None", id="annotation"),
    pytest.param("login(user, password=getpass.getpass())", id="keyword-argument-call"),
    pytest.param('{"password": password}', id="dict-value-is-a-variable"),
    pytest.param('{"password": request.form["password"]}', id="dict-value-is-an-expression"),
    pytest.param('"password": null', id="json-null"),
    pytest.param("password = None", id="none"),
    pytest.param("secret = false", id="boolean"),
    pytest.param("tokens_used = 5", id="token-counter-name"),
    pytest.param("token = 5", id="token-number"),
    pytest.param("max_tokens = 4096", id="token-limit"),
    pytest.param("token = get_token()", id="token-call"),
    pytest.param("token = secrets.token_hex(16)", id="token-dotted-call"),
    pytest.param('token = request.headers["X-Token"]', id="token-subscript"),
    pytest.param("token_count = 42", id="token-count"),
    pytest.param("Authorization: Basic ${AUTH}", id="basic-placeholder"),
    pytest.param('headers["Authorization"] = "Basic " + encoded', id="basic-built-at-runtime"),
    pytest.param("See Basic authentication in the docs", id="basic-in-prose"),
    pytest.param("password_hint = 'your pet name'", id="hint"),
]


@pytest.mark.parametrize("mask", _MASKERS, ids=_MASKER_IDS)
@pytest.mark.parametrize(("sample", "secret"), _MUST_BE_MASKED)
def test_secret_assignment_forms_are_masked(
    mask: Callable[[str], str], sample: str, secret: str
) -> None:
    masked = mask(sample)
    assert secret not in masked
    assert "[REDACTED:" in masked


@pytest.mark.parametrize("mask", _MASKERS, ids=_MASKER_IDS)
@pytest.mark.parametrize("sample", _MUST_STAY)
def test_code_that_reads_a_secret_keeps_its_data_flow(
    mask: Callable[[str], str], sample: str
) -> None:
    assert mask(sample) == sample


def test_masked_value_keeps_the_surrounding_syntax() -> None:
    assert redact('{"password": "S3cr3t!pass", "user": "bob"}') == (
        '{"password": "[REDACTED:SECRET]", "user": "bob"}'
    )
    assert redact("Authorization: Basic dXNlcjpwYXNzd29yZA==\r\nHost: x") == (
        "Authorization: Basic [REDACTED:TOKEN]\r\nHost: x"
    )


def test_a_more_specific_label_is_not_overwritten_by_the_generic_one() -> None:
    masked = redact("token = 'sk-ant-api03-secretvalue1234567890'")
    assert masked == "token = '[REDACTED:ANTHROPIC_KEY]'"


def test_unquoted_value_does_not_swallow_the_next_line() -> None:
    sample = "password:\n  host: db.internal\n"
    assert redact(sample) == sample


def test_redact_preserving_lines_keeps_newlines_of_a_json_secret() -> None:
    text = '{\n  "user": "bob",\n  "password":\n    "S3cr3t!pass"\n}\n'
    masked = redact_preserving_lines(text)
    assert "S3cr3t!pass" not in masked
    assert masked.count("\n") == text.count("\n")
    assert redact(text).count("\n") == text.count("\n")  # no newline was inside the match


@pytest.mark.parametrize("mask", _MASKERS, ids=_MASKER_IDS)
def test_unterminated_pem_block_is_masked_to_the_end(mask: Callable[[str], str]) -> None:
    text = "a = 1\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\nQUJDREVG\n"
    masked = mask(text)
    assert masked.startswith("a = 1\n[REDACTED:PRIVATE_KEY]")
    assert "MIIEow" not in masked
    assert "QUJDREVG" not in masked
    assert "BEGIN" not in masked


def test_unterminated_pem_block_after_a_complete_one_keeps_text_between() -> None:
    done = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"
    text = f"{done}\nkeep = 1\n-----BEGIN PRIVATE KEY-----\nBBBB"
    masked = redact(text)
    assert masked == "[REDACTED:PRIVATE_KEY]\nkeep = 1\n[REDACTED:PRIVATE_KEY]"
    assert redact_preserving_lines(text).count("\n") == text.count("\n")


def test_an_end_marker_before_the_begin_is_skipped_when_pairing() -> None:
    footer = "-----END PRIVATE KEY-----"
    text = f"{footer}\nx\n-----BEGIN PRIVATE KEY-----\nAAAA\n{footer}"
    assert redact(text) == f"{footer}\nx\n[REDACTED:PRIVATE_KEY]"


def test_redact_empty_text_is_returned_as_is() -> None:
    assert redact("") == ""
    assert redact_preserving_lines("") == ""


@pytest.mark.parametrize("mask", _MASKERS, ids=_MASKER_IDS)
def test_single_line_text_is_masked_the_same_by_both_functions(
    mask: Callable[[str], str],
) -> None:
    sample = 'cfg = {"password": "S3cr3t!pass", "api_key": get_key()}  # Authorization: Basic QUJD'
    assert mask(sample) == redact(sample)


# --- The new patterns must stay linear on attacker-controlled text (LESSONS code-review #23) ----
_N = 100_000


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("password=" + "a." * _N, id="attribute-chain"),
        pytest.param("password = " + "a(" * _N, id="open-calls"),
        pytest.param("password" + " " * (5 * _N) + "x", id="spaces-after-name"),
        pytest.param('"password"' * _N, id="repeated-quoted-name"),
        pytest.param("token='" * _N, id="repeated-token-quote"),
        pytest.param("password=" * _N, id="repeated-assignment"),
        pytest.param("password_" * _N, id="one-long-name"),
        pytest.param('token = "' + " " * (5 * _N), id="unclosed-quote"),
        pytest.param("Authorization: Basic " + "A" * (5 * _N), id="long-basic-value"),
        pytest.param("Authorization" + " " * (5 * _N), id="spaces-after-authorization"),
        pytest.param("secret =" + "\n" * (5 * _N), id="newlines-after-name"),
    ],
)
def test_assignment_patterns_are_not_quadratic(text: str) -> None:
    started = time.perf_counter()
    redact(text)
    redact_preserving_lines(text)
    assert time.perf_counter() - started < 1.5  # about 0.1 s here; quadratic would take minutes
