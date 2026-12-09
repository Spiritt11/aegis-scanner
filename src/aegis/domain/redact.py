"""Secret redaction utilities applied before LLM calls, logging, and reporting."""

from __future__ import annotations

import re
from collections.abc import Callable

# PEM private keys are masked by `_mask_private_keys` (a linear pairing scan), not by a regex: the
# lazy `BEGIN[\s\S]*?END` form re-scanned to EOF for every unmatched header, which made redaction
# of a crafted file quadratic (Qodo, PR #12). Labels stay unbounded: a label run ends at the next
# `-`, so runs never overlap and matching them is linear (a 40-char bound missed real keys).
_PEM_BEGIN = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_PEM_END = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY-----")
_PEM_REPLACEMENT = "[REDACTED:PRIVATE_KEY]"

# --- Generic `name = value` secrets ------------------------------------------------------------
# Everything below is built from the named pieces, so each pattern can be read left to right.
# Every piece is linear: no nested quantifiers, and runs that could overlap are split by a
# character the other side cannot match (`.` vs `\w`, `\n` vs `[ \t]`). `tests/security` times them.

# A variable or key name ending in one of the secret words (`client_secret`, `DB_PASSWORD`,
# `AWS_SECRET_ACCESS_KEY`).
_NAME_PREFIX = r"[A-Za-z0-9_]*"
_SENSITIVE_NAME_WORDS = (
    r"api_?key|secret(?:_access)?_?key|secret|password|passwd|access_token|auth_token|private_key"
)
# Bare `token` is also a counter or a limit (`token = 5`, `tokens_used`), so unlike the words above
# it only counts when the value is a quoted literal.
_QUOTED_ONLY_WORDS = r"token"
# What may sit between a name and its `=`/`:`: a JSON/dict key carries its own quote and a
# subscript a `]` (`{"password": "x"}`, `cfg["password"] = "x"`).
_KEY_END = r"""["']?\]?"""

# A value that is code rather than data. Redacting it would erase the taint source the LLM needs
# to follow the data flow (LESSONS #28): `request.form["password"]`, `get_password()`,
# `settings.SECRET` (a call, a subscript or an attribute chain), `await ...`, `None`.
_IDENTIFIER = r"[A-Za-z_]\w*"
_CODE_VALUE = (
    rf"(?:{_IDENTIFIER}(?:\.{_IDENTIFIER})*[(\[]"  # call or subscript: f(...), a.b[...]
    rf"|{_IDENTIFIER}(?:\.{_IDENTIFIER})+(?![\w.])"  # attribute access: a.b.c
    r"|(?:true|false|none|null|undefined|await|yield|lambda|typeof)\b)"  # keywords and constants
)

# Quoted value, also as a JSON/dict entry: group 1 up to the opening quote, 2 the value, 3 the
# closing quote. The value may not contain a quote or newline, which keeps the scan linear. A value
# an earlier, more specific pattern already masked (`token = '[REDACTED:ANTHROPIC_KEY]'`) keeps
# its label.
_ALREADY_MASKED = r"\[REDACTED:"
_QUOTED_SECRET_ASSIGNMENT = re.compile(
    rf"\b({_NAME_PREFIX}(?:{_SENSITIVE_NAME_WORDS}|{_QUOTED_ONLY_WORDS}){_KEY_END}\s*[:=]\s*[\"'])"
    rf"(?!{_ALREADY_MASKED})([^\"'\n]{{4,}})"
    r"([\"'])",
    re.IGNORECASE,
)
# Unquoted value (`.env`, YAML, INI): group 1 the name, 2 the separator, 3 the value. Only
# literal-looking values: never a quote or `[` start, never `_CODE_VALUE`. Separators stay on
# one line (`[ \t]`), otherwise `password:\n  next_key:` would swallow the next line.
_UNQUOTED_SECRET_ASSIGNMENT = re.compile(
    rf"\b({_NAME_PREFIX}(?:{_SENSITIVE_NAME_WORDS}))([ \t]*[:=][ \t]*)"
    rf"(?![\"'\[\s]|{_CODE_VALUE})"
    r"([^\s\"'#;,]{4,})",
    re.IGNORECASE,
)
# `Authorization: Basic <base64>`, also as a header dict entry or a `-H '...'` argument.
_BASIC_AUTH = re.compile(
    r"\b(Authorization[\"']?[ \t]*[:=][ \t]*[\"']?Basic[ \t]+)[A-Za-z0-9+/_\-]{4,}={0,2}",
    re.IGNORECASE,
)

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # Anthropic / OpenAI / GitHub / AWS / Stripe / Google / Slack tokens
    (re.compile(r"\bsk-ant-[A-Za-z0-9\-_]{12,}\b"), "[REDACTED:ANTHROPIC_KEY]"),
    (re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9\-_]{16,}\b"), "[REDACTED:API_KEY]"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), "[REDACTED:GITHUB_TOKEN]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b"), "[REDACTED:GITHUB_TOKEN]"),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED:AWS_ACCESS_KEY]"),
    (re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b"), "[REDACTED:STRIPE_KEY]"),
    (re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"), "[REDACTED:GOOGLE_API_KEY]"),
    (re.compile(r"\bxox[abposr]-[A-Za-z0-9\-]{10,}\b"), "[REDACTED:SLACK_TOKEN]"),
    # Credentials embedded in connection URLs (scheme://user:password@host)
    (
        # Scheme length bounded (`postgresql+psycopg2` is 19): unbounded, a dotted run such as
        # `a.a.a.…` restarted the scheme scan at every word boundary (quadratic).
        re.compile(r"\b([A-Za-z][A-Za-z0-9+.\-]{0,31}://[^\s:/@\"']+:)[^\s@/\"']+(@)"),
        r"\1[REDACTED:PASSWORD]\2",
    ),
    # Bearer tokens & JWTs
    (re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE), "Bearer [REDACTED:TOKEN]"),
    (re.compile(r"\beyJ[A-Za-z0-9\-_]+\.eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\b"), "[REDACTED:JWT]"),
    # Credentials sent as HTTP Basic auth (base64 of `user:password`); the scheme alone is not
    # a secret, so the `Authorization` key is required and `Basic dXNl...` prose is left alone.
    (_BASIC_AUTH, r"\1[REDACTED:TOKEN]"),
    # Generic key/secret/password assignments in code or config
    (_QUOTED_SECRET_ASSIGNMENT, r"\1[REDACTED:SECRET]\3"),
    (_UNQUOTED_SECRET_ASSIGNMENT, r"\1\2[REDACTED:SECRET]"),
)


# A BEGIN marker with no END after it (a truncated key file, or code that merely mentions the
# marker: `if b"-----BEGIN RSA PRIVATE KEY-----" in data:`) masks the marker plus the PEM body that
# directly follows it, and nothing else: the lines after it are code the LLM needs.
_PEM_HEADER_LINE = re.compile(r"[ \t]*(?:Proc-Type|DEK-Info):[^\n]*")
_PEM_BODY_LINE = re.compile(r"[ \t]*[A-Za-z0-9+/=]+[ \t\r]*")


def _truncated_block_end(text: str, marker_end: int) -> int:
    """End of the span to mask for a BEGIN marker (ending at `marker_end`) with no END after it.

    The marker, plus the consecutive PEM lines right after its line: optional `Proc-Type:` /
    `DEK-Info:` headers, one blank line, then base64 body lines. The first line that is none of
    those ends the span, so ordinary code after a mention of the marker survives. Text after the
    marker on its own line means code (a string literal), not a key file: only the marker is masked.
    """
    newline = text.find("\n", marker_end)
    pos = len(text) if newline < 0 else newline  # the "\n" that ends the marker's line
    if text[marker_end:pos].strip():
        return marker_end
    end = marker_end
    stage = 0  # 0 nothing yet, 1 headers, 2 blank line after the headers, 3 body
    while pos < len(text):
        newline = text.find("\n", pos + 1)
        line_end = len(text) if newline < 0 else newline
        line = text[pos + 1 : line_end]
        if stage < 2 and _PEM_HEADER_LINE.fullmatch(line):
            stage = 1
        elif stage == 1 and not line.strip():
            stage = 2
        elif _PEM_BODY_LINE.fullmatch(line):
            stage = 3
        else:
            break
        if line.strip():
            end = line_end  # a blank separator is masked only when the body follows it
        pos = line_end
    return end


def _mask_private_keys(text: str, *, keep_newlines: bool) -> str:
    """Replace each PEM private-key block (a BEGIN and the nearest END after it) in one pass.

    Same pairing as a lazy `BEGIN[\\s\\S]*?END` regex applied left to right, but linear: BEGIN and
    END markers are found once and paired with a forward-only pointer. A BEGIN with no END after
    it (a truncated or malformed key file) masks the marker and the PEM body lines that follow it
    (`_truncated_block_end`): the body is the secret, and leaving it because the footer is missing
    would leak the key, while masking to the end of the text would erase code that merely
    mentions the marker.
    """
    ends = list(_PEM_END.finditer(text))
    out: list[str] = []
    pos = 0
    j = 0
    for begin in _PEM_BEGIN.finditer(text):
        if begin.start() < pos:
            continue  # inside a block that was already masked
        while j < len(ends) and ends[j].start() < begin.end():
            j += 1
        block_end = ends[j].end() if j < len(ends) else _truncated_block_end(text, begin.end())
        block = text[begin.start() : block_end]
        out.append(text[pos : begin.start()])
        out.append(_PEM_REPLACEMENT + ("\n" * block.count("\n") if keep_newlines else ""))
        pos = block_end
        j += 1
    out.append(text[pos:])
    return "".join(out)


def _line_preserving(template: str) -> Callable[[re.Match[str]], str]:
    """Replacement for `Pattern.sub` that keeps the newlines of the text it replaces."""

    def replace(match: re.Match[str]) -> str:
        new = match.expand(template)
        missing = match.group(0).count("\n") - new.count("\n")
        return new + "\n" * missing if missing > 0 else new

    return replace


def _mask_secrets(text: str, *, keep_newlines: bool) -> str:
    """The one masking loop behind `redact` and `redact_preserving_lines`."""
    if not text:
        return text
    masked = _mask_private_keys(text, keep_newlines=keep_newlines)
    for pattern, template in _SECRET_PATTERNS:
        masked = pattern.sub(_line_preserving(template) if keep_newlines else template, masked)
    return masked


def redact(text: str) -> str:
    """Mask known secret patterns in `text`."""
    return _mask_secrets(text, keep_newlines=False)


def redact_preserving_lines(text: str) -> str:
    """Like `redact`, but every replacement keeps the newlines of what it replaced.

    For multi-line secrets (PEM blocks) the line count and the numbers of all later lines stay
    the same, so text can be redacted *before* it is split or clipped by line number.
    """
    return _mask_secrets(text, keep_newlines=True)
