"""Secret redaction utilities applied before LLM calls, logging, and reporting."""

from __future__ import annotations

import re

# PEM private keys are masked by `_mask_private_keys` (a linear pairing scan), not by a regex: the
# lazy `BEGIN[\s\S]*?END` form re-scanned to EOF for every unmatched header, which made redaction
# of a crafted file quadratic (Qodo, PR #12). Labels stay unbounded: a label run ends at the next
# `-`, so runs never overlap and matching them is linear (a 40-char bound missed real keys).
_PEM_BEGIN = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_PEM_END = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY-----")
_PEM_REPLACEMENT = "[REDACTED:PRIVATE_KEY]"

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
    # Generic key/secret/password assignments in code or config (incl. prefixed names
    # such as `client_secret`, `db_password`, `AWS_SECRET_ACCESS_KEY`)
    (
        re.compile(
            r"(?i)\b([A-Za-z0-9_]*(?:api_?key|secret(?:_access)?_?key|secret|password|passwd"
            r"|access_token|auth_token|private_key))"
            r'(\s*[:=]\s*["\'])([^"\'\n]{4,})(["\'])'
        ),
        r"\1\2[REDACTED:SECRET]\4",
    ),
    (
        re.compile(
            r"(?i)\b([A-Za-z0-9_]*(?:api_?key|secret(?:_access)?_?key|secret|password|passwd"
            r"|access_token|auth_token|private_key))"
            r"(\s*[:=]\s*)(?![\"'\[\s]|(?:true|false|none|null)\b)([^\s\"'#;,\n]{4,})"
        ),
        r"\1\2[REDACTED:SECRET]",
    ),
)


def _mask_private_keys(text: str, *, keep_newlines: bool) -> str:
    """Replace each PEM private-key block (a BEGIN and the nearest END after it) in one pass.

    Same pairing as a lazy `BEGIN[\\s\\S]*?END` regex applied left to right, but linear: BEGIN and
    END markers are found once and paired with a forward-only pointer.
    """
    ends = list(_PEM_END.finditer(text))
    if not ends:
        return text
    out: list[str] = []
    pos = 0
    j = 0
    for begin in _PEM_BEGIN.finditer(text):
        if begin.start() < pos:
            continue  # inside a block that was already masked
        while j < len(ends) and ends[j].start() < begin.end():
            j += 1
        if j == len(ends):
            break  # no END after this BEGIN, so none after any later BEGIN either
        end = ends[j]
        block = text[begin.start() : end.end()]
        out.append(text[pos : begin.start()])
        out.append(_PEM_REPLACEMENT + ("\n" * block.count("\n") if keep_newlines else ""))
        pos = end.end()
        j += 1
    out.append(text[pos:])
    return "".join(out)


def redact(text: str) -> str:
    """Mask known secret patterns in `text`."""
    if not text:
        return text
    masked = _mask_private_keys(text, keep_newlines=False)
    for pattern, replacement in _SECRET_PATTERNS:
        masked = pattern.sub(replacement, masked)
    return masked


def redact_preserving_lines(text: str) -> str:
    """Like `redact`, but every replacement keeps the newlines of what it replaced.

    For multi-line secrets (PEM blocks) the line count and the numbers of all later lines stay
    the same, so text can be redacted *before* it is split or clipped by line number.
    """
    if not text:
        return text
    masked = _mask_private_keys(text, keep_newlines=True)
    for pattern, replacement in _SECRET_PATTERNS:

        def _keep_newlines(match: re.Match[str], repl: str = replacement) -> str:
            new = match.expand(repl)
            missing = match.group(0).count("\n") - new.count("\n")
            return new + "\n" * missing if missing > 0 else new

        masked = pattern.sub(_keep_newlines, masked)
    return masked
