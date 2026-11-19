"""Secret redaction utilities applied before LLM calls, logging, and reporting."""

from __future__ import annotations

import re

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # PEM private keys
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        "[REDACTED:PRIVATE_KEY]",
    ),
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
        re.compile(r"\b([A-Za-z][A-Za-z0-9+.\-]*://[^\s:/@\"']+:)[^\s@/\"']+(@)"),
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


def redact(text: str) -> str:
    """Mask known secret patterns in `text`."""
    if not text:
        return text
    masked = text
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
    masked = text
    for pattern, replacement in _SECRET_PATTERNS:

        def _keep_newlines(match: re.Match[str], repl: str = replacement) -> str:
            new = match.expand(repl)
            missing = match.group(0).count("\n") - new.count("\n")
            return new + "\n" * missing if missing > 0 else new

        masked = pattern.sub(_keep_newlines, masked)
    return masked
