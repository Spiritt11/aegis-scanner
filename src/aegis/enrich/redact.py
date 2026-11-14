"""Secret redaction utilities applied before LLM calls, logging, and persistence."""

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
    # Anthropic / OpenAI / GitHub / AWS / Stripe tokens
    (re.compile(r"\bsk-ant-[A-Za-z0-9\-_]{12,}\b"), "[REDACTED:ANTHROPIC_KEY]"),
    (re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9\-_]{16,}\b"), "[REDACTED:API_KEY]"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), "[REDACTED:GITHUB_TOKEN]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED:AWS_ACCESS_KEY]"),
    # Bearer tokens & JWTs
    (re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE), "Bearer [REDACTED:TOKEN]"),
    (re.compile(r"\beyJ[A-Za-z0-9\-_]+\.eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\b"), "[REDACTED:JWT]"),
    # Generic key/secret/password assignments in code or config
    (
        re.compile(
            r"(?i)\b(api_key|apikey|secret_key|secret|password|passwd|access_token|auth_token)"
            r'(\s*[:=]\s*["\'])([^"\'\n]{4,})(["\'])'
        ),
        r"\1\2[REDACTED:SECRET]\4",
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
