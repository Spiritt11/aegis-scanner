---
name: security-audit
description: >-
  Audit Aegis Scanner code and configurations for security vulnerabilities, prompt injection, secret leakage, and boundary violations.
  Use when modifying detection, LLM prompts, redaction, config loading, or report rendering.
---

# Security Audit Skill

## Focus Areas
1. **Prompt Injection:** Verify `<untrusted_code>` framing, delimiter neutralization, no tool-calling privileges for triage LLM, and strict Pydantic schema validation (`unverified` on failure).
2. **Command & Path Safety:** Verify `subprocess.run(..., shell=False)` with list args and workspace-root containment (`relative_to(root)`).
3. **Secret Hygiene:** Verify `aegis.toml` rejects secret keys, `redact()` covers LLM/audit/store paths, and `.gitignore` excludes `.aegis/`, `reports/`, `.env`.
4. **Severity Integrity:** Verify `high`/`critical` findings cannot be lowered or dismissed as `false_positive` by LLM triage (`Finding.is_suppressed()`; analyst override only).
5. **Markdown/Report Safety:** Verify untrusted strings are escaped in Markdown output.

## Verification
- Run `.venv/bin/pytest -m security`
- Run `.venv/bin/pip-audit`
