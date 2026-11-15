---
name: code-review
description: >-
  Review code changes in Aegis Scanner for architectural compliance, code quality, determinism, and security.
  Use before committing or completing a feature implementation.
---

# Code Review Skill

## Checklist
1. **Layering:** Does `domain/` remain dependency-free? Are feature layers isolated (`lint-imports`)?
2. **Determinism:** Do `--no-llm` paths remain byte-deterministic (sorted by `(file, start_line, rule_id, fingerprint)`)?
3. **Security:**
   - Are `subprocess.run` calls using `shell=False` and argument lists?
   - Is untrusted code wrapped in `<untrusted_code>` with delimiter neutralization?
   - Does `redact()` run before LLM calls, audit logs, and persistence?
   - Are `high`/`critical` severities protected from LLM downgrades?
4. **Quality:** Functions small and single-purpose, no duplicated business logic, `mypy --strict` and `ruff` clean.
5. **Verification:** Run `./scripts/lint.sh` and `./scripts/test.sh` after the final edit.
