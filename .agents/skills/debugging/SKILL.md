---
name: debugging
description: >-
  Diagnose test failures, scanner errors, LLM schema mismatches, and type/lint issues in Aegis Scanner.
  Use when investigating unexpected behavior or failing checks.
---

# Debugging Skill

## Workflow
1. Reproduce deterministically (prefer `tests/` with `--no-llm` or mocked `LLMClient` first).
2. Classify the failure by error hierarchy (`ConfigError`, `TargetError`, `ScannerError`, `EnrichmentError`).
3. Check `.aegis/audit/*.jsonl` for triage `schema_ok` and `prompt_hash` when debugging LLM behavior.
4. Fix the root cause in the appropriate layer (never patch symptoms in `cli.py`).
5. Add a regression test and run `./scripts/lint.sh` and `./scripts/test.sh`.
