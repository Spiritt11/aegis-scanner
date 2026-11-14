---
name: testing
description: >-
  Write and run unit, integration, and security tests for Aegis Scanner.
  Use when adding features, fixing bugs, or improving test coverage.
---

# Testing Skill

## Standards
- Use pytest markers: `unit`, `integration`, `security`, `slow`, `network`.
- Mock external boundaries (`SemgrepRunner` via `DetectionBackend`, `LLMClient`, `DecisionStore`) using fixtures in `tests/fixtures/`.
- Never hit live networks in default test runs.
- Maintain `>= 85%` coverage in `domain` and `app`, `>= 75%` overall.
- Never remove or relax a failing test to make CI pass.

## Commands
- Run all tests with coverage: `./scripts/test.sh`
- Run specific marker: `.venv/bin/pytest -m security`
