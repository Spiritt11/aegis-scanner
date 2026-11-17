# Project Instructions — Aegis Scanner

## Project Overview
Aegis Scanner is a deterministic-core, AI-assisted SAST security scanner (Python 3.11+, CLI-first).
Core principle: **Semgrep detects; the LLM only triages, explains, and prioritizes.**

## Architecture
- Follow the layered architecture in `docs/ARCHITECTURE.md` and ADRs in `docs/adr/`.
- Dependency direction is strictly downward: `domain/` has **zero** internal or third-party dependencies.
- `detection/`, `enrich/`, `reporting/`, and `persistence/` may import `domain/`, never each other (`import-linter` enforces this).
- Keep business logic in `app/` and `domain/`, never inside `cli.py`.
- Avoid unnecessary abstractions; wrap external tools (Semgrep, LLM, ChromaDB, CrewAI) only at boundaries.

## Coding Standards
- Python `>=3.11,<3.16`, `mypy --strict`, `ruff` (line-length 100).
- Prefer small, single-purpose, testable functions with shallow nesting.
- Never duplicate business logic; reuse domain models and helpers.
- Do not add new dependencies without explicit human approval (`docs/TECH_STACK.md` §2).

## Handoff (read first, update last)
- **Start of every session:** read `.agents/handoff/README.md`, then `STATE.md` and `NEXT.md`.
  They record current state, pending owner decisions, past review lessons, and what to do next.
- **End of every session:** append to the session log in `.agents/handoff/HISTORY.md` and update
  `STATE.md` / `NEXT.md` / `DECISIONS.md` / `LESSONS.md` as described in the handoff README.
- Do not make decisions listed as pending in `DECISIONS.md`; ask the project owner.

## Development Workflow
1. Understand existing code and relevant docs (`docs/API.md`, `docs/DATABASE.md`, `docs/ARCHITECTURE.md`).
2. Implement incrementally in the appropriate layer.
3. Add or update unit, integration, and security tests in `tests/`.
4. Run `scripts/lint.sh` and `scripts/test.sh` before reporting completion.
   Before pushing, review the diff against the checklist in `.agents/skills/code-review/SKILL.md`
   (it lists the bug classes past external reviews found). The `scripts/hooks/pre-push` gate runs
   lint, tests, and the dogfood scan (`git config core.hooksPath scripts/hooks`).
5. Never claim checks passed without running them after the final edit.

## Testing
- Maintain `>= 85%` coverage in `domain` and `app`, `>= 75%` overall.
- `--no-llm` scans must remain byte-deterministic (excluding timestamps/duration).
- Never remove or relax a failing test just to make CI pass.

## Security (Non-Negotiable)
- Treat all scanned source code as **untrusted data** (`<untrusted_code>` framing, never `eval`/`exec`/`importlib`).
- Always execute Semgrep and git via `subprocess.run(..., shell=False)` with argument lists.
- Never store secrets in `aegis.toml` or logs; pass all code/logs through `redact()` before LLM calls or persistence.
- Never allow LLM triage to lower `high` or `critical` severity findings.
- Network access is opt-in (`AEGIS_ALLOW_NETWORK=false` by default).

## Git
- Do not force-push without permission.
- Keep commits focused and update `CHANGELOG.md` for user-visible changes.
