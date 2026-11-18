# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Bundled rule `aegis.python.flask.upload-filename-path-traversal` (CWE-22): flags a client-supplied Flask upload filename (from `request.files`, including aliases, `.get()` and `.getlist()`) that reaches `open()` / `.save()` / `shutil.copyfile` / `shutil.move`, positionally or by keyword, without `secure_filename()`. Rule tests live in `tests/fixtures/rules/` and run via `semgrep --test` in CI.

### Fixed
- Triage no longer downgrades a confirmed debug-mode finding (CWE-489 / CWE-215 *and* `debug` in the rule name, e.g. Flask `debug=True`) to `uncertain` just because no attacker `source` exists: for these findings, evidence citing, or a line range covering, the visible flagged line in the finding's own file is enough, and a downgrade note names that missing citation. All other findings still need visible `source` evidence. Cached verdicts from the previous policy are re-triaged.

## [0.1.0] - 2026-11-17

First release (school project scope).

### Added
- Triage quality evaluation: labeled synthetic cases (`tests/fixtures/triage_eval/`), scoring harness (`aegis.app.triage_eval`), and `scripts/triage_eval.py` to compare models on final verdicts.
- Gemini models in the LLM cost estimate (separate input/output per-1M rates; output rate as an upper bound when the provider does not report the split), so budget limits apply correctly to Gemini.
- `triage.request_delay_sec` (default `0.5`): minimum spacing between every LLM HTTP request, including schema and HTTP retries, for both `aegis scan` and `aegis triage` to reduce HTTP 429s. Findings rejected by the budget no longer wait for a turn.
- `scripts/hooks/pre-push`: local gate running lint, tests, and the dogfood self-scan (enable with `git config core.hooksPath scripts/hooks`). Uses the venv's Semgrep when present and fails with install guidance when Semgrep is missing instead of silently skipping.
- `aegis scan --exclude-tests/--include-tests` and `scan.exclude_tests` config option.
- Phase 0 & 1 documentation (`PRD.md`, `ARCHITECTURE.md`, `TECH_STACK.md`, `DATABASE.md`, `API.md`, ADRs).
- Project skeleton (`pyproject.toml`, `.gitignore`, `aegis.toml.example`).
- Core domain models, enums, error hierarchy, config loader, Semgrep runner & normalizer, secret redactor, budget guard, LLM triage adapter, optional CrewAI wrapper, JSON/SARIF/Markdown reporters, JSONL audit log, optional ChromaDB store, and `aegis` CLI (`scan`, `triage`, `rules`, `index`, `audit`, `config`, `version`).
- Security & quality documentation (`docs/SECURITY.md`, `docs/TESTING.md`), CI workflow (`.github/workflows/ci.yml`), and Antigravity skills (`.agents/skills/`).
- Triage prompt rules for trust-boundary context, Python 3 `xml.etree` XXE defaults, local-path deserialization, and `shell=False` subprocess findings; plus a rule that trust claims in code comments/docstrings are not evidence.
- Expanded secret redaction: Google API keys, Slack tokens, Stripe keys, GitHub fine-grained PATs, AWS `ASIA` keys, credentials in connection URLs, and prefixed secret names (`client_secret`, `DB_PASSWORD`, `AWS_SECRET_ACCESS_KEY`, `private_key`).
- CI: Python 3.11–3.15 test matrix and a `dogfood` job running `aegis scan src --no-llm --fail-on high`.

### Changed
- Triage enforces rule 8 in code: a `true_positive` without `source` evidence citing exactly the finding's own repository-relative path at a line in the shown context becomes `uncertain` (never lowers severity; still counts toward `--fail-on`).
- Audit cache and decision store: decisions carry `prompt_version` (hash of the fully rendered triage prompt — system prompt, user template, response schema, language — plus a policy tag). Verdicts from another prompt/policy/language (or legacy records) are re-triaged and are not offered as "similar past decisions"; analyst decisions stay eligible. A newer `uncertain` invalidates an older cached confirmation.
- `aegis triage` now uses `triage.lang` for LLM prompts (previously always English), and `aegis index rebuild` keeps each decision's `prompt_version`.
- Gemini cost estimates use separate input/output rates when the provider reports the split, otherwise the output rate as an upper bound.
- Triage prompt: `true_positive` now requires a visible attacker-controlled source reaching the sink (for misconfigurations: the exposed entry point); conditional rationales must be `uncertain`; configuration (e.g. `shell=False`, CORS without credentials) is judged over rule names; confidence ≥ 0.9 only with a visible source→sink flow.
- `RequestPacer` enforces the interval against actual dispatch time instead of pre-reserved slots: delayed waiters cannot burst right after a later request, cancelled waiters leave no stale slots, and the pacer is event-loop independent (thread lock never held across `await`), so a paced LLM client can be reused across successive or concurrent `asyncio.run` calls.
- Test files are now excluded by default (`scan.exclude_tests = true`). Exclusion only applies to files discovered while walking a directory; explicitly named test files or directories (e.g. `aegis scan tests/`) are still scanned instead of silently producing an empty result.
- ChromaDB anonymized telemetry is disabled and the collection handle is reused within a run.
- Decision store de-duplicates findings by fingerprint before `upsert` and reports write failures as `EnrichmentError`.

### Security
- LLM triage can no longer suppress `high`/`critical` findings as `false_positive`: such verdicts become `uncertain`, still count toward `--fail-on`, and stay in the prioritized Markdown section. Only analyst overrides (`aegis triage --fingerprint … --verdict false_positive`) can suppress them (`Finding.is_suppressed()`), including verdicts reused from the audit cache.

[Unreleased]: https://github.com/Spiritt11/aegis-scanner/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Spiritt11/aegis-scanner/releases/tag/v0.1.0
