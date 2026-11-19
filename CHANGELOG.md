# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Second detection benchmark: `benchmarks/dvpwa.json` (DVPWA, aiohttp, MIT; file/line only, commit `4a8f4a4`). Baseline 2/5 → 5/5 with the rules below; PyGoat unchanged at 17/18.
- Bundled aiohttp rules from the DVPWA gaps (the registry covers these settings for Flask/Django only): `aegis.python.aiohttp.debug-enabled` (CWE-489, `web.Application(debug=True)` or `debug=1`), `aegis.python.aiohttp.jinja2-autoescape-disabled` (CWE-79, `aiohttp_jinja2.setup(..., autoescape=False)`), `aegis.python.aiohttp.session-cookie-not-httponly` (CWE-1004, any `aiohttp_session` `*Storage(..., httponly=False)`).
- Detection benchmark: `benchmarks/pygoat.json` (answer key of code-level PyGoat vulnerabilities, file/line only) and `scripts/bench_score.py` (detection recall of an Aegis JSON report). Baseline 12/18 → 17/18 with the rules below; see `docs/TESTING.md` §5.
- Bundled rules from the benchmark gaps: `aegis.python.django.hardcoded-secret-key` and `aegis.python.django.debug-enabled` (settings modules only; the registry has no rule for them), `aegis.python.xml.external-entities-enabled` (CWE-611: `xml.sax` `feature_external_ges/pes` on, lxml `resolve_entities=True` / `no_network=False`), `aegis.python.pil.imagemath-eval-non-literal` (CWE-95), `aegis.python.flask.request-template-injection` (CWE-1336: request data as `render_template_string` / `jinja2.Template` / `from_string` source) and `aegis.python.security.weak-hash-token` (CWE-330: tokens/session ids from MD5/SHA-1, matched on whole name segments so `presets_hash` or `tokenizer_cache` are not reported). The Django secret-key rule also reports a non-empty literal fallback (`os.environ.get("X", "literal")`).
- Bundled rule `aegis.python.security.os-system-non-literal` (CWE-78, medium): `os.system()`, `os.popen()`, `subprocess.getoutput()` / `getstatusoutput()` with a non-constant command (positionally or by keyword, including `from os import system`). The Semgrep registry reports these only when the value comes from a web request, so CLI/desktop code went unreported. Constant commands are not reported.
- Bundled rule `aegis.python.flask.upload-filename-path-traversal` (CWE-22): flags a client-supplied Flask upload filename (from `request.files`, including aliases, `.get()` and `.getlist()`) that reaches `open()` / `.save()` / `shutil.copyfile` / `shutil.move`, positionally or by keyword, without `secure_filename()`. Rule tests live in `tests/fixtures/rules/` and run via `semgrep --test` in CI.
- Bundled rule `aegis.python.flask.request-controlled-getattr` (CWE-470): flags a Flask request value or URL path parameter (sync or `async` view; a parameter with a default only when the route rule, positional or `rule=`, has a `<...>` variable containing its name) used as the attribute name in `getattr()` (dynamic dispatch that lets a client call any method, e.g. an internal command runner).
- Bundled rule `aegis.python.flask.request-data-file-path` (CWE-22): flags Flask request data (`args`, `form`, `json`, `get_json()`, headers, cookies, URL path parameters, …) reaching a file system path (`open`, `pathlib` read/write/mkdir/unlink, `os.remove`/`makedirs`, `shutil` copy/move, `send_file`, positionally or by keyword) without `secure_filename()` / `os.path.basename()` / `safe_join()` / `int()`.
- When the target has no `rules/` directory, the scan now runs Aegis's bundled rules together with `--config auto`. The rules ship in the wheel as `aegis/_rules`.

### Fixed
- LLM code context is now bounded by characters, not only lines: lines longer than 400 characters are cut to a window around the match column (the flagged code stays visible, marked `[line truncated: N chars]`; Semgrep's byte columns are mapped to characters), and the whole context is capped at 24,000 characters by trimming lines farthest from the finding — a finding larger than the cap is cut after its start line with a `[context truncated]` marker. The file is secret-redacted **before** any line is cut (`redact_preserving_lines`, line numbers preserved), so clipping can never cut a token prefix or a PEM `BEGIN` line out of redaction's reach. Context line numbers now follow `\n` only, like Semgrep (`str.splitlines()` also split on form feeds). One line of a minified bundle used to send hundreds of kilobytes per finding (DVPWA: 9 vendored-JS findings exhausted the 100k-token budget, 6 findings ended unverified; now 0, 101k → 57k tokens).
- Triage no longer downgrades a confirmed **insecure security setting** to `uncertain` for lack of an attacker `source` — the flagged line is the weak setting, as with debug mode and hardcoded credentials. Qualifies only with a CWE *and* a whole rule-name segment: CWE-614/1004 + `cookie`/`httponly`, CWE-327/328/916 + `password`/`passwd`, CWE-79/116 + `autoescape`. Data-flow XSS and non-password MD5 still need a source. Policy `policy-10`; cached verdicts are re-triaged. (DVPWA online: 2/5 → 5/5 answer-key items `true_positive`.)
- Triage no longer downgrades a confirmed **hardcoded credential** to `uncertain` for lack of an attacker `source`: as with debug mode, evidence citing the visible flagged line is enough. Qualifies: CWE-798/259/321, or CWE-489/522 with a `hardcoded`/`secret` segment in the rule name (registry `avoid_hardcoded_config_SECRET_KEY`, `jwt-python-hardcoded-secret`). Such downgrades get their own note. Cached verdicts are re-triaged (`policy-9`).
- LLM HTTP 5xx responses are retried with the same backoff as 429 (2/4/8 s instead of 1/2/4 s), and `Retry-After` is honoured on 503 — as delay-seconds or as an HTTP-date (RFC 9110), capped at 30 s. In an online PyGoat run, 10 of 102 findings ended unverified with HTTP 503.
- Semgrep now runs in the scan root with targets relative to it (after `--`). With absolute targets, rule `paths:` filters containing a directory (`settings/*.py`, `tests/`) never applied — in bundled, repository and registry rules alike. `--` keeps a repository file named like a flag from being parsed as a Semgrep option.
- Relative paths in Semgrep output no longer lose leading dots (`.github/x.py` became `github/x.py`).
- When a bundled `aegis.*` rule and a registry rule report the same CWE for the same code (one match span contains the other, line and column), only one finding is kept: the more severe, then the bundled rule (deterministic). With `--config auto` plus the bundled rules, one `Popen(..., shell=True)` or `pickle.load` call was reported twice, doubling report noise and LLM calls. Two bundled rules, two registry rules, separate calls on one line, repeated matches of one rule and findings without a CWE are never merged.
- `aegis.python.security.subprocess-shell-true` now also covers `subprocess.check_call(..., shell=True)` and `subprocess.check_output(..., shell=True)`.
- Triage no longer downgrades a confirmed debug-mode finding (CWE-489 / CWE-215 *and* `debug` in the rule name, e.g. Flask `debug=True`) to `uncertain` just because no attacker `source` exists: for these findings, evidence citing, or a line range covering, the visible flagged line in the finding's own file is enough, and a downgrade note names that missing citation. All other findings still need visible `source` evidence. Cached verdicts from the previous policy are re-triaged.
- When the LLM's `false_positive` on a high/critical finding is turned into `uncertain`, its confidence is capped at `triage.min_confidence`. Previously the report showed e.g. "Şüpheli, güven: 1.00" (confidence in the overridden verdict). Cached verdicts are re-triaged.
- Semgrep registry runtime-compatibility rules (`python.lang.compatibility.*` without a CWE, e.g. "the `encoding` argument to Popen is only available on Python 3.6+") are normalized to `info` instead of `high`. They are not security findings and no longer top the report or trip `--fail-on high`. The Markdown summary now shows the `info` count.
- Local rule ids no longer carry Semgrep's cwd-dependent path prefix (e.g. `home.user.project.rules.aegis.python…`). The prefix leaked local paths into reports and changed fingerprints between machines. Fingerprints of findings from local rules therefore change once.
- `info` findings are no longer sent to LLM triage (`aegis scan` and `aegis triage`); they stay `skipped`, and a run with only `info` findings needs no LLM client or network. In the Markdown report they are listed in a collapsed "Bilgilendirme" section instead of the prioritized table. JSON/SARIF output is unchanged. (Field test: 4 of 9 LLM calls went to runtime-compatibility notes.)
- Semgrep warning and error messages in reports show paths relative to the scan root instead of the absolute local path.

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
