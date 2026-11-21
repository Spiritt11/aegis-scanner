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

## Recurring bug classes (from past Qodo reviews — check every diff for these)
Lint and tests did not catch any of these; each one shipped and was found in external review.

1. **Silent empty success:** Can a filter, default, or exclusion turn explicit user input into a
   successful empty result (e.g. default test excludes dropping `aegis scan tests/x.py`)?
   Explicit targets must be honored, or fail/warn loudly.
2. **Wrong layer for cross-cutting limits:** Is throttling, retry, or rate limiting applied at
   the real dispatch boundary? Check every path that reaches it: schema retries, HTTP retry
   loops, other callers (`scan` *and* `triage` pipelines).
3. **Check ordering:** Does an expensive or blocking step (sleep, lock, network) run before a
   cheap check that would skip it (budget, cache hit, disabled flag)?
4. **Resource accounting leaks:** Are reservations/locks released on every exit path,
   including errors and early returns? Can a temporary reservation block later work?
5. **Cache/state trust:** Can a corrupt line, stale cache entry, or duplicate fingerprint
   poison later runs, swap decisions, or override analyst confirmations?
6. **Over-broad failure:** Does a non-fatal condition (informational Semgrep message, one bad
   record) abort the whole run instead of producing a warning?
7. **Untrusted repo influence:** Can files inside the *scanned* repo (`.env`, config, symlinks,
   output paths) redirect network traffic, overwrite files, or change behavior?
8. **Over/under redaction:** Does redaction hide secrets without erasing the data flow the
   LLM needs to judge the finding?
9. **Config ↔ CLI precedence:** For each new option, is the precedence explicit
   (CLI flag > `aegis.toml` > default) and does an omitted flag defer to config (`None`, not `False`)?
10. **Versioned caches:** If a cached result depends on code/prompt/policy/language, is that version
    part of the key in *every* store that holds it (audit log, vector store, …), derived from the
    fully rendered input rather than hand-picked parts, and does a newer result win over an older one?
11. **Instruction ≠ enforcement:** A rule that only exists in an LLM prompt is a request. Enforce
    critical rules in code after parsing, and re-measure with `scripts/triage_eval.py`.
12. **Docs drift:** New options appear in `aegis.toml.example`, `docs/API.md`, and `CHANGELOG.md`.
13. **Detection rule coverage:** For a new Semgrep rule, does it also match keyword-argument
    forms (`open(file=p)`, `.save(dst=p)`) and aliases (`files = request.files`)? Prefer the
    top-level taint source and add `# ruleid:` / `# ok:` targets for each form.
14. **Narrow exceptions, full parsing:** Is a relaxation of a safety check keyed on more than one
    label (e.g. CWE *and* rule name)? Does parsing of LLM-provided fields accept every valid format
    (line ranges `40-45`, lists), and does each new branch get its own user-facing reason?
15. **Machine-dependent tool output:** Does an external tool's output (rule ids, paths) depend on cwd,
    install location or user name? Anything that feeds fingerprints or reports must be normalized
    (e.g. Semgrep prefixes local rule ids with the config path relative to its cwd).
16. **Filter before the expensive step:** When a new filter excludes items from a stage (LLM triage,
    network), is it applied *before* client construction / network checks, and does every error
    branch touch only the filtered set? Test the case where the filter leaves nothing.
17. **Taint sources follow framework semantics:** Does a new source (e.g. a view parameter) only
    cover values the client really controls? Add `# ok:` targets for look-alikes (static routes with
    server-side defaults) next to the `# ruleid:` ones.
18. **Dropping findings needs proof of identity:** Does a dedupe/merge/suppression prove that two
    items are the same thing (same file *and* containing line+column span), and is it limited to
    the source of the duplication? Add negative tests: separate calls on one line, nested calls.
19. **External tool argument boundaries:** When passing untrusted names (file paths from a scanned
    repo) to a CLI, are they after `--` and in the form the tool's filters expect (relative vs
    absolute)? Are config paths still valid if the tool's cwd changes?
20. **Non-finite numbers from outside:** Does any value parsed with `float()` from a header, file or
    LLM reply reach `sleep`, timeouts, budgets or comparisons? `float("nan")` parses, passes `<= 0`
    and survives `min()`; check `math.isfinite`. Code inside an `except` block can raise too.
21. **Bound size, not only count:** A limit on lines/items does not bound bytes (one minified line can
    be hundreds of KB). Anything sent to the LLM, logged or stored needs a character/byte cap too.
22. **Redact before you cut:** Does any truncation, clipping, windowing or summarizing of text that
    later goes to the LLM, logs or storage happen *after* `redact()`? Cutting first can remove the
    part a pattern needs (a token prefix, a PEM BEGIN line) and leak the rest.
23. **Regex cost on bigger untrusted input:** When a regex starts running on larger or attacker-controlled
    text (whole files instead of snippets), time it on crafted input. Lazy `[\s\S]*?` with a fixed
    suffix, and unbounded runs that restart at every word boundary, can turn quadratic.
24. **Determinism of external tools:** Does a subprocess (Semgrep, git) produce the same output on identical
    input? Parallelism, timeouts or network-fetched configs can make results flap; run it twice before
    comparing "before vs after". Every user-facing command (e.g. `rules validate --strict`) needs a test.

For each new behavior, write at least one test for the edge case, not only the happy path.
