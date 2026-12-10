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
    `int(float("inf"))` raises `OverflowError`, not `ValueError`, and a 400-digit integer passes
    `int()` but overflows later float math: read outside numbers in one bounded helper that maps
    these to a domain error.
21. **Bound size, not only count:** A limit on lines/items does not bound bytes (one minified line can
    be hundreds of KB). Anything sent to the LLM, logged or stored needs a character/byte cap too.
22. **Redact before you cut:** Does any truncation, clipping, windowing or summarizing of text that
    later goes to the LLM, logs or storage happen *after* `redact()`? Cutting first can remove the
    part a pattern needs (a token prefix, a PEM BEGIN line) and leak the rest.
23. **Regex cost on bigger untrusted input:** When a regex starts running on larger or attacker-controlled
    text (whole files instead of snippets), time it on crafted input. Lazy `[\s\S]*?` with a fixed
    suffix, and unbounded runs that restart at every word boundary, can turn quadratic. So can a fix
    that makes a pattern case/whitespace-tolerant: `<\s*/?\s*tag\s*>` (two adjacent `\s*`) took ~4 s on
    `<` plus 40,000 spaces; re-measure after every widening. Test the *scaling* (time at n and 4n, the
    `assert_linear_time` fixture), never an absolute wall-clock limit: Python 3.11's regex engine is several
    times slower than 3.15's, so a fixed limit fails CI on a linear pattern.
24. **Determinism of external tools:** Does a subprocess (Semgrep, git) produce the same output on identical
    input? Parallelism, timeouts or network-fetched configs can make results flap; run it twice before
    comparing "before vs after". Every user-facing command (e.g. `rules validate --strict`) needs a test.
25. **External tool's placeholder output taken for real data:** Does an identity-forming value
    (fingerprint, cache key, baseline entry) come from a tool field that can hold a placeholder? Semgrep
    without `semgrep login` returns `"requires login"` in `extra.lines`, so fingerprints ignored the code.
    Recognize the placeholder, recompute from the source (bounded, inside the scan root), and test with
    the tool's real output, not only hand-written JSON.
26. **Untrusted environment loading: allow-list, not deny-list:** Can a file from the scanned repo (`.env`)
    put any key into the process environment? Load only the known prefix (`AEGIS_*`), report ignored keys
    by name only; a deny-list of "sensitive" keys lets `LD_PRELOAD` / `HTTPS_PROXY` through.
27. **Destructive step before its preconditions:** Does a command delete or overwrite existing state (index,
    report, cache) before it knows the replacement can be built and written? Prepare the new data and check
    every precondition (missing dependency, empty input, disabled store) first; clear and write last.
28. **Exit code of the command, not of the error class:** Does a failure exit non-zero when the command's only
    product was not produced? An error type that is non-fatal for `scan` (`EnrichmentError`, exit 0) can be
    fatal for `triage` / `index`. Test the exit code of every failure path.
29. **Derived fields follow the final decision:** When a post-parse gate changes a verdict, are the other
    fields from the same reply (severity adjustment, confidence) recomputed from the *final* verdict? An
    untrusted answer must not move severity (adjustment only on a final `true_positive`; introduced with
    `policy-12`, the current tag `_TRIAGE_POLICY_TAG` in `enrich/triage.py` is `policy-13`: bump it whenever a
    gate changes what a cached verdict is worth, and keep the stale-cache test).
30. **One redaction chokepoint:** Does every output format pass through a single redaction step
    (`render_report`), covering every free-text field? Per-renderer `redact()` calls forget a format or a
    field (Markdown; `title`, `warnings`). Test each format with each free-text field.
31. **Retry only transient errors:** Does a retry loop catch only an explicit set (429/5xx/529, transport
    errors)? A 401/403/404/400 must fail at once with the status code only; test one request and no sleep.
    Include provider-specific transient codes (Anthropic 529).
32. **Shape of parsed repo files:** Is every JSON/TOML file read from the scanned repo (`package.json`) checked
    for type (object vs list/`null`) and depth (`RecursionError`), and is what reaches the LLM bounded
    *after* redaction?
33. **One validation path:** Can the same value reach the pipeline from `aegis.toml`, an environment variable,
    a CLI flag *and* a request/DTO field? All of them must pass the same model (`_with_updates`,
    `apply_cli_overrides`); a raw copy on `ScanRequest` is a second, unvalidated path (negative, `nan`, `inf`,
    `0`, out-of-range). Test every entry point with every invalid kind of value.
34. **Explicit input fails loudly:** Does a path, language or flag the user named (`--rules`, `scan.languages`,
    `--lang`, a file target) that is missing, empty or filtered out end as `ConfigError` (exit 2) or a warning
    that names the reason? Only a *default* may be optional. (Item 1 came back in four places in one week.)
35. **Machine format of external tools:** Is git/Semgrep output read in its machine form (`git ... -z`,
    bytes decoded with `surrogateescape`), and does the chosen command cover what the feature promises
    (`git diff HEAD` lists no untracked files; human output quotes non-ASCII names)? A user value that lands in
    a tool's argument list is validated first (`--baseline=-x` would become a git option).
36. **Copies drift; integration dedupes:** Is one record/step (audit record, triage loop, rule-file check)
    built in one place and tested through *every* writer and field? After merging parallel branches, `grep` for
    the same constant/helper defined twice and the same value read through two paths; reduce to one definition
    in its own commit, then run the full lint and test (no textual conflict does not mean no semantic one).
37. **Tests inherit the hook's environment:** git exports `GIT_DIR` (and more) to hooks, and `GIT_DIR` beats
    `git -C <dir>`. Does a test that runs real git (or code that does) start from a scrubbed `GIT_*` environment
    (`tests/conftest.py` autouse fixture), so it cannot init, commit or tag in the developer's own repository?
38. **Trusted state must not be addressed, keyed or written by the scanned repo:** Do the audit log/verdict cache and
    the ChromaDB store live outside the scanned repository (per-user state dir), keyed by something the repo cannot
    forge (the resolved path, not the git remote in `.git/config`)? Can the repo's `aegis.toml` or `.env` set a path
    that decides what is read back into the prompt (`store.path` is refused outright, even inside the repo; "inside
    the root" is no boundary when the root is the attacker's), or where a file is written? Is output written through a
    fresh random sibling opened with `O_EXCL` and `os.replace`d, never a fixed `.name.tmp` a planted symlink can take?
    Is "does this path belong to the repo?" decided on *identity*, not spelling (a path written through the logical
    `$PWD`, a symlink to the root or a renamed mount is still the root: compare resolved parents, fail closed when
    they cannot be resolved)? Is a relative path from a trusted source (`AEGIS_STORE_PATH`, the user's config) kept out of
    the scanned working directory without breaking an existing setup (ignored with one fixed warning that names the
    setting, never the value; only the repo's own file is a hard `ConfigError`)?
39. **Prove the sink before the spend:** Does a run that pays (LLM tokens, minutes) and then writes its results (audit
    log, cache, report) first create the destination and test a real write (`ensure_state_dir`), failing with a
    configuration error before the first request? Does a *late* write failure (disk full) keep the results, warn once
    and go on instead of aborting with a traceback? Test both with the sink unwritable (a regular file where the
    directory should be works even as root) and assert the LLM was asked zero times.

For each new behavior, write at least one test for the edge case, not only the happy path.
