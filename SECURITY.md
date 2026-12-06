# Security Policy

## Supported versions

Only the latest release of Aegis Scanner receives security fixes.

| Version | Supported |
|---------|-----------|
| 0.2.x   | Yes       |
| < 0.2   | No        |

## Reporting a vulnerability

Please **do not** open a public issue for security problems.

Report them privately through GitHub:
**Security → Report a vulnerability** on this repository
(<https://github.com/Spiritt11/aegis-scanner/security/advisories/new>).

Include, if you can:

- the affected version or commit,
- steps or a minimal input that reproduces the problem,
- the impact you expect (for example: secret leakage to an LLM provider or log,
  code execution while scanning untrusted code, a `high`/`critical` finding suppressed by triage).

This is a one-person project, so replies are best-effort; expect an initial
answer within about a week.

## Scope

Aegis treats scanned source code as untrusted. Reports are especially welcome for:

- code or secrets from a scanned repository reaching an LLM, the audit log or a report
  without passing through redaction,
- scanned content being executed or influencing Semgrep/git command lines,
- LLM output lowering or suppressing a `high` or `critical` finding,
- network access happening while `AEGIS_ALLOW_NETWORK` is not enabled.

Missed detections (a vulnerability Aegis does not find) are not security issues;
please open a regular issue for those.
