# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Phase 0 & 1 documentation (`PRD.md`, `ARCHITECTURE.md`, `TECH_STACK.md`, `DATABASE.md`, `API.md`, ADRs).
- Project skeleton (`pyproject.toml`, `.gitignore`, `aegis.toml.example`).
- Core domain models, enums, error hierarchy, config loader, Semgrep runner & normalizer, secret redactor, budget guard, LLM triage adapter, optional CrewAI wrapper, JSON/SARIF/Markdown reporters, JSONL audit log, optional ChromaDB store, and `aegis` CLI (`scan`, `triage`, `rules`, `index`, `audit`, `config`, `version`).
- Security & quality documentation (`docs/SECURITY.md`, `docs/TESTING.md`), CI workflow (`.github/workflows/ci.yml`), and Antigravity skills (`.agents/skills/`).
