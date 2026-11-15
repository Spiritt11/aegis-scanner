---
name: project-planning
description: >-
  Plan features, refactors, and phase transitions for Aegis Scanner.
  Use when designing a new module, updating architecture/API contracts, or breaking down work into verifiable tasks.
---

# Project Planning Skill

## Workflow
1. Read `docs/PRD.md`, `docs/ARCHITECTURE.md`, and the relevant contract (`docs/API.md` or `docs/DATABASE.md`).
2. Check layer boundaries: `domain/` has zero external/internal deps; `detection/`, `enrich/`, `persistence/`, `reporting/` never import each other.
3. Break the change into small, independent tasks with clear verification steps (unit, integration, or security tests).
4. Record significant architectural changes in `docs/adr/` before implementing.
5. Do not add new dependencies without explicit human approval (`docs/TECH_STACK.md` §2).
