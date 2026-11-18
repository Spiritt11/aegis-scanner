#!/usr/bin/env bash
set -euo pipefail

PYTHON_BIN="${PYTHON_BIN:-.venv/bin}"

"${PYTHON_BIN}/ruff" format --check src tests scripts
"${PYTHON_BIN}/ruff" check src tests scripts
"${PYTHON_BIN}/mypy"
"${PYTHON_BIN}/lint-imports"
