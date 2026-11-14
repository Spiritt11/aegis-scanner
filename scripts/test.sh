#!/usr/bin/env bash
set -euo pipefail

PYTHON_BIN="${PYTHON_BIN:-.venv/bin}"

"${PYTHON_BIN}/pytest" --cov=aegis --cov-report=term-missing "$@"
