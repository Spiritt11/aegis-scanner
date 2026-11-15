#!/usr/bin/env bash
set -euo pipefail

python3 -m venv .venv
.venv/bin/pip install --upgrade pip
.venv/bin/pip install -e ".[dev]"

if ! command -v semgrep >/dev/null 2>&1; then
  echo "UYARI: 'semgrep' kurulu değil. Kurmak için: pipx install semgrep (veya uv tool install semgrep)" >&2
fi

echo "Kurulum tamamlandı. Aktifleştirmek için: source .venv/bin/activate"
