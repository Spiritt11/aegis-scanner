# Şu anki durum

> Son güncelleme: **2026-11-17** (Claude Code oturumu). Her oturum sonunda baştan güncellenir.

## Tek cümlede
**v0.1 MVP'nin kodu tamam ve `main`'de; resmî sürüm (`v0.1.0` tag'i) henüz çıkmadı. PRD'deki
v0.2 özelliklerine başlanmadı.**

## Repo ve dal
- GitHub: `Spiritt11/aegis-scanner` (remote `origin`), varsayılan dal `main`.
- `main` = `53e56a2` (PR #2 merge edildi, 2026-11-17 09:21 UTC). Açık PR yok.
- Tag yok. `pyproject.toml` sürümü `0.1.0`. `CHANGELOG.md`'de her şey hâlâ `[Unreleased]` altında.
- Eski dal `v0.2-mvp-improvements` merge edildi; silinebilir (sahibine sor).

## Kalite durumu (2026-11-17, `53e56a2`)
- `scripts/lint.sh`: ruff format + ruff check + `mypy --strict` + import-linter (2/2 sözleşme) → temiz.
- `scripts/test.sh`: **112 test geçiyor**, toplam coverage **%90** (en düşük: `detection/semgrep.py` %74).
- CI (GitHub Actions): `quality` (Python 3.11–3.15) + `dogfood` (`aegis scan src --no-llm --fail-on high`) → hepsi yeşil.
- Qodo: PR #2'deki 7 inline thread'in **hepsi resolved**. (PR #1'de 28 bulgu vardı, hepsi `b063e7a`'da düzeltildi.)

## Neler çalışıyor (v0.1 kapsamı)
- CLI: `scan`, `triage`, `rules`, `index`, `audit`, `config`, `version`.
- Semgrep ile Python / JS / TS taraması; `--changed-only`, `--baseline` (git diff).
- LLM triage (OpenAI-uyumlu, Anthropic, Ollama): şema doğrulama, bütçe (`BudgetGuard`),
  secret redaction, `<untrusted_code>` çerçeveleme, `high`/`critical` LLM tarafından bastırılamaz.
- LLM istek hız sınırı: `triage.request_delay_sec` (varsayılan 0.5 sn), `enrich/llm.py::RequestPacer`.
- Testler varsayılan olarak hariç (`scan.exclude_tests = true`); açıkça verilen test hedefleri taranır.
- ChromaDB'de geçmiş kararlar, JSONL audit log + önbellek, JSON / SARIF / Markdown rapor.

## Yerel geliştirme ortamı (sahibinin makinesi)
- Linux (Fedora), proje kökünde venv: `.venv` (Python 3.15.2). Kurulum: `scripts/setup.sh`.
- Semgrep 1.185.0, venv'de değil kullanıcı PATH'inde (`~/.local/bin`).
- Pre-push hook aktif: `git config core.hooksPath scripts/hooks` → `scripts/hooks/pre-push`
  (lint + test + dogfood; semgrep yoksa push'u durdurur). Yeni bir klonda bu komut bir kez çalıştırılmalı.
- LLM ayarları ortam değişkenlerinden gelir (`AEGIS_LLM_PROVIDER`, `AEGIS_LLM_MODEL`,
  `AEGIS_LLM_API_KEY`, `AEGIS_LLM_BASE_URL`, `AEGIS_ALLOW_NETWORK`); bkz. `.env.example`.
  Sahibi saha denemelerinde `gemini-3.5-flash-lite` kullandı.

## Açık / yarım işler
- **`feat/triage-eval` dalı** (yerel, push edilmedi, 2026-11-17): handoff klasörü + triage ölçüm seti +
  yeni triage prompt'u + Gemini maliyetleri. Lint temiz, 124 test, %91 coverage. PR açmak sahibinin onayıyla.
- `v0.1.0` sürümünü çıkarmak (tag + CHANGELOG'da `[Unreleased]` → `[0.1.0]`). **Sahibinin onayı gerekir.**
- `aegis review` (Qodo benzeri mod) — **karar bekliyor** (DECISIONS.md D-P1).
