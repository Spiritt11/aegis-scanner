# Şu anki durum

> Son güncelleme: **2026-11-17** (Claude Code oturumu). Her oturum sonunda baştan güncellenir.

## Kapsam kararı (2026-11-17)
**Okul projesi; v0.1.0'da duruyor.** Yeni özellik yok — yalnızca hata düzeltme, inceleme bulguları,
dokümantasyon ve sürüm işleri. (DECISIONS.md D-P1, D-P3)

## Tek cümlede
**v0.1 MVP'nin kodu tamam ve `main`'de; resmî sürüm (`v0.1.0` tag'i) henüz çıkmadı. PRD'deki
v0.2 özelliklerine başlanmadı.**

## Repo ve dal
- GitHub: `Spiritt11/aegis-scanner` (remote `origin`), varsayılan dal `main`.
- **Güncel PR/dal durumu için her zaman kontrol et:** `git fetch && git log --oneline -5 origin/main`
  ve `gh pr list --state all --limit 5`. Bu dosyadaki dal/PR bilgisi yazıldığı anın görüntüsüdür.
- 2026-11-17 itibarıyla: PR #2 merge edildi (`53e56a2`); PR #3 (`feat/triage-eval`) açıldı.
- Tag yok. `pyproject.toml` sürümü `0.1.0`. `CHANGELOG.md`'de her şey hâlâ `[Unreleased]` altında.
- Eski dal `v0.2-mvp-improvements` merge edildi; silinebilir (sahibine sor).

## Kalite durumu (2026-11-17, `53e56a2`)
- `scripts/lint.sh`: ruff format + ruff check + `mypy --strict` + import-linter (2/2 sözleşme) → temiz.
- `scripts/test.sh`: 112 test, %90 coverage (`main`, `53e56a2`). PR #3 dalında: 139 test, %91.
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
- **PR #3 / `feat/triage-eval`** (2026-11-17'de açıldı): handoff klasörü, triage ölçüm seti, yeni
  triage prompt'u + kodda kaynak kanıtı zorunluluğu, prompt sürümlü audit önbelleği, Gemini maliyetleri.
  Qodo tur 1 (7) + tur 2 (3) + tur 3 (3) + tur 4 (4) bulgu → düzeltildi; flash-lite ölçümü 13/13. Merge durumunu `gh pr view 3` ile kontrol et.
- `v0.1.0` sürümünü çıkarmak (tag + CHANGELOG'da `[Unreleased]` → `[0.1.0]`). **Sahibinin onayı gerekir.**
- `aegis review` (Qodo benzeri mod) — **karar bekliyor** (DECISIONS.md D-P1).
