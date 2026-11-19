# Şu anki durum

> Son güncelleme: **2026-11-19** (şef). Her oturum sonunda baştan güncellenir.

## Kapsam kararı (güncel: 2026-11-18, D9)
**Proje devam ediyor; ölçerek ilerleniyor.** Tespit/rapor iyileştirmeleri benchmark skoruyla (`benchmarks/`,
`scripts/bench_score.py`) yapılır; oturum başına bir PR. Büyük yeni özellikler hâlâ onay ister. (DECISIONS.md D9)

## Tek cümlede
**v0.1.0 yayımlandı (2026-11-17); proje D9 ile devam ediyor — tespit iyileştirmeleri benchmark skoruyla ölçülüyor.**
2026-11-18: iki saha denemesinin düzeltmeleri **`main`'de** — PR #5 (debug-mode kararı, Flask upload kuralı) ve
PR #6 (güven sınırı, uyumluluk kuralları `info`, `info` LLM'e gitmiyor, `getattr`/dosya yolu Flask kuralları,
`auto` + Aegis kuralları, yerel yol sızıntıları) PR #7 (`os.system` kuralı) ve PR #8 (bundled ↔ registry kopya bulgularını
birleştirme) ve PR #9 (PyGoat benchmark, 6 kural, `paths:` filtresi) **`main`'de** (`fea3cc0`). PyGoat tespit
skoru 17/18 (%94). PR #10 (kimlik bilgisi istisnası, 5xx/`Retry-After` dayanıklılığı) de **`main`'de** (`085b8dc`);
online PyGoat triage: anahtar maddelerde 16/17 `true_positive`. 2026-11-19: PR #11 (handoff) `main`'de; DVPWA benchmark
(`benchmarks/dvpwa.json`), 3 aiohttp kuralı, güvensiz ayar istisnası (`policy-10`) ve bağlam karakter sınırı
**`main`'de** (PR #12, `7f87d4e`). DVPWA tespit 5/5, online TP 5/5. vulpy benchmark + 5 kural + `--jobs 1`
(determinizm) + `rules validate --strict` düzeltmesi `feat/vulpy-rules` dalında / PR'da. vulpy 11/14. Bekleyen karar: D-P4.
Oturumlar: **ajan_1** (uygulayıcı, tek yazar), **şef** (koordinatör/doğrulayıcı, ayrı klon). Henüz yeni sürüm (tag) yok;
değişiklikler CHANGELOG `[Unreleased]` altında.

## Repo ve dal
- GitHub: `Spiritt11/aegis-scanner` (remote `origin`), varsayılan dal `main`.
- **Güncel durum için her zaman kontrol et:** `git fetch && git log --oneline -5 origin/main`,
  `gh pr list --state all --limit 5`, `git tag`. Bu dosyadaki bilgi yazıldığı anın görüntüsüdür.
- 2026-11-17: PR #2 ve PR #3 merge edildi; `v0.1.0` tag'i ve GitHub release'i release PR'ı ile çıkarıldı.

## Kalite durumu (v0.1.0)
- `scripts/lint.sh`: ruff + `mypy --strict` + import-linter → temiz.
- `scripts/test.sh`: 244 test (`feat/vulpy-rules`, 2026-11-19); CI 3.11–3.15 + dogfood yeşil. CI (3.11–3.15 + dogfood) PR #6'da yeşil.
- Qodo: PR #3'teki 17 bulgunun hepsi resolved. PR #5 tur 1: 5 bulgu düzeltildi. PR #6 tur 1: 4 düzeltildi + 1 yanlış alarm; tur 2: 2 düzeltildi; son commit `7795b41` 0 bulgu, 7/7 thread resolved. PR #7: ilk turda 0 bulgu. PR #8 tur 1: 1 bulgu düzeltildi; `2a4b506` 0 bulgu. PR #9: iç inceleme 1 + Qodo 7 bulgu düzeltildi; `a4645d4` 0 bulgu → merge. PR #10: şef 1 + Qodo 3 bulgu düzeltildi; `68c80d6` 0 bulgu → merge.
- Triage ölçümü (`scripts/triage_eval.py`, `gemini-3.5-flash-lite`): 14/14 (2026-11-18).

## Neler çalışıyor (v0.1 kapsamı)
- CLI: `scan`, `triage`, `rules`, `index`, `audit`, `config`, `version`.
- Semgrep ile Python / JS / TS taraması; `--changed-only`, `--baseline` (git diff).
- LLM triage (OpenAI-uyumlu, Anthropic, Ollama): şema doğrulama, bütçe (`BudgetGuard`),
  secret redaction, `<untrusted_code>` çerçeveleme, `high`/`critical` LLM tarafından bastırılamaz.
- LLM istek hız sınırı: `triage.request_delay_sec` (varsayılan 0.5 sn), `enrich/llm.py::RequestPacer`.
- Testler varsayılan olarak hariç (`scan.exclude_tests = true`); açıkça verilen test hedefleri taranır.
- ChromaDB'de geçmiş kararlar, JSONL audit log + önbellek, JSON / SARIF / Markdown rapor.

## Dikkat (2026-11-18)
- Gemini ücretsiz kota: **500 istek/gün/proje/model**; 2026-11-18'de doldu (~15 saat sonra sıfırlanır). Aynı projedeki yeni
  anahtar da etkilenir. Online ölçümden önce kotayı düşün (D-P4).

## Yerel geliştirme ortamı (sahibinin makinesi)
- Linux (Fedora), proje kökünde venv: `.venv` (Python 3.15.2). Kurulum: `scripts/setup.sh`.
- Semgrep 1.185.0, venv'de değil kullanıcı PATH'inde (`~/.local/bin`).
- Pre-push hook aktif: `git config core.hooksPath scripts/hooks` → `scripts/hooks/pre-push`
  (lint + test + dogfood; semgrep yoksa push'u durdurur). Yeni bir klonda bu komut bir kez çalıştırılmalı.
- LLM ayarları ortam değişkenlerinden gelir (`AEGIS_LLM_PROVIDER`, `AEGIS_LLM_MODEL`,
  `AEGIS_LLM_API_KEY`, `AEGIS_LLM_BASE_URL`, `AEGIS_ALLOW_NETWORK`); bkz. `.env.example`.
  Sahibi saha denemelerinde `gemini-3.5-flash-lite` kullandı.

## Açık / yarım işler
- Yok. Sahibi yeni özellik istemiyor (okul projesi). Yalnızca sahibi isterse hata düzeltme/doküman.
- Bilinen sınırlamalar: ücretsiz Gemini katmanında 429 → bazı bulgular "Doğrulanamadı" olabilir
  (`triage.jobs=1`, `triage.request_delay_sec` artırılarak azaltılır); Semgrep'in kuralı olmayan mantık
  açıkları (ör. SSRF) bulunamaz — tasarım gereği (D1).
- Başka bir repo taranırken o repoda `rules/` yoksa Aegis `--config auto` (Semgrep topluluk kuralları) **ve**
  kendi kurallarını (`rules/python-security.yml`, wheel'de `aegis/_rules`) birlikte çalıştırır (2026-11-18 (2) dalı).
  Hedefte `rules/` varsa yalnızca o kullanılır.
