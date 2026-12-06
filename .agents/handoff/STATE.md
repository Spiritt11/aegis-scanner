# Şu anki durum

> Son güncelleme: **2026-12-06** (şef + alt ajanlar). Her oturum sonunda baştan güncellenir.

## Kapsam kararı (güncel: 2026-11-18, D9)
**Proje devam ediyor; ölçerek ilerleniyor.** Tespit/rapor iyileştirmeleri benchmark skoruyla (`benchmarks/`,
`scripts/bench_score.py`) yapılır; oturum başına bir PR. Büyük yeni özellikler hâlâ onay ister. (DECISIONS.md D9)

## Tek cümlede
**v0.2.0 (2026-11-21): tespit üç kasıtlı açıklı uygulamayla ölçülüyor — PyGoat 17/18, DVPWA 5/5, vulpy 11/14
(`--no-llm`); online triage PyGoat 16/17, DVPWA 5/5 anahtar maddede `true_positive`.** v0.1.0'dan beri PR #5–#13
`main`'de (ayrıntı: CHANGELOG `[0.2.0]`, HISTORY). Sürüm `release/v0.2.0` PR'ı ile çıkarıldı (merge sonrası tag +
GitHub release). Güncel PR/dal/tag durumu için `gh pr list`, `git branch -a`, `git tag` (bu metin o PR açıkken yazıldı).
Bekleyen kararlar: D-P4 (Google faturalandırması), D-P5, D-P6 (DECISIONS.md). Sıradaki işler: NEXT.md.
2026-11-21: `aegis_exposure` + vulpy online triage PR #15 ile `main`'e girdi (vulpy `bad/` online TP 6/11 → 9/11).
**2026-11-30: kod incelemesi (59/100) ve 9 hata düzeltmesi; 2026-12-06'da `main`'in (PR #17) üstüne noreply yazarla
`fix/review-findings-public` dalı olarak taşındı — PR açılacak** (CHANGELOG `[Unreleased]`; düzeltilmeyen bulgular NEXT.md B2).
Oturum adları: **şef** (koordinatör/doğrulayıcı); uygulayıcı gerektiğinde **ajan_1** (ayrı worktree'de alt ajan).
Bu düzen 2026-11-27'den beri `.agents/skills/orkestra/` skill'inde yazılı (şef yalnızca kontrol eder; ajanlar Sonnet 5.5 xhigh).

## Repo ve dal
- **2026-12-06: repo public** (`Spiritt11/aegis-scanner`); `LICENSE` (MIT) + `SECURITY.md` PR #17 ile `main`'de; saha denemesi
  notlarındaki kişi ifadesi "anonim" olarak düzeltildi. Commit e-postası: GitHub noreply (`git config --global user.email`);
  gerçek e-postayı commit'lere yazma (eski commit'lerdeki e-posta geçmişte kalır; force-push yapılmadı).
- Dal: `fix/review-findings-public` (PR açılacak). Yerel `fix/review-findings` dalının commit'leri eski e-postayla
  yazılmıştı; içerik `main`'in (PR #17) üstüne, her commit noreply yazarla yeniden uygulandı (doğrusal geçmiş).
- GitHub: `Spiritt11/aegis-scanner` (remote `origin`), varsayılan dal `main`.
- **Güncel durum için her zaman kontrol et:** `git fetch && git log --oneline -5 origin/main`,
  `gh pr list --state all --limit 5`, `git tag`. Bu dosyadaki bilgi yazıldığı anın görüntüsüdür.
- 2026-11-17: PR #2 ve PR #3 merge edildi; `v0.1.0` tag'i ve GitHub release'i release PR'ı ile çıkarıldı.

## Kalite durumu (v0.2.0)
- `scripts/lint.sh`: ruff + `mypy --strict` + import-linter → temiz.
- `scripts/test.sh`: 367 test, kapsama %94 (`fix/review-findings-public`, 2026-12-06; `main`'de önce 265); lint temiz. CI 3.11–3.15 + dogfood: PR açılınca bakılacak (bu dalda henüz çalışmadı).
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
- `fix/review-findings-public`: PR açılacak (CI + Qodo). Düzeltilmeyen inceleme bulguları NEXT.md **B2**'de; onay gerektirenler
  DECISIONS.md D-P5 / D-P6.
- Sahibi yeni özellik istemiyor (okul projesi). Yalnızca sahibi isterse hata düzeltme/doküman.
- Bilinen sınırlamalar: ücretsiz Gemini katmanında 429 → bazı bulgular "Doğrulanamadı" olabilir
  (`triage.jobs=1`, `triage.request_delay_sec` artırılarak azaltılır); Semgrep'in kuralı olmayan mantık
  açıkları (ör. SSRF) bulunamaz — tasarım gereği (D1).
- Başka bir repo taranırken o repoda `rules/` yoksa Aegis `--config auto` (Semgrep topluluk kuralları) **ve**
  kendi kurallarını (`rules/python-security.yml`, wheel'de `aegis/_rules`) birlikte çalıştırır (2026-11-18 (2) dalı).
  Hedefte `rules/` varsa yalnızca o kullanılır.
