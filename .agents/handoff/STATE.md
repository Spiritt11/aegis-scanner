# Şu anki durum

> Son güncelleme: **2026-12-09** (PR #20 merge sonrası; şef + alt ajanlar). Her oturum sonunda baştan güncellenir.

## Kapsam kararı (güncel: 2026-11-18, D9)
**Proje devam ediyor; ölçerek ilerleniyor.** Tespit/rapor iyileştirmeleri benchmark skoruyla (`benchmarks/`,
`scripts/bench_score.py`) yapılır; oturum başına bir PR. Büyük yeni özellikler hâlâ onay ister. (DECISIONS.md D9)

## Tek cümlede
**v0.2.0 (2026-11-21): tespit üç kasıtlı açıklı uygulamayla ölçülüyor — PyGoat 17/18, DVPWA 5/5, vulpy 11/14
(`--no-llm`); online triage PyGoat 16/17, DVPWA 5/5 anahtar maddede `true_positive`.** v0.2.0'dan sonra `main`'e PR #15
(`aegis_exposure`; vulpy `bad/` online TP 6/11 → 9/11), PR #16 (orkestra skill'i), PR #17 (public hazırlığı) ve PR #18
(2026-11-30 kod incelemesinin 2 kritik + 7 önemli hata düzeltmesi, d26e8bf) girdi; değişiklikler CHANGELOG `[Unreleased]`'da
(henüz sürüm çıkarılmadı). **PR #20 (B2 hata düzeltme turu: dört paket + entegrasyon + 2 düzeltme turu) 2026-12-09'da
`main`'e merge edildi (`b7bf19c`)**; açık PR ve açık dal yok (HISTORY.md 2026-12-08 ve 2026-12-09). Bekleyen sahip kararları: D-P4 (Google
faturalandırması), D-P5 (boş bağlamda LLM / kanıtsız medium/low FP), D-P6 (`aegis.toml` ve `.aegis/audit` güven sınırı)
(DECISIONS.md). Sıradaki işler: NEXT.md.
Oturum adları: **şef** (koordinatör/doğrulayıcı); uygulayıcı gerektiğinde **ajan_1** (ayrı worktree'de alt ajan).
Bu düzen `.agents/skills/orkestra/` skill'inde yazılı (şef yalnızca kontrol eder; ajanlar Sonnet 5.5 xhigh).

## Repo ve dal
- **2026-12-06: repo public** (`Spiritt11/aegis-scanner`, remote `origin`, varsayılan dal `main`); `LICENSE` (MIT) +
  `SECURITY.md` PR #17 ile `main`'de. Commit e-postası: GitHub noreply (`git config user.email`); gerçek e-postayı commit'lere
  yazma (eski commit'lerdeki e-posta geçmişte kalır; force-push yapılmadı). PR #16'nın tek commit'i eski e-postayla yazılmıştı;
  sahibi commit'e dokunulmamasını istedi, `main` ile çakışma noreply bir merge commit'iyle çözüldü.
- **Dal durumu (2026-12-09):** `main` = `b7bf19c` ("Merge pull request #20 from Spiritt11/fix/b2-bugs"). **Açık PR yok,
  bekleyen dal yok:** tüm ajan worktree'leri, yerel `fix/b2-*` / `worktree-agent-*` dalları ve uzak `fix/b2-bugs` silindi;
  yalnızca `main` kaldı. `.claude/worktrees/` `.gitignore`'da. Etiketler: `v0.1.0`, `v0.2.0`.
- Yerel `.git/config`'te `core.bare` `false` olmalı (2026-12-09'daki olayda `true` olmuştu, onarıldı; HISTORY.md). Şüphede:
  `git config core.bare`.
- **Güncel durum için her zaman kontrol et:** `git fetch && git log --oneline -5 origin/main`,
  `gh pr list --state all --limit 5`, `git tag`. Bu dosyadaki bilgi yazıldığı anın görüntüsüdür.

## Kalite durumu
- **`main` (2026-12-09, `b7bf19c`): 721 test, kapsama %95.** PR #20'de CI (Python 3.11–3.15 + dogfood) yeşil; PR dalında yerelde
  `scripts/lint.sh` (ruff + `mypy --strict` + import-linter 2/2) temiz, dogfood (`aegis scan src --no-llm --fail-on high`)
  exit 0, testler `GIT_DIR` ayarlıyken de geçer. (Önceki ölçüm, 2026-12-06: 367 test, kapsama %94.)
- PR #20'nin ilk CI çalıştırması yalnızca Python 3.11'de kırılmıştı (doğrusal kodda mutlak süre eşiği); süre testleri artık
  ölçeklenme denetimi (`tests/conftest.py::assert_linear_time`).
- **Qodo planı bitti (sahibi, 2026-12-06): şu an Qodo yok** — PR'lara `qodo-code-review[bot]` incelemesi gelmiyor, `/review`
  işe yaramıyor. PR ön kontrolü: bağımsız inceleme alt ajanı (orkestra skill'i "Bağımsız inceleme") + şefin diff okuması +
  lint/test + pre-push (dogfood) + CI (DECISIONS.md D11).
- Tarihsel Qodo özeti: PR #3–#15'te Qodo bulguları düzeltilerek merge edildi (PR #3: 17 bulgunun hepsi resolved);
  tur tur ayrıntı HISTORY.md ve LESSONS.md'de.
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
- Düzeltilmeyen kod incelemesi bulguları: NEXT.md **B2** (düzeltilebilir olanlar PR #20 ile `main`'de; kalanlar: onay
  gerektirenler DECISIONS.md D-P5 / D-P6, maliyet modeli, disk-dolu sınırı, büyük refaktör, `index stats/clear`, tırnaksız
  secret redaksiyonu ödünleşimi). Yeniden puanlama sahibi tarafından ertelendi.
- Sahibi yeni özellik istemiyor (okul projesi). Yalnızca sahibi isterse hata düzeltme/doküman.
- Bilinen sınırlamalar: ücretsiz Gemini katmanında 429 → bazı bulgular "Doğrulanamadı" olabilir
  (`triage.jobs=1`, `triage.request_delay_sec` artırılarak azaltılır); Semgrep'in kuralı olmayan mantık
  açıkları (ör. SSRF) bulunamaz — tasarım gereği (D1).
- Başka bir repo taranırken o repoda `rules/` yoksa Aegis `--config auto` (Semgrep topluluk kuralları) **ve**
  kendi kurallarını (`rules/python-security.yml`, wheel'de `aegis/_rules`) birlikte çalıştırır (2026-11-18 (2) dalı).
  Hedefte `rules/` varsa yalnızca o kullanılır.
