# Sıradaki işler

> **2026-11-18 (D9): proje devam ediyor, benchmark skoruyla ölçerek.** Oturum başına bir PR.

## Sahibinin kararını bekleyenler (2026-12-09 itibarıyla; ayrıntı DECISIONS.md)
- **D-P4** — Google faturalandırması açılsın mı / hangi model? (ücretsiz katman günde 500 istek/proje/model)
- **D-P5** — bağlam boşken LLM çağrısı ve kanıtsız medium/low FP kabulü
- **D-P6** — `aegis.toml` ve `.aegis/audit` taranan repoya ne kadar güvensin?
- Bu üçüne sahibi cevap verene kadar dokunma. Yeniden puanlama (2026-11-30 incelemesinin 59/100'ünü B2 düzeltmelerinden
  sonra yeniden ölçmek) sahibi tarafından **ertelendi**; sahibi isterse yeniden istenir.

## B0 — Sıradaki (şef önerisi, 2026-11-21; sahibine sorulacak)
1. ~~`v0.2.0` sürümü~~ — **YAPILDI 2026-11-21**.
2. ~~vulpy online triage~~ — **YAPILDI 2026-11-21** (FIELD_TESTS.md (8)); bulgusu `aegis_exposure` ile düzeltildi.
3. JS/TS benchmark'ı (ör. OWASP NodeGoat): üç benchmark da Python; JS/TS kapsamı hiç ölçülmedi.
4. (2026-11-21) Yanlış alarm ayıklama: vulpy `good/` 2 FP'yi LLM `true_positive` dedi — bağlam tek dosya; işaretli
   fonksiyonun çağıranlarını (aynı repoda, `ast` ile, sınırlı) bağlama eklemek ölçülebilir bir deney. **Onay gerekir**
   (bağlam/prompt tasarımı değişikliği).

## B1 — Benchmark'tan çıkan sıradaki adaylar (PyGoat 17/18)
- SSTI (dosyaya yazılıp render edilen şablon) — fonksiyonlar arası akış; Semgrep ile zor.
- HTML şablonlarında `|safe` / `autoescape false` (XSS) — Aegis `.html` taramıyor; dil desteği gerekir (onay).
- ~~LLM triage kalitesini PyGoat'ta ölç~~ — **YAPILDI** (şef, 2026-11-18): 12/17 → 16/17 TP, 0 anahtar madde FP
  (FIELD_TESTS.md (5)). Tekrar ölçme; yalnızca 503/429 backoff'unun etkisini görmek için farklı bir günde
  (ücretsiz kota dolu değilken) `unverified` sayısına bakılabilir.
- İkinci benchmark: başka bir kasıtlı açıklı Python uygulaması (ör. DVPWA) ile genelleme kontrolü.
- `websockets.serve` için `origins=` eksikliği kuralı (saha denemesi 4).

## B2 — Kod incelemesinden (2026-11-30, 59/100) çıkan, düzeltilmeyen bulgular
> 9 hata PR #18 ile merge edildi; dört paketle (B2 turu, **PR #20, 2026-12-09'da `main`'e merge: `b7bf19c`**, HISTORY.md)
> şunlar düzeltildi ve buradan çıkarıldı: açık hedef / yanlış `--rules` / bilinmeyen dil sessiz boş başarı, `--budget-*` / `--jobs` /
> `--lang` doğrulaması, `ConfigError`/`repr` API anahtarı, `--changed-only` ASCII olmayan/izlenmeyen dosyalar, prompt
> başlığı sanitize, redaksiyon (JSON/dict + aşırı maskeleme), analist kararı eziliyor, bozuk audit kaydı, kopya audit
> kaydı bloğu, `.aegis/audit` sabiti (`DEFAULT_AUDIT_DIR`); bağımsız incelemenin bulguları (1 önemli + 4 küçük) da PR #20 içinde
> kapandı (PEM maskesi, `index rebuild` bozuk `confidence`, `rules list/validate` yineleyicisi, CHANGELOG); tek istisna
> aşağıdaki tırnaksız-secret ödünleşimi (bilerek açık). Bekleyen dal/PR yok. Kalanlar; "Onay gerekir" yazanlara sahibine sormadan başlama (DECISIONS.md D-P5, D-P6).
- Bağlam boşken LLM çağrılıyor ve sonuç önbelleğe yazılıyor; medium/low FP kanıtsız kabul (`enrich/triage.py`,
  `app/*_pipeline.py`) — tasarım, **onay gerekir** (D-P5).
- `aegis.toml` ve `.aegis/audit` yolları taranan repoya güveniyor (symlink, `report.output`, `store.path`;
  `AEGIS_STORE_PATH` yerel `.env`'den hâlâ ayarlanabilir) — güven sınırı kararı, **onay gerekir** (D-P6; aşağıdaki
  "Küçük işler"deki audit notuyla aynı kök).
- (2026-12-09, bağımsız inceleme bulgusu, **bilerek düzeltilmedi**, DECISIONS.md D13) `redact()` içindeki tırnaksız `name=value` "kod gibi"
  istisnası (`_CODE_VALUE`: nokta zinciri / çağrı / anahtar sözcük) bazı gerçek secret'ları maskesiz bırakıyor:
  `PASSWORD=Summer2024(!)`, `password=correct.horse.battery`, `spring.datasource.password=p4ss.w0rd`. Bu, veri akışını
  koruma ile sızıntı arasında bilinçli bir ödünleşim (LESSONS #28); ileride daraltılabilir (ör. `.env`/`.properties`/YAML
  bağlamında istisnayı kapatmak). Daraltırken `request.form["password"]` / `get_password()` / `settings.SECRET` gibi okuma
  biçimleri kalmalı (`tests/security/test_redaction_assignments.py::_MUST_STAY`).
- Maliyet modeli sağlayıcıyı model adından tahmin ediyor (`enrich/llm.py` ~99).
- `index rebuild`: `clear()` sonrası yazma da başarısız olursa (disk dolu) eski indeks kaybolur; audit'ten yeniden kurulabilir.
- (2026-12-08, kapsam dışı bırakıldı) `aegis index stats` ve `aegis index clear` `ConfigError`/`EnrichmentError`'ı
  yakalamıyor (`load_config` ve `DecisionStore` çağrıları `try` dışında; geçersiz `aegis.toml` / `AEGIS_ALLOW_NETWORK` →
  traceback). `index rebuild` gibi `except AegisError: _exit_with_error(exc)` ile sarılmalı; test: her iki komut × geçersiz config.
- Kod standartları: `run_scan` (128 satır; 189'dan indi) hâlâ uzun, `run_triage` (50; 165'ten indi) tamam; `triage_finding` (~110)
  bölünmeli; tekrar eden sabitler (dil-uzantı tablosu ×2 — `config.SUPPORTED_LANGUAGES` ile `detection.runner`, bir test
  eşitliği koruyor; ciddiyet sırası ×2, "severe" demeti ×3, subprocess kalıbı ×5, `verdict` sayımı `_build_summary` /
  `_recompute_verdict_summary`, `build_llm_client(...)` argümanları scan/triage'da ×2, `.aegis/chroma` ×2);
  `DecisionStore` `enabled` dallanması → `NullDecisionStore` çok biçimliliği.

> Öncelik sırasına göre. Bitince buradan çıkar ve HISTORY.md oturum günlüğüne yaz.
> "Onay gerekir" yazanlara sahibine sormadan başlama.

## N1 — v0.1.0 sürümünü çıkar — **YAPILDI 2026-11-17**
- `CHANGELOG.md`: `[Unreleased]` → `[0.1.0] - <tarih>`, üstüne boş `[Unreleased]`.
- Commit → `git tag -a v0.1.0 -m "Aegis Scanner 0.1.0"` → push (tag dahil).
- Kabul: `git tag` içinde `v0.1.0`; CI yeşil; GitHub'da release (isteğe bağlı, sahibine sor).

## N2 — Triage kalitesi  *(kısmen yapıldı: `feat/triage-eval` dalı, 2026-11-17)*
**Yapıldı:** 13 sentetik vaka, ölçüm modülü + betik, prompt kuralları 8–11, Gemini maliyet tablosu.
flash-lite: 9/13 → 13/13 (PR #3; kodda kaynak kanıtı zorunluluğu dahil, bkz. FIELD_TESTS.md). **Kalan:**
- Diğer sağlayıcıların (Anthropic/OpenAI) maliyetleri hâlâ tek "blended" oran; Gemini gibi girdi/çıktı
  ayrımına geçirilebilir (fiyatlar resmi sayfadan doğrulanmalı).
- Büyük modelleri ölçmek için Google faturalandırması gerekir (**sahibinin kararı**).
- Ücretsiz katmanda 429'lar: varsayılan `jobs`/`request_delay_sec` ücretsiz katmana göre mi ayarlansın? (sahibine sor)
- Vaka setini büyüt (JS/TS, SSRF, path traversal, XXE); 14 vaka küçük bir örneklem.
- ~~Hedef repoda `rules/` yoksa Aegis kurallarını `auto` ile birlikte çalıştırmak~~ — **YAPILDI 2026-11-18** (sahibinin onayıyla).
- Saha denemesi (2) kalanları: istek verisi dinamik çağrıyla (`method(*args)`) metoda geçince path traversal
  bulunmuyor (Semgrep sınırı); uygulama dizinini statik servis etme (CWE-538) ve yanıtta traceback (CWE-209)
  için kural yok. Sahibi isterse ele alınır.

### (Eski plan, referans için)
Saha denemesinde LLM 12 bulgunun 12'sine "Gerçek Açık" dedi; koda bakınca çoğu yanlış/abartılıydı
(bkz. FIELD_TESTS.md). Önerilen iş:
1. `tests/fixtures/triage_eval/` altında etiketli vakalar (bulgu + kısa kod bağlamı + beklenen karar).
   Üçüncü taraf kodu **izinsiz** kullanılmaz → aynı örüntüyü gösteren kendi yazdığımız örnekler.
2. Bir değerlendirme betiği/testi: gerçek LLM ile isteğe bağlı çalışır (ağ opt-in), doğru etiket oranını raporlar.
   `--no-llm` determinizmini bozmamalı; CI'da varsayılan olarak LLM çağrısı yapmamalı.
3. Triage prompt iyileştirmeleri, ölçerek:
   - "Gerçek Açık" için saldırgan kontrolündeki bir veri kaynağını kanıt olarak göstermek zorunlu.
   - Gerekçe koşullu ise ("güvenilirse göz ardı edilebilir") karar en fazla `uncertain`.
   - Güven puanı ile gerekçe tutarlılığı (yüksek güven + çekinceli gerekçe = çelişki).
- Kabul: ölçüm setinde doğru etiket oranı önce/sonra sayıyla raporlanır.

## N3 — Rapor gürültüsünü azalt
- Aynı kural için çok sayıda bulgu (saha denemesinde 8× `pickles-in-numpy`) raporda gruplanmalı
  (Markdown'da kural başına tek başlık + konum listesi). JSON/SARIF şeması değişmemeli.
- Kabul: golden testler güncellenir, `--no-llm` çıktısı deterministik kalır.

## N4 — PRD v0.2 adayları — **İPTAL** (sahibinin kararı 2026-11-17: okul projesi, v0.1.0'da duruyor)
Kolaydan zora: Go/Java desteği (Semgrep kuralı + `_LANGUAGE_EXTENSIONS`), yerel embedding
(`sentence-transformers` — **yeni bağımlılık, onay gerekir**), artımlı indeksleme, kurum içi
kural paylaşımı, SBOM/dependency taraması, VS Code eklentisi. Önerilen ilk iş: Go/Java.

## N5 — `aegis review` — **İPTAL** (DECISIONS.md D-P1)
Onaylanırsa sıra: ADR-0003 → benchmark (PR #1 + PR #2'deki Qodo bulgularının düzeltme öncesi
commit'lerinde recall/yanlış alarm ölçümü) → küçük adımlarla `aegis review --staged|--base`.

## Küçük işler
- (2026-11-21) Online triage ölçümü tek çalıştırmada ±2 madde oynuyor (vulpy `bad/`: 9/11 ve 7/11, değişiklik dışı
  maddelerde de). Karar için en az 3 çalıştırmanın ortalaması (`scripts/bench_score.py`'ye triage özeti eklenebilir).
- (2026-11-21, inceleme notu, önceden var) Audit log taranan repoda (`resolution.root/.aegis/audit`): repoya commit edilmiş
  sahte LLM `false_positive` kayıtları (model kimliği + hesaplanabilir prompt sürümü) **medium/low** bulguları önbellekten
  bastırabilir (high/critical korunuyor, D2). Seçenek: audit'i repo dışında tutmak ya da önbellek kayıtlarını imzalamak —
  **sahibine sor**.
- (2026-11-19) `python -m aegis.cli` hiçbir şey yapmıyor (`__main__` koruması yok; `aegis` giriş noktası çalışıyor).
- (2026-11-19) vulpy'de kalan 3 madde: header → `glob` deseni (CWE-155) ve kullanıcı adı → yol (CWE-22) iki modül
  arasında akıyor (Semgrep sınırı); örnek verideki gömülü parolalar (tartışmalı).
- (2026-11-19, şef) Kural 8 istisnaları (debug / kimlik bilgisi / güvensiz ayar) CWE + kural adı sezgisine dayanıyor;
  Aegis kurallarında açık bir `metadata.aegis_exposure: flagged-line` işareti daha sağlam olur (domain + normalize
  değişikliği; ölçerek). Vendor/küçültülmüş JS varsayılan olarak hariç tutulsun mu (`--exclude-vendor` şu an kapalı)?
  — **sahibine sor**.
- `code-review` kontrol listesine eşzamanlılık maddesi ekle (event-loop'a bağlı nesneler, iptal,
  sıralama) — PR #2'de pacer 3 tur Qodo bulgusu aldı. Sahibine önerildi, cevap gelmedi.
- `pytest-asyncio` uyarısı: `asyncio_default_fixture_loop_scope` ayarlanmamış (pyproject'e eklenebilir).
- ~~Merge edilmiş `v0.2-mvp-improvements` dalı~~ — **YAPILDI 2026-12-06** (temizlikte tüm merge edilmiş dallar silindi; uzakta yalnızca `main`).
