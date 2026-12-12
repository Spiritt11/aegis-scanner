# Sıradaki işler

> **2026-11-18 (D9): proje devam ediyor, benchmark skoruyla ölçerek.** Oturum başına bir PR.

## Sahibinin kararını bekleyenler (2026-12-09 itibarıyla; ayrıntı DECISIONS.md)
- **Yok.** D-P4, D-P5, D-P6'yı sahibi 2026-12-09'da şefe bıraktı; D14, D15, D16 olarak karara bağlandı ve uygulandı
  (PR #22, 2026-12-11'de `main`'e merge: `42da1aa`). GitHub secret-scanning'in 2 uyarısı sahibin kararıyla açık kalır (D17).

## B-yeni — `feat/owner-decisions` sonrası (2026-12-09)
0. **Not (engelleyici değil; ajan dokunmadı): `~/.config/aegis/.env` içinde eski `.env.example`'dan kalma
   `AEGIS_STORE_PATH=.aegis/chroma` satırı var.** Göreli `store.path` artık hata değil (D18): yok sayılır, varsayılan durum dizini
   kullanılır ve raporun "Uyarılar" bölümüne tek, sabit bir uyarı eklenir (değer yazılmaz); komutlar ve pre-push dogfood'u exit 0.
   Sahibi uyarıyı susturmak isterse bu satırı silebilir ya da mutlak bir yol yazabilir.
> **Sıra (D19, sahibi 2026-12-11):** önce işler bitirilir; yeniden puanlama en sona kalır. 4–5 "zamanı gelince" idi, 2026-12-11'de yapıldı.
1. ~~**Push + PR** (`feat/owner-decisions`)~~ — **YAPILDI 2026-12-11** (PR #22 merge, `42da1aa`; CI yeşil; temizlik yapıldı).
1a. ~~**v0.3.0 sürümü**~~ — **YAPILDI 2026-12-12 (PR ile; etiket + GitHub release merge sonrası).** `fix/small-tasks-v030` PR #24 ile `main`'e
   merge edildi (`86353ba`); `release/v0.3.0` dalı v0.2.0'daki gibi (HISTORY.md 2026-11-21): sürüm `pyproject.toml` + `src/aegis/__init__.py` +
   `domain/models.py` (`tool_version`) + `docs/API.md` örneğinde 0.3.0 (sürüm tutarlılığı testi `tests/unit/test_cli.py`), `CHANGELOG.md`
   `[Unreleased]` → `[0.3.0] - 2026-12-12` (başta "Highlights and upgrade notes": durum dizini taşıması + tek seferlik yeniden triyaj, repo
   yapılandırmasının yol sınırı, kanıtsız `false_positive`, maliyet tahmini / `provider = "ollama"`, güvenli `index rebuild`) ve üstte boş
   `[Unreleased]`, handoff. **Merge sonrası şefin yapacağı:** PR → CI yeşil → merge → `git tag -a v0.3.0 -m "Aegis Scanner 0.3.0"` + push +
   GitHub release (notlar CHANGELOG `[0.3.0]`'dan) → `release/v0.3.0` ve `fix/small-tasks-v030` dalları ile ajan worktree'lerinin temizliği.
2. **`policy-13` altında online triage yeniden ölçümü** (**sıradaki ana iş**, D19: sürüm hazırlığından sonra öne alındı). Ücretsiz Gemini kotası yetmezse sahibi başka bir API
   alabileceğini söyledi (D19): şef kotanın yetmediğini sayıyla gösterip sahibine sorar, kendi başına ücretli hesap açmaz/seçmez. (`scripts/triage_eval.py` + PyGoat/DVPWA/vulpy online; ücretsiz katman,
   günde ~1 ölçüm, `--jobs 1`; D14): FP kanıt kapısı doğru yanlış alarmları da `uncertain` yapabilir (model zararsız kılan satırı
   göstermezse); `uncertain` sayısı ve `good/` vulpy yanlış alarmları önce/sonra kıyaslanmalı. Tek çalıştırma ±2 madde oynar
   (aşağıda "Küçük işler"), en az 3 çalıştırma. Kural 12 gevşetilecekse yalnızca ölçümle.
3. **Yeniden puanlama** (2026-11-30 incelemesinin 59/100'ünü B2 + D14–D16 düzeltmelerinden sonra yeniden ölçmek): **sahibi yeniden
   erteledi (2026-12-11, D19) — çok zaman alıyor; diğer işler bitince, en son.**
4. ~~**Okunamayan bağlam uyarısı**~~ — **YAPILDI 2026-12-11** (`fix/small-tasks-v030`; HISTORY.md 2026-12-11 (2)): sayı içeren **tek** rapor
   uyarısı ("N bulgunun kaynak kodu okunamadı; ...") ve aynı uyarı stderr'de (`scan`, `triage`).
5. ~~**`SIGKILL` sonrası artık dosya**~~ — **YAPILDI 2026-12-11** (aynı dal): bir sonraki başarılı rapor yazımı, aynı dizindeki 1 saatten eski
   `.<ad>.<hex>.tmp` artıklarını siliyor (`app/report_output.py`).

### Bilinen küçük sınırlar (2026-12-11, `fix/small-tasks-v030`; engelleyici değil, bilerek bırakıldı)
- `<store>` bir symlink ise `index rebuild` symlink'i gerçek bir dizinle değiştirir; eski symlink'in hedefi yetim kalır (silinmez).
- `aegis index clear` çöküşten kalan `<store>.rebuild` / `<store>.previous` dizinlerini silmez; bir sonraki `index rebuild` siler.
- Windows'ta açık bir sqlite dosyasıyla dizin taşıma (`os.replace`) denenmedi; testler yalnızca Linux'ta çalıştırıldı.
- `index rebuild` için kilit dosyası yok: aynı store üzerinde eşzamanlı iki `rebuild` ya da bir `rebuild` ile bir `scan`/`triage` yazımı birbirini
  bozabilir (docs/DATABASE.md §3.1); en kötü durumda indeks eksik kalır, `aegis index rebuild` audit'ten yeniden kurar.
- `index rebuild`, store dizininin **üst dizininde yazma izni** ister (`<store>.rebuild` / `<store>.previous` kardeş dizinleri orada yaratılıp
  yeniden adlandırılır); docs/DATABASE.md §3.1'de "Gereksinim" olarak yazılı.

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
> aşağıdaki tırnaksız-secret ödünleşimi (bilerek açık). **Onay gerektiren iki madde (D-P5, D-P6) 2026-12-09'da karara bağlandı
> ve `feat/owner-decisions` içinde uygulandı (DECISIONS.md D15, D16; HISTORY.md 2026-12-09 (2)); buradan çıkarıldı.** Kalanlar:
- (2026-12-09, bağımsız inceleme bulgusu, **bilerek düzeltilmedi**, DECISIONS.md D13) `redact()` içindeki tırnaksız `name=value` "kod gibi"
  istisnası (`_CODE_VALUE`: nokta zinciri / çağrı / anahtar sözcük) bazı gerçek secret'ları maskesiz bırakıyor:
  `PASSWORD=Summer2024(!)`, `password=correct.horse.battery`, `spring.datasource.password=p4ss.w0rd`. Bu, veri akışını
  koruma ile sızıntı arasında bilinçli bir ödünleşim (LESSONS #28); ileride daraltılabilir (ör. `.env`/`.properties`/YAML
  bağlamında istisnayı kapatmak). Daraltırken `request.form["password"]` / `get_password()` / `settings.SECRET` gibi okuma
  biçimleri kalmalı (`tests/security/test_redaction_assignments.py::_MUST_STAY`).
- ~~Maliyet modeli sağlayıcıyı model adından tahmin ediyor (`enrich/llm.py` ~99).~~ — **YAPILDI 2026-12-11** (fiyat model adından, her ücretli
  istemcide aynı tablo: bir `base_url` vekili her sağlayıcının modelini sunabilir; yalnızca `provider = "ollama"` 0; yerel görünen adlar artık
  bedava değil, tabloda yoksa varsayılan oran).
- ~~`index rebuild`: `clear()` sonrası yazma da başarısız olursa (disk dolu) eski indeks kaybolur.~~ — **YAPILDI 2026-12-11** (yeni indeks kardeş
  dizinde kurulup yalnızca başarıda takas ediliyor; bozuk indeks de onarılıyor; disk büyümüyor). Küçük sınırlar: "Bilinen küçük sınırlar" altında.
- Kod standartları: `run_scan` (128 satır; 189'dan indi) hâlâ uzun, `run_triage` (50; 165'ten indi) tamam; `triage_finding` (~110)
  bölünmeli; tekrar eden sabitler (dil-uzantı tablosu ×2 — `config.SUPPORTED_LANGUAGES` ile `detection.runner`, bir test
  eşitliği koruyor; ~~ciddiyet sırası ×2, "severe" demeti ×3~~ — **YAPILDI 2026-12-11** (`domain/enums.py`: `SEVERITY_ASCENDING`,
  `SUMMARY_SEVERITIES`, `Severity.is_severe`); kalanlar: subprocess kalıbı ×5, `verdict` sayımı `_build_summary` /
  `_recompute_verdict_summary`, `build_llm_client(...)` argümanları scan/triage'da ×2; `.aegis/chroma` ×2 D-P6 ile kalktı);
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
- Büyük modelleri ölçmek için Google faturalandırması gerekir; **açılmayacak (D14, 2026-12-09)**: ücretsiz katmanda `flash-lite` ile kalınır.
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
- (2026-11-19) vulpy'de kalan 3 madde: header → `glob` deseni (CWE-155) ve kullanıcı adı → yol (CWE-22) iki modül
  arasında akıyor (Semgrep sınırı); örnek verideki gömülü parolalar (tartışmalı).
- (2026-11-19, şef) Kural 8 istisnaları (debug / kimlik bilgisi / güvensiz ayar) CWE + kural adı sezgisine dayanıyor;
  Aegis kurallarında açık bir `metadata.aegis_exposure: flagged-line` işareti daha sağlam olur (domain + normalize
  değişikliği; ölçerek). Vendor/küçültülmüş JS varsayılan olarak hariç tutulsun mu (`--exclude-vendor` şu an kapalı)?
  — **sahibine sor**.
- `code-review` kontrol listesine eşzamanlılık maddesi ekle (event-loop'a bağlı nesneler, iptal,
  sıralama) — PR #2'de pacer 3 tur Qodo bulgusu aldı. Sahibine önerildi, cevap gelmedi.
- ~~Merge edilmiş `v0.2-mvp-improvements` dalı~~ — **YAPILDI 2026-12-06** (temizlikte tüm merge edilmiş dallar silindi; uzakta yalnızca `main`).
