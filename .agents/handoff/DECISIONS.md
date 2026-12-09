# Kararlar

## Alınmış kararlar

Kalıcı mimari kararlar ADR'lerde: [0001 mimari](../../docs/adr/0001-initial-architecture.md),
[0002 veritabanı](../../docs/adr/0002-database-selection.md). Aşağıdakiler ADR seviyesine çıkmamış
ama bilinmesi gereken kararlar.

| ID | Tarih | Karar | Neden |
|---|---|---|---|
| D1 | 2026-11-14 | **Semgrep bulur, LLM yalnızca triage eder.** LLM yeni bulgu üretmez. | Determinizm ve güvenilirlik; AGENTS.md'nin temel ilkesi. |
| D2 | 2026-11-15 | LLM `high`/`critical` bulguları `false_positive` yapamaz → `uncertain`'a çevrilir; yalnızca analist (`aegis triage --verdict`) bastırabilir. | Güvenlik açısından pazarlık edilemez (AGENTS.md). |
| D3 | 2026-11-17 | Testler varsayılan olarak taranmaz (`scan.exclude_tests = true`), ama **açıkça verilen** test dosyası/dizini her zaman taranır. Kullanıcının `scan.exclude` desenleri her hedefe uygulanır. | Testlerdeki sahte secret'lar sahte HIGH alarm üretiyordu; açık hedefin sessizce boş taranması ise Qodo High bulgusuydu. |
| D4 | 2026-11-17 | LLM hız sınırı HTTP gönderim noktasında (`_post_with_retries`) ve **gerçek gönderim zamanına** göre uygulanır; önceden slot ayrılmaz; kilit `threading.Lock` (await boyunca tutulmaz). | 3 tur Qodo bulgusu: retry'ların sınırı atlaması, bütçe sırası, event-loop'a bağlı kilit, sıra dışı gönderim, iptal edilen slotlar. |
| D5 | 2026-11-17 | Push öncesi yerel kapı: `scripts/hooks/pre-push` (lint + test + dogfood). Semgrep yoksa push durur. Atlamak için `--no-verify`. | Kodun git'e gitmeden kontrol edilmesi (sahibinin hedefi). |
| D6 | 2026-11-17 | Qodo'nun bulduğu hata *türleri* `.agents/skills/code-review/SKILL.md`'de kontrol listesi olarak tutulur; yerel inceleme (`/code-review`) bu listeyle yapılır. Qodo PR'da ikinci göz olarak kalır. | Lint/test bu hataları yakalamıyor; liste zamanla Qodo'nun yerini almayı hedefler. |
| D9 | 2026-11-18 | **Proje devam ediyor** (D-P1'deki "v0.1.0'da dur" kararı sahibince güncellendi): tespit/rapor iyileştirmeleri **ölçülerek** yapılır — benchmark (`benchmarks/`, önce PyGoat) skorları her kural PR'ında önce/sonra raporlanır; oturum başına bir repo seti / en fazla bir PR. Büyük yeni özellikler (`aegis review`, yeni diller, yeni bağımlılık) hâlâ ayrı onay ister. | Sahibi devam etmek istiyor ama döngü yoruyordu; cevap anahtarlı benchmark elle inceleme yükünü kaldırır. |
| D8 | 2026-11-18 | Saha denemelerinden çıkan **hata ve kaçırılan açık** düzeltmeleri (yeni Semgrep kuralı, `auto` + Aegis kuralları) v0.1 kapsamında yapılabilir; sahibi onayladı ("bulduğun hataları ve önerileri sırasıyla yap"). | Kapsam kararı (D-P1) yeni *özellik*i kapatır; tespit eksikleri hata sayılır. |
| D7 | 2026-11-17 | Önerilen yol haritası sırası: önce v0.1'i resmîleştir → sonra v0.2'yi küçük, ölçülebilir deneylerle (sahibine önerildi; "tamam" demedi ama itiraz da etmedi, PR #2'yi kendisi merge etti). | Çalışan ürünü riske atmadan ilerlemek. |
| D10 | 2026-11-30 | (1) Taranan reponun yerel `.env`'i **allow-list** ile yüklenir: yalnızca `AEGIS_*` (deny-list değil). (2) LLM `severity_adjustment` yalnızca nihai `true_positive` kararında uygulanır (`policy-12`). (3) Raporlarda redaksiyon tek noktada (`render_report`). | Kod incelemesi (59/100): deny-list üç anahtarı engelliyordu, `LD_PRELOAD` / `HTTPS_PROXY` geçiyordu; güvenilmeyen karardan ciddiyet değişmesi `--fail-on`'u etkiliyordu; Markdown raporu redakte edilmiyordu. |
| D11 | 2026-12-06 | **Qodo planı bitti; PR ön kontrolü bağımsız inceleme alt ajanı + CI ile yapılır:** orkestra skill'indeki "Bağımsız inceleme" (salt okunur alt ajan) + şefin diff okuması + `scripts/lint.sh` / `scripts/test.sh` + pre-push (dogfood) + CI. D6'daki "Qodo PR'da ikinci göz" artık geçerli değil; `code-review` kontrol listesi kalır. | Sahibinin bildirimi: Qodo planı bitti, PR'lara `qodo-code-review[bot]` incelemesi gelmiyor ve `/review` işe yaramıyor. |
| D12 | 2026-12-08 | **B2 turu tasarım kararları (ajanlar aldı, sahibi itiraz ederse geri alınır):** (1) `jobs`/bütçe/`lang` tek doğrulama yolundan geçer: CLI bayrakları `apply_cli_overrides` ile `AegisConfig`'e katılır; `ScanRequest`/`TriageRequest` bu alanları taşımaz, pipeline'lar yalnızca `config.triage.*` / `config.budget.*` okur. (2) Kullanıcının açıkça verdiği girdi (`--rules`, `scan.languages`, `--lang`, adıyla verilen dosya) sessizce boş başarıya dönmez: `ConfigError` (exit 2) ya da uyarı. (3) `budget.usd = 0` / `budget.tokens = 0` **"sınırsız" olarak kaldı** (`BudgetGuard`'ın eski anlamı); değiştirilmedi, belgelendi, negatif/NaN/inf reddedilir. (4) Analist kararı ChromaDB'de LLM kararıyla ezilmez. PR #20 ile `main`'e girdi (2026-12-09, `b7bf19c`). | Kod incelemesi B2 bulguları; tek doğrulama yolu ve "açık girdi yüksek sesle başarısız olur" SKILL maddeleri. |
| D13 | 2026-12-09 | **Tırnaksız `name=value` redaksiyon istisnası bilerek korundu** (PR #20 bağımsız incelemesi; şef kararı, sahibi isterse daraltılır): `redact()` içindeki `_CODE_VALUE` istisnası (nokta zinciri / çağrı / anahtar sözcük) `PASSWORD=Summer2024(!)`, `password=correct.horse.battery`, `spring.datasource.password=p4ss.w0rd` gibi bazı gerçek secret'ları maskesiz bırakabilir. Düzeltme yapılmadı; olası daraltma (`.env`/`.properties`/YAML bağlamında istisnayı kapatmak) NEXT.md B2'de, `request.form["password"]` / `get_password()` / `settings.SECRET` okuma biçimleri korunarak. | Veri akışını koruma (LLM'in secret'ı *okuyan* kodu görebilmesi, LESSONS #28) ile sızıntı arasında bilinçli ödünleşim; daha geniş maske aşırı maskeleme gerilemesi olurdu (LESSONS B2 turu). |

## Proje sahibinin onayını bekleyen kararlar

### D-P5 — Bağlam boşken LLM çağrısı ve kanıtsız medium/low FP kabulü (**yeni, 2026-11-30**)
- Kod incelemesi: kod bağlamı boş çıksa da LLM çağrılıyor ve sonuç önbelleğe yazılıyor; medium/low bir bulgu için
  LLM `false_positive` dediğinde kaynak kanıtı aranmıyor (high/critical D2 ile korunuyor). Bu bir tasarım değişikliği
  (prompt/önbellek/kapı davranışı). Seçenekler: (a) bağlam boşsa LLM'siz `unverified`, önbelleğe yazma; (b) medium/low FP
  için de kanıt şartı. **Sahibinin kararı bekleniyor**; karar gelene kadar dokunma.

### D-P6 — `aegis.toml` ve `.aegis/audit` taranan repoya ne kadar güvensin? (**yeni, 2026-11-30**)
- Kod incelemesi: `aegis.toml` (symlink, `report.output`, `store.path`) ve `resolution.root/.aegis/audit` taranan repodan
  okunuyor/yazılıyor; `AEGIS_STORE_PATH` yerel `.env`'den hâlâ ayarlanabilir. NEXT.md "Küçük işler"deki audit notuyla aynı
  kök. Seçenekler: (a) audit/store/çıktı yollarını repo dışında (kullanıcı dizini) tut; (b) repo içi yolları reddet/uyar;
  (c) önbellek kayıtlarını imzala. Güven sınırı kararı — **sahibinin kararı bekleniyor**.

### D-P1 — (KARAR: HAYIR, 2026-11-17) `aegis review` modu
- **Sahibinin kararı:** Bu bir okul projesi; v0.1.0 yeterli, ilerisine geçilmeyecek. `aegis review` ve
  PRD v0.2 özellikleri yapılmayacak. Sahibi kendisi açmadıkça yeni özellik önerme.

#### (Arşiv) Önceki öneri metni
- **Bağlam:** Sahibi "Qodo kadar başarılı bir program" istiyor. Qodo'nun bulduğu hataların hiçbiri
  Semgrep kuralıyla yakalanamaz (mantık/davranış hataları). Bu, D1 ile çelişir.
- **Öneri (Claude):** `scan` deterministik kalsın; ayrı `aegis review --staged|--base main` modu:
  diff + bağlam (çağıranlar `ast` ile) → kontrol listesiyle LLM bulgu önerisi (dosya/satır kanıtı zorunlu)
  → ayrı doğrulama turu → `--fail-on`. Yeni bağımlılık gerekmez. Başarı, elimizdeki Qodo
  bulgularıyla ölçülür (hedef recall ≥ %70).
- **Durum:** Sahibi kararsız kaldı ("kafam karıştı"). Önerilen: önce v0.1'i bitir, sonra küçük deney.
- **Onaylanırsa ilk adım:** `docs/adr/0003-llm-review-mode.md`.

### D-P2 — (çözüldü 2026-11-17) Saha denemesi verisi ölçüm setine girsin mi?
- Çözüm: üçüncü taraf kod **kullanılmadı**; aynı örüntülerle sentetik vakalar yazıldı.

### D-P4 — Google faturalandırması açılsın mı / hangi model? (**güncel, somut — 2026-11-18**)
- Ücretsiz katmanda yalnızca `flash-lite` kullanılabiliyor. Daha güçlü modelleri ölçmek ve
  kullanmak için faturalandırma gerekir. Ölçüm: yeni prompt ile flash-lite zaten 12/13.
- **2026-11-18 verisi:** ücretsiz katman **proje ve model başına günde 500 istek**
  (`GenerateRequestsPerDayPerProjectPerModel-FreeTier`). Bir online PyGoat ölçümü ≈ **100 istek, ≈ $0.15**
  (faturalı fiyatla tahmin). Aynı Google projesindeki **yeni bir API anahtarı aynı kotayı paylaşır** — kota dolunca
  yeni anahtar da 429 alır. 2026-11-18'de iki ölçüm + saha taramaları sonrası kota doldu (ikinci ölçümde 9×429).
- **Seçenekler:** (a) ücretsiz katmanda kal — günde en fazla ~1 online ölçüm, `--jobs 1`; (b) faturalandırmayı aç —
  ölçüm başına ~$0.15, kota sorunu biter, daha güçlü modeller de ölçülebilir. **Sahibinin kararı bekleniyor.**

### (eski) D-P2 notu
- Bulgular üçüncü taraf repolardan geldi (anonim). Kod alıntısı **ancak repo sahibinin izniyle**
  repoya girebilir; aksi halde aynı örüntüleri gösteren kendi yazdığımız örnekler kullanılmalı.

### D-P3 — (KARAR: EVET, 2026-11-17) v0.1.0 çıkarılsın
- Sahibi onayladı: PR #3 Qodo'dan temiz geçince merge, ardından `v0.1.0` tag + GitHub release.
