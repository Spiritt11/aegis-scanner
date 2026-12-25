# Geçmiş

## Kısa özet
Aegis Scanner, 2026-11-14 ile 2026-11-17 arasında sıfırdan v0.1 MVP'ye getirildi. Fazlar:
**Faz 0–1** dokümanlar (PRD, mimari, teknoloji, veritabanı, API, ADR'ler) → **Faz 2** uygulama →
iki büyük Qodo incelemesi ve düzeltmeleri → sahadan gelen iyileştirmeler (PR #2, merge edildi).

## Commit zaman çizelgesi (`main`)

| Tarih | Commit | Ne oldu |
|---|---|---|
| 2026-11-14 | `743d0e5` | İskelet: tüm `docs/`, domain modelleri, Semgrep runner + normalizer, redaction, bütçe, LLM adapter, raporlayıcılar, audit log, ChromaDB, CLI, CI, `.agents/skills/` |
| 2026-11-14 | `e38a2b4` | `triage` pipeline (analist kararları), `rules validate`, CrewAI wrapper, golden + performans testleri |
| 2026-11-14 | `bfdcd9f` | `.env` otomatik yükleme, 60 sn LLM timeout, uyarı tekilleştirme |
| 2026-11-15 | `c404a9f` | Canlı ilerleme çıktısı, audit önbelleği yeniden kullanımı, `--lang tr\|en`, `jobs=2` varsayılan |
| 2026-11-15 | `c0a783b` | `Retry-After` backoff, `--exclude-tests/--exclude-vendor`, global `.env`, runtime bağlamı, okunur MD rapor |
| 2026-11-15 | `a0de607` | DecisionStore: telemetri kapalı, fingerprint tekilleştirme, hata yönetimi |
| 2026-11-15 | `104e951` | **LLM `high`/`critical`'ı bastıramaz** kuralı; CI 3.11–3.15 + `dogfood` job'ı |
| 2026-11-15 | `bde3df9` | CI'a `setuptools` |
| 2026-11-15 | `a271b98` | Semgrep ağ izni, güvenli `.env`, redaction `domain/`'e taşındı, maliyet tahmini, SARIF düzeltmeleri |
| 2026-11-15 | `b063e7a` | **PR #1 Qodo incelemesinin 28 bulgusu düzeltildi** (bkz. LESSONS.md) |
| 2026-11-17 | `0398454` | v0.2 saha iyileştirmeleri: testler varsayılan hariç, LLM istek hız sınırı (PR #2) |
| 2026-11-17 | `1594ea8` | PR #2 Qodo tur 1 (3 bulgu): açık test hedefleri, pacer HTTP sınırına |
| 2026-11-17 | `a2d1bb7` | Pre-push hook + code-review kontrol listesi (Qodo hata türleri) |
| 2026-11-17 | `e6b6c68` | PR #2 Qodo tur 2 (2 bulgu): event-loop'tan bağımsız pacer, hook semgrep tespiti |
| 2026-11-17 | `53e56a2` | PR #2 Qodo tur 3 (2 bulgu): gerçek gönderim zamanına göre pacing — **PR #2 merge (09:21 UTC)** |

PR #1 (`full-review`) yalnızca Qodo'ya tüm kodu inceletmek için açılıp kapatıldı (merge edilmedi).

---

## Oturum günlüğü

> **Yeni kayıtları en alta ekle.** Format: `### YYYY-MM-DD — <agent> — <başlık>` + maddeler
> (ne yapıldı, commit/PR, doğrulama, açık kalanlar). Eski kayıtları değiştirme.

### 2026-11-14 / 15 — (önceki agent oturumları, Antigravity + Claude) — v0.1 inşası
- Yukarıdaki tablodaki `743d0e5` … `b063e7a` commit'leri. Bu oturumların ayrıntılı kaydı yok;
  commit mesajları ve `CHANGELOG.md` tek kaynak.

### 2026-11-17 — Claude Code — PR #2, Qodo düzeltmeleri, saha denemesi analizi, handoff
- Projeyi baştan inceledi; commit edilmemiş v0.2 değişikliklerini (testleri varsayılan hariç tutma,
  LLM hız sınırı) özetledi. Sahibi bunları `v0.2-mvp-improvements` dalına alıp PR #2'yi açtı.
- Qodo tur 1 → `1594ea8`; pre-push hook + kontrol listesi → `a2d1bb7`; tur 2 → `e6b6c68`;
  tur 3 → `53e56a2`. Her düzeltme için eski kodda başarısız olan regresyon testi yazıldı.
  Son durum: lint temiz, 112 test, %90 coverage, CI yeşil, Qodo thread'leri resolved.
- **Hata:** Bir noktada Qodo özetini erken okuyup "0 hata" dendi; 2 açık bulgu vardı. Ders LESSONS.md'de.
- Sahibinin hedefi netleşti: "kod git'e gitmeden Qodo kalitesinde kontrol" → hem süreç (hook +
  kontrol listesi + `/code-review`) hem ürün (`aegis review` önerisi, karar bekliyor).
- Sahibi PR #2'yi merge etti (09:21 UTC).
- Sahibinin 3 üçüncü taraf repoda yaptığı saha denemesinin raporları incelendi → FIELD_TESTS.md.
- Bu `.agents/handoff/` klasörü oluşturuldu; AGENTS.md'ye okuma/güncelleme kuralı eklendi.
- Açık kalanlar: v0.1.0 tag'i (onay), triage ölçüm seti (onay), `aegis review` kararı.

### 2026-11-17 — Claude Code — triage ölçüm seti ve prompt iyileştirmesi (`feat/triage-eval`)
- PR #2'nin sahibi tarafından merge edildiği tespit edildi (09:21 UTC). Yeni dal: `feat/triage-eval`.
- Eklendi: `src/aegis/app/triage_eval.py`, `scripts/triage_eval.py`, `tests/fixtures/triage_eval/cases.json`
  (13 sentetik vaka), `tests/unit/test_triage_eval.py`; triage prompt kuralları 8–11; Gemini maliyetleri
  (Google fiyat sayfasından); `docs/TESTING.md` §4; CHANGELOG.
- Ölçüm: flash-lite eski prompt 9/13 → yeni 12/13 (iki çalıştırmada aynı). Büyük Gemini modelleri ücretsiz
  katman kotası yüzünden ölçülemedi (429 RESOURCE_EXHAUSTED). Ayrıntı FIELD_TESTS.md.
- Doğrulama: lint temiz, 124 test, %91 coverage. Sahibinin onayıyla push edildi → **PR #3**.

### 2026-11-17 — Claude Code — PR #3 Qodo tur 1 (7 bulgu) düzeltildi
- (1) Audit önbelleği eski prompt'un kararlarını yeniden kullanıyordu → `AuditRecord.prompt_version`
  (`TRIAGE_PROMPT_VERSION` = politika etiketi + system prompt hash'i); önbellek yalnızca güncel sürümün
  **en son** şema-geçerli kaydını kullanır. (2) Kural 8 kodda zorunlu: bağlamdaki bir satırı gösteren
  `source` kanıtı yoksa `true_positive` → `uncertain`. (3) Vaka satır numaraları (c02, c06 bir satır
  kaymıştı) + `sink` işareti ve yükleyicide doğrulama. (4) `--budget-usd/--jobs/--delay` doğrulaması.
  (5) Ölçüm `triage.lang` kullanıyor. (6) Gemini maliyeti girdi/çıktı ayrımıyla, yoksa çıktı fiyatıyla
  üst sınır. (7) STATE.md eskimeyen ifade.
- (2) sonrası ölçüm yanlış yapılandırma türü gerçek açığı (c06) düşürdü → kural 8'e "yanlış yapılandırmada
  kaynak = açığa çıkan erişilebilir uç nokta" eklendi. **Sonuç: flash-lite 13/13, iki çalıştırmada aynı.**
- Her düzeltme için eski kodda başarısız olan regresyon testi (6 test, hepsi eski kodda FAIL).

### 2026-11-17 — Claude Code — PR #3 Qodo tur 2 (3 bulgu) düzeltildi
- (8) ChromaDB kararları `prompt_version` ile saklanıyor; benzer karar sorgusu yalnızca güncel sürüm +
  analist kararları. (9) Kaynak kanıtı bulgunun **kendi dosyasını** göstermeli. (10) `triage_prompt_version(lang)`
  tam render edilmiş prompt'u (şablon + şema + dil) hash'liyor; dil önbellek anahtarına girdi
  (tr kararı en taramada kullanılmaz). Politika etiketi `policy-3`.
- Doğrulama: 134 test; 4 yeni regresyon testi eski kodda FAIL. flash-lite ölçümü 13/13, iki çalıştırmada aynı.

### 2026-11-17 — Claude Code — PR #3 Qodo tur 3 (3 bulgu) düzeltildi; sahibinin kararları
- (11) Kaynak kanıtında yalnızca **tam** yol eşleşmesi; prompt'a "evidence'ta `- file:` yolunu aynen kullan"
  eklendi; politika `policy-4`. (12) `rebuild_from_audit` `prompt_version`'ı taşıyor. (13) `run_triage`
  `config.triage.lang`'ı tek yerden prompt'a, audit'e ve ChromaDB'ye veriyor.
- Doğrulama: 136 test; 3 yeni regresyon testi eski kodda FAIL. flash-lite: 13/13 ve 12/13 (ikincide 1 vaka
  "şemaya uymayan JSON" → doğrulanamadı; verilen tüm kararlar doğru).
- **Sahibinin kararları (2026-11-17):** (1) PR #3 Qodo temiz çıkarsa merge; (2) **v0.1.0 çıkarılsın**;
  (3) okul projesi — **v0.1.0'dan öteye geçilmeyecek** (`aegis review` ve v0.2 özellikleri yok).

### 2026-11-17 — Claude Code — PR #3 Qodo tur 4 (4 küçük bulgu) düzeltildi
- Belirsiz etiket seti (`true_positive` + diğerleri) yükleyicide reddediliyor; rapor yazma hatası traceback
  yerine kısa hata + rapor stdout'a; kural 8 ile `uncertain`'a düşen kararın güveni `min_confidence` ile
  sınırlanıyor (politika `policy-5`); CHANGELOG ve PR açıklamasındaki "blended" ifadesi düzeltildi.
- Doğrulama: 139 test; 3 yeni regresyon testi eski kodda FAIL. Kararlar değişmediği için (yalnızca güven
  değeri) gerçek model ölçümü tekrarlanmadı.

### 2026-11-17 — Claude Code — PR #3 merge ve v0.1.0
- Qodo PR #3'ün son commit'ini (`aeb3f49`) 0 bulguyla inceledi, tüm thread'ler resolved, CI yeşil →
  sahibinin talimatıyla merge edildi (`4bf4fbb`).
- `release/v0.1.0` PR'ı: CHANGELOG `[Unreleased]` → `[0.1.0] - 2026-11-17`, handoff güncellendi;
  ardından `v0.1.0` tag'i ve GitHub release. Proje sahibinin kararıyla bu sürümde tamamlandı.

### 2026-11-18 — Claude Code — Eski dallar silindi; saha denemesi düzeltmeleri
- `feat/triage-eval` ve `release/v0.1.0` (merge edilmişti) uzak ve yerelde silindi; yalnızca `main` + `v0.1.0`.
- Sahibinin yeni saha denemesi (FIELD_TESTS.md 2026-11-18) iki sorun gösterdi; sahibinin isteğiyle düzeltildi
  (`fix/misconfig-and-upload-rule`): (1) debug-mode (CWE-489/215) bulgusunda işaretlenen satır kanıtı yeterli,
  diğer bulgular hâlâ `source` ister; politika `policy-6`. (2) Flask upload dosya adı → dosya yolu kuralı
  (CWE-22) + `tests/fixtures/rules/` hedefleri + CI'da `semgrep --test`.
- Doğrulama: lint temiz, 152 test, %91 coverage; yeni debug testleri eski kodda FAIL; kural testi
  sanitizer kaldırılınca FAIL; dogfood 0 bulgu; flash-lite ölçümü 14/14.

### 2026-11-18 — Claude Code — PR #5 Qodo tur 1 (5 bulgu) düzeltildi
- Kural: kaynak artık `flask.request.files` (takma ad, `getlist()[0]` dahil); sink'lere anahtar kelimeli
  argümanlar (`file=`, `dst=`) eklendi. Triage: istisna CWE + kural adında `debug` ister; kanıttaki satır
  aralıkları (`40-45`) ayrıştırılıyor; debug düşürmesi kendi notunu yazıyor. Politika `policy-7`.
- LESSONS.md'ye 53–57, code-review kontrol listesine madde 13–14 eklendi.- Doğrulama: lint temiz, 163 test; 9 yeni regresyon testi eski kodda FAIL; eski kural yeni 4 kural hedefini
  kaçırıyor. flash-lite 3 ölçüm: 13/14, 13/14, 14/14 — kaçan vaka her seferinde farklı ve değişiklikle ilgisiz
  (bir gerçek açık / c03); c14 üçünde de doğru → model gürültüsü.


### 2026-11-18 — Claude Code — İkinci saha denemesi düzeltmeleri (`fix/field-test-triage-and-rules`)
- Sahibinin taradığı üçüncü taraf repo (FIELD_TESTS.md 2026-11-18 (2)) ile rapor karşılaştırıldı; sahibinin
  "bulduğun hataları ve önerileri sırasıyla yap" talimatıyla:
  (A) D2 ile `uncertain`'a çevrilen FP'nin güveni `min_confidence` ile sınırlı (politika `policy-8`).
  (B) `python.lang.compatibility.*` (CWE'siz) kurallar `info`; Markdown özetinde Info sayısı.
  (C1) Kurallar `request-controlled-getattr` (CWE-470), `request-data-file-path` (CWE-22) + `semgrep --test` hedefleri.
  (C2) Hedefte `rules/` yoksa `--config auto` + Aegis kuralları; kurallar wheel'de `aegis/_rules`.
  (C2 sırasında bulunan) Semgrep yerel kural kimliklerine cwd'ye bağlı yol öneki ekliyordu → `id:` listesiyle temizleniyor.
- Doğrulama: lint temiz, 170 test, %91 coverage; yeni testler (A, B, C2, önek) eski kodda FAIL; kural testleri
  geçiyor; wheel içinde `aegis/_rules/python-security.yml` var; dogfood 0 bulgu; saha reposu `--no-llm` yeniden
  tarandı (RCE HIGH 1. sırada). Gerçek LLM ile ölçüm (`triage_eval`) bu oturumda **çalıştırılmadı**.
- Bu dal `fix/misconfig-and-upload-rule` (PR #5, henüz açık) üzerinden açıldı.
- Sahibinin yeniden taramasından sonra (aynı dal): `Finding.is_informational()`; `info` bulguları `scan` ve
  `triage` yollarında LLM'e gönderilmiyor, Markdown'da katlanır "Bilgilendirme" bölümünde; Semgrep uyarı/hata
  mesajlarındaki mutlak kök yol göreli yapılıyor (kök `/` uç durumu korunuyor). 175 test (5 yeni, hepsi eski kodda FAIL), lint temiz,
  dogfood 0 bulgu, saha reposu `--no-llm` yeniden tarandı (öncelikli listede 5 bulgu, 4 `info` ayrı bölümde).
- Sahibinin isteğiyle **PR #6** açıldı (base: PR #5 dalı, yığılmış PR; CI yalnızca `main`/`develop` base'inde
  tetiklendiği için bu PR'da CI çalışmadı). Qodo tur 1: 5 bulgu (LESSONS 58–62). 4'ü düzeltildi: `info` filtresi
  istemci/ağ kontrolünden önce (her iki pipeline); varsayılanlı view parametresi yalnızca route'ta `<...>` varken
  kaynak; `send_file(path_or_file=)` sink; satır sonu yorumlu kural kimlikleri. Async bulgusu yanlış alarm (Semgrep
  `def` async'i eşler; hedefler eklendi). Kontrol listesine madde 16–17. 180 test, 6 yeni test eski kodda FAIL.
- Sahibi merge etmek istedi; PR #5 merge edilmişti ama PR #6'nın base'i eski dalda kalmıştı → base `main`'e
  çevrildi (CI base değişikliğinde tetiklenmiyor). Qodo tur 2 (`55f3084` incelemesi): 2 bulgu (LESSONS 63–64),
  ikisi de düzeltildi (`rule=` decorator; varsayılanlı parametre adı URL'de geçmeli, sınır kural yorumunda).
  Kural hedefleri eski kuralda 2 kaçırma + 2 yanlış alarm gösterdi; yeni kural tümü geçiyor. Saha reposu sahibi
  tarafından silinmişti (yeniden tarama yapılamadı).
- Qodo `7795b41`'i 0 bulguyla inceledi (7/7 thread resolved), CI 6/6 yeşil → sahibinin talimatıyla ("tüm
  yaptıklarımızı maine pushla") PR #6 merge edildi (`89271f2`). Yeni tag çıkarılmadı. Sahibinin onayıyla
  `fix/misconfig-and-upload-rule` ve `fix/field-test-triage-and-rules` uzak ve yerelde silindi (ikisi de
  tamamen `main`'deydi); yalnızca `main` kaldı.

### 2026-11-18 — Claude Code — Üçüncü saha denemesi: `os.system` kuralı (`fix/os-system-rule`)
- Sahibinin taradığı yerel masaüstü oyununda 0 bulgu — doğru (FIELD_TESTS.md 2026-11-18 (3)). Sağlamada registry
  kurallarının `os.system`'i yalnızca web isteği kaynağında yakaladığı görüldü; sahibinin onayıyla
  ("yap, PR olarak gönder qodo baksın") yeni kural `aegis.python.security.os-system-non-literal` (medium) ve
  `subprocess-shell-true`'ya `check_call`/`check_output`.
- İlk taslaktaki geniş `pattern-not-inside: $F("...", ...)` istisnası `print("x", os.system(cmd))`'i kaçırıyordu
  (hedefle kanıtlandı) → fonksiyon başına dar `pattern-not`. Kural hedefleri ruff'ta S605/UP031 verdiği için
  `tests/fixtures/rules/**` için dar per-file-ignore.
- Doğrulama: lint temiz, 180 test, `semgrep --test` 5/5, dogfood 0 bulgu, saha reposu yeniden tarandı (0 bulgu),
  sentetik dosyada yalnızca kullanıcı girdili satır (medium).
- **PR #7**: Qodo ilk turda **0 bulgu** (kod değiştiren PR'lar arasında ilk), CI 6/6 → sahibinin talimatıyla merge
  (`d8bfe64`); dal silinmedi.

### 2026-11-18 — Claude Code — Dördüncü saha denemesi: kopya bulguların birleştirilmesi (`fix/os-system-rule`)
- Masaüstü IDE taraması (FIELD_TESTS.md 2026-11-18 (4)): asıl açık (WebSocket terminali) doğru `true_positive`; ama
  bundled + registry kuralları aynı çağrıyı iki kez raporladı. Sahibinin isteğiyle ("önerini yap, PR #7'yi merge
  et, aynı branch'e PR gönder") `normalize.py::_merge_cross_rule_duplicates`: aynı dosya + çakışan satır + aynı CWE
  + farklı kural → tek bulgu (yüksek önem, sonra `aegis.*`, sonra kural adı; sıradan bağımsız).
- Doğrulama: lint temiz, 184 test (2 birleştirme testi eski kodda FAIL; 2 "birleştirme yok" testi davranışı
  sabitliyor), `semgrep --test` 5/5, dogfood 0, saha reposu `--no-llm` 15 → 12.
- **PR #8** (aynı daldan). Qodo tur 1: 1 güvenlik bulgusu (LESSONS 65): aynı satırdaki ayrı çağrılar
  (`eval(a); exec(b)`) birleşiyordu → yalnızca bundled ↔ registry çifti ve satır+sütun aralığı içerme. 3 yeni test
  eski kodda FAIL; saha reposunda gerçek aralıklar iç içe, sonuç yine 12. Kontrol listesine madde 18. 187 test.
- Qodo `2a4b506`'i 0 bulguyla inceledi, CI 6/6 → sahibinin talimatıyla ("her şeyi main dalına al") PR #8 merge
  (`c60aa58`). `fix/os-system-rule` dalı silinmedi. Sahibine önerilen (onay bekliyor): `v0.1.1` tag, README'ye
  "Bilinen sınırlamalar", projeyi dondurma kararı.
- Sahibi dondurmak yerine **devam etmek** istedi ("devam edelim ve tamda senin dediğin gibi yapalım") → D9:
  cevap anahtarlı benchmark ile ölçerek ilerleme.

### 2026-11-18 — Claude Code — PyGoat benchmark ve 6 yeni kural (`fix/os-system-rule` dalı yeniden kullanıldı)
- PyGoat `~/aegis-bench/pygoat`'a klonlandı (kod çalıştırılmadı); cevap anahtarı `benchmarks/pygoat.json`,
  puanlama `scripts/bench_score.py`. Başlangıç 12/18. Sahibinin talimatıyla ("api'yi önemseme, tüm iyileştirme
  adımlarını sırasıyla yap") LLM'siz: Django `SECRET_KEY`/`DEBUG`, XXE, `ImageMath.eval`, Flask SSTI
  (`render_template_string`/`jinja2.Template`/`from_string`), MD5/SHA-1 token kuralları → 17/18.
- Django kuralının `settings/` paketinde çalışmadığı görüldü → kök neden: mutlak hedef yolları; Semgrep artık
  tarama kökünde, göreli hedeflerle ve `--` sonrası çalışıyor; config yolları mutlak; `lstrip("./")` hatası düzeltildi.
- Eş zamanlı bir fork oturumu aynı işe başlamıştı (`feat/pygoat-benchmark` dalı, push edilmemiş, commit'siz);
  koordine edildi, fork durdu, dal silindi.
- Doğrulama: lint temiz, 191 test (yeni testler eski kodda FAIL), `semgrep --test` 9/9 + 2/2, dogfood 0,
  PyGoat 12/18 → 17/18 (kaybolan bulgu yok).
- **PR #9** açıldı (`5c5f851`); fork oturumu ayrı klonda bağımsız inceledi (lint/test/benchmark doğrulandı) ve 1 hata
  buldu: `weak-hash-token` ad regex'i alt dize eşliyordu → segment tabanlı regex + 5 `# ok:` hedefi; öneri olarak
  Django `SECRET_KEY` literal yedek değeri (`os.environ.get/getenv(..., "x")`) eklendi. PyGoat yine 17/18, bulgu farkı yok.
- Fork'un ikinci notu: `scripts/` ruff'ta denetlenmiyordu (`bench_score.py` E501) → `lint.sh` ve CI `scripts/`'i de kapsıyor.
- Qodo tur 1 (`74e7c31`): 6 bulgu (LESSONS 66–71) → `hashlib.new().digest()`, `ImageMath(expression="sabit")` istisnası,
  `os.getenv/environ.get(default=...)`, `APIKey/OTP` kısaltmaları, STATE özet satırı. Hedefler eski kuralda 2 yanlış
  alarm + 5 kaçırma gösterdi.
- Qodo tur 2 (`2ea6655`): 1 bulgu (LESSONS 72): rakam sonekli adlar (`token2`, `userAPIKey2`) → segmentten sonra rakam.
- Qodo `a4645d4`: 0 bulgu, 7/7 thread resolved, CI 6/6. **PR #9 merge** (`fea3cc0`, 2026-11-18) — sahibinin onayıyla şef
  oturumu GitHub üzerinden merge etti; `fix/os-system-rule` dalı korundu.
- Oturum adları (sahibinin isteği): uygulayıcı oturum **ajan_1** (bu), koordinatör/doğrulayıcı **şef** (fork). Proje
  ağacına yalnızca ajan_1 yazar; şef ayrı klonda (`~/aegis-bench/verify*`) doğrular ve LLM'li ölçümü yapar.

### 2026-11-18 — ajan_1 — Kimlik bilgisi istisnası ve 5xx backoff (aynı dal, sahibinin onayıyla: "pr için cevabım evet")
- Şef'in online PyGoat ölçümü (FIELD_TESTS.md (5)): 13 gömülü kimlik bilgisi `true_positive` kural 8 ile `uncertain`'a
  düşüyordu; 10 bulgu HTTP 503 ile `unverified`. Düzeltme: `triage.py` kural 8 istisnası gömülü kimlik bilgilerine
  genişletildi (dar koşul: CWE-798/259/321 veya CWE-489/522 + ad segmenti `hardcoded`/`secret`, kendi notu, prompt
  metni, `policy-9`); `llm.py` 5xx = 429 backoff, `Retry-After` 429 ve 503'te.
- Doğrulama: lint temiz, 204 test (9 yeni test eski kodda FAIL; 4 "dar istisna" testi davranışı sabitliyor), dogfood 0.
- **PR #10** açıldı (`409767c`). Şef doğruladı ve online yeniden ölçtü: anahtar maddelerde TP 12/17 → 16/17; `unverified`
  10 → 17 (429'lar kota kaynaklı olabilir; PR metninde açıkça belirtildi). Qodo tur 1: 2 bulgu (LESSONS 73–74) →
  HTTP-date `Retry-After`; NEXT/FIELD_TESTS'e gerçek sonuçlar.
- Şef `07e2f49`'u doğrularken `Retry-After: nan` ile tüm taramanın çöktüğünü buldu (LESSONS 75) → `math.isfinite`
  ayrıştırıcıda + `_retry_delay_seconds` her zaman sonlu. `confidence` NaN'ı şema zaten reddediyor (kontrol edildi);
  audit önbelleğinden okunan `confidence` (`scan_pipeline.py:140`) NaN olabilir ama yalnızca gösterimi bozar (not).
- Qodo tur 2 (`796df2d`): 1 bulgu (LESSONS 76) — Python 3.12'de devasa zaman dilimi farkı `OverflowError`; yakalandı,
  çıkarma işlemi de `try` içinde. 3.12'de ayrıca doğrulandı (uv Python 3.12.16).
- Şef `68c80d6`'yı 3.15 ve 3.12'de doğruladı (211/211); Qodo 0 bulgu, 3/3 thread resolved, CI 6/6 → **PR #10 merge**
  (`085b8dc`, 2026-11-18, sahibinin onayıyla, şef GitHub üzerinden). Gemini ücretsiz günlük kotası doldu (500/gün/proje/
  model) → bugün online ölçüm yok; D-P4 somutlaştı. Sahibi günü bitirdi ("bu günlük bu kadar çalışma yeter").

### 2026-11-19 — şef — DVPWA benchmark, aiohttp kuralları, güvensiz ayar istisnası, bağlam karakter sınırı
- Sahibinin isteğiyle: PR #11 (ajan_1'in dünkü kapanış dokümanı, dal push edilmiş ama PR açılmamıştı) açıldı ve merge
  edildi (`910148c`). API anahtarı: proje `.env`'indeki yeni anahtar `~/.config/aegis/.env`'e taşındı (yedek
  `.env.bak-20261119`, anahtar ekrana yazılmadı); Aegis yeni anahtarla çalıştığı doğrulandı. ajan_1 kapalı; bu dalı
  (`feat/dvpwa-benchmark`) şef tek yazar olarak yaptı.
- DVPWA (FIELD_TESTS.md (6)): tespit 2/5 → 5/5 (3 aiohttp kuralı); online TP 2/5 → 5/5 (güvensiz ayar istisnası,
  `policy-10`); `unverified` 6 → 0 ve token 101k → 57k (bağlam satır başına 400, toplam 24.000 karakter).
- Doğrulama: lint temiz, 225 test (yeni testlerin 8'i eski kodda FAIL; dar kapsam ve kısa satır testleri eski
  davranışı sabitliyor), `semgrep --test` 12/12 ve 2/2, dogfood 0, PyGoat tespit 17/18 (değişmedi).
- PyGoat online kontrol (`policy-10`): anahtar maddeler 14 TP / 1 uncertain / 2 unverified (2'si 429 — cmdi, eval;
  karar değişikliği değil) / 1 bulunamadı (SSTI). md5-token TP → uncertain: model bu kez kaynak satırı göstermedi
  (kural 8 aynı; varyans). Tüm bulgularda TP 51 → 67, unverified 17 → 3; istisnaya giren 12 bulgunun 12'si TP.
- Paralel: şef arka planda yeni bir **ajan_1** alt ajanı başlattı (proje ağacına yazmadan): vulpy (`5249cc8`, MIT)
  cevap anahtarı taslağı + `--no-llm` skor 6/14 + good varyantı FP analizi (10 bulgu: 8 gerçek, 2 FP). Şef
  skoru ve örnek satırları ayrıca doğruladı. Sonraki PR adayı: Flask cookie bayrakları, `random` ile token, `/tmp`
  yolu, `set_trace_callback(print)`.
- **PR #12** açıldı (`d9a562a`). Şef kodu kendisi yazdığı için bağımsız inceleme ajan_1 alt ajanına (salt okunur)
  verildi: **1 HIGH** (kırpma redaction'dan önce → kısmi token / PEM gövdesi LLM'e sızıyordu, yeniden üretildi), 2 MEDIUM
  (Semgrep bayt sütunu karakter sanılıyordu; çok satırlı bulguda 24k sınırı aşılıyordu), CWE-116 autoescape, `debug=1`,
  kırpma notu dili, `splitlines()` satır numarası kayması. Hepsi düzeltildi; 7 yeni test eski kodda FAIL. 232 test.
  DVPWA online yeniden: 5/5 TP, 0 unverified, 49k token. LESSONS + kontrol listesi madde 22.
- ajan_1 yeniden inceleme (`23519a6`): yüksek/orta yok; 2 düşük bulgu düzeltildi — dosya sonunda satır sonu olmadan biten
  bir PEM bağlamı sessizce boşaltıyordu (satır sayısı kontrolü), UTF-8 olmayan dosyada sütun eşlemesi kayıyordu (artık
  ham baytlarda). 2 yeni test eski kodda FAIL; 234 test. Ardından Qodo `/review`.
- Qodo tur 1 (`3767525`): 1 bulgu (güvenlik) — bütün dosya redaction'ı PEM deseninin eşsiz her `BEGIN` için dosya sonuna
  taramasıyla karesel CPU (DoS). Şef kötü girdi ölçümüyle ikinci bir karesel desen de buldu (URL şeması `a.a.a…`, 3.4 sn /
  100 KB; Qodo bulmamıştı). Düzeltme: PEM için tek geçişli BEGIN/END eşleştirme (eski regex ile 20.000 rastgele girdide
  aynı sonuç), URL şeması ≤ 32 karakter. 2 performans testi eski kodda FAIL (39 sn → 0.6 sn). 238 test. LESSONS +
  kontrol listesi madde 23.
- Qodo tur 2 (`21914d4`): 1 bulgu (güvenlik) — PEM etiketine koyulan 40 karakter sınırı uzun etiketli anahtarları
  maskelemiyordu (eski desen yakalıyordu). Sınır kaldırıldı: etiket koşuları bir sonraki `-`'de bittiği için örtüşmez,
  doğrusal kalır (ölçüldü). Orijinal sınırsız regex ile 30.000 rastgele girdide 0 fark. 240 test.
- Qodo tur 3 (`70eb88a`): 0 bulgu, 6/6 thread, CI 6/6 → sahibinin onayıyla **PR #12 merge** (`7f87d4e`).

### 2026-11-19 — şef + ajan_1 (alt ajan) — vulpy benchmark ve 5 kural (`feat/vulpy-rules`, ayrı worktree)
- PR #12 Qodo'dayken ajan_1 ayrı worktree'de (`~/aegis-bench/wt-vulpy`, proje ağacına yazmadan) vulpy kurallarını
  yazdı (`d53500a`): `flask.insecure-set-cookie` (CWE-614), `security.weak-random-token` (CWE-338),
  `security.hardcoded-tmp-path` (CWE-377), `sqlite.trace-callback-logs-queries` (CWE-532),
  `security.unsigned-cookie-session` (CWE-565). vulpy bad 6/14 → 11/14; good: +13 bulgu, hepsi gerçek (FP yok);
  PyGoat 17/18 (+2 gerçek), DVPWA 5/5.
- ajan_1'in iki yan bulgusunu şef doğruladı ve düzeltti: `redact.py` docstring'inde geçersiz `\s` kaçışı (PR #12'den);
  `aegis rules validate --strict` YAML takma adları yüzünden bozuktu (PR #6/#9'dan) → açık yazıldı, CI'a `--validate`.
  Takma ad düzeltmesinin bulguları değiştirmediğini doğrularken **Semgrep paralel modunun bulgu kaybettiği ve
  çalıştırmadan çalıştırmaya değiştiği** bulundu (DVPWA 15/16, `-j 1` ile hep 17) → `--jobs 1`. Bütün benchmark'lar iki
  çalıştırmada aynı. 3 yeni test eski halde FAIL; 244 test.
- **PR #13** açıldı (`1b71d34`). Qodo tur 1: 9 bulgu (LESSONS 77–85), hepsi yeni kurallarda (eksik biçimler, yanlış
  alarmlar). ajan_1 aynı worktree'de test önce düzeltti (`ec3b0ee`): `/tmp` ve imzasız oturum kuralları taint'e çevrildi.
  `/tmp` bulgusu yol kurulan satırdan dosyanın gerçekten yazıldığı/okunduğu satırlara taşındığı için cevap anahtarındaki
  `tmp-apikey-file` maddesine aynı açığın gerçek konumları eklendi (şef kodda doğruladı: satır 26 anahtarı yazıyor).
  Şef bağımsız doğruladı: 244 test, `--test` 17/17 ve 2/2, `--validate` 0, dört benchmark iki çalıştırmada aynı;
  vulpy 11/14, PyGoat 17/18 (+1 gerçek), DVPWA 5/5.
- Qodo tur 2 (`f97f9d3`): 4 bulgu, hepsi kaçırılan açık (ada dayalı sanitizer, `compare_digest` istisnaları, `mktemp`) →
  ajan_1 (`7b70925`): yalnızca görünür itsdangerous kurucusu güvenilir; `compare_digest` istisnaları kaldırıldı;
  `tempfile` yalnızca güvenli API'ler, `mktemp`/`gettempdir` kaynak. Qodo tur 3 (`7b70925`): 2 bulgu (yeniden atanan
  imzalayıcı, istemcinin seçtiği anahtar) → şef: imzasız oturum kuralından sanitizer **tamamen** kaldırıldı (sahibinin
  onayıyla önerilen yaklaşım; doğru imzalı akış analist yanlış alarmı). 5 hedef eski kuralda kaçıyordu. Benchmark'lar
  değişmedi (itsdangerous akışı yok), iki çalıştırmada aynı. 244 test.
- Qodo tur 4 (`bb49a7e`): 1 doğruluk bulgusu — `good/` yanlış alarm iddiası sanitizer kaldırılmadan önce ölçülmüştü.
  Yeniden ölçüldü (eski commit geçici worktree'de): `good/` bulgu kümesi önce/sonra birebir aynı (23), bu kuraldan 0
  bulgu (Fernet). CHANGELOG ve PR açıklamasına açıkça yazıldı.
- Qodo tur 5 (`1735c17`): 0 bulgu, 16/16 thread, CI 6/6 → sahibinin talimatıyla ("temiz çıkarsa merge et ve dur")
  **PR #13 merge** (`e5b735b`, 2026-11-21).

### 2026-11-21 — şef — Temizlik ve v0.2.0
- Sahibinin isteğiyle ("temizle"): `feat/dvpwa-benchmark`, `feat/vulpy-rules`, `fix/os-system-rule`,
  `docs/handoff-2026-11-18` (hepsi tamamen `main`'de, kontrol edildi) yerel/uzak silindi; `~/aegis-bench/wt-vulpy`
  worktree'si ve vulpy anahtar taslağı silindi. `~/aegis-bench` altında pygoat/dvpwa/vulpy/verify bırakıldı.
- Sahibinin isteğiyle ("1. aşamayı yap ve dur"): `release/v0.2.0` — sürüm `pyproject`/`__version__`/rapor varsayılanında
  0.2.0, sürüm tutarlılığı testi, CHANGELOG `[0.2.0] - 2026-11-21`, API.md örneği, handoff. PR → Qodo → merge → tag +
  GitHub release.
- v0.2.0 tag + GitHub release yayımlandı (PR #14 merge `fef4c75`; Qodo tur 1: 1 doküman bulgusu — STATE'te anlık
  "açık PR yok" iddiası; tur 2: 0). Sürüm dalı silindi.

### 2026-11-21 — şef — 2. aşama: vulpy online triage; `aegis_exposure` (`feat/exposure-metadata`)
- Sahibinin isteğiyle ("2. aşamaya da geç", sonra "kaydet ve kalıcı çözümü yap"): vulpy online (FIELD_TESTS.md (8)):
  `bad/` 6/11 TP; `uncertain`'ların neredeyse hepsi kural 8 düşürmesi (4. kez aynı sınıf). Kalıcı çözüm: kural metadata'sı
  `aegis_exposure: flagged-line` → `Finding.exposure` (JSON raporda, `aegis triage` yüklemesinde korunuyor) → prompt'un
  güvenilir başlığında + kural 8 istisnası; 10 Aegis kuralında; CWE-319 HTTP registry sezgisine eklendi; `policy-11`.
- Sonuç: `bad/` 9/11 TP, DVPWA 5/5; `good/` 2 FP hâlâ TP (bağlam tek dosya — NEXT.md, onay gerekir). LLM'siz skorlar
  aynı ve deterministik. 254 test (9 yeni test eski kodda FAIL).
- Bağımsız inceleme (ajan_1 alt ajanı, salt okunur): yüksek/kritik yok; etiket bastıramıyor/düşüremiyor (doğrulandı).
  Düzeltilen: önbellek `exposure`'a bağlı değildi (kuraldan etiket kalkınca eski TP yeniden kullanılırdı → `AuditRecord.exposure`
  + eşitlik şartı); 6 kuralda özel düşürme notu genel nota dönmüştü (sıra); `weak-hash-token` etiketten çıkarıldı (risk
  girdinin kaynağına bağlı); sağ kalan iki mutasyon için testler (yükleyici doğrulaması, sürüm örneği) ve Semgrep çıktısında
  metadata testi. 265 test. Önceden var olan not (NEXT.md): `.aegis/audit` taranan repoda; commit edilmiş sahte LLM FP
  kayıtları medium/low bulguları önbellekten bastırabilir.
- **PR #15** açıldı. Qodo tur 1 (`3729d49`): 2 doğruluk bulgusu (LESSONS 92–93) → `/tmp` kuralı yazma (etiketli) ve okuma
  (`hardcoded-tmp-path-read`, etiketsiz) olarak bölündü; iz geri çağrısı hemen sonraki ifadede kaldırılırsa raporlanmıyor.
  Benchmark skorları ve bulgu sayıları aynı, iki çalıştırmada aynı. 265 test, `--test` 18/18.
- Qodo tur 2 (`9d18a7d`): 6 bulgu (LESSONS 94–99) — yeni `/tmp` sink'lerinde eksik biçimler ve iz geri çağrısı etiketine
  tekrar itiraz. `os.open`/`Path.open` biçimleri tamamlandı (yazma ∪ okuma = eski kapsam); iz geri çağrısı etiketi ve
  "hemen kaldırma" istisnası kaldırıldı (8 etiketli kural). LLM'siz skorlar aynı ve deterministik; vulpy `bad/` online 7/11
  (tek çalıştırma, ±2 varyans). 265 test, `--test` 18/18.
- Qodo tur 3 (`06e285a`): 1 bulgu (LESSONS 100) — `O_RDONLY | flags` okuma sayılıyordu → okuma bayrakları izin listesi,
  geri kalan her şey yazma. LLM'siz skorlar aynı ve deterministik; `--test` 18/18.

### 2026-11-27 — `orkestra` skill'i (`feat/orkestra-skill`)
- Sahibinin isteğiyle şef/ajan düzeni skill olarak yazıldı: `.agents/skills/orkestra/` (Claude Code için
  `.claude/skills/orkestra` symlink). Şef iş yapmaz, yalnızca kontrol eder; tüm iş Sonnet 5.5 (`effort: xhigh`) alt
  ajanlarına verilir; bulgular aynı ajana `SendMessage` ile geri gönderilir; sonunda şef özellik dalını push edip PR açar
  (merge etmez). `references/`: görev şablonları ve kod standartları (okunabilirlik, normalizasyon, DRY,
  soyutlama/kalıtım/çok biçimlilik). Ürün kodu değişmedi. `quick_validate`: geçerli. Eval koşulmadı (iş akışı skill'i,
  her koşu gerçek ajan + push üretir).

### 2026-11-30 — şef + 4 alt ajan (orkestra) — kod incelemesi (59/100) ve 9 hata düzeltmesi (fix/review-findings-public)
- Sahibinin isteğiyle tüm kod tabanı incelendi: 3 inceleme ajanı puanladı — Doğruluk 5, Güvenlik 5, Mimari 8,
  Okunabilirlik 6, DRY 5, OOP 6, Test 7 → ağırlıklı **59/100**. Düzeltilmeyen bulgular NEXT.md "B2"de.
- 2 kritik + 7 önemli hata 4 paralel pakette (ayrı worktree'lerde) düzeltildi:
  - **P1 (`e2b2af7`)** — Semgrep `semgrep login` olmadan `extra.lines` yerine "requires login" döndürüyor; parmak izi bu
    yer tutucudan hesaplanıyordu (kural + dosya + sıra). Artık eşleşen satırlar kaynak dosyadan okunuyor.
  - **P2 (`0e24ed8`)** — taranan reponun yerel `.env`'i yalnızca üç AEGIS anahtarını engelliyordu (`LD_PRELOAD`,
    `HTTPS_PROXY`… ortama giriyordu); artık yalnızca `AEGIS_*` yükleniyor (allow-list).
  - **P3** (`9282372`, `f691491`, `e7adcbf`, `e249ba3`, `b433df5`, `d0fd19f`) — 4xx yeniden denenmiyor (429/5xx/529 deneniyor);
    geçici rezervasyon çakışması bütçeyi kalıcı kilitlemiyor; `Infinity`/`1e999` token sayısı `OverflowError` ile taramayı
    çökertiyordu, rezervasyon her yolda serbest; `package.json` biçimi (liste/null/aşırı iç içe) çökertiyordu + runtime
    bilgisi sınırlandı; `severity_adjustment` yalnızca nihai `true_positive`'da (`policy-12`).
  - **P4** (`5bc08cb`, `81cd9e3`, `8f3e022`, `4d62ce5`) — `aegis triage` istemci kurulamazsa exit 2; tüm raporlar
    `render_report` içinde tek noktadan redakte ediliyor (Markdown hiç redakte edilmiyordu; title/warnings hiçbir biçimde
    değildi); `index rebuild` indeksi silmeden önce kontrol ediyor + hata çıkış kodu.
- P4'te 1 düzeltme turu: `rebuild` ChromaDB kurulu değilken eski indeksi önce silip sonra hata veriyordu ve
  `EnrichmentError` (`exit_code` 0) yüzünden exit 0 dönüyordu → içe aktarma kontrolü `clear()` öncesine alındı, hata exit 1.
- Şef gerçek Semgrep 1.185.0 ile parmak izi kaymasını eski ve yeni kodda uçtan uca doğruladı.
- Entegrasyon (ajan): dört dal sırayla `--no-ff` birleştirildi (P1 → P2 → P3 → P4), içerik değiştirilmedi; yayınlanan
  `fix/review-findings-public` dalında aynı commit'ler merge commit'siz, `main`'in (PR #17) üstüne doğrusal geçmişle
  yeniden uygulandı. P2 ve P4 ikisi de
  `tests/security/test_security_controls.py`'ye dokundu; git çakışmasız birleştirdi, iki tarafın testleri de duruyor.
  `scripts/lint.sh` (ruff format/check, mypy --strict, import-linter 2/2) temiz; `scripts/test.sh` **367 test** geçti
  (265 → 367), kapsama %94. `policy-12` nedeniyle önbellekteki LLM kararları yeniden triage edilir; parmak izleri bir kez
  değişir (CHANGELOG `[Unreleased]`).

### 2026-12-06 — Claude Code — Repo public hazırlığı (`chore/public-release`)
- Sahibinin isteği: repo public yapılacak. Denetim: gerçek `.env` anahtarı ve özel LLM sunucu adresi hiçbir dal/tag
  geçmişinde, PR gövdesinde ve yorumunda yok; desen eşleşmeleri yalnızca sahte test değerleri; benchmark JSON'larında
  üçüncü taraf kod yok; GitHub'da secret/değişken yok. Commit yazar e-postası geçmişte görünür kalıyor (geçmiş yeniden
  yazılmadı — force-push gerekirdi); sahibinin isteğiyle bundan sonraki commit'ler GitHub noreply adresiyle.
- Eklenen: `LICENSE` (MIT, Hazal), `SECURITY.md`, README bağlantısı, CI `permissions: contents: read`. Saha denemesi
  notlarındaki "sahibinin arkadaşına ait" ifadesi düzeltildi (sahibi projeyi tek başına yapıyor) → "anonim".

### 2026-12-06 — şef + alt ajanlar (orkestra) — PR #16 ve #18 merge, temizlik
- **PR #18** (`fix/review-findings-public`, 2026-11-30 kod incelemesinin 2 kritik + 7 önemli düzeltmesi): eski e-postayla
  yazılmış yerel `fix/review-findings` dalı hiç push edilmedi ve silindi; commit'ler public `main`'in (PR #17) üstüne GitHub
  noreply yazarla yeniden uygulandı. Handoff'taki P1–P4 commit özetleri yayınlanan commit'lere çevrildi (`844158c`).
  PR #16 merge olduktan sonra çıkan çakışma force-push yapılmadan merge commit'iyle çözüldü (`32c28c5`); merge `d26e8bf`.
  CI 3.11–3.15 + dogfood yeşil; `main`'de 367 test, kapsama %94, lint temiz.
- **PR #16** (orkestra skill'i, `.agents/skills/orkestra/`) merge edildi (`a510336`). Tek commit'i sahibinin eski
  e-postasıyla yazılmıştı; sahibi commit'e dokunulmamasını istedi, `main` ile çakışma noreply bir merge commit'iyle
  çözüldü (`3d09258`), force-push yapılmadı (eski e-posta bu commit'te geçmişte kalır).
- Her iki merge de sahibinin açık isteğiyle yapıldı. `.claude/worktrees/` `.gitignore`'a eklendi (`3bab35c`).
- Temizlik: tüm ajan worktree'leri ve eski yerel dallar silindi; merge edilmiş uzak dallar (`feat/orkestra-skill`,
  `chore/public-release`, `fix/review-findings-public`) silindi. Repoda yalnızca `main` var.
- **Qodo planı bitti** (sahibinin bildirimi): PR'lara artık `qodo-code-review[bot]` incelemesi gelmiyor, `/review` işe
  yaramıyor. PR ön kontrolü bağımsız inceleme alt ajanı (orkestra skill'i "Bağımsız inceleme") + şefin diff okuması +
  lint/test + pre-push (dogfood) + CI olarak kaldı (DECISIONS.md D11). Handoff (STATE/NEXT/DECISIONS/README) buna göre
  güncellendi (`docs/handoff-2026-12-06`); ürün kodu değişmedi.
- Bekleyen sahip kararları değişmedi: D-P4, D-P5, D-P6.

### 2026-12-08 — şef + alt ajanlar (orkestra) — B2 hata düzeltme turu, dört paket + entegrasyon (`fix/b2-bugs`)
- Amaç: NEXT.md B2'deki (2026-11-30 kod incelemesi) düzeltilebilir bulgular. Sahibinin kararı bekleyen maddelere (D-P5, D-P6)
  dokunulmadı. Dört paket ayrı worktree'lerde Sonnet 5.5 xhigh alt ajanlarıyla yapıldı, her biri bağımsız inceleme ajanından
  geçti; sonra bir entegrasyon ajanı hepsini `origin/main` (`3166b85`) üstünde tek dalda birleştirdi.
  - **A `fix/b2-config-cli`** (`6435b3a`, `5622a30`, `560c574`, `0d6f905`) — `ConfigError`/`AegisConfig.__repr__` API
    anahtarını göstermiyor, doğrulama hataları reddedilen değeri yazmıyor, `llm_api_key`/`llm_base_url`/`config_warnings`
    TOML'da yasak; `--jobs`/`--budget-usd`/`--budget-tokens`/`--lang` `aegis.toml` ile aynı modellerden geçiyor
    (`apply_cli_overrides`, tek doğrulama yolu; negatif/NaN/inf bütçe ve `--jobs 0` exit 2); `scan.languages` bilinmeyen/boş
    olamaz (`SUPPORTED_LANGUAGES`); `AEGIS_ALLOW_NETWORK` hata mesajı değeri yazmıyor.
  - **B `fix/b2-detection`** (`820c9b3`, `d7d6391`, `0bd7702`) — adıyla verilen ve filtreye takılan dosya uyarı veriyor,
    "hiç dosya taranmadı" uyarısı; `--changed-only`/`--baseline` NUL ayrımlı (`-z`) okuyor, ASCII olmayan ve izlenmeyen
    dosyalar artık atlanmıyor, `--baseline` değeri doğrulanıyor; kural dosyası içermeyen `rules/` dizini yok sayılıyor
    (Semgrep exit 7 ile tarama çöküyordu), `has_rule_files`.
  - **C `fix/b2-app-persistence`** (`a262b0b`, `f2bd57b`, `ea2987c`, `e2faabb`) — açık `--rules` yolu yoksa/kural içermiyorsa
    `ConfigError` (exit 2); bozuk audit kaydı önbellek kaçırması (çökme yok); `app/triage_batch.py`: scan ve triage'ın ortak
    audit kaydı (`build_audit_record`) ve eşzamanlı triage adımı (`triage` komutunun yazdığı kayıtta `remediation` /
    `severity_adjustment` eksikti) ve `triage` artık runtime bilgisi + geçmiş kararları da veriyor; `DecisionStore`
    analist kararı LLM kararıyla ezilmiyor.
  - **D `fix/b2-redact-prompt`** (`dadd676`, `1b59bfb`) — `redact()`: JSON/dict biçimli secret, `cfg["x"] = "..."`,
    `Authorization: Basic` maskeleniyor; yalnızca secret *okuyan* kod (`password = request.form["password"]`) artık
    kesilmiyor; BEGIN'i olup END'i olmayan PEM metnin sonuna kadar maskeleniyordu (2026-12-09'da daraltıldı, aşağıda). Güvenilir prompt başlığındaki `rule_id` / `cwe` /
    dosya yolu temizleniyor (kontrol karakteri, ayraç etiketi, 500 karakter); ayraç eşleşmesi büyük/küçük harf ve iç
    boşluktan bağımsız ve doğrusal zamanlı.
- **Entegrasyon (`fix/b2-bugs`, henüz push edilmedi, PR bekliyor):** A, B, C, D sırayla `--no-ff` birleştirildi. Tek çakışma:
  `tests/integration/test_scan_pipeline.py` (B ve C ikisi de dosyanın sonuna test ekledi) — iki taraf da korundu. Ayrı
  commit'lerle yinelenen tanımlar kaldırıldı: (a) C'nin `scan_pipeline._has_rule_files` / `_RULE_FILE_SUFFIXES` kopyası
  silindi, B'nin `detection.semgrep.has_rule_files` tek tanım oldu (tek `*.yml`/`*.yaml` dosyasını da kabul ediyor,
  `x.yml` adlı dizini saymıyor; `aegis.detection`'dan dışa aktarılıyor; açık `--rules` hatası ConfigError, varsayılan boş
  `rules/` dizini yalnızca detector uyarısı — çift uyarı yok); (b) A'dan sonra `ScanRequest`/`TriageRequest`'teki
  `jobs`/`budget_usd`/`budget_tokens`/`lang` ikinci, doğrulanmamış yol olduğu için silindi; `TriageRun` da `lang`/`jobs`/
  `prompt_version` kopyalarını taşımıyor (`config.triage.*` okunuyor, `prompt_version` türetilmiş özellik),
  `budget_from_config` tek yerde; (c) `cli.py` `--audit-dir` varsayılanları `DEFAULT_AUDIT_DIR` kullanıyor. Docs
  (API/ARCHITECTURE/DATABASE/SECURITY) ve CHANGELOG `[Unreleased]` güncellendi. Karar kaydı: DECISIONS.md D12.
- Doğrulama (son düzenlemeden sonra): `scripts/lint.sh` (ruff format/check, mypy --strict, import-linter 2/2) temiz;
  `scripts/test.sh` **696 test** geçti (367 → 696), kapsama %95 (`domain`/`app` ≥ %85: `app/triage_pipeline.py` %89,
  `domain/*` %100); dogfood (`aegis scan src --no-llm --fail-on high`) exit 0.
- **Düzeltme turu (aynı gün): hook'ta `GIT_DIR` sızıntısı.** git, hook'lara `GIT_DIR` verir; pre-push'un çalıştırdığı test
  takımı bunu miras alınca `git -C <tmp>` onu ezip gerçek depoyu etkiliyordu (`test_changed_only_filter` fixture'ı sahte repoyu
  gerçek depoda `init` + `commit` + `tag base` yaptı: `fix/b2-bugs` ucu 5 sahte "initial" commit ileri gitti, paylaşılan
  yapılandırmada `core.bare=true` oldu, `base` etiketi çıktı). Düzeltme yalnızca testlerde: `tests/conftest.py` autouse
  fixture'ı her testte `GIT_*` değişkenlerini siliyor; `tests/unit/test_git_env_isolation.py` kancayı `GIT_DIR` sahte bir
  depoyu gösterirken doğruluyor. Üretim kodu (`detection/runner.py`) değişmedi. Hasar onarımı: dal ucu `3eaed11`'e
  geri alındı (`reset --mixed`), `base` etiketi silindi; **`core.bare=true` paylaşılan `.git/config`'te kaldı** (ajan
  onarım yetkisi yok) — `git config core.bare false` ile düzeltilmeli. 696 test.
- **Düzeltme turu 2 (2026-12-09; PR #20 push edildikten sonra, bağımsız inceleme + CI Python 3.11):**
  (1) CI 3.11'de `test_assignment_patterns_are_not_quadratic[repeated-token-quote]` 2,7 sn sürdü (mutlak 1,5 sn sınırı);
  algoritma doğrusaldı, 3.11'in regex motoru yavaş. Mutlak süre sınırları `tests/conftest.py::assert_linear_time` ile
  ölçeklenme denetimine çevrildi (n ve 4n'de süre, en iyi 2; 4n süresi 8·t(n)+ε'u aşarsa hata); eski karesel regex ile
  doğrulandı (3,0 sn → 47,9 sn). (2) İnceleme bulgusu: `_mask_private_keys` END'i olmayan BEGIN'de metnin sonuna kadar
  maskeliyordu; `if b"-----BEGIN RSA PRIVATE KEY-----" in data:` gibi kodda işaretli satır dahil sonraki her şey LLM
  bağlamından siliniyordu (main'e göre gerileme). Artık yalnızca işaretçi + hemen ardından gelen PEM gövdesi
  (`Proc-Type`/`DEK-Info` başlıkları, bir boş satır, base64 satırları) maskeleniyor; ilk başka satırda duruyor
  (`domain/redact.py::_truncated_block_end`). (3) `index rebuild` tek bozuk `confidence` kaydında çöküyordu: doğrulama
  `persistence/audit.py::recorded_confidence`'a taşındı (scan önbelleği ile ortak), geçersiz kayıt atlanıp uyarı
  veriliyor. (4) `rules list/validate` kendi `rglob`'unu kullanıyordu (`sub.yml/` dizini çöküyordu) → `iter_rule_files`.
  (5) CHANGELOG: `scan.languages` reddi "Changed"e (eskiden çalışan `["python","go"]` artık hata). (6) İnceleme bulgusu
  (tırnaksız `name=value` istisnası bazı secret'ları maskesiz bırakıyor) bilerek düzeltilmedi, NEXT.md B2. 721 test.
- Düzeltilmeyenler NEXT.md B2'de kaldı: D-P5/D-P6 (onay gerekir), maliyet modeli, `index rebuild` disk dolu sınırı, büyük
  refaktör. Yeni not: `index stats` / `index clear` `ConfigError`'ı yakalamıyor (traceback).

### 2026-12-09 — şef + alt ajanlar (orkestra) — PR #20 merge, olay onarımı ve temizlik
- **PR #20** (`fix/b2-bugs`, 2026-12-08 kaydındaki B2 hata düzeltme turu) `main`'e **merge commit `b7bf19c`**
  ("Merge pull request #20 from Spiritt11/fix/b2-bugs") ile girdi. Merge öncesi D11 sırası uygulandı: şefin doğrulaması
  (lint + test + dogfood), bağımsız salt okunur inceleme ajanı ve CI.
  - İnceleme sonucu: **kritik bulgu yok; 1 önemli + 4 küçük**. Hepsi düzeltme turu 2'de (2026-12-08 kaydının sonunda
    ayrıntılı: PEM maskesi daraltıldı, `index rebuild` bozuk `confidence`, `rules list/validate` tek kural-dosyası
    yineleyicisi, CHANGELOG "Changed") kapatıldı; **tek istisna bilerek düzeltilmeyen tırnaksız-secret ödünleşimi**
    (`redact()` içindeki tırnaksız `name=value` "kod gibi" istisnası) — NEXT.md B2'de, kararı DECISIONS.md D13.
  - CI: ilk çalıştırma yalnızca **Python 3.11'de** kırıldı (karesel olmayan, doğrusal kodda mutlak süre eşiği aşıldı);
    testler `assert_linear_time` ölçeklenme denetimine çevrildi. Sonraki çalıştırmada **3.11–3.15 + dogfood yeşil**.
  - `main`: **721 test, kapsama %95**.
- **Olay (aynı oturum): `GIT_DIR` sızıntısı yeniden üretilirken gerçek depo bozuldu.** Şef, hook'taki `GIT_DIR`
  sızıntısını yeniden üretmek için test takımını `GIT_DIR` **gerçek depoyu gösterirken** çalıştırdı; gerçek-git kullanan
  testler gerçek depoya yazdı: `fix/b2-bugs` üstünde 5 sahte commit, sahte `base` etiketi, paylaşılan yapılandırmada
  `core.bare=true`. Onarım (şef, sahibinin onayıyla): dal eski ucuna geri alındı, `base` etiketi silindi,
  `core.bare` tekrar `false` yapıldı — yani 2026-12-08 kaydındaki "`core.bare=true` kaldı" satırı **artık geçerli değil**.
  Kalıcı düzeltme: `tests/conftest.py` autouse fixture'ı `GIT_*` değişkenlerini siliyor (üretim kodu değişmedi). Ders:
  LESSONS.md süreç dersi 5 (böyle bir tekrarı atılabilir bir klonda dene).
- **Temizlik:** tüm ajan worktree'leri, yerel `fix/b2-*` / `worktree-agent-*` dalları silindi; uzak `fix/b2-bugs` silindi.
  Yalnızca `main` kaldı (açık PR yok); etiketler `v0.1.0`, `v0.2.0`.
- Bu kayıtla 2026-12-08 kaydındaki "henüz push edilmedi / PR bekliyor" durumu da kapanmış oldu (eski kayıt değiştirilmedi).
- Bekleyen sahip kararları değişmedi: D-P4, D-P5, D-P6. Yeniden puanlama (2026-11-30 incelemesinin 59/100'ünü B2
  düzeltmelerinden sonra yeniden ölçmek) sahibi tarafından ertelendi. Bu kayıt ve onunla gelen commit yalnızca handoff'u günceller.

### 2026-12-09 (2) — şef + alt ajanlar (orkestra) — sahip kararları: üç paket + entegrasyon (`feat/owner-decisions`, yerel, push edilmedi)
- **Karar devri:** Sahibi D-P4, D-P5 ve D-P6'yı 2026-12-09'da şefe bıraktı; şef karara bağladı (DECISIONS.md D14, D15, D16).
  Sahibi ayrıca GitHub secret-scanning'in iki uyarısının (`tests/security/test_security_controls.py` içindeki sahte
  test anahtarları) açık kalmasını söyledi, işlem yok (D17).
- **Üç paket (ayrı worktree'lerde alt ajanlar; entegrasyondan önce incelenip kabul edilmişti), hepsi `origin/main` = `2e28eb8`'den:**
  - `fix/cli-small`: `aegis index stats|clear` `AegisError`'ı yakalıyor (geçersiz `aegis.toml` / `AEGIS_ALLOW_NETWORK` →
    `Hata: ...`, exit 2; ChromaDB hatası exit 1; her config okuyan komut × her geçersiz config tek parametrik testte);
    `python -m aegis` ve `python -m aegis.cli` CLI'ı başlatıyor (`src/aegis/__main__.py`); pytest-asyncio uyarısı için
    `asyncio_default_fixture_loop_scope = "function"`.
  - `feat/dp5-triage-gates` (D15): `triage_finding`'in kapıları `_apply_gates`'e ayrıldı (davranışsız refaktör, ayrı commit);
    boş bağlamda LLM çağrılmaz (`unverified`, önbelleğe yazılmaz, benzerlik sorgusu atlanır); medium/low `false_positive`
    görünür kanıt ister, yoksa `uncertain`; prompt kural 12; `policy-12` → `policy-13`.
  - `feat/dp6-trust-boundary` (D16): `app/state.py` (kullanıcı durum dizini, yoldan türeyen anahtar), `DEFAULT_AUDIT_DIR` ve
    `.aegis/chroma` sabitleri `persistence/`'tan kalktı; repo `aegis.toml` yolları kökle sınırlı; yol türündeki `AEGIS_*` yerel
    `.env`'den engelli; `app/report_output.py` (`O_EXCL` rastgele kardeş dosya + `os.replace`, symlink reddi).
- **Entegrasyon:** `feat/owner-decisions`, `origin/main`'den; sırayla `--no-ff` birleştirildi (`fix/cli-small`, `feat/dp5-triage-gates`,
  `feat/dp6-trust-boundary`); her birleştirmeden sonra tam lint + test. İlk ikisi çakışmasızdı (748, 797 test). Üçüncüde çakışma:
  (1) `cli.py`: iki dal da `index stats|clear`'ı `try/except AegisError: _exit_with_error` ile sarmıştı; tek desen kaldı,
  D-P6'nın `decision_store_for(cfg, Path.cwd().resolve())` çağrısıyla. (2) `CHANGELOG.md`: iki "Security" maddesi de korundu.
  (3) `tests/integration/test_scan_pipeline.py`: iki paket de dosyanın sonuna test eklemişti, ikisi de korundu. **Metin
  çakışması olmayan anlamsal çakışma:** `fix/cli-small`'in testi `aegis.cli.DecisionStore.stats|clear`'ı patch'liyordu; D-P6
  `cli.py`'dan o import'u kaldırdığı için 2 test kırıldı; patch tanımlandığı yere (`aegis.persistence.DecisionStore`) alındı.
  D-P5'in testleri `AuditLog`/`DecisionStore`'u açık yollarla kuruyor, D-P6'nın durum dizini varsayılanıyla çakışmadı.
- **Şefin ek kararı (D-P6'nın açık bıraktığı boşluk):** repo `aegis.toml`'u artık `store.path`'i **hiç** ayarlayamaz (repo
  içindeki dizin bile olmaz): repoya konmuş bir ChromaDB "benzer geçmiş kararlar" olarak istemi belirleyebilirdi. `ConfigError`
  (exit 2), alan adlandırılır, değer yazılmaz; kullanıcı kendi config'inde (repo dışı, `--config`), `~/.config/aegis/.env`'de
  ya da gerçek `AEGIS_STORE_PATH`'te verir. Mevcut kök-sınırı fonksiyonunda (`config.py::_require_paths_inside_root`), ikinci
  mekanizma yok. Önce testler yazıldı (7 test eski kodda başarısız). `aegis.toml.example`, `.env.example`, API/SECURITY/DATABASE
  ve CHANGELOG'daki "bilinen sınır" ifadesi güncellendi. Davranış değişikliği: eski örnekteki `[store] path = ".aegis/chroma"`
  satırı olan bir repo `aegis.toml`'u artık hata verir (CHANGELOG'da yazılı).
- **Tutarlılık:** CHANGELOG `[Unreleased]` düzenlendi: yinelenen `index stats/clear` maddesi (Changed + Fixed) tek maddeye indi;
  tek seferlik yeniden triyaj (D-P6 durum dizini + D-P5 `policy-13`) tek yerde ve açık yazıldı, "eski audit'i elle kopyala"
  önerisi kaldırıldı (artık işe yaramıyor: `prompt_version` eşleşmez). `code-review` SKILL'inde madde 29 `policy-12` → güncel etiket
  (`policy-13`) ve eski-önbellek testi hatırlatması; yeni madde 38 (güvenilir durum repo tarafından adreslenmez/anahtarlanmaz/yazılmaz).
  `.env.example`'daki `AEGIS_STORE_PATH=.aegis/chroma` satırı yorum satırına çevrildi (yerel `.env`'den zaten yoksayılıyor).
- Doğrulama (son düzenlemeden sonra): `scripts/lint.sh` temiz (ruff format/check, `mypy --strict`, import-linter 2/2);
  `scripts/test.sh` **863 test** geçti (721 → 863), kapsama **%95** (`domain/*` %100, `app/*` %90–100); testlerden sonra
  `~/.local/state/aegis` oluşmadı; dogfood (`aegis scan src --no-llm --fail-on high --quiet`) exit 0.
- **Henüz yapılmadı:** push ve PR (sahip/şef); yeniden puanlama (sahibi erteledi; şef bu PR'dan sonra çalıştıracak);
  online triage ölçümü `policy-13` altında (NEXT.md).

### 2026-12-10 — şef + alt ajan — bağımsız inceleme düzeltme turu (`feat/owner-decisions`, PR #22; push edilmedi, şef itti)
- Bağımsız incelemenin 2 önemli + 5 küçük bulgusu (hepsini şef karara bağladı) düzeltildi; tek tek commit grupları:
  1. **Önemli — kök takma adı repo kurallarını atlatıyordu** (`config.py::written_inside`, eski adı `lexically_inside`). Kök
     fiziksel çalışma dizinidir (`Path.cwd().resolve()`); mantıksal `$PWD`, köke symlink ya da yeniden adlandırılmış bağlama
     noktası üzerinden yazılan `--config` / `--output` "kullanıcının kendi yolu" sayılıp tüm kısıtlamalar atlanıyordu
     (`cd alias && aegis scan --config "$PWD/aegis.toml"` ve `report.output = "../../outside/x.md"` kök dışına yazdı; `--output
     "$PWD/reports/x.md"` + `reports -> ../outside` de). Tek yardımcı iki yerde (`load_config`, `ReportTarget._check`): yol köke
     göre sözcük olarak içindeyse **ya da** üst dizinlerinden biri köke çözülüyorsa "içinde"; çözülemeyen üst dizin de "içinde"
     (kapalı tarafa düşer, sonra `resolves_inside` reddeder). 7 yeni test, hepsi eski mantıkta başarısız oldu (5'i kritik: takma
     adlı `--config`, takma adlı `--output`, symlink'li config, döngü/çözülemeyen yol). `~/.config/aegis/aegis.toml` ve kök
     dışı yollar güvenilir kalır; alt dizinden `--config ../aegis.toml` kök **dışı** sayılır (kullanıcının açık bayrağı;
     docs/API.md §5'te yazılı).
  2. **Önemli — yazılamayan durum dizini LLM harcamasından sonra traceback** (`persistence/audit.py` `append` →
     `triage_and_record`). `app/state.py::ensure_state_dir` (dizini yarat + gerçek bir geçici dosya yazma denemesi, `OSError` →
     `ConfigError` exit 2, `XDG_STATE_HOME` önerisi) `triage_and_record` başında (scan ve triage ortak) ve analist kararından
     önce çalışıyor; ilk LLM isteğinden önce durur (test: LLM çağrısı 0). Çalışma sırasında tek bir `append` `OSError` verirse
     (disk dolu) `_record_verdict` bir kez uyarır, sonuçlar korunur. Yapılacak bir şey yoksa (önbellekten/`--no-llm`) yazılabilirlik
     gerekmez. Not: `--audit-dir` yalnızca `audit prune` / `index rebuild` komutlarında var, `scan`/`triage`'da yok; mesaj bu yüzden
     yalnızca `XDG_STATE_HOME`'u öneriyor.
  3. **Küçük — FP kanıt kapısı** (`enrich/triage.py`): aralık (`40-45`) görünen bir kod satırını kapsıyorsa sayılır (`_cited_spans`,
     SKILL 14; `true_positive` kaynak kanıtı için de, eskiden yalnızca uç noktalara bakıyordu); yalnızca boş/yorum satırı
     (kırpılmış metin `#`, `//`, `/*`, `*` ile başlar) alıntılayan kanıt sayılmaz (`_cites_visible_code_line`); prompt kural 12 artık
     `kind` kısıtlamıyor (kapı hiç kısıtlamadı) ve boş/yorum satırının sayılmadığını söylüyor. CHANGELOG/SECURITY/ARCHITECTURE/API
     metinlerinden "`true_positive` ile aynı kontrol" ve "model cümlesi tek başına `--fail-on` dışına çıkaramaz" kaldırıldı; kodun gerçekte
     denetlediği yazıldı (alıntılanan görünür kod satırı; satırın bulguyu gerçekten zararsız kıldığı doğrulanmıyor). 12 yeni test eski
     kodda başarısız. Prompt metni değiştiği için `triage_prompt_version` kendiliğinden değişti; `policy-13` yayımlanmadığı için etiket
     artırılmadı.
  4. **Küçük — göreli `store.path`** (`config.py::_require_absolute_store_path`): güvenilir kaynaktan (repo dışı config, `AEGIS_STORE_PATH`,
     `~/.config/aegis/.env`) gelen göreli değer çalışma dizinine, yani taranan repoya çözülürdü; `ConfigError` exit 2 ("mutlak yol
     olmalı"). `~` genişletilmiyor (zaten desteklenmiyordu), mesaj bunu söylüyor. Repo `aegis.toml`'unun `store.path`'i hiç ayarlayamaması
     değişmedi (öncelikli, ayrı mesaj). **Sonradan değişti (D18, bu günün sonraki kaydı): `ConfigError` yerine yok say + uyarı.**
  5. **Küçük — `Path.home()` `RuntimeError`** (`config.py::_global_dotenv_path` artık `Path | None`): ev dizini belirlenemezse global `.env`
     atlanır.
  6. **Küçük — durum dizini 0o700** (`app/state.py::_create_dirs`): Aegis'in yarattığı `aegis/`, `repos/`, anahtar dizini, `audit/` 0o700;
     var olan dizine `chmod` yok; `--audit-dir` gibi durum kökü dışındaki dizin varsayılan modda. `decision_store_for` varsayılan konumu
     da özel yaratır (hata sessiz, store kendi hatasını raporlar).
  7. **Küçük — `pytest-asyncio>=0.24`** (`pyproject.toml`; `asyncio_default_fixture_loop_scope` 0.24'ten beri var; yeni bağımlılık değil).
- **Sahibin makinesinde bulgu (ajan dokunmadı):** `~/.config/aegis/.env` içinde eski `.env.example`'dan kalma
  `AEGIS_STORE_PATH=.aegis/chroma` var; göreli `store.path` reddi (madde 4) nedeniyle her komut ve pre-push dogfood'u exit 2 verir
  (`AEGIS_STORE_PATH=<mutlak yol>` gerçek ortamda verilince dogfood 0). Satırın silinmesi sahibe bırakıldı (NEXT.md madde 0); hata
  mesajı artık `~/.config/aegis/.env`'i de adlandırıyor; CHANGELOG'da uyarı var. **(Sonradan D18 ile geçersiz: artık hata yok, bkz. sonraki kayıt.)**
- Bilerek düzeltilmeyen: `SIGKILL` sonrası kalan `.<ad>.<hex>.tmp` rapor dosyası (NEXT.md'ye bir satır).
- Doğrulama (son düzenlemeden sonra): `scripts/lint.sh` temiz (ruff format/check, `mypy --strict`, import-linter 2/2); `scripts/test.sh`
  **913 test** geçti (863 → 913), kapsama **%96**; testlerden sonra `~/.local/state/aegis` oluşmadı; dogfood exit 0.

### 2026-12-10 — şef kararı D18 + alt ajan — göreli `store.path` artık hata değil (`feat/owner-decisions`, PR #22; push edilmedi)
- **Karar (D18):** mevcut kurulumlar kırılmasın. Güvenilir kaynaktan (gerçek ortam `AEGIS_STORE_PATH`, `~/.config/aegis/.env`, repo dışı
  `--config`) gelen **göreli ya da `~` ile başlayan** `store.path` `ConfigError` vermez: yok sayılır, varsayılan kullanıcı durum
  dizini kullanılır ve `config_warnings`'e **tek**, sabit metinli bir uyarı eklenir: "AEGIS_STORE_PATH / store.path göreli; yok
  sayıldı, varsayılan durum dizini kullanılıyor (mutlak yol verin)." (ayarı adlandırır, değeri yazmaz; `scan` raporunun "Uyarılar"
  bölümünde görünür). Repo `aegis.toml`'unun `store.path`'i hiç ayarlayamaması **değişmedi** (`ConfigError`, exit 2).
- Kod: `config.py::_require_absolute_store_path` (ad artık yalan olurdu) yerine `_ignore_relative_store_path(cfg) -> AegisConfig`
  (`store.path`'i `None` yapar, uyarıyı `config_warnings`'e ekler); `load_config` yerel `.env` "yoksayılan anahtar" uyarısını artık
  üzerine yazmaz, ikisi birlikte döner. Testler (`tests/security/test_repo_trust_boundary.py`): 4 eski "ConfigError bekler" testi
  yeniden yazıldı (5 göreli değer x ortam, kullanıcı config'i, global `.env`; uyarı tek, değer yazılmıyor, sabit metin; mutlak yol
  uyarısız korunur; iki uyarı birlikte; CLI `index stats` exit 0 ve varsayılan store yolu); repo config'inin `store.path` yasağı testleri
  aynen kaldı.
- Metinler: CHANGELOG, `docs/API.md` §5, `docs/SECURITY.md`, `aegis.toml.example`, `.env.example`, SKILL.md madde 38, LESSONS.md, NEXT.md
  madde 0 (engelleyici olmaktan çıkıp nota döndü).
- **Sahibin makinesi:** `~/.config/aegis/.env` dosyasına dokunulmadı; eski `AEGIS_STORE_PATH=.aegis/chroma` satırı artık yalnızca uyarı
  üretir. Gerçek ortamda (sahibin global `.env`'i yerinde) dogfood exit 0 verdi ve rapor uyarıyı gösteriyor.
- Doğrulama (son düzenlemeden sonra): `scripts/lint.sh` temiz; `scripts/test.sh` **921 test** geçti (913 -> 921), kapsama **%96**;
  testlerden sonra `~/.local/state/aegis` oluşmadı; dogfood (gerçek ortam) exit 0.

### 2026-12-11 — şef — PR #22 merge + temizlik; sahibinin öncelik sırası (D19)
- Sahibinin isteğiyle ("merge et ve temizle") PR #22, CI (Python 3.11–3.15 + dogfood) yeşilken `main`'e merge edildi (`42da1aa`).
  Temizlik: 4 ajan worktree'si, 8 yerel dal, uzak `feat/owner-decisions` silindi; yalnızca `main` kaldı; `core.bare=false`.
- Sahibi (D19): yeniden puanlama çok zaman alıyor, önce işler bitecek; NEXT.md B-yeni 4–5 "zamanı gelince"; ücretsiz Gemini
  yetmezse başka API alabilir. Bu oturumda yalnızca handoff güncellendi (STATE, NEXT, DECISIONS D19, bu kayıt); kod değişmedi.


### 2026-12-11 (2) — şef + alt ajanlar — v0.3.0 öncesi küçük işler (`fix/small-tasks-v030`; push edilmedi, şef itecek)
- Sahibinin D19 sırasındaki küçük işler (NEXT.md B-yeni 4–5 ve B2'nin iki maddesi) üç pakette, ayrı worktree'lerde alt ajanlarca
  yapıldı; entegrasyon ajanı üç dalı `main`'den (`dc455c9`) açılan `fix/small-tasks-v030` içinde `--no-ff` ile birleştirdi
  (sıra: sabitler, A, B). **Üç birleştirmede de çakışma çıkmadı** (`docs/API.md`, `tests/conftest.py`, `tests/unit/test_cli.py` kendiliğinden
  birleşti; API.md'de A'nın iki paragrafı ve B'nin tek satırı farklı bölümlerde, conftest'te yalnızca B değişti).
  - **Sabitler (`refactor/severity-constants`, `f301fc0`; merge `158d37f`):** ciddiyet sırası ve "severe" (high/critical) demeti tek
    yerde: `domain/enums.py` içinde `SEVERITY_ASCENDING`, `SUMMARY_SEVERITIES`, `Severity.is_severe`; `models.py`, `scan_pipeline.py`,
    `triage.py` bunları kullanıyor. Kullanıcıya görünmez davranış değişikliği yok; yeni `tests/unit/test_severity_enum.py`. CHANGELOG'a yazılmadı.
  - **A paketi (`fix/small-app-a`, `b4b410f`'e kadar; merge `dc9e168`):** `dd85a36` öldürülmüş rapor yazımından kalan, 1 saatten eski
    `.<ad>.<hex>.tmp` dosyaları bir sonraki başarılı yazımda siliniyor (`app/report_output.py`; yalnızca hedefin dizini, özyinelemesiz,
    birebir ad deseni, normal dosya, symlink izlenmez); `091e422` okunamayan kaynak bağlamı için sayı içeren **tek** rapor uyarısı
    (`app/triage_batch.py`); `b4b410f` aynı uyarı stderr'de (`cli.py`, `scan` ve `triage`).
  - **B paketi (`fix/small-b`, `e12e2d9`'a kadar; merge `2ef5c36`):** `b614d0e` maliyet tahmini artık istemcinin gerçek sağlayıcısına göre
    (Ollama 0; Anthropic istemcisi yalnızca Anthropic fiyatları; OpenAI-uyumlu istemci eskisi gibi); `3e91d34` `index rebuild` yazım
    başarısız olunca eski indeksi kaybetmiyor; `8b97b7b` ve `e12e2d9` aşağıdaki düzeltme turu.
- **Düzeltme turları (şefin incelemesi sonrası):**
  - **A, tur 2 (`b4b410f`):** tur 1'de uyarı yalnızca rapordaydı; `--format json` ya da çıktı dosyası kullanan biri görmüyordu. Aynı tek uyarı
    artık stderr'e de yazılıyor (`--quiet` altında da, stdout'a dokunmadan; `aegis triage --fingerprint` analist kararı yazmıyor).
  - **B, tur 2 (`8b97b7b`, `e12e2d9`):** (1) tur 1'in koleksiyon takası (aynı ChromaDB dizininde hazırlık koleksiyonu + yeniden adlandırma; eski
    koleksiyon silinir) her `rebuild`'de silinen koleksiyonun HNSW segment dizinini diskte yetim bırakıyordu (disk büyüyor) ve bozuk/uyumsuz bir indeksi onaramıyordu (eski dizin
    açılıyordu); bu yüzden **dizin takasına geçildi**: yeni indeks `<store>.rebuild` kardeş dizinine yazılır, yazım tamamen başarılıysa
    `os.replace` ile yerine taşınır (eski dizin kısa süre `<store>.previous`; ikinci taşıma başarısızsa geri alınır), yazım ya da taşıma
    başarısızsa `<store>.rebuild` silinir ve eski indeks dokunulmadan kalır; eski dizin hiç açılmaz; çöküşten kalan `.rebuild`/`.previous`
    her `rebuild` başında temizlenir (symlink ise yalnızca bağlantı silinir); aynı süreçte taşınan dizin için ChromaDB'nin
    `SharedSystemClient` önbelleği temizleniyor. (2) OpenAI-uyumlu istemcide (OpenRouter, LiteLLM gibi vekiller her sağlayıcının modelini
    sunar) tur 1 yalnızca OpenAI + Gemini tablolarına bakıyordu; Claude model adları varsayılan orana (1,00 USD / 1M token) düşüyordu: Claude fiyatı (6,00) **6 kat düşük** tahmin
    ediliyordu, bütçe koruması geç devreye girerdi. OpenAI-uyumlu istemci artık OpenAI + Gemini + Anthropic tablolarının birleşimine bakıyor.
  - **Bağımsız inceleme turu (tur 3; `360e7c1`, `1921456`, `5377d06`; merge `5af1dc4`, `2860bb9`):** 1 önemli + 8 küçük bulgu, hepsi düzeltildi.
    - **Önemli: Anthropic istemcisinin dar fiyat tablosu (`1921456`).** `base_url` ile gösterilen bir vekil/geçit her sağlayıcının modelini
      sunabilir; `AnthropicClient` yalnızca Anthropic tablosuna baktığı için arkasındaki `gpt-4o` ya da `gemini-3.1-pro` varsayılan oranda
      (1,00) fiyatlanıyor, bütçe koruması geç devreye giriyordu. B tur 2'nin "OpenAI-uyumlu istemci üç tabloya bakar" düzeltmesi sorunu yarım
      çözmüştü. Şimdi **tüm ücretli istemciler tek yardımcı ve tek tabloyla model adından fiyatlıyor**; yalnızca `OllamaClient` her zaman 0.
    - **Küçük — ad sezgisi (`1921456`):** `llama*`, `qwen*`, `mistral*`, `deepseek-r1:*` (ve içinde `ollama` geçen) adlar 0 sayılıyordu; Groq,
      Mistral API ve DashScope bu adlara ücret kesiyor, USD bütçesi hiç dolmuyordu. Sezgi kalktı; tabloda olmayan ad varsayılan oranı alır.
      Yerel vLLM / LM Studio için `provider = "ollama"` ya da USD bütçesini yükseltmek gerekir (CHANGELOG'da davranış değişikliği).
    - **Küçük — bayat uyarı (`360e7c1`):** triyajlanacak bulgu kalmayınca önceki çalıştırmanın "N okunamadı" uyarısı raporda ve stderr'de kalıyordu;
      `run_triage` erken dönüşte sayıyı 0'a çekip uyarıyı siliyor.
    - **Küçük — `[null]` warnings (`360e7c1`; bu dalın içinde doğmuş bir gerileme):** elle düzenlenmiş raporda `warnings` içinde metin olmayan
      öğe (`[null]`) LLM çağrıları ödendikten sonra çöküyordu; artık `warnings` liste değilse `aegis triage` LLM'den önce exit 2 verir,
      metin olmayan öğeler atılır.
    - **Küçük — uyarı metni (`360e7c1`):** "Komutu tarama kökünden çalıştırın" tek nedeni varsayıyordu; metin artık "(dosya taşınmış/silinmiş
      olabilir ya da komut tarama kökünden çalıştırılmamış)" diyor.
    - **Küçük — kesilen takas (`5377d06`):** iki `os.replace` arasında ölen bir rebuild eski indeksi yalnızca `<store>.previous` içinde bırakıyordu ve
      sonraki rebuild onu "artık" diye siliyordu; artık sonraki rebuild, `<store>` yoksa `.previous`'ı önce geri taşıyor (symlink ise saymaz).
    - **Küçük — geri alma hatası (`5377d06`):** ikinci taşıma başarısız olup geri koyma da başarısız olursa asıl hata yükselir, geri almanın hatası
      not + log olur (eski indeksin yeri yazılır); artık her tür artık (dosya, FIFO, symlink) `unlink` ediliyor.
    - **Küçük — `clear` önbelleği (`5377d06`):** `DecisionStore.clear()` de ChromaDB'nin `SharedSystemClient` önbelleğini temizliyor.
    - **Küçük — belgeler (`5377d06`, `360e7c1`):** `docs/DATABASE.md` §3.1 başarısızlık durumlarını tek tek anlatıyor (üst dizinde yazma izni, yeni dizin
      0o700, kilit yok), `docs/API.md` yeni uyarı metni, maliyet satırı ve `warnings` doğrulaması.
    - **Bilerek bırakılanlar:** kilit dosyası yok (eşzamanlı `rebuild`/`scan` pencereleri; DATABASE.md §3.1'de yazılı, NEXT.md'de); `has_usable_context`
      `triage_batch._triage_one` ve `triage_finding`'de iki kez soruluyor (`TriageOutcome` sayacın okuyacağı bir bayrak taşımıyor; yorumla
      belgelendi); `_PRIVATE_DIR_MODE` iki yerde (`app/state.py` ve `persistence/decision_store.py`; katman kuralı: `persistence` `app`'i import edemez).
- CHANGELOG `[Unreleased]`: A ve B'nin kullanıcıya görünen değişiklikleri eklendi (Changed: maliyet tahmini, **davranış değişikliği olarak**; Fixed: okunamayan bağlam uyarısı,
  `aegis triage` `warnings` doğrulaması, eski `.tmp` temizliği, `index rebuild`). Ciddiyet sabitleri iç refaktör olduğu için CHANGELOG'a yazılmadı. `docs/API.md` ve
  `docs/DATABASE.md` paketlerin kendi commit'lerinde güncellenmişti.
- Doğrulama (tur 3 birleşiminden ve CHANGELOG düzeltmesinden sonra, `fix/small-tasks-v030` üzerinde, entegrasyon ajanı): `scripts/lint.sh` temiz (ruff format/check,
  `mypy --strict`, import-linter 2/2); `scripts/test.sh` **1046 test** geçti (921 → 1010 → 1046), kapsama **%96** (`domain/*` %100, `app/*` %90–100);
  dogfood (`python -m aegis scan src --no-llm --fail-on high`) exit 0; testlerden sonra `~/.local/state/aegis` oluşmadı.
- **Henüz yapılmadı:** push ve PR (şef); v0.3.0 sürümü (PR merge edildikten sonra; NEXT.md 1a). Yeni bilinen küçük sınırlar NEXT.md'de.

### 2026-12-12 — şef + alt ajan — v0.3.0 sürüm hazırlığı (`release/v0.3.0`; push edilmedi, şef itecek)
- Taban: `main` `86353ba` (PR #24, `fix/small-tasks-v030`; üç paket + bağımsız inceleme turu 3). Sürüm hazırlığı tek commit (`chore(release): v0.3.0`),
  v0.2.0'daki gibi (HISTORY.md 2026-11-21); etiket ve push şefte.
- Sürüm 0.2.0 → 0.3.0: `pyproject.toml`, `src/aegis/__init__.py::__version__`, `src/aegis/domain/models.py` (`ScanResult.tool_version`),
  `docs/API.md` örnek JSON'u. `tests/unit/test_cli.py` zaten sürümü literal değil `__version__` ile karşılaştırıyor ve
  `test_version_is_consistent_across_package_metadata` üç yerin eşitliğini koruyor (v0.2.0'dan kalma); test değişikliği gerekmedi.
  `grep -rn "0.2.0"` sonrası kalanlar yalnızca tarihî kayıtlar: CHANGELOG `[0.2.0]` bölümü ve karşılaştırma bağlantısı, HISTORY.md, FIELD_TESTS.md,
  STATE.md/NEXT.md'deki v0.2.0 anlatımları.
- `CHANGELOG.md`: `[Unreleased]` → `[0.3.0] - 2026-12-12`, üstte boş `[Unreleased]`; mevcut maddelere dokunulmadı. 0.3.0 bölümünün başına altı maddelik
  "Highlights and upgrade notes" eklendi (durum dizini taşıması + her repo için tek seferlik yeniden triyaj; repo yapılandırmasının yol sınırı ve göreli
  `AEGIS_STORE_PATH` uyarısı; kanıtsız medium/low `false_positive` → `uncertain`; model adına göre maliyet, yalnızca `ollama` bedava, yerel vLLM/LM Studio
  için `provider = "ollama"`; güvenli `index rebuild`; daha sıkı girdi doğrulaması). Karşılaştırma bağlantıları: `[Unreleased]` → `v0.3.0...HEAD`,
  `[0.3.0]` → `v0.2.0...v0.3.0`, `[0.2.0]` → `v0.1.0...v0.2.0` (eksikti, eklendi).
- Handoff: STATE.md (sürüm v0.3.0, etiketler `v0.1.0`/`v0.2.0`/`v0.3.0` — `v0.3.0` merge sonrası atılacak, `[Unreleased]` boş), NEXT.md (1a YAPILDI;
  `policy-13` altında online triage yeniden ölçümü 2. maddeye öne alındı, yeniden puanlama 3. madde, en sonda; D19), bu kayıt.
- Doğrulama (`release/v0.3.0` üzerinde, son düzenlemeden sonra): `scripts/lint.sh` temiz (ruff, `mypy --strict`, import-linter 2/2); `scripts/test.sh` **1046 test**
  geçti, kapsama **%96**; `python -m aegis version` → `aegis 0.3.0`; dogfood (`python -m aegis scan src --no-llm --fail-on high`) exit 0 (0 bulgu);
  `~/.local/state/aegis` oluşmadı.
- **Henüz yapılmadı:** push, PR, CI (şef); merge sonrası `git tag -a v0.3.0` + push + GitHub release + dal/worktree temizliği (NEXT.md 1a).

### 2026-12-25 — Ara değerlendirme sonrası: kapsam kararı + AI değerlendirme kümesi altyapısı (dal: `chore/eval-setup-and-offline-fix`)
- Hocanın ara değerlendirmesi (2026-12-23): mühendislik altyapısı güçlü, ama öneri raporundaki araştırma çekirdeği eksik
  (AI koduna özgü katmanlar, insan etiketli AI kod kümesi, kör benchmark, kesinlik ölçümü, proje raporu). Altyapı/sürüm işleri donduruldu.
- `docs/KAPSAM_KARARI.md` (kapsam notu) + DECISIONS.md D20; kök dizinde `todo.md` (son teslim yol haritası, 8 adım).
- Sıra kararı: AI kod kümesi **kurallardan önce** üretilip etiketlenecek ve dondurulacak (kör ölçüm); kural yazılırken
  `benchmarks/ai_corpus/dosyalar/` okunmaz (ajanlara da söylenmeli).
- `benchmarks/ai_corpus/`: protokol (`README.md`), 16 sabit istem (`istemler.md`, 4 aile × 4; 3 modelle 48 dosya), boş `manifest.csv`,
  etiket şablonları (`etiketler/etiketleyici_A.csv`, `_B.csv`), 14 etiket kategorisi. `scripts/kappa.py` (dosya × kategori düzeyinde
  Cohen's kappa, yalnızca stdlib) + `tests/unit/test_kappa_script.py` (9 test).
- Doğrulama (son düzenlemeden sonra): `scripts/lint.sh` temiz; `scripts/test.sh` 1054 geçti, **1 başarısız**:
  `test_bundled_rules_pass_semgrep_validate` — sandbox'ta ağ yok, `semgrep --validate` `semgrep.dev`'e bağlanamadı (değişiklikle ilgisiz;
  `rules/` değişmedi). todo.md Adım 5'e eklendi. Kapsama %96.
- **Henüz yapılmadı:** push. Sıradaki iş (sahibi): 48 dosyayı 3 modelle üretmek ve 1. oturum etiketlemesini yapmak.

### 2026-12-25 (2) — Tek kişilik etiketleme uyarlaması + Adım 5 küçük teknik düzeltmeler (dal: `chore/eval-setup-and-offline-fix`)
- **Tek kişilik etiketleme (D21):** `benchmarks/ai_corpus/README.md`, `scripts/kappa.py`, `todo.md` ve şablonlar
  (`etiketleme_1.csv`, `etiketleme_2.csv`) tek etiketleyici × iki oturum (≥7 gün ara) olarak uyarlandı.
- **Semgrep çevrimdışı ayarı:** `src/aegis/detection/semgrep.py` içine `SemgrepRunner._subprocess_env()` eklendi;
  `get_version`, `validate_rules` ve `_scan_batch` çağrılarına `SEMGREP_ENABLE_VERSION_CHECK=0` (ve `allow_network=False`
  iken `SEMGREP_SEND_METRICS=off`) geçiriliyor. `tests/unit/test_semgrep_and_llm.py` içinde birim testi eklendi.
- **Çevrimdışı test düzeltmesi:** `tests/integration/test_semgrep_rules.py` alt süreçlerine `_semgrep_env()` geçirildi;
  `test_bundled_rules_pass_semgrep_validate` yalnızca `CI` yokken `semgrep.dev` erişilemiyorsa temizce `skip` edilir (`CI`'da asla atlanmaz).
- **Dokümantasyon:** `README.md` içine çevrimdışı (`--offline --rules rules/`) ve çevrimiçi `--no-llm` örnekleri,
  `SEMGREP_ENABLE_VERSION_CHECK=0` notu ve benchmark bağlantıları eklendi. `benchmarks/README.md` oluşturuldu (PyGoat 18,
  DVPWA 5, Vulpy 14 madde; hazırlanma/doğrulama yöntemi; geliştirme verisinde ölçüm sınırlılığı; `bench_score.py` kullanımı).
- **Kontroller:** `.agents/` içinde kişisel e-posta, `/home/` yolu, kullanıcı adı veya gerçek secret bulunmadı (temiz).
  Dil tutarlılığı korundu (kullanıcı belgeleri Türkçe, Python docstring/testleri İngilizce).
- **Doğrulama (son düzenlemeden sonra):** `scripts/lint.sh` temiz (ruff format/check, `mypy --strict`, import-linter 2/2);
  `scripts/test.sh` **1056 passed, 1 skipped** (çevrimdışı `semgrep --validate`), kapsama **%96**, süre **22.78 sn** (önce 408 sn).
- **Henüz yapılmadı:** push. Sıradaki işler: sahibi `benchmarks/ai_corpus/` dosyalarını üretip 1. oturum etiketlemesini
  yapacak; paralel olarak Adım 3 (halüsinasyonlu paket katmanı) geliştirilebilir.
