# Saha denemeleri

Gerçek repolarda yapılan denemeler. Üçüncü taraf repoların adı, sahibi ve kodu burada
**tutulmaz**; yalnızca Aegis'in davranışı hakkında gözlemler.

## 2026-11-17 — 3 üçüncü taraf repo (proje sahibinin arkadaşına ait)

Sahibi ayrı bir VS Code penceresinde repoları klonladı, Antigravity ile birlikte `aegis scan .`
çalıştırdı (mod `online`, model `gemini-3.5-flash-lite`, Semgrep 1.185.0). Her repoda `rapor.md`
üretildi. Antigravity sohbetinin içeriği okunamadı (ikili veritabanı); değerlendirme raporlar ve
koda bakılarak Claude tarafından yapıldı.

| Repo | Tür | Bulgu | Süre / maliyet |
|---|---|---|---|
| A | FastAPI AI servisi | 1 Medium | 9 sn / $0.004 |
| B | ML eğitim betikleri + model servisi | 10 High | ~10 sn |
| C | FastAPI backend + scraper | 1 High | 20 sn / $0.004 |

**Teknik olarak sorunsuz:** çökme, timeout, "Doğrulanamadı" yok. Bir TSX dosyasında Semgrep
sözdizimi uyarısı raporun "Uyarılar" bölümüne düzgün düştü.

### Triage kalitesi — asıl sorun
LLM **12 bulgunun 12'sine "Gerçek Açık" dedi** (güven 0.90–1.00). Koda bakınca:

| Repo | Kural | LLM kararı | Doğru değerlendirme |
|---|---|---|---|
| C | `subprocess-injection` (CWE-78) | Gerçek, 0.95 | **Yanlış sınıflandırma.** `subprocess.run([...], shell=False)` → komut enjeksiyonu mümkün değil; LLM bunu gerekçesinde kendisi yazdı ve prompt kuralı 6'yı görmezden geldi. Argüman `http(s)://` ile başlamak zorunda → seçenek enjeksiyonu da yok. |
| C | — (bulunamadı) | — | **Kaçırılan gerçek açık:** host kontrolü `"site.com" in url` alt dize kontrolüyle → `https://evil/?site.com` geçer → **SSRF**. Semgrep kuralı yok, LLM bulgu üretmiyor (D1). `aegis review` motivasyonu. |
| A | `wildcard-cors` (CWE-942) | Gerçek, **1.00** | Abartılı. `allow_origins=["*"]` + `allow_credentials=False` herkese açık API için standart; en fazla düşük güven/`uncertain`. |
| B | `pickles-in-numpy` ×8 (CWE-502) | Gerçek, 0.90–0.95 | **Karar–gerekçe çelişkisi.** Betiğin kendi yazdığı yerel önbellek dosyası (CLI'dan verilen klasör). Gerekçe "kaynak güvenilirse göz ardı edilebilir" diyor, karar yine "Gerçek". Doğrusu `uncertain` (HIGH korunur). |
| B | `pickles-in-pytorch` ×2 | Gerçek, 0.90–0.95 | `torch.load(weights_only=False)` — model dosyası dışarıdan geliyorsa gerçek risk; makul ama güven yüksek. |

### Çıkarımlar
1. Küçük model + karar/gerekçe tutarlılık kontrolü olmaması → LLM her şeye "evet" diyor.
   Triage'ın değeri (yanlış pozitif ayıklama) bu haliyle düşük. → NEXT.md N2.
2. Aynı kural için çok sayıda tekrar eden bulgu raporu şişiriyor. → NEXT.md N3.
3. Semgrep'in göremediği mantık açıkları (SSRF) gerçek repolarda var. → DECISIONS.md D-P1.
4. Bu 12 vaka (izin alınırsa veya eşdeğer örneklerle) triage ölçüm setinin ilk çekirdeği olabilir.

## 2026-11-17 — Triage ölçümü (sentetik 13 vaka, `scripts/triage_eval.py`)

Saha denemesindeki örüntüleri taklit eden, kendi yazdığımız 13 etiketli vaka
(`tests/fixtures/triage_eval/cases.json`; 7 gerçek açık, 6 sömürülemez). Ayarlar: `--jobs 1 --delay 5`.

| Model | Prompt | Doğru | Gerçek açıklar | Sömürülemeyenler |
|---|---|---|---|---|
| `gemini-3.5-flash-lite` | eski | 9/13 | 7/7 | **2/6** |
| `gemini-3.5-flash-lite` | yeni (kural 8–11) | **12/13** | 7/7 | **5/6** |
| `gemini-3.5-flash-lite` | yeni, tekrar | 12/13 | 7/7 | 5/6 |
| `gemini-3.5-flash-lite` | yeni + kodda kaynak kanıtı zorunlu | 11/13 | 5/7 (c06 düştü, c12 = 503) | **6/6** |
| `gemini-3.5-flash-lite` | + yanlış yapılandırma tanımı (PR #3 son hali) | **13/13** | 7/7 | 6/6 |
| `gemini-3.5-flash-lite` | aynı, tekrar | **13/13** | 7/7 | 6/6 |

- **Sonuç:** Saha denemesindeki "her şeye Gerçek Açık" sorununun ana sebebi **prompt**'tu, model değil.
  Yeni prompt gerçek açıkları kaybetmeden yanlış alarmların çoğunu ayıkladı (yerel pickle önbelleği,
  paketle gelen model dosyası, sabit `shell=True` komutu artık doğru).
- **c05** (zararsız CORS) yalnızca prompt ile düzelmedi; kodda kaynak kanıtı zorunluluğu (model kaynak
  gösteremiyor) ile düzeldi. Zorunluluk ilk hâlinde yanlış yapılandırma türü gerçek açığı (c06) da
  düşürdü; kural 8'e yanlış yapılandırma tanımı eklenince ikisi de doğru. 13 vaka küçük bir örneklem.
- **Büyük modeller ölçülemedi:** API anahtarı Google **ücretsiz katmanda**. `gemini-3.5-flash`
  (→ `gemini-3.6-flash`) günlük 20 istek kotası doldu; `gemini-pro-*` ücretsiz kotası **0**.
  `flash-lite` bile `jobs=2, delay=0.5` ile dakikalık sınıra takılıp 429 verdi →
  ücretsiz katmanda gerçek taramalarda "Doğrulanamadı" bulgular beklenir.

## 2026-11-18 — Küçük Flask + React projesi (üçüncü taraf, anonim)

Online tarama (`gemini-3.5-flash-lite`, `--config auto` çünkü hedefte `rules/` yok) → 1 bulgu:
Flask `debug=True` (CWE-489). Sahibi raporu Antigravity (başka bir LLM aracı) ile doğrulattı.

| Gözlem | Sonuç |
|---|---|
| `debug=True` bulgusu | Gerçek. LLM `true_positive` dedi ama yalnızca `sink` kanıtı verdi → kural 8 zorlaması `uncertain`'a düşürdü (**hata**) |
| TSX "Syntax error" uyarıları | Zararsız; JSX metnindeki `&` Semgrep ayrıştırıcı sınırlaması |
| Kaçırılan: yükleme dosya adı `os.path.join(UPLOAD, file.filename)` → `open(..., 'wb')` | Gerçek, yüksek risk (path traversal). Topluluk kurallarında eşleşme yok |
| Kaçırılan: `torch.load` (`weights_only` yok, sabit yol), `str(e)` hata sızıntısı | Düşük risk |

Düzeltme (`fix/misconfig-and-upload-rule`): CWE-489/215 bulgularında işaretlenen satırı gösteren kanıt
yeterli (politika `policy-6`); yeni kural `aegis.python.flask.upload-filename-path-traversal` aynı kodda
eşleşti. Ölçüm: c14 (debug) eklendi, flash-lite **14/14**.


## 2026-11-18 (2) — Flask API + masaüstü yardımcıları (üçüncü taraf, anonim)

Online tarama (`gemini-3.5-flash-lite`, `--config auto`, hedefte `rules/` yok) → 8 bulgu, **hiçbiri gerçek açık değil**;
gerçek açıkların hiçbiri bulunmadı.

| Gözlem | Sonuç |
|---|---|
| 4× HIGH `python36-compatibility-Popen1/2` | Güvenlik değil (Dockerfile `python:3.10`). LLM doğru FP dedi; D2 `uncertain` yaptı, rapor **"Şüpheli, güven: 1.00"** gösterdi (**hata**: geçersiz kılınan kararın güveni) |
| `app.run(host="0.0.0.0")`, 3× sabit URL `urlretrieve` | LLM FP — doğru |
| Kaçırılan: `POST /api/<isim>` → `getattr(api, isim)(*args)` | **Kimlik doğrulamasız RCE** (iç komut çalıştırıcı metot çağrılabiliyor) |
| Kaçırılan: istemci değerinden `ROOT / değer` okuma, `avatar_name` ile yol kurma | Path traversal / keyfi dosya okuma — ama veri dinamik çağrıyla metoda geçiyor (Semgrep intraprosedürel) |
| Kaçırılan: tüm uygulama dizinini statik servis etme, traceback'i yanıtta dönme | Kaynak/DB sızıntısı (CWE-538), CWE-209 |

Düzeltme (`fix/field-test-triage-and-rules`): güven sınırlama (politika `policy-8`), uyumluluk kuralları → `info`,
iki yeni Flask kuralı (getattr dispatch CWE-470, istek verisi → dosya yolu CWE-22), hedefte `rules/` yoksa
`auto` + Aegis kuralları, yerel kural kimliğindeki cwd önekinin (`home.<kullanıcı>...`) temizlenmesi.
Yeniden tarama (`--no-llm`): RCE giriş noktası HIGH olarak 1. sırada, uyumluluk uyarıları `info`. Path traversal
vakaları dinamik çağrı nedeniyle hâlâ bulunmuyor (bilinen sınır).

Sahibinin yeniden online taraması (düzeltmelerden sonra): **1 gerçek / 0 şüpheli / 8 FP** — RCE `true_positive`
(kaynak `method_name` + sink `getattr` doğru gösterildi), öncelikli listede tek bulgu. Kalan gözlemler:
`0.0.0.0` hâlâ FP (bulgu başına triage aynı dosyadaki RCE'yi bağlamıyor — tasarım sınırı); `info` bulguları
LLM'e gidiyordu (9 çağrının 4'ü) ve Semgrep uyarısında mutlak yol vardı → ikisi de düzeltildi.

## 2026-11-18 (3) — Yerel masaüstü kelime oyunu (Tkinter/Kivy, üçüncü taraf, anonim)

Online tarama (`main`, PR #6 sonrası) → **0 bulgu**, 2 dosya tarandı, LLM çağrısı yok. **Doğru:** ağ girişi /
saldırgan kaynağı yok; tek riskli görünen satır `os.system('mpg123 ' + sabit_dosya_adı)`.

Sağlama (sentetik dosya, `--config auto`): `os.system("mpg123 " + X)` registry kurallarınca yalnızca X bir **web
isteğinden** geliyorsa raporlanıyor; `input()`, `sys.argv`, ortam değişkeni, parametre → hiçbir kural yok. Aegis'in
`subprocess(..., shell=True)` kuralı ise her zaman HIGH → tutarsızlık. Düzeltme (`fix/os-system-rule`): yeni kural
`os-system-non-literal` (medium, sabit komutlar hariç) + `shell=True` kuralına `check_call`/`check_output`. Aynı
repo yeni kuralla yeniden tarandı: yine 0 bulgu (sabit değer); sentetik kullanıcı girdisi satırı yakalandı.

## 2026-11-18 (4) — pywebview tabanlı masaüstü IDE (üçüncü taraf, anonim)

Online tarama → 15 bulgu (2 gerçek / 6 şüpheli / 7 FP), 61k token.

| Gözlem | Sonuç |
|---|---|
| `Popen(command, shell=True)` — WebSocket terminali (`localhost`, kimlik doğrulama ve `Origin` kontrolü yok) | **Gerçek, ciddi**: tarayıcıda açılan herhangi bir site `ws://localhost` ile komut çalıştırabilir (CSWSH). LLM `true_positive` doğru; ama önerdiği düzeltme (`shell=False`/allowlist) bir terminal için yanlış — doğrusu `Origin` kontrolü + token |
| `pickle.load` (yol kodda sabit, tek çağıran) / `pickle.dump` | `uncertain` / FP — makul; kural 8 kaynaksız `true_positive`'leri düşürdü |
| Küçültülmüş kütüphanede regex, 512 KB üstü dosya atlandı | FP / uyarı — doğru |
| **Aynı çağrı iki kez**: bundled `subprocess-shell-true` (94–103) + registry kuralı (96); `pickle-loads` + `avoid-pickle` (101, 110) | **Hata** (PR #6'daki `auto` + bundled kuralların yan etkisi): 3 kopya bulgu, 3 gereksiz LLM çağrısı |

Düzeltme (PR #7'nin dalı `fix/os-system-rule` üzerinde, sahibinin isteğiyle yeni dal açılmadı): aynı dosyada,
çakışan satırlarda, aynı CWE'yi bildiren farklı kuralların bulguları birleştiriliyor. Yeniden tarama (`--no-llm`):
15 → 12. Kaçırılan/açık kalan: `websockets.serve` için `origins=` kontrolü kuralı yok (öneri, sahibine soruldu).

## 2026-11-18 (5) — PyGoat benchmark (OWASP, kasıtlı açıklı; cevap anahtarı `benchmarks/pygoat.json`)

`~/aegis-bench/pygoat` (commit `2aa4cc1`), `--no-llm` (sahibi: "şimdilik api'yi önemseme"). Kod seviyesi 18 açık:
başlangıç **12/18 (%67)**, 95 bulgu. Kaçanlar: XXE, Django `SECRET_KEY`/`DEBUG` (registry'de kural yok),
`ImageMath.eval`, dosya üzerinden SSTI, MD5 reset token. Bugün eklenen `request-data-file-path` path traversal'ı buldu.
Düzeltmeler sonrası **17/18 (%94)**, 102 bulgu; kaybolan bulgu yok. Kalan: SSTI (veri şablon dosyasına yazılıp sonra
render ediliyor — fonksiyonlar arası akış). Kapsam dışı: HTML şablonundaki XSS (`|safe`), mantık açıkları.
Yan bulgu: mutlak hedef yolları yüzünden klasörlü `paths:` filtreleri hiç çalışmıyordu (düzeltildi).
LLM triage kalitesi bu turda ölçülmedi.

**Online ölçüm (şef oturumu, ayrı klon, `5c5f851`, `gemini-3.5-flash-lite`, `--jobs 1`):** 102 bulgu, 287k token,
$0.148, 26 dk. Tespit edilen 17 anahtar maddenin en iyi kararı: 12 `true_positive`, 3 `uncertain`, 2 `unverified`;
**hiçbiri `false_positive` değil.** `uncertain` 3'ü (Flask/Django `SECRET_KEY`, bulut anahtarları): 13 gömülü kimlik
bilgisi bulgusunun hepsinde LLM `true_positive` dedi ama kural 8 `source` istediği için düştü (gömülü sırrın kaynağı
yoktur — debug-mode ile aynı sınıf). `unverified` 2'si (JWT secret, XXE) ve toplam 10 bulgu: Gemini HTTP 503; 5xx yalnızca
1/2/4 sn bekleyip `Retry-After`'ı yok sayıyordu. Düzeltme: `fix/os-system-rule` (kimlik bilgisi istisnası `policy-9`,
5xx backoff).

**Online yeniden ölçüm (şef, `409767c`, `--no-cache`, 98 LLM çağrısı, 263k token, $0.135, 24 dk) — YAPILDI:**
anahtar maddelerde `true_positive` **12/17 → 16/17** (flask-secret, cloud-keys, django-secret `uncertain`→TP; jwt-secret
`unverified`→TP); hiçbir anahtar madde `false_positive` değil; tek kalan xxe `unverified` (API hatası, karar değil).
Tüm bulgular: TP 42→51, uncertain 48→33, FP 2→1 (kalan FP `pickle.dumps` — doğru). **Ancak `unverified` 10 → 17 arttı**
(8×503 + 9×429): 429'lar yeni ve backoff ile açıklanmıyor — aynı gün ücretsiz katmanda ikinci ~100 istekli çalıştırma,
büyük olasılıkla kota. Backoff değişikliği birim testli ama bu ölçüm `unverified` azalttığını **göstermiyor**.
Tekrarlamak için: farklı bir günde / faturalı kotada, `--jobs 1`.

## 2026-11-19 (6) — DVPWA benchmark (aiohttp, kasıtlı açıklı; cevap anahtarı `benchmarks/dvpwa.json`)

Commit `4a8f4a4`, `~/aegis-bench/dvpwa`, kod çalıştırılmadı. Kodda bulunabilir 5 madde (SQLi, MD5 parola,
`autoescape=False`, `Application(debug=True)`, `httponly=False` cookie); kapsam dışı: şablonlardaki XSS sink'leri,
CSRF (ara katman yorum satırında), oturum sabitleme / yetkilendirme / doğrulama (mantık), SQL/YAML dosyaları.

| Ölçüm | Önce | Sonra |
|---|---|---|
| Tespit (`--no-llm`) | 2/5 — kaçanların üçü de aiohttp'ye özgü (registry yalnızca Flask/Django) | **5/5** (3 aiohttp kuralı) |
| Online triage (`flash-lite`), anahtar maddelerde TP | 2/5 — MD5 parola, autoescape, cookie kural 8 ile `uncertain` | **5/5** (güvensiz ayar istisnası) |
| `unverified` / token | 6 / 101k (bütçe aşıldı): 9 vendor JS bulgusu, satır sayısıyla sınırlı bağlam → küçültülmüş tek satır yüzlerce KB | **0 / 57k** (bağlam karakter sınırı) |

PyGoat aynı kurallarla değişmedi (tespit 17/18, 102 bulgu). Vendor JS bulgularının 9'u da artık doğru FP.

## 2026-11-19 (7) — Vulpy benchmark (Flask, kasıtlı açıklı; cevap anahtarı `benchmarks/vulpy.json`)

Commit `5249cc8`, `~/aegis-bench/vulpy`, kod çalıştırılmadı, `--no-llm`. Anahtar yalnızca `bad/` (14 madde);
`good/` düzeltilmiş sürüm, yanlış alarm kontrolü için tarandı. Kapsam dışı: şablon XSS (`|safe`), CSRF, mantık
açıkları, `utils/` demo betikleri.

| Ölçüm | Önce | Sonra |
|---|---|---|
| `bad/` tespit | 6/14 (%43), 19 bulgu | **11/14 (%79)**, 33 bulgu (5 yeni kural) |
| `good/` bulgu | 10 | 23: +11 `set_trace_callback(print)` (kod `bad/` ile aynı, gerçek), +1 `set_cookie` Secure/HttpOnly yok (Fernet sahteciliği önler, çalınmayı değil; gerçek), +1 `cutpasswd.py` sabit `/tmp` kelime listesi (yardımcı betik, düşük etki) |
| PyGoat / DVPWA | 17/18 (102) / 5/5 (14) | 17/18 (104: +2 gerçek zayıf `random` OTP/API anahtarı) / 5/5 (14) |

PyGoat'taki 10 registry `secure-set-cookie` bulgusu yeni bundled kuralla aynı CWE ve aynı aralıkta → birleşti, kopya
yok. Kaçanlar: API anahtarının glob deseni olarak kullanılması (CWE-155) ve kullanıcı adının glob/yola eklenmesi
(istek → `authenticate(request)` parametresi, fonksiyonlar arası), seed betiklerindeki sabit parolalar (tuple listesi).

Qodo tur 1 (PR #13, 9 bulgu) sonrası, her tarama iki kez ve aynı sonuç: `bad/` 11/14, 35 bulgu (`/tmp` bulgusu artık
`Path(...)` kurulduğu satırda değil gerçek dosya işlemlerinde: `api_post.py` 26/29 ve `libapi.py` 22 — anahtardaki
konumlar buna göre genişletildi); `good/` 23 (değişmedi); PyGoat 17/18, 105 (+1 gerçek: `auth_failure_lab` 189,
ara değişken üzerinden imzasız base64 JSON oturum çerezi); DVPWA 5/5, 17.
Qodo tur 2 (4 kaçırma): Vulpy 11/14 (35, değişmedi), `good/` 23, PyGoat 17/18, 106 (+1 gerçek, düşük etki:
`challenge/views.py` 296, `gettempdir()` altında kullanıcı adıyla tahmin edilebilir kilit dosyası `"w"` ile açılıyor),
DVPWA 5/5, 17; her tarama iki kez, aynı.

## 2026-11-21 (8) — vulpy online triage ve `aegis_exposure` (v0.2.0 → `feat/exposure-metadata`)

`gemini-3.5-flash-lite`, `--jobs 1`, `--no-cache`; tek çalıştırma (model varyansı var). Anahtar maddelerde en iyi karar:

| | v0.2.0 | `aegis_exposure` sonrası |
|---|---|---|
| vulpy `bad/`: 11 bulunan maddede `true_positive` | 6 (5 `uncertain`, 0 FP) | **9** (2 `uncertain`, 0 FP) |
| vulpy `bad/`: tüm bulgular TP / uncertain | 7 / 25 | 23 / 8 |
| vulpy `good/`: tüm bulgular TP / uncertain / FP | 6 / 17 / 0 | 19 / 3 / 0 |
| vulpy `good/`: gerçek 2 FP (`libuser.py:61`, yalnızca sabitlerle çağrılan SQL) | 1 TP + 1 uncertain | **2 TP** (varyans: LLM parametreyi kaynak saydı) |
| DVPWA: anahtar maddelerde TP | 5/5 | 5/5 |

- v0.2.0'da `uncertain` kararlarının neredeyse hepsinde LLM `true_positive` demişti; kural 8 düşürmüştü. Etiketli kurallar
  (SQL iz loglama, `/tmp`, zayıf rastgele token) ve CWE-319 HTTP artık TP; `unsigned-session` (etiketsiz, kaynak gerekir)
  `uncertain` kaldı. `sqli-chpasswd` TP → uncertain: registry kuralı, değişiklik dışı (varyans).
- **Yanlış alarm ayıklama çözülmedi:** LLM yalnızca bir dosyanın bağlamını görüyor; fonksiyonun yalnızca sabitlerle
  çağrıldığını bilemiyor. Çağıranları bağlama eklemek ayrı bir iş (NEXT.md).
- Qodo turları sonrası (PR #15): SQL iz loglama ve `/tmp` okuma etiketten çıkarıldı (8 kural). vulpy `bad/` online yeniden
  (tek çalıştırma): **7/11** TP — `sql-trace-logging` beklendiği gibi `uncertain`; ayrıca `sqli-create`, `sqli-chpasswd`
  (registry kuralları, değişiklik dışı) bu çalıştırmada `uncertain`. Tek çalıştırmalık online ölçüm ±2 madde oynuyor:
  karar vermek için en az 3 çalıştırmanın ortalaması gerek (NEXT.md).

