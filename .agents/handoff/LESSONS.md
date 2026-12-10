# Dersler — harici incelemelerin bulduğu hatalar

Qodo (`qodo-code-review[bot]`) şimdiye kadar **101 bulgu** verdi (PR #1: 28, PR #2: 7, PR #3: 17, PR #5: 5, PR #6: 7 — biri yanlış alarm, PR #7: 0, PR #8: 1, PR #9: 7 — biri push öncesi iç incelemede de bulunmuştu, PR #10: 3, PR #12: 2 — ikisi de redaction (karesel PEM taraması, 40 karakterlik etiket sınırı), PR #13: 15, PR #15: 9). Hiçbirini
ruff/mypy/testler yakalamadı. Ayrıca 2026-11-30'da push öncesi **iç kod incelemesi** (3 inceleme ajanı) 2 kritik + 7 önemli hata buldu; onlar Qodo sayısına dahil değil, aşağıda `İ1–İ10` olarak. 2026-12-08'deki B2 düzeltme turunun (4 paket + entegrasyon; PR #20, 2026-12-09'da merge, bağımsız inceleme + 2 düzeltme turu dahil) dersleri "B2 turu" bölümünde; sahip kararları turunun (D-P4/5/6, `feat/owner-decisions`, 2026-12-09) dersleri "Sahip kararları turu" bölümünde. Bu hatalardan çıkan *türler* kontrol listesi olarak
[`.agents/skills/code-review/SKILL.md`](../skills/code-review/SKILL.md)'de; kod yazmadan ve push'tan
önce o listeyle diff'i incele.

## Süreç dersleri (agent'lar için)

1. **Qodo durumunu doğru oku.** Qodo özet yorumunu (*issue comment*) yerinde günceller; yeni bulgular
   birkaç dakika sonra gelebilir. "Temiz" demeden önce **inline review thread'lerinin**
   `isResolved` durumuna bak ve son Qodo yorumunun son commit'ten *sonra* olduğunu doğrula:
   ```bash
   gh api graphql -f query='query{repository(owner:"Spiritt11",name:"aegis-scanner"){pullRequest(number:<N>){reviewThreads(first:50){nodes{isResolved comments(first:1){nodes{createdAt body}}}}}}}'
   ```
   (2026-11-17'de bu yapılmadan "0 hata" denildi; 2 açık bulgu vardı.)
2. **Düzeltmeyi kanıtla.** Her bulgu için önce hatayı yeniden üreten test yaz, testin **eski kodda
   başarısız** olduğunu gör, sonra düzelt. Zamanlamaya bağlı testleri birkaç kez çalıştır (flaky olmasın).
3. **Kök nedeni düzelt, belirtiyi değil.** Pacer önce yanlış katmanda, sonra yanlış tasarımla
   (önceden slot ayırma) düzeltildi ve her seferinde Qodo yeni bulgu çıkardı. Eşzamanlı kod
   (kilit, event loop, iptal, sıralama) en çok hata çıkan alan; tasarımı baştan düşün.
4. **Her yeni seçenek için dokümanları güncelle:** `aegis.toml.example`, `docs/API.md`, `CHANGELOG.md`.
5. **Bir hatayı yeniden üretirken gerçek deponun kendisine karşı deneme.** 2026-12-09'da şef, hook'taki `GIT_DIR` sızıntısını
   yeniden üretmek için test takımını `GIT_DIR` gerçek depoyu gösterirken çalıştırdı; gerçek-git testleri gerçek depoya
   yazdı (5 sahte commit, sahte `base` etiketi, `core.bare=true`). Ortam değişkeni / yapılandırma ile bozulabilecek bir
   davranışı **atılabilir bir klonda** (`git clone --local` veya `mktemp -d` + `git init`) yeniden üret; deneme sonrası
   `git status`, `git tag`, `git config core.bare` ve dal uçlarına bak. Paylaşılan yapılandırmayı (`.git/config`) onarmak
   sahibinin onayını gerektirir (ajan yetkisi yok). Kalıcı düzeltme: `tests/conftest.py` autouse fixture'ı; kontrol listesi
   `code-review` SKILL.md madde 37.

## İç kod incelemesi (2026-11-30, `fix/review-findings`) — 59/100; 2 kritik + 7 önemli hata düzeltildi

Qodo değil, push öncesi 3 inceleme ajanı bulguladı (numaralar `İ` önekli: Qodo numaralandırmasından ayrı). Hiçbirini
ruff/mypy/testler yakalamadı. Düzeltilmeyenler: NEXT.md B2.

| # | Bulgu | Kök neden | Ders |
|---|---|---|---|
| İ1 (kritik) | `semgrep login` yokken parmak izi koddan bağımsız: Semgrep `extra.lines` yerine "requires login" döndürüyor | Harici aracın **yer tutucu** çıktısı gerçek kod sanıldı; parmak izi yalnızca kural + dosya + sıradan oluştu, bir bulgu eklenince baseline/audit/karar kayıtları başka koda kaydı | Kimlik/parmak izi üreten girdiyi **gerçek araç çıktısıyla** (araç yer tutucu döndürdüğü durumda da) test et; yer tutucuyu tanı, değeri kaynaktan sınırlı ve kök dışına çıkmadan yeniden hesapla |
| İ2 (kritik) | Yerel `.env`'den `LD_PRELOAD`, `HTTPS_PROXY`, `SSL_CERT_FILE` ortama giriyor | Güvenilmeyen kaynakta **deny-list**: yalnızca üç AEGIS anahtarı engellenmişti | Güvenilmeyen kaynaktan ortam değişkeni yüklerken allow-list (`AEGIS_*`); yok sayılanları yalnızca adıyla bildir |
| İ3 | 4xx yanıtı da yeniden deneniyor (yanlış anahtar/model: bulgu başına 4 istek, ~7 sn) | `raise_for_status()` her durumu `HTTPStatusError` yaptı, retry döngüsü hepsini yakaladı | Yalnızca geçici hataları yeniden dene (açık durum kümesi: 429/5xx **+ sağlayıcıya özgü 529**, taşıma hataları); 401/404/400 için "tek istek, bekleme yok" testi yaz |
| İ4 | Geçici rezervasyon çakışması bütçeyi kalıcı kilitliyor | `exceeded` bayrağı, diğer çağrıların rezervasyonlarıyla *projeksiyon* aşılınca da kalıcı kuruldu | Kalıcı bayrak yalnızca **gerçekleşmiş** harcamaya bağlanır; geçici durum yalnızca o çağrıyı reddeder (SKILL madde 4'ün somut örneği) |
| İ5 | `Infinity` / `1e999` token sayısı `OverflowError` ile taramayı çökertiyor, rezervasyon serbest kalmıyor | `int(float("inf"))` `OverflowError`; yalnızca `EnrichmentError` yakalanıyordu; serbest bırakma `finally`'de değildi | Dışarıdan gelen sayıyı tek yardımcıyla (`_optional_int`) oku: taşma → alan hatası, negatif/aşırı büyük reddedilir (madde 20'nin `int()` yüzü); kaynak bırakma her zaman `finally`'de |
| İ6 | `package.json` liste/`null`/aşırı iç içe olunca AttributeError/RecursionError; 2 MB `engines` her prompt'a giriyor | Taranan repo dosyası beklenen biçimde sanıldı; `except (OSError, ValueError)` dardı; uzunluk sınırı yoktu | Taranan repodan ayrıştırılan **her** yapının biçimini (tip, derinlik) doğrula, `RecursionError`'ı yakala, sonucu **redaksiyondan sonra** sınırla |
| İ7 | `severity_adjustment` nihai karardan bağımsız uygulanıyor (güven 0.2'lik "raise" medium'u high yapıyor) | Kapı (güven eşiği, kural 8) kararı `uncertain` yaptı ama ayrıştırılmış `raise`/`lower` olduğu gibi kaldı | Bir kapı kararı değiştirince aynı yanıttan türeyen **diğer alanları** da nihai karara göre hesapla (PR #3 tur 4 dersinin tekrarı); `policy-12` |
| İ8 | `aegis triage` istemci kurulamayınca exit 0 | `EnrichmentError.exit_code == 0` ("scan için ölümcül değil"); triage'ın tek ürünü LLM kararı | Bir hata türünün çıkış kodunu, **kullanıldığı komutun** ürününe göre değerlendir; ürün üretilmediyse sıfır dışı kodla çık |
| İ9 | Markdown raporu hiç redakte edilmiyor; `title`/`warnings` hiçbir biçimde | Redaksiyon biçim başına elle çağrılıyor ve alan listesi elle tutuluyordu | Redaksiyonu tek geçiş noktasına koy (`render_report` → redakte kopya); yeni biçim/alan unutamaz. Test: her biçim × her serbest metin alanı |
| İ10 | `aegis index rebuild` önce indeksi siliyor, sonra yazmayı deniyor (ChromaDB yok / kayıt yok / devre dışı); hata exit 0 | `clear()` ön koşul kontrolünden önceydi; ayrıca İ8'in aynısı | Yıkıcı adım **en sona**: önce yazılacakları hazırla ve ön koşulları (içe aktarma, kayıt var mı, etkin mi) denetle. Kalan sınır (clear sonrası yazma da başarısız olursa) NEXT.md B2'de |

Ek: P4'te bir düzeltme turu gerekti — İ10'un ilk düzeltmesi yalnızca "kayıt yok" durumunu kapatmıştı; ChromaDB'siz yol hâlâ önce
siliyordu ve exit 0 dönüyordu. Yıkıcı bir adımı düzeltirken **tüm başarısızlık nedenlerini** (eksik bağımlılık, boş girdi, devre dışı) say.

## B2 turu (2026-12-08, `fix/b2-bugs`) — 2026-11-30 incelemesinin düzeltilebilir bulguları, 4 paket + entegrasyon

Hatalar yeni değil (İ-incelemesinden), ama düzeltirken çıkan dersler aşağıda; yeni *türler* `code-review` SKILL.md madde 33–36'da.

| Konu | Kök neden | Ders |
|---|---|---|
| Ayraç etiketi regex'i `<\s*/?\s*untrusted_code\s*>` karesel | İki bitişik `\s*` (arada isteğe bağlı `/`): `<` + N boşlukta her `\s*` yeniden deniyor. Ölçüm: `"<" + " " * 40_000` ≈ 4,3 sn (5 000: 0,07 sn → 20 000: 1,09 sn → 40 000: 4,28 sn, karesel); düzeltilmiş `<\s*(?:/\s*)?untrusted_code\s*>` 400 000 boşlukta 0,009 sn | "Büyük/küçük harf ve iç boşluktan bağımsız eşle" diye regex'i genişletirken **boşluk kümelerini bitişik bırakma**; her genişletmeden sonra kötü girdiyle süre ölç (SKILL madde 23'ün somut örneği). Kendi yazdığın düzeltme de karesel olabilir |
| `--budget-usd -1` / `nan` / `inf`, `--jobs 0`, `--lang fr`, `scan.languages=["pyhton"]` sessizce geçiyordu | Aynı değer üç yoldan geliyordu (`aegis.toml` → pydantic, env → elle, CLI → `ScanRequest` alanı); yalnızca ilki doğrulanıyordu | **Dosya, ortam ve CLI aynı doğrulama yolundan geçer** (`_with_updates` + `apply_cli_overrides`). Request/DTO'ya ham bir kopya koyma: ikinci, doğrulanmamış yol olur. Entegrasyonda bu yüzden `ScanRequest.jobs/budget_*/lang` silindi |
| `--rules ./yanlis`, `scan README.md`, `scan.languages` yazım hatası: yeşil, boş sonuç | "Sessiz boş başarı" (SKILL 1) aynı hafta 4 farklı yerde tekrar etti (`--rules`, dil listesi, `--lang`, adıyla verilen dosya) | **Kullanıcının açıkça verdiği girdi yüksek sesle başarısız olur** (`ConfigError`/exit 2) ya da nedeniyle uyarı verir; yalnızca *varsayılan* girdi isteğe bağlıdır. Her yeni seçenek için "geçersiz değer" testi yaz |
| `scan` ve `triage` audit kaydını ayrı kuruyordu; `triage` `remediation` / `severity_adjustment` yazmıyordu | Kopyalanan blok ayrıştı; hata yalnızca *sonraki* bir `scan` önbellekten okuyunca görünüyordu | Bir kaydı üreten kod tek yerde olsun (`triage_batch.build_audit_record`); testte **her yazan yol × her alan** kontrol edilsin, yalnızca yazanın kendi testi yetmez |
| `--changed-only`: ASCII olmayan dosya adı atlanıyor, yeni (izlenmeyen) dosya atlanıyor | `git diff --name-only` insan biçimi: ASCII dışı adları `"\303\274..."` diye alıntılar; `git diff HEAD` izlenmeyenleri hiç listelemez | Harici aracın **makine biçimini** oku (`-z`, baytları `surrogateescape` ile çöz); aracın "değişen"/"listele" komutunun kapsamını kontrol et (izlenmeyen, yoksayılan). Kullanıcı değerini araca vermeden önce doğrula (`--baseline=-x` git seçeneği olurdu) |
| Analist kararı bir sonraki `scan`'de Chroma'da LLM kararıyla eziliyordu | Doküman kimliği `repo_id:fingerprint`; `upsert` sonuncuyu yazıyor | Otomatik yazım, insan kararının üstüne `upsert` ile **yazmadan önce** mevcut kaydı denetlemeli (SKILL 5'in somut örneği); hem yazma hem yeniden kurma (`rebuild`) yolunu ele al |
| `password = request.form["password"]` gibi kod `[REDACTED:SECRET]"password"]` olarak kesiliyordu | Ad bazlı desen değer kısmını da yutuyordu; secret'ı *okuyan* ifade secret'ın kendisi sanıldı | Maskele ama veri akışını bırak (SKILL 8): çağrı, indeks, öznitelik zinciri değer değildir. Aynı turda eksik tarafı da kapat (JSON/dict, `cfg["x"] = ...`, Basic auth) ve her desen için süre testi yaz |
| Pre-push hook'unda gerçek-git testleri gerçek depoyu bozdu (dal ucu ileri gitti, `core.bare=true`, sahte `base` etiketi) | git, hook'lara `GIT_DIR` (+ diğer `GIT_*`) verir; `GIT_DIR`, `git -C <tmp>`'yi ezer. Fixture sahte repoyu kendi deposunda `init`/`commit`/`tag` yaptı; `compute_repo_id` de gerçek `origin`'i okurdu | **Gerçek `git` çalıştıran her test `GIT_*` ortamını temizlemeli** (`tests/conftest.py` autouse fixture'ı, tek tanım); düzeltmeyi, `GIT_DIR` sahte bir depoyu gösterirken testi çalıştırıp o depo boş kalıyor mu diye doğrula. Böyle bir tekrarı **asla gerçek depoya karşı deneme**: atılabilir bir klonda dene. Üretim kodu git'in normal anlamını korur (kullanıcının kendi hook'unda `aegis` çalışabilir) |
| CI 3.11'de süre testi kırıldı (2,7 sn > 1,5 sn); algoritma doğrusaldı | Mutlak süre eşiği yorumlayıcıyı ölçüyor: 3.11'in regex motoru 3.15'ten birkaç kat yavaş (aynı girdi 0,46 sn vs 2,7 sn) | Karmaşıklık testi **ölçeklenmeyi** denetlemeli: n ve 4n'de süre ölç, oran doğrusal (≈4) ile karesel (≈16) arasında bir eşiği (8) aşarsa hata ver (`assert_linear_time` fixture'ı, tek tanım). Önce eski karesel kodla testin gerçekten kırıldığını gör |
| Eksik `END`'de BEGIN'den metnin sonuna kadar maskeleme, `if b"-----BEGIN ..." in data:` gibi koddan sonraki her şeyi (işaretli satır dahil) LLM bağlamından sildi | Bir sızıntıyı (gövde okunur kalıyordu) kapatırken en geniş maskeyi seçtim; "sızıntı yok" kontrol edildi, "bağlam duruyor" edilmedi | Maskeyi **yapının kendisine** daralt (işaretçi + hemen ardından gelen base64 gövde/başlık satırları, ilk başka satırda dur); kod gibi görünen çevreyi (aynı satırda işaretçiden sonra metin) korumayı da test et (SKILL 8'in diğer yüzü). Aşırı maskeleme bir gerilemedir |
| `index rebuild` tek bozuk `confidence` kaydında çöktü (`float("high")`, `float([...])`, `float(10**400)`); NaN indeks metadata'sına girdi | Aynı doğrulama `scan_pipeline`'da yazılmıştı ama başka bir katmanın (persistence) aynı veriyi okuyan koduna taşınmadı | Elle düzenlenebilir dosyadan okunan bir alanı **tek yardımcıyla** doğrula ve onu okuyan her yolda (önbellek, indeks, rapor) kullan; ortak yer alt katmanda (`persistence/audit.py`) olsun ki üst katmanı import etmesin |
| Entegrasyon: iki paket aynı kavramı ayrı tanımladı (`_has_rule_files` + sabit / `has_rule_files`; `request.jobs` / `config.triage.jobs`) | Paralel paketler birbirini görmeden aynı ihtiyacı çözdü; ayrı ayrı incelenince ikisi de "temiz" | **Paralel paketleri birleştirirken tekrar ara:** aynı sabit/yardımcıyı iki yerde tanımlayan, aynı değeri iki yoldan okuyan yerleri `grep` ile bul ve tek tanıma indir (ayrı commit). Birleşim sonrası **tam** lint + test; metin çakışması yoksa bile anlamsal çakışma olabilir |
| `rules list` / `rules validate` kendi `rglob`'unu kullandı (`sub.yml/` adlı dizin çöküyordu); `scan.languages=["python","go"]` reddi CHANGELOG'da "Fixed" altındaydı (PR #20 bağımsız incelemesi, küçük bulgular) | Tek bir keşif yineleyicisi (`iter_rule_files`) eklendi ama aynı işi yapan *diğer* çağıranlar (CLI komutları) taşınmadı; eskiden çalışan girdiyi reddeden doğrulama kullanıcıya göre bir davranış değişikliği | Yeni bir ortak yineleyici/yardımcı eklerken **tüm çağıranları `grep` ile bul** (`rglob`, `glob`, `iterdir`) ve hepsini ona taşı; eskiden kabul edilen girdiyi reddeden her doğrulamayı CHANGELOG'da "Changed"e yaz ("Fixed"e değil) |

## Sahip kararları turu (2026-12-09, `feat/owner-decisions`) — D-P5 + D-P6 + küçük düzeltmeler, 3 paket + entegrasyon

Yeni *tür*: `code-review` SKILL.md madde 38. Aşağıdakiler yalnızca bu turda ortaya çıkan, daha önce yazılmamış dersler.

| Konu | Kök neden | Ders |
|---|---|---|
| Rapor `.<rapor>.tmp` adlı sabit geçici dosyaya yazılıp yeniden adlandırılıyordu; repoya konmuş aynı adlı bir symlink yazmayı kök dışındaki bir dosyaya yönlendirebiliyordu (D-P6) | Geçici dosya adı tahmin edilebilirdi ve `write_text` symlink'i izler | Taranan repo içinde (ya da repo tarafından yazılabilir bir dizinde) **sabit adlı geçici dosya kullanma**: aynı dizinde rastgele adlı kardeş dosyayı `O_EXCL` ile aç, `os.replace` ile yerine koy; hedef yol kök içinde yazılmış ama symlink ile dışarı çıkıyorsa yazmadan önce reddet. Düzeltmeyi, planted symlink'li bir testle (eski kodda başarısız) kanıtla |
| Tasarım tuzağı (hata değil, D-P6'da reddedildi): kullanıcı durum dizinini repo başına ayırırken anahtar olarak mevcut `repo_id` (git remote hash'i) akla geliyordu; başka bir projenin remote'unu iddia eden bir repo o projenin önbelleğini okuyabilirdi | `.git/config` taranan repoya ait; "kimlik" sanılan değeri repo seçebiliyor | **Repo tarafından sağlanan bir değer** (git remote, `aegis.toml` yolu, `.env` anahtarı, dosya adı) güvenilir bir önbelleğin/deponun **anahtarı ya da adresi olamaz**; anahtar, repoyu gösteren kullanıcı tarafı bilgisinden (çözülmüş tarama kökü yolu) türetilir |
| Repo `aegis.toml`'unun `store.path`'i "kökün içinde kalsın" diye sınırlandı; yine de repo içine konmuş bir ChromaDB "benzer geçmiş kararlar" olarak istemi belirleyebiliyordu (şef, entegrasyonda yakaladı) | Sınır "dışarı çıkamaz" olarak tanımlandı; oysa kök saldırganın, **kök içi güvenli demek değil** | Bir ayarın değeri *okunan güvenilir durumun nerede olduğunu* belirliyorsa sınır "kök içinde" değil **"repo bunu hiç ayarlayamaz"** olmalı (`store.path`: `ConfigError`, güvenilir kaynaklardan — repo dışı config, gerçek ortam, `~/.config/aegis/.env` — gelir). Bir güven sınırını yazarken "izin verilen değerler" kümesini değil **kimin yazabildiğini** sor |
| Entegrasyon: `fix/cli-small`'in testi `aegis.cli.DecisionStore.stats`'ı patch'liyordu; D-P6 `cli.py`'dan o import'u kaldırınca iki test kırıldı (metin çakışması yoktu) | Test, sınıfı tüketenin modül yolundan (`aegis.cli.DecisionStore`) patch'ledi; başka bir paket import'u kaldırınca patch hedefi kayboldu | `monkeypatch.setattr`'ı **tanımlandığı yere** (`DecisionStore` sınıfı / `aegis.persistence`) yap; tüketicinin import'una bağlı hedef paralel paketlerde kırılgan. Entegrasyonda her birleştirmeden sonra **tam** test (SKILL madde 36) bunu yakaladı |

### Aynı tur — bağımsız incelemenin bulguları (2026-12-10, `feat/owner-decisions`)

Yeni *tür* maddeleri `code-review` SKILL.md madde 38 (kimlik, mutlak yol) ve 39 (harcamadan önce hedefi kanıtla).

| Konu | Kök neden | Ders |
|---|---|---|
| `--config "$PWD/aegis.toml"` ve `--output "$PWD/reports/x.md"` repo kısıtlamalarını atlatıyordu: kök fiziksel yol (`cwd().resolve()`), kullanıcı ise mantıksal `$PWD` / köke symlink / yeniden adlandırılmış bağlama noktası üzerinden yazdı (`/home` -> `/var/home`) | "Bu yol repoya mı ait?" kararı yolun **yazılış biçimine** (sözcük olarak `root` altında mı) bakıyordu; takma ad sözcük olarak dışarıdaydı, yani yol "kullanıcının kendi dosyası" sayıldı ve tüm repo kuralları atlandı | Bir güven kararını **kimlik** (çözülmüş yol) üzerinden ver, yazılış biçimi üzerinden değil: sözcük olarak içeride **ya da** üst dizinlerinden biri köke çözülüyorsa içeride; çözülemeyen yol kapalı tarafa (kısıtlamalar uygulanır) düşer. Aynı kararı veren **her** yerde tek yardımcı kullan (`load_config` ve `ReportTarget`). Testi gerçek bir symlink takma adıyla yaz (fiziksel yol zaten korunuyordu, test yalnızca takma adda başarısız olur) |
| Durum dizini yazılamayınca `PermissionError` traceback'i LLM harcamasından **sonra** çıktı; sonuçlar kayboldu (scan ve triage) | Dizin ilk yazmada (`append`) yaratılıyordu; pahalı adımdan önce hedef doğrulanmadı | **Ödeme yapan bir çalıştırma, sonuçlarını yazacağı hedefi ödemeden önce kanıtlar** (dizini yarat + gerçek bir geçici dosya yaz, `ConfigError`); sonradan tek bir yazma hatası (disk dolu) sonuçları atmaz: bir kez uyar, devam et. Testi hedefin yerine düz bir **dosya** koyarak yaz (root olarak da engeller) ve LLM çağrısı sayısının 0 olduğunu doğrula |
| `AEGIS_STORE_PATH` / kullanıcı config'inde göreli `store.path` taranan repoya çözülüyordu | Güvenilir kaynaktan gelen değer de çalışma dizinine göre yorumlanıyor; çalışma dizini taranan repodur | Güvenilir kaynaktan gelen **yolun da** mutlak olması gerekir (aksi halde güvenilmeyen cwd'ye çözülür); ama kullanıcının **mevcut** kurulumunu kırma: göreli değeri hata yerine **yok say**, güvenli varsayılana dön ve tek, sabit bir uyarı yaz (ayarı adlandır, değeri yazma); `~` gibi genişletmeleri yapmıyorsan söyle, sessizce göreli sayma. Yalnızca gerçekten güvenilmeyen kaynak (repo `aegis.toml`) sert hata kalır. Sert hata eklemeden önce kullanıcının gerçek ortamında (global `.env`) dogfood çalıştır: ilk sürüm sahibin kendi `.env`'ini kırdı |
| FP kanıt kapısı: alıntılanan aralığın yalnızca uç noktaları denetleniyordu; boş/yorum satırı "kanıt" sayıldı; prompt kuralı `kind`'ı kısıtlıyor, kapı kısıtlamıyordu; belgeler "`true_positive` ile aynı kontrol / model cümlesi tek başına yetmez" diyordu | Kapı ve prompt ayrı yerde, ayrı zamanda yazıldı; belge niyeti anlattı, kodun denetlediğini değil | Bir kuralı hem prompt'a hem koda yazıyorsan ikisinin **aynı kümeyi** kabul ettiğini testle bağla (`test_the_prompt_and_the_gate_agree_...`); belgede "kanıtlar/engeller" yerine kodun **gerçekte denetlediği** şeyi yaz (görünür kod satırı alıntılandı; satırın gerçekten zararsız kıldığı doğrulanmıyor) |

## Küçük işler turu (2026-12-11, `fix/small-tasks-v030`) — 3 paket + entegrasyon

Bu turda yalnızca yeni *türler*; paketlerin kendi düzeltme turları HISTORY.md 2026-12-11 (2)'de.

| Konu | Kök neden | Ders |
|---|---|---|
| `index rebuild` için koleksiyon takası (hazırlık koleksiyonu + yeniden adlandırma + eskiyi silme) her çalıştırmada diskte yetim HNSW segment dizini bıraktı (disk sınırsız büyür) ve açılamayan bozuk bir indeksi onaramadı | ChromaDB `delete_collection` yalnızca kaydı siler; koleksiyonun HNSW segment dizini diskte kalır. Takas aynı dizinde yapılınca eski dizin açılmak zorunda kaldı | **ChromaDB'de silmek diski boşaltmaz:** değiştirilecek indeksi koleksiyon düzeyinde değil **dizin düzeyinde** değiştir (kardeş dizine kur, `os.replace` ile takas et, eskiyi dizin olarak sil); eski dizini hiç açma. Aynı süreçte taşınan/silinen bir dizin için ChromaDB'nin `SharedSystemClient` önbelleği (yola göre) de temizlenmeli (`SharedSystemClient.clear_system_cache()`), yoksa aynı yola açılan yeni istemci taşınmış dosyaları okur/yazar |
| Maliyet tahmini önce "sağlayıcıyı model adından tahmin etme" diye istemciye bağlandı: OpenAI-uyumlu istemci yalnızca OpenAI + Gemini tablosuna baktı (Claude adları 1,00 yerine 6,00 olacakken varsayılana düştü, 6 kat düşük); düzeltilince Anthropic istemcisi yalnızca Anthropic tablosunda kaldı (arkasındaki `gpt-4o` / `gemini-3.1-pro` yine varsayılanda); üstüne `llama*`, `qwen*`, `mistral*`, `deepseek-r1:*` adları 0 sayılıyordu (Groq, Mistral API, DashScope ücret keser, USD bütçesi hiç dolmaz). Üç tur sürdü | `base_url` ile gösterilen bir vekil/geçit **her sağlayıcının modelini** sunabilir; istemci türü ya da "yerel görünen" bir ad bu kümeyi daraltmaz. Sağlayıcıya göre daraltmak vekiller yüzünden düşük tahmine yol açtı: **fiyat model adından gelmeli, tablo tek olmalı, yalnızca gerçekten yerel olan istemci (`provider = "ollama"`) 0 sayılmalı**, tabloda olmayan ad varsayılan orana düşmeli. Bütçe/güvenlik korumasında tahmin belirsizse muhafazakâr (yüksek) tarafa düş |
| Okunamayan kaynak uyarısı yalnızca rapor dosyasındaydı; `--format json` ya da `--output` kullananlar görmedi | Uyarı "raporda var" diye yeterli sayıldı | Kullanıcının **bakmadığı yere** yazılan uyarı uyarı değildir: karar gerektiren bir durumu stderr'e de yaz (stdout'a dokunmadan; `--quiet` altında da) |

## PR #15 (2026-11-21) — tur 1: 2 bulgu, ikisi de düzeltildi

| # | Bulgu | Kök neden | Ders |
|---|---|---|---|
| 92 | `/tmp` kuralı okuma işlemlerinde de "işaretli satır açığın kendisi" diyor | Etiket kural düzeyinde; kural yazma ve okumayı birlikte topluyordu | Etiket kuralın **her** eşleşmesi için doğru olmalı; değilse kuralı böl (yazma: etiketli, okuma: etiketsiz) |
| 93 | Kurulup hemen kaldırılan iz geri çağrısı da "loglama" sayılıyor | Kayıt satırı kanıt sayıldı, sonraki kaldırma görülmedi | Daraltırken yalnızca kesin zararsız durumu dışla (hemen sonraki ifade); arada sorgu varsa raporla — boşluk açığı gizler |

### PR #15 — tur 2: 6 bulgu, hepsi düzeltildi

| # | Bulgu | Kök neden | Ders |
|---|---|---|---|
| 94 | `os.open("/tmp/x", flags=os.O_CREAT)` hiçbir kurala düşmüyor | Yeni sink'te konumsal yol + anahtar kelimeli bayrak biçimi yok | Bir sink'i bölerken eski geniş sink'in kapsadığı **her** biçimi yeni kurallardan birine ata; eski kuralda yakalanan bir hedef yeni halde kaçmamalı |
| 95 | `os.open(p, os.O_RDONLY, dir_fd=fd)` ikisine de düşmüyor | Okuma deseni sonraki argümanlara izin vermiyordu | Sınıflandırma kuralı **tamamlayıcı** olmalı: yazma ∪ okuma = eski kapsam |
| 96 | `O_RDONLY \| O_CLOEXEC` yazma sayılıyor (etiketli) | Bayrak regex'i "tam olarak O_RDONLY" arıyordu | Bayrakları bileşik ifade olarak sınıflandır (yazma bayrağı var mı?), metin eşitliğiyle değil |
| 97 | `Path.open(encoding="utf-8")` kaçıyor | Varsayılan mod yalnızca argümansız çağrıda varsayıldı | "Mod yok" = başka argüman olabilir; `pattern-not` ile yalnızca mod argümanını dışla |
| 98 | Anahtar kelimeli `trace_callback=None` istisnayı atlıyor | İstisna yalnızca konumsal biçimde yazıldı | Madde 13 istisnalar için de geçerli |
| 99 | Kayıt satırı tek başına loglama kanıtı değil (tur 1 itirazı tekrar) | İki tur boyunca etiketi savunduk | Bir etiket/istisna **her** eşleşmede açığı kanıtlamıyorsa kaldır; daraltma yamaları yeni boşluklar açtı (98). Sonuç: kural etiketsiz, istisna da kaldırıldı |

### PR #15 — tur 3: 1 bulgu, düzeltildi

| # | Bulgu | Kök neden | Ders |
|---|---|---|---|
| 100 | `O_RDONLY \| flags` okuma sayılıyor; `flags` çalışma anında `O_CREAT` ekleyebilir | Okuma "görünür yazma bayrağı yok" diye tanımlandı (yasak listesi) | Güvenli tarafı **izin listesiyle** tanımla (bilinen salt-okunur birleşimler); bilinmeyen her parça riskli tarafa düşsün |

## Ölçümden çıkan dersler (2026-11-21, vulpy online)

- **Sezgiyi açık bilgiyle değiştir.** "İşaretli satır açığın kendisi" sınıfı dört kez CWE + kural adı sezgisiyle
  yamandı (debug → kimlik bilgisi → güvensiz ayar → loglama/`/tmp`/HTTP). Kalıcı çözüm, kuralı yazan kişinin bildiği
  bilgiyi kurala yazmak oldu (`metadata.aegis_exposure: flagged-line`); sezgi yalnızca metadata taşıyamayan registry
  kuralları için kaldı. Prompt'a koşullu bir satır eklerken sürüm örneğini (`_VERSION_PROBE`) o satırı içerecek şekilde
  güncelle (madde 10).
- **LLM tek başına fazla iyimser.** `uncertain` kararlarının neredeyse hepsinde LLM `true_positive` demişti; yanlış
  alarmlara da (`good/`) TP dedi. Kural 8 tek güvenlik ağı; gevşetirken yalnızca kanıtlanabilir sınıfları gevşet.

## Ölçümden çıkan dersler (2026-11-19, DVPWA)

- **"İşaretli satır açığın kendisi" sınıfı üçüncü kez yamalandı** (debug → kimlik bilgisi → güvensiz ayar). Her biri
  CWE + ad segmenti ile dar tutuldu, ama liste büyüyor. Kalıcı çözüm adayı: Aegis kurallarında
  `metadata.aegis_exposure: flagged-line` gibi açık bir işaret (NEXT.md). Yeni bir yanlış yapılandırma kuralı eklerken
  kural 8 istisnasına girip girmediğini **online ölçümle** kontrol et; `--no-llm` skoru bunu göstermez.
- **Önce maskele, sonra kes (PR #12, ajan_1 incelemesi, yayın öncesi yakalandı).** Bağlam kırpma `redact()`'tan
  *önce* çalışıyordu: pencere bir token'ın `ghp_` önekini ya da PEM `BEGIN` satırını kesince kalan kısım (36 karakter
  token, 10 satır anahtar gövdesi) LLM'e maskelenmeden gidiyordu. Metni kesen/kırpan/özetleyen her dönüşüm redaction'dan
  **sonra** gelmeli; çok satırlı maskeler satır sayısını korumalı (`redact_preserving_lines`). Aynı incelemede: Semgrep
  sütunları **bayt**tır (ASCII dışı metinde karakter indeksi değil); "üst sınır" yazan doküman gerçekten sert sınır
  olmalı; satır numarası üreten kod Semgrep gibi yalnızca `\n`'e göre bölmeli (`splitlines()` form feed'de de böler).
- **Girdi büyüyünce regex karmaşıklığı da önemli olur (PR #12, Qodo).** Redaction 200 satırlık bağlamdan bütün dosyaya
  taşınınca, zaten var olan iki süper-doğrusal desen (eşsiz PEM `BEGIN` için tembel `[\s\S]*?`, URL şemasında sınırsız
  `[A-Za-z0-9+.\-]*`) saldırgan dosyalarla saniyeler/dakikalar sürer hale geldi. Bir regex'i daha büyük, güvenilmeyen
  girdiye uygularken kötü girdiyle süresini ölç; tembel `.*?`/`[\s\S]*?` + sabit son ek ve kelime sınırında başlayan
  sınırsız tekrarlar adaydır. Ama **gereksiz sınır koyma**: PEM etiketine 40 karakter sınırı uzun etiketli gerçek
  anahtarları maskelemez hale getirdi (Qodo tur 2). Önce darboğazı ölç; yalnızca karesel olan kısmı değiştir ve yeni
  uygulamayı eskisiyle rastgele girdilerle karşılaştır.
- **Dış aracın paralelliği determinizmi bozabilir (2026-11-19, alias düzeltmesinin sonucu karşılaştırılırken bulundu).**
  Aynı kod, aynı kurallar: DVPWA'da Semgrep 15 ya da 16 bulgu, tek iş parçacığıyla her seferinde 17. Hata mesajı yok.
  "Önce/sonra aynı mı?" karşılaştırmasını yaparken **önce aynı girdiyi iki kez çalıştır**; fark yoksa değişikliğe bak.
- **Bir aracın iki yolu farklı davranabilir.** Semgrep tarayıcısı YAML takma adlarını kabul ediyor, doğrulayıcısı
  (`--validate`) etmiyor; `aegis rules validate --strict` aylarca (PR #6/#9'dan beri) bozuk kaldı çünkü hiçbir test
  çalıştırmıyordu. Kullanıcıya sunulan her komutun en az bir testi olmalı.
- **`.pyc` önbelleği uyarıları gizler.** `\s` kaçış uyarısı yalnızca kaynak derlenirken çıkar; test, modülleri
  kaynaktan `warnings=error` ile derlemeli.
- **Sayıyla sınırlamak boyutu sınırlamaz.** `max_context_lines=200` küçültülmüş bir dosyada tek satırda yüzlerce KB
  demekti; bütçe sessizce tükendi. LLM'e veya diske giden her girdiye karakter/bayt üst sınırı koy.

## PR #13 (2026-11-19) — tur 1: 9 bulgu, hepsi düzeltildi (Vulpy kuralları)

| # | Bulgu | Kök neden | Ders |
|---|---|---|---|
| 77 | `/tmp` kuralı `to_csv(path_or_buf=…)`, `os.makedirs(name=…)` gibi anahtar kelimeli hedefleri kaçırıyor | Sink'ler yalnızca konumsal (ve `open(file=)`) yazıldı | Madde 13 yine: her sink API'sinin **gerçek parametre adını** belgeden al (`name`, `path`, `fname`, `fp`, `excel_writer`) ve hedef dosyaya yaz |
| 78 | `pin = random.randint(1000, 9999)` kaçıyor | Ad listesi yalnızca web token'larını düşündü | Gizli değer kelime listesine PIN/kod gibi sayısal sırları da ekle; her yeni kelimeye bir benzer `# ok:` (`spinner`, `pinned_version`) |
| 79 | `sorted(xs, key=lambda _: random.random())` yanlış alarm | Anahtar kelime dalı `$TOKEN=key` bağladı; değerin çağrılabilir (lambda) olduğu düşünülmedi | Anahtar kelime **adı** değil değerin türü önemli: lambda değeri sır olamaz. `<... ...>` iç eşleşmesi `pattern-not` ile dışlanamaz; değerin metnine `metavariable-regex` (`^(?!lambda\b)`) uygula |
| 80 | `open("/tmp/" + name)`, `Path("/var/tmp/" + f)` kaçıyor | Regex `/tmp/`'den sonra literal içinde karakter istedi | Yol birleştirme literal'i böler; desen metni yerine **taint** ile kaynak (`/tmp` dizesi) → sink (dosya işlemi) izle |
| 81 | Ara değişken: `raw = b64decode(cookie); json.loads(raw)` kaçıyor | Sink tek iç içe ifadeydi | İki aşamalı akış için **taint etiketleri** (COOKIE → `requires` → DECODED → sink) Semgrep OSS'te çalışıyor |
| 82 | itsdangerous `loads()` / HMAC kontrolü sonrası decode yanlış alarm | Doğrulama sınırı modellenmedi | Sanitizer'ı ham çerez için değil **doğrulanmış sonuç** için yaz (`$S.loads/unsign`, `verify*`); `if not compare_digest: return` sonrası sink `pattern-not-inside`. Bilinen sınır: `if` aralığı `else:`'i de kapsar (`todoruleid`) |
| 83 | Yalnızca `Path("/tmp/x")` kurmak raporlanıyor | Kurucu sink sayıldı | Sink gerçek yan etki olmalı (aç/yaz/oluştur); nesne kurmak, `.exists()` değil. Bulgu kullanım satırına taşındı → anahtar konumları da güncellendi |
| 84 | `Path("/tmp") / name` ve `.joinpath()` sonrası `write_text` kaçıyor | Desen kalıbı bileşimi göremez | Taint `/`, `.joinpath()`, f-string ve modül seviyesi sabitten fonksiyon içine akıyor; `tempfile.*` sanitizer |
| 85 | `secure=app.config[...]` + `httponly=True` yanlış alarm | "İkisi de `True` değilse raporla" yazıldı | Ayar kuralında yalnızca **eksik** ya da **literal kapalı** (`False/0/None`) değeri raporla; yapılandırmadan gelen değer dağıtım kararıdır |

Ek: Bir kuralı desen → taint'e çevirirken bulgu satırı değişebilir (kurulum → kullanım); benchmark anahtarının konumlarını
gerçek işlem satırlarına göre güncelle ve skoru önce/sonra **aynı anahtarla** karşılaştır.

### PR #13 — tur 2: 4 bulgu, hepsi düzeltildi (hepsi kaçırılan açık)

Şef kararı: tarayıcıda kaçırılan açık, yanlış alarmdan kötüdür. Doğrulamayı ada ya da yakındaki bir kontrole
bakarak çıkarma; yalnızca açıkça modellenmiş doğrulayan API'lere güven.

| # | Bulgu | Kök neden | Ders |
|---|---|---|---|
| 86 | `codec.loads(raw)` ya da kimlik fonksiyonu `verify_cookie(x): return x` akışı gizliyor | Sanitizer **ada** göre yazıldı (`$S.loads`, `verify*`) | Sanitizer yalnızca kimliği kanıtlanmış API olmalı: `itsdangerous.$CLS(...)` kurucusuna bağlanan `.loads/.unsign` (zincir ya da aynı kapsamda atama). `loads_unsafe` doğrulamaz |
| 87 | `tempfile.*` sanitizer'ı `mktemp()`'i de temiz sayıyor | Tüm modül tek desenle aklandı | Sanitizer listesini API API yaz (mkstemp, mkdtemp, *TemporaryFile, TemporaryDirectory); güvensiz kardeşi (`mktemp`, `gettempdir`) **kaynak** yap |
| 88 | `if compare_digest(...)` istisnası `else:` dalını ve ilgisiz karşılaştırmaları da kapsıyor | Karşılaştırma payload'a bağlanamıyor; Semgrep `if` aralığı `else:`'i içeriyor | Bir kontrolü veriyle ilişkilendiremiyorsan istisna yazma; mesajda belgele ("analist yanlış alarmı olarak işaretle"). `todoruleid` ile kabul edilen sınır aslında kaçırılan açıktı |
| 89 | `if not compare_digest(...): return` sonrası her şey güvenilir sayılıyor | Aynı kök neden: başka bir başlığı karşılaştırıp çerezi ayrıştırmak da muaf | Erken çıkış kalıbı yalnızca "bir kontrol vardı" der, "bu veri doğrulandı" demez; negatif hedef olarak ilgisiz başlık karşılaştırması yaz |

### PR #13 — tur 3: 2 bulgu, ikisi de düzeltildi (hepsi kaçırılan açık)

| # | Bulgu | Kök neden | Ders |
|---|---|---|---|
| 90 | itsdangerous nesnesi kurulan değişken sonra başka nesneyle değiştirilince `.loads()` hâlâ doğrulanmış sayılıyor | `pattern-inside: $S = itsdangerous.$CLS(...) ...` yeniden atamayı görmüyor | Bir sanitizer'ı "daha önce şu atama vardı" kalıbına bağlama; değişkenin hâlâ o nesneyi gösterdiği kanıtlanamaz |
| 91 | İmza anahtarı `request.cookies`'ten gelince istemci kendi oturumunu imzalayabiliyor, kural yine güvenli sayıyor | Doğrulamanın *anahtar kaynağı* modellenmedi | Üç tur aynı sınıf (ad → `compare_digest` → itsdangerous): **doğrulamayı desenle kanıtlayamıyorsan sanitizer yazma.** Kural sanitizer'sız; doğru imzalı akış analist yanlış alarmı (mesajda yazıyor) |

## PR #10 (2026-11-18) — tur 1 (`409767c`): 2 bulgu, ikisi de düzeltildi

| # | Bulgu | Kök neden | Ders |
|---|---|---|---|
| 73 | 503 `Retry-After: <HTTP-date>` yok sayılıyor | Ayrıştırıcı yalnızca saniye biçimini biliyordu; 429→503 genişletilirken standardın tüm biçimlerine bakılmadı | Bir başlık/alanı yeni bir duruma açarken **spesifikasyondaki tüm biçimleri** (RFC 9110: saniye *ve* tarih) destekle |
| 76 (Qodo tur 2, `796df2d`) | Devasa saat dilimi farklı HTTP-date `Retry-After` isteği durduruyor | `parsedate_to_datetime` Python 3.12'de `OverflowError`, 3.13+'da `ValueError` atıyor; yalnızca `ValueError` yakalandı. Yerel Python 3.15 olduğu için yeniden üretilemedi | Standart kütüphane hata türleri **sürüme göre değişir**: CI matrisindeki en eski sürümde dene (`~/.local/share/uv/python`); testte hatayı sahte ayrıştırıcıyla her sürümde zorla |
| 75 (şef iç incelemesi, `07e2f49`) | `Retry-After: nan` bütün taramayı çökertiyor | `float("nan")` geçerli; `nan <= 0` False, `min(nan, 30)` nan → `asyncio.sleep(nan)` `ValueError`, `except` bloğunun içinden kaçıyor | Dışarıdan gelen sayıyı `float()` ile okurken **`math.isfinite`** kontrol et; `sleep`/zaman aşımına giden her değeri sınırla; hata bloğu içindeki çağrıların da hata atabileceğini unutma (madde 6, 7) |
| 74 | NEXT.md tamamlanan ölçümü hâlâ yapılacak gösteriyor; FIELD_TESTS tahmini yazıyor | Handoff, ölçüm bitmeden yazıldı ve sonuç gelince güncellenmedi | Bir sonuç beklenirken yazılan handoff satırını sonuç gelince **aynı PR'da** gerçek sayılarla değiştir |

## PR #9 (2026-11-18) — tur 1 (`74e7c31`): 6 bulgu, hepsi düzeltildi

| # | Bulgu | Kök neden | Ders |
|---|---|---|---|
| 66 | Ad regex'i alt dize eşliyor (`side_digest`, `footprint`) | Segment sınırı yok | İç inceleme bunu `74e7c31`'den önce yakalamıştı; Qodo aynı bulguyu eski sürüm için de verdi |
| 67 | `hashlib.new("md5").digest()` kaçıyor | `.hexdigest()` için eklenen biçimin `.digest()` eşi unutuldu | Bir desen ailesine yeni biçim eklerken **tüm kardeş biçimleri** (`hexdigest`/`digest`) birlikte ekle |
| 68 | `ImageMath.eval(expression="sabit")` yanlış alarm | Anahtar kelimeli sink eklendi, anahtar kelimeli **istisna** eklenmedi | Madde 13'ün tersi: her `pattern-not` istisnasının da anahtar kelimeli biçimi olmalı |
| 69 | `os.getenv("X", default="sabit")` kaçıyor | Yalnızca konumsal yedek değer | Madde 13: `default=` |
| 70 | `userAPIKey`, `userOTP` kaçıyor | camelCase alternatifi yalnızca `ApiKey` biçiminde | Ad segmentlerinde büyük harfli kısaltmaları da test et |
| 72 | `token2`, `userAPIKey2` kaçıyor (tur 2, `2ea6655`) | Segmentten sonra yalnızca `_`/büyük harf kabul edildi | Ad segmenti regex'inde rakam sonekini de düşün; elle yazılan regex'i her turda yeni varyantla genişletmek yerine varyant listesini baştan test et |
| 71 | STATE.md hem "devam" hem "tamamlandı" diyor | Kapsam bölümü güncellendi, özet satırı unutuldu | Kapsam kararı değişince STATE'in **tüm** özet satırlarını ara (`grep tamamlandı`) |

## PR #8 (2026-11-18) — tur 1: 1 bulgu, düzeltildi

| # | Bulgu | Kök neden | Ders |
|---|---|---|---|
| 65 | Kopya birleştirme `eval(a); exec(b)` gibi aynı satırdaki **ayrı** çağrılardan birini siliyor (güvenlik) | "Aynı CWE + çakışan satır" aynı şey olduğunun kanıtı sayıldı | Bulgu silen/birleştiren her mantık **aynı varlık** olduğunu kanıtlamalı (sütun dahil aralık içerme) ve yalnızca sorunun kaynağıyla sınırlı olmalı (bundled ↔ registry); "birleştirilmemeli" negatif testlerini yaz |

## PR #6 (2026-11-18) — tur 1: 5 bulgu (4 geçerli, 1 yanlış alarm)

| # | Bulgu | Kök neden | Ders |
|---|---|---|---|
| 58 | Yalnızca `info` bulgu varken LLM istemcisi yine kuruluyor; hata `info`'ları `unverified` yapıyor, `triage` rapor yazmadan düşüyor | Filtre istemci kurulumundan **sonra** eklendi | Yeni bir filtre, pahalı/başarısız olabilecek adımdan (istemci, ağ kontrolü) **önce** çalışmalı; hata dalı da yalnızca filtrelenmiş kümeyi etkilemeli |
| 59 | Statik route'taki varsayılanlı parametre (`def health(name="status")`) kaynak sayılıyor | Kaynak "her view parametresi" olarak yazıldı | Kaynak tanımı çerçevenin gerçek semantiğini izlemeli (Flask: varsayılansız parametre URL'den gelir); her kaynak için `# ok:` negatif hedefi yaz |
| 60 | `async def` view'leri kaçıyor | — | **Yanlış alarm:** Semgrep `def` deseni `async def`'i de eşler; async hedefler eski kuralla da eşleşti (kanıt olarak testte duruyor) |
| 61 | `send_file(path_or_file=p)` kaçıyor | Yine yalnızca konumsal sink | Madde 13 zaten listede ve yine kaçtı: yeni sink eklerken **her** sink için anahtar kelimeli biçimi hedef dosyaya yaz |
| 62 | `- id: x # not` biçimli kimlikler tanınmıyor | Elle yazılan regex geçerli YAML biçimlerini kapsamadı | Bir formatı elle ayrıştırıyorsan geçerli varyantları (yorum, tırnak) testle |

Ek: Semgrep `metavariable-regex` baştan sabitlenmiş eşleşme yapar (`re.match`); "içinde geçer" için `.*` ile başla.

### PR #6 — tur 2: 2 bulgu, ikisi de düzeltildi

| # | Bulgu | Kök neden | Ders |
|---|---|---|---|
| 63 | `@app.get(rule="/x/<n>")` route'ları kaçıyor | Decorator argümanı yalnızca konumsal yazıldı | Madde 13'ün decorator hâli: çerçevenin **anahtar kelimeli** decorator argümanlarını (`rule=`) da yaz |
| 64 | `def v(id, mode="x")` + `/items/<id>`: `mode` kaynak sayılıyor | "Route'ta herhangi bir değişken var" yaklaşıklaması, adı eşleştirmiyordu | Semgrep'te `$PARAM` URL değişkeniyle tam eşleştirilemiyor (`metavariable-pattern` bağlamaları dışarı taşımıyor, `comparison` string birleştirmeyi desteklemiyor). `str($PARAM) in str($URL)` en dar doğru yaklaşım; kalan sınırı kural yorumunda **belgele** |

Ek (2026-11-18, `fix/os-system-rule`): "sabit argümanlı çağrıyı hariç tut" için `pattern-not-inside: $F("...", ...)`
gibi **genel** bir istisna, sabit string alan *başka* bir çağrının içindeki bulguyu da siler
(`print("x", os.system(cmd))`). İstisnayı yalnızca hedef çağrının kendisine (`pattern-not: os.system("...")`) yaz.

Ek (2026-11-18, PyGoat benchmark): Aegis Semgrep'e **mutlak** hedef yolları veriyordu → kurallardaki klasör içeren
`paths:` filtreleri (`settings/*.py`, `tests/`) hiç uygulanmıyordu (bundled, repo ve registry kuralları). Ayrıca
`semgrep --test` `paths:` filtrelerini hiç uygulamaz — dosya adına bağlı kuralı gerçek bir taramayla test et.
Göreli hedeflere geçerken `--` ekle (`--config=x.py` adlı repo dosyası seçenek sayılmasın) ve config yollarını mutlak yap.

Ek (2026-11-18, PR #9 iç inceleme — ikinci Claude oturumu, push öncesi Qodo yerine): `weak-hash-token`'da ad regex'i
`.*(token|sid|otp|reset).*` alt dizeleri eşliyordu (`inside_digest`, `footprint`, `presets_hash`, `tokenizer_cache` →
yanlış alarm). Ad eşleştirmesini **segment** (snake_case/UPPER/camelCase sınırı) üzerinden yap; benzer görünen adlar
için `# ok:` hedefleri yaz (madde 17). Aynı incelemede: `SECRET_KEY = os.environ.get("X", "literal")` yedeği de gömülü anahtardır.

Ek: Sahibi saha reposunu sildikten sonra kural boş döndü ("Invalid scanning root") — boş sonucu regresyon sanmadan önce Semgrep `errors` alanına bak.

## PR #5 (2026-11-18) — tur 1: 5 bulgu, hepsi düzeltildi

| # | Bulgu | Kök neden | Ders |
|---|---|---|---|
| 53 | `open(file=p)` / `.save(dst=p)` kuralı atlatıyor | Sink desenleri yalnızca konumsal argüman | Yeni Semgrep kuralında her sink için **anahtar kelimeli** argüman biçimini de yaz ve test et |
| 54 | `files = request.files` takma adı / `getlist()[0]` kaynak değil | Kaynak her sözdizimi biçimi için ayrı elle yazıldı | Taint kuralında kaynağı **en üst nesne** yap (`flask.request.files`), yayılımı motora bırak |
| 55 | CWE-489 etiketli ilgisiz kural istisnadan yararlanıyor | İstisna yalnızca bir etikete (CWE) bağlandı | Güvenlik istisnası dar olmalı: etiket + kural kimliği gibi **birden fazla** koşul |
| 56 | `"40-45"` aralığı satır 42'yi kapsamıyor sayılıyor | Satır alanı sayı listesi olarak okundu | LLM'den gelen alanı ayrıştırırken **tüm geçerli biçimleri** (aralık, liste) kabul et |
| 57 | Debug düşürmesinde not "kaynak yok" diyor | Yeni dal eklendi, mesaj eski kaldı | Yeni bir karar dalı eklerken kullanıcıya gösterilen **gerekçe metnini** de ayır |

## PR #3 (2026-11-17) — tur 1: 7 bulgu, hepsi düzeltildi

| # | Bulgu | Kök neden | Ders |
|---|---|---|---|
| 1 | Prompt düzeltmesinden sonra eski şişkin kararlar önbellekten geliyor | Önbellek anahtarında prompt/politika sürümü yok; eski onay yeni `uncertain`'ı eziyordu | Davranışı değiştiren her önbellek, üreticinin **sürümünü** anahtara katmalı |
| 2 | Kaynak kanıtı olmadan `true_positive` geçiyor | Kural yalnızca prompt'ta istenmişti | LLM'e verilen talimat ≠ zorunluluk; kritik kuralı **kodda** uygula ve ölç |
| 3 | Vaka satırları sink'in bir altını gösteriyor | Doğrulama işaretçisi sink değil yakın bir satırdı | Test verisi de doğrulanmalı (yükleyicide `sink` kontrolü) |
| 4 | `--budget-usd -1` bütçeyi kapatıyor | CLI değeri doğrulanmadan `BudgetGuard`'a | Güvenlik/bütçe sınırı veren her girdi sınır kontrolü ister |
| 5 | Ölçüm Türkçe ayarında İngilizce prompt ölçüyor | `lang` geçirilmemiş | Ölçüm, üretimle **aynı** ayarlarla yapılmalı |
| 6 | Gemini maliyeti bütçeyi aşabilir | Sabit 70/30 karışım; çıktı ağırlıklı yanıtta düşük tahmin | Bütçe tahmini muhafazakâr (üst sınır) olmalı |
| 7 | STATE.md push sonrası yanlış | Anlık dal/PR durumu düz metin | Durum dosyası canlı kaynağa (`gh pr list`) yönlendirmeli |

### PR #3 — tur 2: 3 bulgu, hepsi düzeltildi

| # | Bulgu | Kök neden | Ders |
|---|---|---|---|
| 8 | Eski kararlar "benzer geçmiş kararlar" olarak yeni prompt'a sızıyor | Sürümleme yalnızca audit önbelleğine eklendi, ChromaDB'ye değil | Bir sürüm kuralı getirince **aynı veriyi tüketen her yolu** bul (audit + vektör deposu) |
| 9 | Başka dosyadan alıntılanan kaynak onaylıyor | Kontrol yalnızca satır numarasına bakıyordu | Kanıt doğrulaması tüm alanları (dosya + satır) kapsamalı |
| 10 | Şablon/şema/dil değişince sürüm değişmiyor | Yalnızca system prompt hash'lendi; dil anahtarda yoktu | Sürümü elle seçilen parçalardan değil, **tam render edilmiş çıktıdan** üret |

### PR #3 — tur 3: 3 bulgu, hepsi düzeltildi

| # | Bulgu | Kök neden | Ders |
|---|---|---|---|
| 11 | `other/app/views.py` alıntısı `app/views.py` bulgusunu onaylıyor | Dosya eşleşmesinde sonek kabul edildi | Kimlik karşılaştırmasında "yakın eşleşme" kabul etme; tam eşleşme + prompt'ta tam yolu göster |
| 12 | `aegis index rebuild` sonrası güncel kararlar kayboluyor | Yeni alan (`prompt_version`) yeniden inşa yoluna eklenmedi | Yeni bir alan eklerken o veriyi **yazan her yolu** da bul (upsert + rebuild) |
| 13 | `triage` komutu dili iki yerde "en" sabitliyor | Sürüm etiketi ile gerçek prompt dili ayrı yerlerden geliyordu | Aynı değeri iki yerde üretme; bir kez hesapla, her yere aynısını geçir |

### PR #3 — tur 4: 4 küçük bulgu (ölçüm aracı, güven değeri, CHANGELOG), hepsi düzeltildi
Ders: bir kararı değiştiren kod, o kararla birlikte gösterilen **diğer alanları** da (güven değeri) tutarlı tutmalı.

Ek ders: (2)'nin ilk hâli yanlış yapılandırma türü gerçek bir açığı düşürdü; **ölçüm olmasa fark edilmezdi.**

## PR #2 (2026-11-17) — 7 bulgu, hepsi düzeltildi

| # | Önem | Bulgu | Kök neden | Düzeltme |
|---|---|---|---|---|
| 1 | High | Açıkça verilen test dosyası/dizini sessizce boş taranıyor | Varsayılan test desenleri açık hedeflere de uygulanıyordu | `1594ea8` — desenler yalnızca dizin gezilirken keşfedilen dosyalara |
| 2 | Medium | Bozuk JSON sonrası retry ve HTTP retry'ları hız sınırını atlıyor | Pacer bulgu başına bir kez, `triage_finding`'den önce | `1594ea8` — pacer HTTP gönderim noktasına taşındı |
| 3 | Medium | Bütçe bitince kalan bulgular boşuna sıra bekliyor | Pacer bütçe kontrolünden önce | `1594ea8` — (2 ile birlikte çözüldü) |
| 4 | Medium | Aynı istemci ikinci `asyncio.run`'da `RuntimeError` | `asyncio.Lock` ilk event loop'a bağlanıyor | `e6b6c68` — `threading.Lock`, await boyunca tutulmuyor |
| 5 | Medium | Pre-push hook semgrep venv'deyse dogfood'u atlıyor ve geçiyor | Sadece PATH'e bakılıyordu; yoksa "başarılı" sayılıyordu | `e6b6c68` — önce `.venv/bin`, yoksa push durur |
| 6 | Medium | İstekler yine de ardışık patlama halinde gidebiliyor | Slot önceden ayrılıp kilit gönderimden önce bırakılıyordu | `53e56a2` — gerçek gönderim zamanına göre kabul |
| 7 | Medium | İptal edilen istekler sonraki taramaları geciktiriyor | İptal edilen slot geri verilmiyordu | `53e56a2` — rezervasyon yok, iptal iz bırakmaz |

## PR #1 (2026-11-15, tüm kod tabanı incelemesi) — 28 bulgu, hepsi `b063e7a`'da düzeltildi

Başlıklar (Qodo'nun ifadesiyle):
1. The self-scan fails without local rules
2. Unquoted secrets reach the LLM
3. Repository text can steer LLM verdicts
4. JSON reports expose matched credentials
5. Scanner errors disappear from scan results
6. A committed audit file can hide critical findings
7. Rendered reports can load remote images
8. Excluded trees still consume scan memory
9. Offline scans can still send metrics
10. Shared stores lose repository decisions
11. Interrupted triage can destroy its report
12. Malformed reports crash triage
13. A cached scan can drop a severity raise
14. Changed-only scans skip every file in a subdirectory
15. A symlink inside a scanned folder crashes the scan
16. One analyst decision silences duplicate findings
17. Parallel triage can overspend the LLM budget
18. API keys placed in .env are silently ignored
19. A malformed LLM response crashes the scan
20. The configured report output path is never used
21. Report writes can overwrite other files
22. Duplicate findings can swap decisions
23. Analyst confirmations are ignored by later scans
24. Temporary reservations stop later triage
25. Informational Semgrep messages abort the whole scan
26. A bad audit line breaks every cached scan
27. A scanned repo's .env can intercept LLM traffic
28. Over-eager redaction blinds the LLM to data flow

(21–28 Qodo özet yorumunda ayrı numaralandırılmıştı; burada tek listede birleştirildi.)

## Bu bulgular ileride ne işe yarar
Düzeltme öncesi commit'ler (`a271b98` ve öncesi → PR #1; `0398454`, `a2d1bb7`, `e6b6c68` → PR #2)
ve bu başlıklar, olası `aegis review` modu için hazır bir **benchmark**'tır (DECISIONS.md D-P1).
