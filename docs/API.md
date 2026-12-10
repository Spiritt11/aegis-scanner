# API — Aegis Scanner

| Alan | Değer |
|---|---|
| Sürüm | 0.1 |
| Durum | Onaylandı — Faz 2 uygulamasına hazır |
| API tipi | **CLI + dosya sözleşmeleri** (HTTP sunucusu yok) |

> Aegis'in "API"si iki sözleşmeden oluşur:
> 1. **CLI arayüzü** — kullanıcı ve CI'ın gördüğü yüz
> 2. **Çıktı şemaları** — `json`, `sarif`, `md` dosya formatları; entegrasyon noktası
>
> HTTP/REST API **MVP kapsamında değil** (PRD §4.2). CLI çıktısı sabit olduğu için
> ileride bir sunucu bunun üzerine inşa edilebilir.

---

## 1. CLI komutları

```text
aegis scan    <path>...   [seçenekler]   # tarama
aegis triage  [seçenekler]               # yalnızca LLM triyajı (mevcut rapor üzerinde; `--output`/rapor yolu `scan --output` ile aynı symlink kuralına tabidir)
aegis rules   list|validate              # kural envanteri
aegis index   rebuild|clear|stats        # ChromaDB yönetimi (çalışma dizininin durum dizini)
aegis audit   prune --before DATE        # audit log temizliği (`--audit-dir DIR`; varsayılan: çalışma dizininin durum dizini)
aegis config  show|validate              # yapılandırma
aegis version                            # sürüm + araç sürümleri
```

### 1.1 `aegis scan`

| Seçenek | Tip | Varsayılan | Açıklama |
|---|---|---|---|
| `<path>...` | yol(lar) | `.` | Taranacak dizin/dosyalar |
| `--config` | yol | `aegis.toml` | Yapılandırma dosyası. Tarama kökünün (çalışma dizininin) **içinde** duran dosya taranan reponundur ve güvenilmez sayılır (aşağıda, §5); kökün dışındaki dosya kullanıcınındır |
| `--format` | `json`\|`sarif`\|`md` | `md` | Rapor formatı (tekrarlanabilir) |
| `--output` | yol | stdout / `reports/` | Çıktı hedefi. Tarama kökünün **içinde** yazılmış bir yol, bir symlink ile kökün dışına çıkıyorsa (`reports -> ~/.ssh`) yazma reddedilir (exit 2, tarama başlamaz); kökün dışındaki açık yol kullanıcının seçimidir ve serbesttir |
| `--fail-on` | `none`\|`low`\|`medium`\|`high`\|`critical` | `none` | Eşik aşılırsa exit 1 |
| `--no-llm` | bayrak | kapalı | LLM katmanını tamamen atla |
| `--offline` | bayrak | kapalı | Tüm ağ çağrılarını kapat (`--no-llm`'i içerir) |
| `--baseline` | git ref | — | Yalnızca bu ref'e göre yeni/değişen bulgular |
| `--changed-only` | bayrak | kapalı | Yalnızca `HEAD`'e göre değişmiş dosyalar; izlenmeyen (ve `.gitignore`'da olmayan) yeni dosyalar ile ASCII olmayan adlı dosyalar dahil |
| `--rules` | yol | `rules/` | Semgrep kural dosyası (`*.yml`/`*.yaml`) ya da kural dosyası içeren dizin. **Açıkça verilen yol yoksa ya da kural dosyası içermiyorsa tarama başlamaz (exit 2).** Verilmezse `scan.rules_dir` (`rules/`) denenir; o dizin hedefte yoksa ya da kural dosyası içermiyorsa (ör. ilgisiz bir kod paketi) kullanılmaz (varsa raporda uyarı olarak yazılır) ve (ağ açıksa) `--config auto` + Aegis'in kendi kuralları çalışır; çevrimdışı modda yerel kural zorunludur |
| `--exclude-tests` / `--include-tests` | bayrak | `scan.exclude_tests` (`true`) | Dizin taramasında bulunan test dosyalarını hariç tut / dahil et. Açıkça verilen test dosyası/dizini her zaman taranır |
| `--jobs` | int (1–32) | `triage.jobs` (`2`) | LLM eşzamanlılık üst sınırı; aralık dışı → exit 2 |
| `--budget-usd` | float (>= 0) | `budget.usd` (`0.25`) | LLM maliyet bütçesi. **`0` = sınırsız** |
| `--budget-tokens` | int (>= 0) | `budget.tokens` (`100000`) | LLM token bütçesi. **`0` = sınırsız** |
| `--lang` | `en`\|`tr` | `triage.lang` (`en`) | Triyaj açıklamalarının dili; başka değer → exit 2 |
| `--quiet` / `-q` | bayrak | kapalı | Yalnızca rapor, ilerleme yok |
| `--verbose` / `-v` | bayrak | kapalı | Ayrıntılı log (secret'lar redakte) |

#### Çıkış kodları

| Kod | Anlam | CI davranışı |
|---|---|---|
| `0` | Tarama tamam, `--fail-on` eşiği aşılmadı | Geçti |
| `1` | `--fail-on` eşiği aşıldı | Kapı kapandı |
| `2` | Kullanıcı/yapılandırma hatası (`ConfigError`, `TargetError`) | Hatalı kullanım |
| `3` | Tarayıcı hatası (`ScannerError` — Semgrep yok/timeout) | Altyapı hatası |
| `130` | Kullanıcı iptali (Ctrl-C) | İptal |

> `0` ile `1` ayrımı CI için kritiktir. `2`/`3` **asla** "temiz" sayılmaz.

**Sayısal seçeneklerin doğrulaması.** `--jobs`, `--budget-usd` ve `--budget-tokens` değerleri
`aegis.toml` ile **aynı** kurallardan geçer (CLI bayrağı > `aegis.toml` > varsayılan): `--jobs`
1–32 dışındaysa, bütçe negatif / `NaN` / `inf` ise veya `--lang` `en`/`tr` değilse tarama başlamaz
ve exit `2` döner.

**Hedef çözümleme.** Adıyla verilen bir dosya bir filtreye takılırsa (desteklenmeyen uzantı,
`scan.exclude` kalıbı, `--exclude-vendor`, `--changed-only` / `--baseline`; açıkça verilen test
dosyaları zaten taranır) neden raporda uyarı olarak yazılır; bir dizinin içinde bulunan dosyalar
gürültü olmasın diye sessizce elenir. Hedeflerden hiç dosya kalmazsa ek olarak "Hiçbir dosya
taranmadı" uyarısı yazılır (çıkış kodu değişmez). `--baseline` değeri boş olamaz ve `-` ile
başlayamaz (git seçeneği sayılırdı; exit 2).

**Rapor dosyası.** `--output` (ve `aegis triage` çıktısı) hedefin yanındaki rastgele adlı bir geçici
dosyaya (`.<ad>.<16 küçük hex>.tmp`) yazılır ve yerine `rename` edilir. İşlem `SIGKILL` ile ölürse bu
dosya kalır; aynı hedefe bir sonraki **başarılı** yazma, yalnızca hedefin kendi dizininde (özyinelemesiz),
adı bu desenle **birebir** eşleşen, **normal dosya** (symlink/dizin değil; symlink izlenmez) ve değişiklik
zamanı **en az 1 saat önce** olan artıkları siler (eşzamanlı başka bir çalıştırmanın dosyasına dokunulmaz).
Temizlik en iyi çabadır: bir `OSError` raporun yazılmasını asla bozmaz.

**Bütçe `0` = sınırsız.** `--budget-usd 0` / `--budget-tokens 0` (veya `budget.usd = 0` /
`budget.tokens = 0`) "harcama yok" demek **değildir**: ilgili sınır hiç uygulanmaz (`BudgetGuard`).
LLM'e hiç harcama yapmamak için `--no-llm` (veya `--offline`) kullanın.

---

## 2. `Finding` şeması (v1)

Tüm çıktı formatları bu nesneden türetilir. `docs/ARCHITECTURE.md` §5.1 sıralamasına uyar.

```json
{
  "schema_version": "1",
  "fingerprint": "sha256:ab12cd34...",
  "rule_id": "python.lang.security.audit.sqli",
  "title": "SQL injection via f-string",
  "severity": "high",
  "cwe": "CWE-89",
  "owasp": "A03:2021",
  "exposure": null,
  "language": "python",
  "location": {
    "file": "app/db.py",
    "start_line": 51,
    "end_line": 51,
    "start_col": 12,
    "end_col": 48
  },
  "evidence": [
    {"kind": "source", "file": "app/api.py", "lines": "42-45",
     "snippet": "user_id = request.args['id']"},
    {"kind": "sink", "file": "app/db.py", "lines": "51",
     "snippet": "cursor.execute(f\"...{user_id}\")"}
  ],
  "message": "User input flows into SQL query without parameterization.",
  "triage": {
    "status": "triaged",
    "verdict": "true_positive",
    "confidence": 0.82,
    "severity_adjustment": "keep",
    "rationale": "Kullanıcı girdisi doğrudan f-string ile sorguya ekleniyor; parametreli sorgu yok.",
    "remediation": "Parametreli sorgu kullanın: cursor.execute(sql, (user_id,))",
    "model_id": "gpt-4o-mini",
    "schema_ok": true
  },
  "metadata": {
    "semgrep_version": "1.60.0",
    "scanned_at": "2026-11-14T21:40:00Z",
    "repo_id": "sha256:77aa...",
    "source": "semgrep"
  }
}
```

### 2.1 `triage.status` değerleri

| Değer | Anlam | Ne zaman |
|---|---|---|
| `triaged` | LLM karar verdi ve şema geçerli | Normal |
| `skipped` | LLM hiç çalışmadı | `--no-llm`, `--offline`, bütçe öncesi durum |
| `unverified` | LLM denendi ama doğrulanamadı | Şema ihlali, API hatası, bütçe aşımı; kaynak bağlamı boşsa (dosya yok/okunamıyor) LLM hiç çağrılmaz ve `rationale` "LLM çağrılmadı" der |

Kaynak bağlamı okunamadığı için `unverified` olan bulgular için `scan` ve `triage`, raporun `warnings`
listesine **tek** bir sabit uyarı ekler: `N bulgunun kaynak kodu okunamadı; bu bulgular doğrulanamadı
(dosya taşınmış/silinmiş olabilir ya da komut tarama kökünden çalıştırılmamış).` Metin nedeni varsaymaz:
bağlam, `aegis triage rapor.json`'u taramanın yapıldığı dizinden başka bir yerde çalıştırmaktan, taramadan
sonra silinen ya da kök dışına çıkan bir dosyadan veya dosya sonunu aşan bir satırdan da boş kalabilir.
`N` yalnızca sayıdır (dosya yolu ya da kod içermez); `N = 0` ise uyarı yoktur, `--no-llm`/`--offline`
çıktısı değişmez. Rapor tekrar triyajlanırsa önceki çalıştırmanın bu uyarısı yeni sayıyla değiştirilir;
triyajlanacak bulgu kalmadıysa silinir. Bu uyarı raporda durur ve ayrıca (başka hiçbir uyarı değil)
stderr'e `Uyarı: ...` olarak **bir kez** yazılır: `--quiet` ile de, stdout'a hiç dokunmadan
(`aegis scan --format json` çıktısı bozulmaz; `aegis triage --fingerprint` analist kararı bu satırı
yazmaz). Elle düzenlenmiş bir raporda `warnings` bir liste değilse `triage` LLM'e hiç gitmeden exit `2` ile
durur; listedeki metin olmayan öğeler yok sayılır.

`severity` alanı **her zaman Semgrep'in verdiği değerdir**. LLM'in ayarı
`triage.severity_adjustment` içinde ayrı tutulur ve raporlamada "etkin önem" hesaplanır.
**LLM asla `high`/`critical` bulguyu düşüremez** (`lower` isteği yok sayılır ve loglanır).
**LLM `high`/`critical` bulguyu `false_positive` ile bastıramaz**: verdict `uncertain` olur;
yalnızca analist override'ı (`model_id: "analyst"`) bu bulguları `--fail-on` dışında bırakır.
**medium/low bulgu için LLM `false_positive`'i de kanıtsız kabul edilmez:** yanıt, bulgunun kendi dosyasında ve
bağlamda görünen, boş ya da yorum olmayan bir kod satırını (zararsız kılan temizleme/koruma satırı) gösteren en az bir
`evidence` öğesi taşımalıdır (`kind` serbest; `"40-45"` gibi bir aralık o satırı kapsıyorsa yeter); taşımıyorsa verdict
`uncertain` olur ve bulgu `--fail-on`'da sayılmaya devam eder (`policy-13`). Kapı satırın görünür bir kod satırı
olduğunu denetler, bulguyu gerçekten zararsız kıldığını doğrulamaz.

`exposure` (isteğe bağlı, eklendi 2026-11-21): kuralın `metadata.aegis_exposure: flagged-line` bildirdiği bulgularda
`"flagged-line"`, yani işaretli satırın kendisi zayıflıktır (parolaları loglayan iz geri çağrısı, `/tmp` yolu, zayıf
rastgelelik, güvensiz ayar). Triage kural 8'de ayrı bir saldırgan kaynağı istemez; işaretli satırı gösteren kanıt
yeterlidir. Alan hiçbir bulguyu bastırmaz veya düşürmez; yalnızca doğrulanmış bir `true_positive`'in kalmasına izin
verir. Diğer bulgularda `null`. Eski raporlarda yoksa `null` sayılır.

### 2.2 Şema garantileri

| Garanti | Doğrulama |
|---|---|
| `fingerprint` deterministik | Aynı girdi → aynı değer; unit test |
| Sıralama kararlı | `(file, start_line, rule_id, fingerprint)` |
| `triage` alanı her zaman var | `null` yerine `status: "skipped"` |
| Secret içermez | `redact()` + test |
| `schema_version` taşır | Rapor uyumluluğu |

---

## 3. Rapor formatları

### 3.1 `json` — makine entegrasyonu

```json
{
  "schema_version": "1",
  "tool": {"name": "aegis", "version": "0.2.0"},
  "run": {
    "started_at": "2026-11-14T21:39:00Z",
    "duration_ms": 8123,
    "target": ".",
    "mode": "online",
    "semgrep_version": "1.60.0",
    "llm_model": "gpt-4o-mini",
    "budget": {"tokens_used": 18400, "cost_usd": 0.0071, "exceeded": false}
  },
  "summary": {
    "total": 7,
    "by_severity": {"critical": 0, "high": 2, "medium": 3, "low": 2},
    "by_verdict": {"true_positive": 4, "false_positive": 2, "uncertain": 1, "skipped": 0}
  },
  "findings": [ /* Finding[] */ ],
  "warnings": ["app/legacy.py: dosya 2 MB sınırını aştı, atlandı"]
}
```

### 3.2 `sarif` — GitHub Code Scanning

SARIF 2.1.0. Eşleme:

| Finding | SARIF |
|---|---|
| `rule_id` | `runs[0].tool.driver.rules[].id` |
| `severity: high` | `level: "error"` |
| `severity: medium` | `level: "warning"` |
| `severity: low` | `level: "note"` |
| `location` | `physicalLocation.region` |
| `fingerprint` | `partialFingerprints.primaryLocationLineHash` |
| `triage.rationale` | `message.text` sonuna eklenir (opsiyonel, `--format sarif` ile) |

`--fail-on` değerinden bağımsız olarak SARIF her zaman tüm bulguları içerir; kapı kararı
exit code ile verilir.

### 3.3 `md` — insan okunur

Bölümler: Özet tablo → Öncelikli bulgular (etkin önem sırasıyla) → FP olarak işaretlenenler
(katlanmış) → Çalıştırma metadata'sı. Her bulgu için kural, konum, kanıt, gerekçe, düzeltme.

**Markdown kaçışı zorunlu:** Taranan koddan gelen metin `|`, `` ` ``, `#`, `<` karakterleri
kaçışlanarak yazılır — aksi halde rapor yapısı bozulur veya HTML enjeksiyonu olur.

---

## 4. LLM sözleşmesi (iç API)

`enrich/llm.py` adaptörünün sağlayıcı-bağımsız yüzü:

```python
class LLMClient(Protocol):
    model_id: str
    async def complete_json(
        self,
        system: str,
        user: str,
        schema: dict[str, Any],
        max_tokens: int = 1500,
    ) -> LLMResult: ...
```

| Davranış | Kural |
|---|---|
| Temperature | `0` (sabit) |
| Çıktı | Yalnızca JSON; prompt bunu dayatır |
| Doğrulama | `schema` ile pydantic doğrulaması; başarısızsa 1 retry |
| Timeout | 30 sn; 2 retry (üstel geri çekilme) |
| Rate limit | `--jobs` semaforu + `triage.request_delay_sec` ile her HTTP isteği (retry'lar dahil) arasında asgari aralık |
| Maliyet | `BudgetGuard` her çağrı öncesi kontrol eder. Çağrı başına USD tahmini **model adından** hesaplanır (OpenAI, Gemini ve Anthropic fiyat tabloları); `base_url` ile verilen bir proxy ya da geçit, hangi API biçimini konuşursa konuşsun herhangi bir sağlayıcının modelini sunabilir, bu yüzden `openai` ve `anthropic` istemcileri aynı tabloyu kullanır. **Yalnızca `ollama` istemcisi her zaman 0'dır.** Tabloda olmayan model, adı yerel görünse de (`llama*`, `mistral*`, `qwen*`...) sabit varsayılan oranı (1 USD / 1M token) alır: güvenli yönde fazla tahmindir. Yerel bir vLLM ya da LM Studio için `provider = "ollama"` kullanın (OpenAI-uyumlu uç; adresi `AEGIS_LLM_BASE_URL` ile verin) ya da USD bütçesini yükseltin |
| Secret | API key yalnızca `AEGIS_LLM_API_KEY` |

Desteklenen sağlayıcılar (adaptör): `openai` (varsayılan, OpenAI-compatible base URL alır),
`anthropic`, `ollama` (yerel). Sağlayıcı `AEGIS_LLM_PROVIDER` ile seçilir.

---

## 5. Yapılandırma dosyası (`aegis.toml`)

```toml
[schema]
version = 1

[scan]
targets = ["src"]
exclude = ["tests/fixtures", "**/node_modules/**"]
max_file_size_kb = 512
languages = ["python", "javascript", "typescript"]   # boş olamaz; yalnızca bu üçü, başka değer ConfigError
rules_dir = "rules"
exclude_tests = true          # testler varsayılan olarak hariç; açıkça verilen test hedefleri yine taranır

[report]
format = "md"
output = "reports/aegis"
include_false_positives = false

[triage]
enabled = true
provider = "openai"            # openai | anthropic | ollama
model = "gpt-4o-mini"          # raporda kaydedilir
max_context_lines = 200
jobs = 4                       # 1-32; aralık dışı değer ConfigError
min_confidence = 0.6           # altında "uncertain"
request_delay_sec = 0.5        # her LLM HTTP isteği (retry'lar dahil) arası asgari bekleme

[budget]                       # >= 0 ve sonlu olmalı (negatif / NaN / inf -> ConfigError)
usd = 0.25                     # 0 = SINIRSIZ ("harcama yok" değil; LLM'siz çalışmak için --no-llm)
tokens = 100000                # 0 = SINIRSIZ

[store]
# path = "/benim/chroma"   # verilmezse: $XDG_STATE_HOME/aegis/repos/<anahtar>/chroma (repo dışında)
enabled = true

[security]
allow_network = false
fail_on_lower_of_high = false  # LLM high/critical düşüremez; bu bayrak ileride
```

**Şema katıdır:** bilinmeyen alan `ConfigError` üretir (yazım hatası sessizce yok sayılmaz).
Secret alanı **yoktur**; `api_key` yazılırsa config reddedilir ve env'e yönlendirilir.
`llm_api_key`, `llm_base_url`, `config_warnings` ve `confined_root` yalnızca ortam değişkenlerinden /
Aegis'in kendisinden gelir; `aegis.toml`'da (herhangi bir tabloda) yazılırsa `ConfigError` (exit 2) verilir.
Doğrulama hata mesajları reddedilen değeri göstermez (ör. yanlış alana yapıştırılmış bir API
anahtarı), yalnızca alan yolunu ve nedenini yazar; `AegisConfig` `repr()`'i anahtarı içermez.

Ortam değişkenleri (env, öncelikli):
`AEGIS_LLM_PROVIDER`, `AEGIS_LLM_MODEL`, `AEGIS_LLM_API_KEY`, `AEGIS_LLM_BASE_URL`,
`AEGIS_ALLOW_NETWORK`, `AEGIS_STORE_PATH`.

Çalışma dizinindeki `.env` taranan repoya aittir ve güvenilmezdir: yalnızca `AEGIS_*` anahtarları
yüklenir (`AEGIS_ALLOW_NETWORK`, `AEGIS_LLM_BASE_URL`, `AEGIS_LLM_API_KEY` ve **yol türündeki**
`AEGIS_STORE_PATH` ile `_PATH`/`_DIR`/`_OUTPUT`/`_FILE` ile biten her `AEGIS_*` anahtarı hariç);
`LD_PRELOAD`, `HTTPS_PROXY` gibi diğer anahtarlar yoksayılır ve yalnızca adlarıyla uyarı olarak
bildirilir. Kullanıcıya ait `~/.config/aegis/.env` ve gerçek süreç ortamı bu kısıtlamaya tabi değildir.

**Taranan reponun `aegis.toml` dosyası (D-P6).** Tarama kökü, komutun çalıştığı **çalışma dizinidir**
(fiziksel yolu; symlink'ler çözülmüş). Kökün içindeki yapılandırma dosyası güvenilmeyen veridir. "İçinde" sayılma,
yolun *yazıldığı biçime* göre karar verilir ve kökün takma adları da kök sayılır: mantıksal `$PWD`, köke giden bir
symlink ya da yeniden adlandırılmış bir bağlama noktası (`/home` -> `/var/home`) üzerinden yazılan `--config
"$PWD/aegis.toml"` ya da `--output "$PWD/reports/x.md"` yine reponun kendi yolu sayılır. Kökün dışında
yazılan yol (ör. `~/.config/aegis/aegis.toml`, başka bir dizindeki dosya) kullanıcının kendi seçimidir; alt
dizinden verilen `--config ../aegis.toml` de kökün **dışındadır** (kullanıcının açık bayrağı). Çözülemeyen bir yol
(symlink döngüsü) kapalı tarafa düşer: repo kuralları uygulanır ve reddedilir. Kısıtlamalar: (1) kökün dışındaki
bir dosyaya symlink ise reddedilir;
(2) yol türündeki alanlar (`scan.targets`, `scan.rules_dir`, `report.output`)
symlink'ler izlendikten sonra da kökün içinde kalmalıdır (`..`, kök dışı mutlak yol veya içerdiği bir
symlink ile dışarı çıkan değer `ConfigError`, exit 2; hata yalnızca alanı adlandırır, değeri yazmaz);
(3) `store.path` **hiç ayarlanamaz**, repo içindeki bir dizin bile olmaz (aynı `ConfigError`): repoya
konmuş bir ChromaDB "benzer geçmiş kararlar" olarak LLM istemine girerdi. `store.path`'i kullanıcının
kendi dosyası (repo dışında, `--config`), gerçek `AEGIS_STORE_PATH` ortam değişkeni ya da
`~/.config/aegis/.env` verir; bu güvenilir kaynaklardan gelen `store.path` **mutlak** olmalıdır: göreli (ya da `~`
ile başlayan; `~` genişletilmez) bir değer çalışma dizinine, yani taranan repoya çözülürdü, bu yüzden **hata değil, yok
sayılır**: varsayılan durum dizini kullanılır ve çalıştırmanın uyarılarına tek, sabit bir uyarı eklenir
(`AEGIS_STORE_PATH / store.path göreli; yok sayıldı, varsayılan durum dizini kullanılıyor (mutlak yol verin)`; değeri
yazmaz). Böylece eski `.env.example`'dan kalan `AEGIS_STORE_PATH=.aegis/chroma` satırı komutları kırmaz.
Kullanıcının kendi dosyası (kök dışında tutulup `--config` ile verilen, `~/.config/aegis/...`), gerçek
ortam değişkenleri ve komut satırı seçenekleri bu kısıtlamaya tabi değildir. `store.path` verilmezse
`$XDG_STATE_HOME/aegis/repos/<anahtar>/chroma` (yoksa `~/.local/state/aegis/...`) kullanılır; audit
log/önbellek de aynı durum dizinindeki `audit/` altındadır (DATABASE.md §2). Repodaki bir
`.aegis/audit` hiçbir zaman önbellek olarak okunmaz. Durum dizini yazılamıyorsa (salt okunur, dosya, izin)
`scan`/`triage` ilk LLM isteğinden **önce** `ConfigError` (exit 2) ile durur ve `XDG_STATE_HOME`'u önerir;
bir çalıştırma sırasında tek bir audit kaydı yazılamazsa (disk dolu) çalıştırma sürer, bir uyarı eklenir ve o
kayıt önbelleğe alınmaz. Evi belirlenemeyen bir ortamda (`HOME` yok, passwd kaydı yok) `~/.config/aegis/.env`
yok sayılır.

---

## 6. Sürümleme ve uyumluluk

| Değişiklik | `schema_version` | Not |
|---|---|---|
| Alan ekleme (opsiyonel) | aynı kalır | Tüketiciler bilinmeyen alanı yok saymalı |
| Alan kaldırma / anlam değişimi | artar | Breaking; CHANGELOG'da duyurulur |
| Exit code anlamı değişimi | major sürüm | CI sözleşmesi |

**Tüketici kuralı:** JSON tüketen araçlar `schema_version`'ı kontrol etmeli ve bilinmeyen
alanları yok saymalıdır. Aegis bunu garanti eder; tüketiciden de aynısını bekler.
