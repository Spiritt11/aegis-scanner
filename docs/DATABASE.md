# DATABASE — Aegis Scanner

| Alan | Değer |
|---|---|
| Sürüm | 0.1 |
| Durum | Onaylandı — Faz 2 uygulamasına hazır |
| İlgili ADR | `docs/adr/0002-database-selection.md` |

> **Kritik ayrım:** Bu projede "veritabanı" iki farklı şeyi ifade edebilir ve karıştırılmamalıdır.
>
> 1. **Aegis'in kendi durumu** (kararlar, geçmiş bulgular) → **ChromaDB + JSON dosyaları**
> 2. **Aegis'in taradığı uygulamanın veritabanı** → Aegis'in **hiçbir erişimi yoktur** (by design)
>
> Bu doküman yalnızca (1)'i tanımlar. Aegis hiçbir zaman hedef uygulamanın veritabanına
> bağlanmaz, şema okumaz veya sorgu çalıştırmaz.

---

## 1. Neden ilişkisel veritabanı yok

| Gereksinim | İlişkisel DB | ChromaDB | Karar |
|---|---|---|---|
| Benzer geçmiş kararı bulma | `LIKE`/FTS zayıf | Semantik arama doğal | ChromaDB |
| Kurulum sıfır olmalı | Sunucu/servis gerekir | Gömülü, tek dizin | ChromaDB |
| Tek kullanıcılı CLI | Aşırı | Yeterli | ChromaDB |
| Transactional bütünlük | Güçlü | Yok | **Gerekmiyor** — veri türetilebilir |
| Silme/temizleme | SQL | Koleksiyon sil | ChromaDB |

**Gerekçe özeti:** Aegis'in sakladığı veri **türetilebilir** (bulgu + karar). Kaybolursa
yeniden üretilebilir; bu yüzden ACID garantisi gereksiz maliyettir. ChromaDB'nin semantik
arama yeteneği ise doğrudan ürün değeri taşır (benzer bulgu → tutarlı karar).

---

## 2. Depolama yerleşimi

**Güven sınırı (D-P6, 2026-12-09):** taranan repo güvenilmeyen veridir. Audit log aynı zamanda
LLM karar önbelleğidir ve ChromaDB "benzer geçmiş kararlar"ı prompt'a taşır; repoya konmuş bir
`.aegis/audit` bu kararları belirleyebilirdi. Bu yüzden Aegis'in kendi durumu **repoda değil,
kullanıcıya ait durum dizininde** tutulur ve taranan repo neyin okunacağına karar veremez:

```text
$XDG_STATE_HOME/aegis/          # yoksa ~/.local/state/aegis/
└── repos/
    └── <anahtar>/              # tarama kökünün (çalışma dizininin) çözülmüş yolunun SHA-256'sının ilk 16 hanesi
        ├── chroma/             # ChromaDB persistent dizini
        │   └── (chroma iç dosyaları)
        └── audit/
            └── 2026-11-14.jsonl   # LLM kararlarının değiştirilemez kaydı
```

| Yol (`<durum>` = `$XDG_STATE_HOME/aegis/repos/<anahtar>`) | İçerik | Git'te? | Silinebilir? |
|---|---|---|---|
| `<durum>/chroma/` | Kararlar + embedding'ler | ❌ hayır (repoda değil) | ✅ `aegis index clear` |
| `<durum>/audit/` | JSONL audit log + karar önbelleği | ❌ hayır (repoda değil) | ⚠️ yalnızca `aegis audit prune` / manuel |
| Rapor çıktıları | `reports/` (varsayılan) | ✅ evet (opsiyonel) | ✅ |

- **Dizinler özeldir:** Aegis'in kendi oluşturduğu durum dizinleri (`aegis/`, `repos/`, repo anahtarı dizini,
  `audit/`) `0o700` modunda yaratılır (audit log kaynak kod parçaları içerir). Var olan bir
  dizin `chmod` edilmez. İlk LLM isteğinden önce dizin yaratılıp bir geçici dosyayla yazılabilirliği denenir;
  yazılamıyorsa `ConfigError` (exit 2). Çalışma sırasında tek bir kayıt yazılamazsa çalıştırma durmaz (uyarı,
  önbelleğe alınmaz).
- **Anahtar yalnızca yoldan türer**, git remote'tan değil: `.git/config` taranan repoya aittir; başka
  bir projenin remote'unu iddia eden bir repo o projenin önbelleğini okuyamamalıdır. (Kayıtlardaki ve
  Chroma'daki `repo_id` ise ayrı bir şeydir: remote URL'sinin hash'i, proje izolasyonu için.)
- `XDG_STATE_HOME` yalnızca gerçek süreç ortamından okunur (repo `.env`'i yalnızca `AEGIS_*` anahtarı
  yükleyebilir); göreli ya da boş değer yok sayılır ve `~/.local/state` kullanılır.
- Açık kullanıcı girdisi önceliklidir: `aegis audit prune|index rebuild --audit-dir`, `store.path`
  (kullanıcının kendi config'inde) ve gerçek ortamdaki / `~/.config/aegis/.env` içindeki
  `AEGIS_STORE_PATH`. `index rebuild`, `index clear`, `index stats` ve `audit prune` varsayılan olarak
  **çalışma dizininin** durum dizinine bakar.
- **Davranış değişikliği:** eski sürümlerin `<repo>/.aegis/audit` ve `<repo>/.aegis/chroma` dizinleri
  artık okunmaz ve yazılmaz (`.gitignore`'daki `.aegis/` satırı eski dizinler içindir). Önbellek boş
  başlar: bulgular bir kez yeniden triyajlanır. Eski audit dosyalarını yeni `audit/` dizinine elle
  kopyalamak da eski LLM kararlarını geri getirmez, çünkü D-P5 ile triyaj politikası etiketi
  `policy-13` oldu ve `prompt_version` eşleşmeyen kayıtlar hem önbellekte hem benzerlik sorgusunda
  yok sayılır (tek seferlik yeniden triyaj; `--no-llm` etkilenmez). Aegis eski dizini kendiliğinden
  taşımaz, çünkü repodaki bir dizinin içeriğine güvenilemez.
- Repo kökündeki `aegis.toml` `report.output`, `scan.rules_dir` ve `scan.targets` için yalnızca repo
  içine işaret eden yollar verebilir ve `store.path`'i **hiç** veremez (repo içindeki bir dizin bile
  olmaz: repoya konmuş bir ChromaDB "benzer geçmiş kararlar" olarak prompt'a girerdi); bkz. API.md §5.
- Planlanan (v0.2, henüz yok) Semgrep çıktı önbelleği `cache/semgrep-<hash>.json` de aynı repo durum dizinine
  girer; repoya yazılmaz.

`.gitignore` önerilen satırları:
```gitignore
.aegis/
reports/
.env
```

---

## 3. ChromaDB koleksiyon şeması

Tek koleksiyon + metadata filtreleme (ADR-0002). Çoklu koleksiyon v0.2'ye ertelendi.

### 3.1 Koleksiyon: `findings`

| Alan | Tip | Örnek | Amaç |
|---|---|---|---|
| `id` (Chroma id) | string | `repo_id:fingerprint` | Tekillik; aynı bulgu tekrar yazılmaz. **Analist kararı (`model_id = "analyst"`) bir LLM kararıyla ezilmez**; analist kararı LLM kararlarının ve eski analist kararlarının yerine geçer (`aegis index rebuild` de bulgu başına en yeni analist kaydını seçer) |
| `document` | string | `"SQL injection in db.py:51..."` | Embedding kaynağı (kural + kod bağlamı özeti) |
| `embedding` | float[] | sağlayıcıya bağlı | Semantik arama |
| `metadata.rule_id` | string | `python.lang.security.audit.sqli` | Filtre |
| `metadata.cwe` | string | `CWE-89` | Filtre |
| `metadata.severity` | string | `high` | Filtre |
| `metadata.file_path` | string | `app/db.py` | Filtre (göreli yol) |
| `metadata.language` | string | `python` | Filtre |
| `metadata.verdict` | string | `true_positive` \| `false_positive` \| `uncertain` | Filtre |
| `metadata.confidence` | float | `0.82` | Sıralama |
| `metadata.repo_id` | string | `sha256(remote_url)` | **Proje izolasyonu** — zorunlu |
| `metadata.schema_version` | string | `1` | Migrasyon |
| `metadata.created_at` | string (ISO-8601 UTC) | `2026-11-14T21:40:00Z` | TTL/temizlik |
| `metadata.model_id` | string | `gpt-4o-mini` | İzlenebilirlik |
| `metadata.semgrep_version` | string | `1.60.0` | İzlenebilirlik |

**`aegis index rebuild` ve geçici dizinler:** yeni indeks, store dizininin yanındaki bir kardeş dizine
(`<store>.rebuild`, 0o700) yazılır; yazım tamamen başarılı olunca iki `os.replace` ile yerine konur: eski
dizin `<store>.previous` adına alınır, yeni dizin `<store>` olur, `<store>.previous` silinir. Eski dizin
`rebuild` sırasında **hiç açılmaz**: bozuk ya da uyumsuz bir ChromaDB dizini de onarılır ve eski dizinin
diskteki tüm dosyaları (silinen koleksiyonların segment dizinleri dahil) değiştirilir, indeks sınırsız
büyümez. Yeni (canlı) dizin her zaman 0o700 modundadır.

- **Yazım başarısız olursa** (disk dolu, ChromaDB hatası): `<store>.rebuild` silinir, eski dizine dokunulmaz
  (içeriği bayt bayt aynı kalır) ve `EnrichmentError` ile çıkılır.
- **İkinci taşıma başarısız olursa**: eski dizin `<store>` adına geri taşınır. Geri taşıma da başarısız
  olursa (ör. eşzamanlı bir süreç aynı anda boş bir `<store>` açtıysa) asıl hata yükseltilir, geri
  taşımanın hatası not ve log olarak eklenir: eski indeks bu durumda `<store>.previous` içinde durur.
- **Süreç iki taşıma arasında öldürülürse** (SIGKILL, elektrik): `<store>` yoktur ve eski indeks yalnızca
  `<store>.previous` içindedir. Sonraki `rebuild` önce bunu `<store>` adına geri taşır, sonra devam eder;
  yani o rebuild'in yazımı da başarısız olsa eski indeks yerinde olur. (`<store>.previous` bir symlink ise
  eski indeks sayılmaz.)
- Çöküşten kalan `<store>.rebuild` / `<store>.previous` her `rebuild` başında temizlenir: bir dizin
  silinir; symlink, dosya, FIFO gibi her şey yalnızca `unlink` edilir, symlink hedefi asla silinmez.
  `aegis index clear` bunları silmez; sonraki `rebuild` siler.
- **Gereksinim:** `rebuild`, store dizininin **üst dizininde yazma izni** ister (kardeş dizinleri orada
  yaratır ve yeniden adlandırır).
- **Bilinen sınır:** kilit dosyası yoktur. Aynı store üzerinde eşzamanlı çalışan iki `rebuild` ya da bir
  `rebuild` ile bir `scan`/`triage` yazımı birbirini bozabilir (kullanıcı tek süreçle çalıştırmalıdır);
  en kötü durumda indeks eksik kalır ve `aegis index rebuild` audit log'dan yeniden kurar.

### 3.2 `repo_id` neden zorunlu

Aynı makinede birden fazla proje taranabilir. `repo_id` olmadan A projesinin kararları
B projesinin triyajını etkiler — sessiz ve tehlikeli bir kirlilik. `repo_id`, git remote
URL'sinin (yoksa mutlak yolun) SHA-256'sıdır; **mutlak yol hiçbir zaman saklanmaz**.

### 3.3 Sorgu desenleri

```python
# 1. Benzer geçmiş kararlar (triyaj sırasında)
collection.query(
    query_texts=[finding_summary],
    n_results=5,
    where={"$and": [{"repo_id": repo_id},
                    {"schema_version": "1"},
                    {"verdict": {"$ne": "uncertain"}}]},
)

# 2. Karar yazma (tarama sonunda toplu)
collection.upsert(ids=[...], documents=[...], metadatas=[...])

# 3. Temizlik
collection.delete(where={"created_at": {"$lt": cutoff_iso}})
```

**Kural:** Sorgu her zaman `repo_id` filtresi içerir. Filtresiz sorgu kod incelemesinde reddedilir.

---

## 4. Audit log (JSONL)

ChromaDB bir *arama indeksidir*, doğruluk kaynağı değil. Doğruluk kaynağı append-only audit log'dur.

```json
{"ts":"2026-11-14T21:40:00Z","event":"triage","fingerprint":"sha256:ab12…",
 "rule_id":"…sqli","verdict":"true_positive","confidence":0.82,
 "model_id":"gpt-4o-mini","prompt_hash":"sha256:9f…","tokens":1840,"cost_usd":0.0007,
 "evidence":[{"file":"app/db.py","lines":"42-45","kind":"source"}],
 "schema_ok":true,"prompt_version":"sha256:1c4e…"}
```

| Özellik | Kural |
|---|---|
| Format | Bir satır = bir JSON nesnesi |
| Yazma | Yalnızca append (`a` modu), asla güncelleme |
| Secret | `redact()` sonrası yazılır; ham prompt **yazılmaz**, `prompt_hash` yazılır (kaynak bağlamı boş olduğu için LLM çağrılmayan bulguda prompt hiç kurulmaz: `prompt_hash` `""`, `verdict` boş, `schema_ok=false`) |
| Saklama | Varsayılan sınırsız; `aegis audit prune --before DATE` ile |
| Amaç | "Bu karar neden verildi?" sorusunu aylar sonra yanıtlayabilmek |
| Önbellek | `scan`, bulgu başına **en son** şema-geçerli LLM kaydını yeniden kullanır; yalnızca `true_positive`/`false_positive` ise ve `prompt_version` güncel triage prompt'u/politikası **ve dili** (`tr`/`en`) ile eşleşiyorsa. `prompt_version`, tam render edilmiş prompt'un (system + kullanıcı şablonu + JSON şeması + dil talimatı) ve politika etiketinin hash'idir; herhangi biri değişince eski kararlar otomatik olarak yeniden triyajlanır. ChromaDB kararları da `prompt_version` ile saklanır; "benzer geçmiş kararlar" yalnızca güncel sürümden (ve analist kararlarından) gelir; daha yeni bir `uncertain` eski bir onayı geçersiz kılar. Analist kayıtları hiçbir zaman otomatik yeniden kullanılmaz. Elle düzenlenmiş ya da bozuk bir kayıt (ör. `confidence: "high"` / `NaN`, bilinmeyen `severity_adjustment`, liste olmayan `evidence`) önbellek kaçırması sayılır: bulgu yeniden triyajlanır, tarama çökmez. `scan` ve `triage` aynı alanları yazar (`remediation` ve `severity_adjustment` dahil; tek kurucu `build_audit_record`). |

---

## 5. Veri yaşam döngüsü

```text
Tarama → Finding (bellek)
      → TriageVerdict (bellek)
      → audit/*.jsonl  (hemen, append-only)   ← doğruluk kaynağı
      → chroma/        (tarama sonunda, toplu) ← arama indeksi
```

| Olay | Davranış |
|---|---|
| Tarama çöker | Audit log'da o ana kadarki kararlar kalır; Chroma'ya yazılmaz |
| Chroma silinir | Arama yeteneği kaybolur, geçmiş kararlar audit'te durur; `aegis index rebuild` |
| `aegis index rebuild` yazarken başarısız olur (disk dolu vb.) | Eski indeks dizini bayt bayt aynı kalır, `<store>.rebuild` silinir; komut hata kodu ile çıkar. İki taşıma arasında süreç ölürse eski indeks `<store>.previous` içinde kalır ve sonraki `rebuild` onu geri taşır (§3.1) |
| `repo_id` değişir (remote taşındı) | Eski kararlar erişilemez olur; belgelenmiş davranış |
| Repo başka bir dizine taşınır / kopyalanır | Durum anahtarı yoldan türediği için yeni yolun durumu boş başlar (önbellek bir kez yeniden kurulur) |
| Şema sürümü artar | Yeni yazımlar yeni sürümle; eski kayıtlar filtrelenir, migrasyon betiği v0.2 |
| Kullanıcı `aegis index clear` | `<durum>/chroma/` silinir; audit log **korunur** |

---

## 6. Gizlilik garantileri

| Garanti | Uygulama | Test |
|---|---|---|
| Kaynak kod repoya sızmaz | Durum repoda değil kullanıcı durum dizininde; `.aegis/` yine `.gitignore`'da | `test_default_audit_log_lives_in_the_user_state_dir_not_in_the_scanned_repo`, `test_gitignore_covers_aegis_dir` |
| Repo durum dizinini belirleyemez / önbellek ekemez | Durum dizini yalnızca yoldan türer; repodaki `.aegis/audit` okunmaz | `test_repo_planted_audit_directory_is_not_used_as_a_verdict_cache` |
| Mutlak yol saklanmaz | `repo_id` hash; `file_path` göreli | `test_no_absolute_paths_in_store` |
| Secret saklanmaz | `redact()` yazma yolunda zorunlu | `test_store_never_contains_secrets` |
| Embedding'ler yerel | ChromaDB gömülü; embedding sağlayıcısı `--offline`'da yerel | `test_offline_no_network` |
| Hedef uygulamaya erişim yok | Hiçbir DB sürücüsü bağımlılıkta değil | `test_no_db_drivers_imported` |

> **Not:** Embedding sağlayıcısı bulut tabanlıysa kod parçaları sağlayıcıya gider. Bu yüzden
> embedding de `redact()`'ten geçmiş metin üzerinden hesaplanır ve `--offline` modunda
> yerel model kullanılır (v0.2'de `sentence-transformers`).

---

## 7. Migrasyon politikası

- `schema_version` her kayıtta bulunur. Uyumsuz kayıtlar **okunmaz** (filtreyle dışlanır), silinmez.
- Migrasyon betikleri `migrations/` altında, tek yönlü ve idempotent.
- ChromaDB kendi iç şemasını yönetir; bizim migrasyonumuz yalnızca `metadata` alanlarına dokunur.
- Kırıcı değişiklikte: `aegis index rebuild --from-audit` (audit log'dan yeniden inşa; eski dizin açılmadığı için bozuk ya da uyumsuz indeks de değiştirilir, bkz. §3.1).

---

## 8. Kapasite beklentisi

| Metrik | Beklenti | Sınır |
|---|---|---|
| Karar başına kayıt | ~1 KB metadata + embedding | — |
| 10k bulgu | ~50-100 MB (embedding boyutuna bağlı) | Kabul edilebilir |
| Sorgu gecikmesi | < 100 ms (yerel, 10k kayıt) | 500 ms |
| Audit log büyümesi | ~500 B/karar | `prune` ile yönetilir |

Bu ölçekte sharding, sunucu veya indeks optimizasyonu **gerekmez**. Gerekirse v0.3'te
`pgvector`'a geçiş değerlendirilir — adaptör katmanı bunu mümkün kılar.
