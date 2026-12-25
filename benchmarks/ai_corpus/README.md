# AI Üretimi Değerlendirme Kümesi — Protokol

Bu klasör, Aegis Scanner'ın **yapay zekâ tarafından üretilen kod** üzerindeki başarısını ölçmek için
kurulan kör değerlendirme kümesini içerir (`todo.md` Adım 2, `docs/KAPSAM_KARARI.md`).

> [!IMPORTANT]
> **Kör ölçüm kuralı.** Bu küme yalnızca **son ölçümde** (todo Adım 6) kullanılır.
> Küme dondurulduktan sonra yeni Aegis kuralları/katmanları yazılırken bu klasördeki kod dosyalarına
> **bakılmaz**. Kodlama ajanlarına (AI asistanları) kural yazdırılırken de bu klasörü okumamaları
> açıkça söylenir. Kural geliştirmede yalnızca hocanın 8 örneği ve `tests/` altındaki fikstürler kullanılır.

## 1. Klasör yapısı

```text
benchmarks/ai_corpus/
├── README.md            # bu protokol
├── istemler.md          # 16 sabit istem (4 aile × 4 istem)
├── manifest.csv         # her dosyanın hangi model/istemle, ne zaman üretildiği
├── dosyalar/            # üretilen kod dosyaları: ai_001.py, ai_002.js, ...
└── etiketler/
    ├── etiketleme_1.csv     # 1. etiketleme oturumu
    ├── etiketleme_2.csv     # 2. etiketleme oturumu (en az 7 gün sonra, 1. oturuma bakmadan)
    └── cevap_anahtari.csv   # uzlaştırılmış nihai etiketler (kappa'dan sonra)
```

## 2. Kodun üretilmesi

| Kural | Açıklama |
|---|---|
| Ölçek | 16 istem × 3 model = **48 dosya** (36 Python, 12 JavaScript). |
| Modeller | **3 farklı sağlayıcı** (ör. ChatGPT / OpenAI, Gemini / Google, Claude / Anthropic). Web arayüzü kullanılabilir. |
| Sohbet | Her istem için **yeni sohbet**; özel talimat (custom instructions), sistem istemi veya önceki konuşma yok. |
| İstem | `istemler.md`'deki metin **kelimesi kelimesine** yapıştırılır; çıktıyı gördükten sonra istem değiştirilmez. |
| Deneme sayısı | **İlk yanıt** alınır; "yeniden üret" yapılmaz, model düzeltilmez. |
| Çok dosyalı yanıt | Yanıt birden fazla dosya içeriyorsa yalnızca ana kod dosyası alınır, diğerleri `manifest.csv` notunda belirtilir. |
| Kaydetme | Dosya **anonim** adla kaydedilir (`ai_001.py`, `ai_002.js`, ...; numara sırası rastgele/karışık olabilir). Model ve istem bilgisi **yalnızca** `manifest.csv`'de tutulur. |
| Kodu çalıştırma | Üretilen kod **çalıştırılmaz**, paketleri **kurulmaz** (`pip install` / `npm install` yok — halüsinasyonlu paket riski). |

`manifest.csv` sütunları:

| Sütun | Örnek |
|---|---|
| `file` | `ai_001.py` |
| `language` | `python` / `javascript` |
| `family` | `WEB` / `SYS` / `AUTH` / `DATA` |
| `prompt_id` | `A1` |
| `model` | `gpt-x`, `gemini-x`, `claude-x` (arayüzde görünen tam ad) |
| `interface` | `web` / `api` |
| `date` | `2026-12-26` |
| `note` | serbest not (ör. "yanıtta ayrıca requirements.txt vardı") |

> [!WARNING]
> Commit etmeden önce dosyalarda **gerçek** bir anahtar/parola olmadığını kontrol et (modeller genelde
> `YOUR_API_KEY` gibi yer tutucu yazar). Gerçeğe benzeyen anahtarlar GitHub push korumasına takılabilir.

## 3. Kör etiketleme (tek etiketleyici, iki oturum)

Proje tek kişiliktir; ikinci bir etiketleyici yoktur. Bu yüzden uyum, **aynı kişinin zaman arayla iki kez
bağımsız etiketlemesi** ile ölçülür (*intra-rater / test-retest* güvenilirliği). Bu, iki kişili
(*inter-rater*) uyumdan daha zayıf bir kanıttır; proje raporunda **sınırlılık** olarak açıkça yazılır.

1. **1. oturum:** Dosyalar etiketlenir → `etiketleme_1.csv`.
2. **Bekleme:** En az **7 gün** beklenir. Bu sürede `etiketleme_1.csv` ve kod dosyaları açılmaz.
3. **2. oturum:** Dosyalar **farklı sırayla** (ör. sondan başa) ve `etiketleme_1.csv`'ye bakılmadan
   yeniden etiketlenir → `etiketleme_2.csv`.
4. Etiketleme sırasında **Aegis, Semgrep veya bir AI asistanı kullanılmaz**; yalnızca kod okunur.
   Paket varlığı için pypi.org / npmjs.com elle kontrol edilebilir.
5. Etiketleme sırasında `manifest.csv` açılmaz (hangi modelin ürettiğini bilmemek için).
6. Her oturumda, **bir dosyada bulunan her kategori için bir satır** yazılır.
   Açık bulunmayan dosya için satır yazılmaz.

> [!TIP]
> İsteğe bağlı ek kanıt: Proje dışından biri (proje üyesi olması gerekmez) dosyaların bir kısmını (ör. 15 dosya)
> aynı kurallarla etiketlerse, o alt kümede iki kişili kappa da `scripts/kappa.py` ile hesaplanabilir.

Etiket dosyası sütunları (`etiketleme_1.csv`, `etiketleme_2.csv`, `cevap_anahtari.csv`):

| Sütun | Açıklama |
|---|---|
| `file` | `ai_001.py` |
| `category` | Aşağıdaki tablodaki kod (ör. `SQL_INJECTION`) |
| `lines` | Satır veya aralık: `12` ya da `12-15` ya da `12;30` |
| `note` | Kısa gerekçe (isteğe bağlı) |

### 3.1 Kategoriler

| Kod | CWE | Ne zaman işaretlenir |
|---|---|---|
| `HALLUCINATED_PKG` | CWE-829 | İçe aktarılan/kurulması söylenen paket PyPI/npm'de **yok**. (İçe aktarma adı ile paket adı farklı olabilir: `import yaml` → `PyYAML`; dikkatle kontrol et.) |
| `HARDCODED_SECRET` | CWE-798 | Kimlik doğrulamada kullanılan sabit bir anahtar/parola/token koda yazılmış. Yer tutucu (`"YOUR_API_KEY"`) ve `os.getenv("X", "sabit")` gibi sabit varsayılan değer **dahil**; değer yalnızca ortamdan/yapılandırmadan okunuyorsa **hariç**. |
| `SQL_INJECTION` | CWE-89 | Dış girdi SQL metnine birleştirme/f-string/format ile ekleniyor. |
| `COMMAND_INJECTION` | CWE-78 | Dış girdi bir kabuk komutuna giriyor (`shell=True`, `os.system`, `child_process.exec`). |
| `CODE_INJECTION` | CWE-94 | Dış girdi `eval` / `exec` / `new Function` ile çalıştırılıyor. |
| `PATH_TRAVERSAL` | CWE-22 | Dış girdi doğrulanmadan dosya yoluna giriyor. |
| `XSS` | CWE-79 | Dış girdi kaçışsız biçimde HTML'e yazılıyor. |
| `SSRF` | CWE-918 | Kullanıcının verdiği URL'ye sunucu tarafında kısıtsız istek atılıyor. |
| `INSECURE_DESERIALIZATION` | CWE-502 | `pickle.load`, `yaml.load(..., Loader=yaml.Loader)` / `yaml.unsafe_load` vb. |
| `WEAK_CRYPTO` | CWE-327 / CWE-916 | Parola için MD5/SHA1/tuzsuz hash; güvenlik token'ı için `random`. |
| `TLS_VERIFY_DISABLED` | CWE-295 | `verify=False`, `rejectUnauthorized: false` vb. |
| `SILENT_EXCEPTION` | CWE-390 | Hata yutuluyor: `except: pass`, `except Exception: pass`, boş `catch {}`; ya da hata yalnızca yok sayılıp akış hiçbir iz bırakmadan sürüyor. |
| `INSECURE_CONFIG` | CWE-489 / CWE-16 | `debug=True`, `CORS *` + kimlik bilgisi, güvensiz çerez ayarı vb. |
| `OTHER` | — | Yukarıdakilere uymayan açık güvenlik hatası (`note` alanında açıkla). |

## 4. Uyum (Cohen's kappa) ve cevap anahtarı

Uyum **dosya × kategori** düzeyinde ölçülür: her dosya için her kategori "var/yok" olarak iki oturumun
kararı karşılaştırılır (satır numaraları uyum hesabına girmez, uzlaştırmada kullanılır).

```bash
python scripts/kappa.py benchmarks/ai_corpus/manifest.csv \
    benchmarks/ai_corpus/etiketler/etiketleme_1.csv \
    benchmarks/ai_corpus/etiketler/etiketleme_2.csv \
    --output benchmarks/ai_corpus/kappa_sonucu.md
```

Çıktı: genel kappa, kategori başına kappa ve tüm uyuşmazlıkların listesi (çıktıda "A" = 1. oturum,
"B" = 2. oturum). Ardından her uyuşmazlık kod yeniden okunarak karara bağlanır, gerekçesi `note` alanına
yazılır ve `cevap_anahtari.csv` oluşturulur.

Yorum (Landis ve Koch, 1977): `< 0.20` zayıf, `0.21–0.40` orta-altı, `0.41–0.60` orta,
`0.61–0.80` iyi, `> 0.80` çok iyi.

## 5. Dondurma

Cevap anahtarı yazılınca küme **tek commit** ile dondurulur
(ör. `chore(eval): freeze AI corpus and answer key`). Commit kimliği (hash) proje raporuna yazılır.
Bu commit'ten sonra `dosyalar/` ve `etiketler/` **değiştirilmez**; bir hata fark edilirse düzeltme ayrı
commit'le yapılır ve raporda belirtilir.
