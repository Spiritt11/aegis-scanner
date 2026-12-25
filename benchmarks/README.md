# Benchmark Cevap Anahtarları

Bu dizin, Aegis Scanner'ın tespit yeteneğini tekrarlanabilir biçimde ölçmek için kullanılan
cevap anahtarlarını ve AI üretimi değerlendirme kümesi protokolünü içerir. Üçüncü taraf
uygulamalardan kaynak kodu **depoda tutulmaz**; cevap anahtarları yalnızca dosya yolu ve satır
aralığı referansları içerir.

## 1. Mevcut Regresyon Benchmarkları

| Dosya | Uygulama | Depo ve Sabit Commit | Lisans | Madde Sayısı | Kapsam Dışı (`out_of_scope`) |
|---|---|---|---|---:|---:|
| [pygoat.json](pygoat.json) | PyGoat | `adeyosemanputra/pygoat` @ `2aa4cc1` | MIT | 18 | 3 |
| [dvpwa.json](dvpwa.json) | DVPWA | `anxolerd/dvpwa` @ `4a8f4a4` | MIT | 5 | 4 |
| [vulpy.json](vulpy.json) | Vulpy (`bad/`) | `fportantier/vulpy` @ `5249cc8` | MIT | 14 | 9 |

## 2. Hazırlanma ve Doğrulama Yöntemi

- **Kim tarafından ve nasıl hazırlandı:** Cevap anahtarları proje geliştirme sürecinde (Claude Code ile
  taslak çıkarılarak ve kaynak satırları her uygulamanın koduna karşı elle doğrulanarak) oluşturuldu.
  İlgili depolar ayrı bir yerel klasöre klonlandı; hedef uygulamaların kodu hiçbir zaman
  çalıştırılmadı veya içe aktarılmadı.
- **Kaynaklar:** Her uygulamanın kendi belgelenmiş zafiyet listesi ve sabitlenmiş commit'teki kaynak
  dosyaları incelenerek savunmasız ifadelerin kapsayıcı satır aralıkları (`lines: [başlangıç, bitiş]`)
  ve CWE kimlikleri kaydedildi.
- **Puanlama kuralı:** Bir rapor bulgusu, maddenin `locations` listesindeki herhangi bir dosya/satır
  aralığıyla örtüştüğünde madde bulunmuş sayılır (`scripts/bench_score.py`). Bu ölçüm yalnızca
  tespit duyarlılığını (recall) hesaplar; LLM triyaj kararını değerlendirmez.
- **`out_of_scope` alanı:** Aegis'in mimari sınırları dışında kalan durumları (ör. `.py`/`.js`/`.ts`
  dışındaki SQL/YAML/HTML şablonları, kod deseniyle yakalanamayan saf mantık hataları — `D1`) açıkça
  listelemek için tutulur.

## 3. Metodolojik Sınır (Şeffaflık Notu)

> [!IMPORTANT]
> PyGoat, DVPWA ve Vulpy benchmarkları **kural geliştirme ve hata ayıklama sırasında kullanılmıştır**
> (`DECISIONS.md` D9). Bu nedenle bu üç kümedeki sonuçlar yalnızca **regresyon kontrolü** niteliğindedir;
> genelleme performansı ve kesinlik/duyarlılık (precision/recall) karşılaştırması için kullanılamazlar.

Genelleme ölçümü ve Semgrep tek başına vs. Aegis karşılaştırması için:

- Kör ve dondurulmuş AI üretimi kod kümesi: [ai_corpus/README.md](ai_corpus/README.md)
- Kural geliştirmede hiç kullanılmamış ayrılmış (held-out) benchmark ölçümü: `todo.md` Adım 6

## 4. Kullanım

```bash
# Hedef uygulamanın bulunduğu dizinde Aegis JSON raporunu üret (ör. PyGoat)
aegis scan pygoat --no-llm --format json --output pygoat.json

# Cevap anahtarına göre tespit duyarlılığını hesapla
python scripts/bench_score.py benchmarks/pygoat.json pygoat.json --prefix pygoat/
```
