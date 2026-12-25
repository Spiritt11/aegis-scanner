# Kapsam Kararı ve Öneri Raporundan Sapmalar Notu

| Alan | Değer |
|---|---|
| Proje | Aegis Scanner — Yapay Zekâ Tarafından Üretilen Kod İçin Katmanlı Güvenlik Tarayıcısı |
| Tarih | 2026-12-23 |
| Temel Alınan Sürüm | `v0.3.0` (altyapı ve sürüm işleri donduruldu) |
| Amaç | Ara değerlendirme sonrasında dönem sonu teslimine kadar tamamlanacak araştırma katmanlarını ve bilinçli olarak kapsam dışı bırakılan (öneriden sapma) bileşenleri gerekçeleriyle sabitlemek |

---

## 1. Temel İlke

`v0.3.0` itibarıyla Aegis Scanner'ın yazılım mühendisliği altyapısı (katmanlı mimari, `mypy --strict`, `import-linter`, deterministik `--no-llm` modu, `<untrusted_code>` çerçeveleme, sır maskeleme, `D1`/`D2`/`D15` güvenlik kapıları ve SARIF/CI entegrasyonu) tamamlanmış ve **dondurulmuştur**.

Kalan geliştirme süresi yalnızca öneri raporunun **araştırma çekirdeğini** oluşturan iki hedefe ayrılmıştır:
1. **Yapay zekâ tarafından üretilen koda özgü deterministik tespit katmanlarının** sisteme eklenmesi,
2. **İnsan etiketli AI kod kümesi ve ayrılmış (kör) benchmark** üzerinde Semgrep ile Aegis katmanlarının kesinlik/duyarlılık (precision/recall) karşılaştırmasının yapılması.

---

## 2. Öneri Raporuna Göre Katman ve Hedef Karşılaştırması

| Öneri Raporundaki Hedef | Mevcut Durum (`v0.3.0`) | Son Teslim Kararı | Gerekçe |
|---|---|---|---|
| **Katman 0: Semgrep / CodeQL taban taraması** | Semgrep mevcut (`--config auto` + 23 yerel Python kuralı); CodeQL yok | **Semgrep korunacak; CodeQL kapsam dışı** *(Öneriden sapma)* | CodeQL derleme adımı ve ağır veritabanı kurulumu gerektirmektedir. Aracın `<30 sn` içinde çalışan hafif CLI/CI tarayıcısı olma hedefiyle (`docs/PRD.md §2`) çeliştiği için taban SAST motoru olarak yalnızca Semgrep kullanılmaktadır. |
| **Katman 1: Halüsinasyonlu paket analizi** | Kodda yok | **YAPILACAK (Kapsam İçi)** | AI üretimli koda özgü en ayırt edici tedarik zinciri riskidir (Raj ve Sahu, 2026). İçe aktarılan (`import` / `require`) paketlerin PyPI/npm üzerinde var olup olmadığını denetleyen deterministik katman eklenecektir. Ağ erişimi `AEGIS_ALLOW_NETWORK` / `--offline` ile kontrol edilecek; çevrimdışı modda önbelleğe alınmış paket listesi kullanılacaktır. |
| **Katman 2: Sessiz hata yönetimi analizi** | Kodda yok | **YAPILACAK (Kapsam İçi)** | LLM'lerin kodun çökmesini gizlemek için sıkça ürettiği geniş hata yutma kalıplarını (`except Exception: pass`, boş `except:`, hatayı gizleyen bloklar ve JS boş `catch`) yakalayan yerel kurallar eklenecektir. |
| **Katman 3: Sır (secret) analizi** | Yalnızca Django `SECRET_KEY` kuralı var | **YAPILACAK (Kapsam İçi)** | AI modellerinin örnek kod üretirken koda gömülü bıraktığı genel API anahtarları, token'lar ve sabit parola atamaları için genel sır tarama kuralları eklenecektir. |
| **Dil kapsamı: Python ve JavaScript/TypeScript** | Semgrep JS/TS tarayabiliyor; yerel kurallar yalnızca Python | **Python birincil; JS/TS temel AI kalıpları** *(Kısmi sapma)* | Derinlemesine kural kapsamı ve değerlendirme Python üzerinde tutulacak; JS/TS tarafında temel AI hata kalıpları (ör. `eval`, boş `catch`, gömülü sır) eklenecek, kapsamlı JS/TS kural seti orta vadeye bırakılacaktır. |
| **Katman 4: CWE/OWASP RAG bilgi tabanı** | ChromaDB yalnızca geçmiş triyaj kararlarını tutuyor | **Kapsam dışı — Orta vadeye bırakıldı** *(Öneriden sapma)* | Mevcut sistem kural üstverisinden CWE kimliğini zaten taşımakta ve ChromaDB geçmiş kararları saklamaktadır. Ücretsiz LLM kota sınırları altında istem (prompt) şişmesini önlemek ve kalan sürede AI'a özgü tespit katmanları ile deneysel ölçüme odaklanmak amacıyla statik CWE/OWASP metin RAG koleksiyonu gelecek çalışmaya bırakılmıştır. |
| **Katman 5a: Açıklayıcı ajan** | Tamamlandı (`enrich/triage.py`, `policy-13`) | **TAMAMLANDI (Korunacak ve yeniden ölçülecek)** | Kanıt kapıları (`_apply_gates`) ile doğrulanan açıklama, gerekçe, CWE eşlemesi ve metinsel düzeltme önerisi üretmektedir; `policy-13` altında ≥40 vakada yeniden ölçülecektir. |
| **Katman 5b: Düzeltici ajan (otomatik kod yaması)** | Yalnızca metinsel düzeltme önerisi (`remediation`) var | **Kapsam dışı** *(Bilinçli mimari sapma)* | `docs/ARCHITECTURE.md §7` güvenlik ilkesi (*"LLM çıktısı hiçbir zaman doğrudan dosyaya yazılmaz"*) ve `D1` determinizm kuralı gereği, izole test/sandbox doğrulaması olmadan otomatik yama üretmek yeni güvenlik açıkları veya kırılmalar doğurabileceğinden yalnızca metinsel düzeltme önerisiyle sınırlandırılmıştır. |
| **Değerlendirme kümesi (150–200 AI dosyası, kör etiketleme)** | Yalnızca insan yazımı 3 kasıtlı açıklı uygulama kullanıldı | **40–60 AI dosyası ölçeğinde YAPILACAK** *(Ölçek uyarlaması)* | Dönem süresi içinde iki bağımsız etiketleyiciyle kör etiketleme kalitesini korumak amacıyla 3 LLM modeli × 4 istem ailesiyle **40–60 dosyalık** AI kod kümesi kurulacak ve etiketleyici uyumu **Cohen's kappa** ile raporlanacaktır. |
| **Semgrep tek başına vs. Aegis karşılaştırması** | Yalnızca geliştirme benchmark'larında duyarlılık ölçüldü | **YAPILACAK (Kapsam İçi)** | Kural geliştirmede hiç kullanılmamış ayrılmış bir benchmark ve AI değerlendirme kümesi üzerinde; *(1) Yalnızca Semgrep*, *(2) Semgrep + Aegis kuralları/katmanları* ve *(3) Semgrep + Aegis + LLM triyajı* için TP, FP, FN, kesinlik (precision) ve duyarlılık (recall) tablosu üretilecektir. |

---

## 3. Bilinçli Olarak Bırakılan Bileşenlerin (Öneriden Sapmaların) Özeti

Proje raporunun **"Öneriden Sapmalar ve Sınırlılıklar"** bölümünde aşağıdaki üç ana sapma açıkça belgelenecektir:

1. **CodeQL'in Çıkarılması:** Kurulum/derleme maliyeti nedeniyle deterministik çekirdek Semgrep + Python AST tabanlı yerel analizörlerle sınırlandırılmıştır.
2. **Düzeltici Yama Ajanının (Auto-Patching) Çıkarılması:** Güvenlik aracının kendisinin doğrulanmamış LLM kodu yazarak yeni zafiyet üretmesini engellemek amacıyla (`ARCHITECTURE.md §7`) yama üretimi yerine kanıt referanslı metinsel düzeltme rehberi tercih edilmiştir.
3. **CWE/OWASP Metin RAG Katmanının Orta Vadeye Ertelenmesi:** ChromaDB altyapısı projede mevcut olup geçmiş triyaj kararlarının geri getirilmesinde (`DecisionStore`) kullanılmaktadır; statik CWE/OWASP doküman indekslemesi orta vadeli yol haritasına aktarılmıştır.

---

## 4. Teslim Çıktıları ve Doğrulama Planı

1. **Kod ve Testler:** Halüsinasyonlu paket katmanı (çevrimdışı önbellek + isteğe bağlı ağ doğrulaması), sessiz hata yönetimi kuralları, genel sır kuralları, temel JS kuralları ve değerlendirme belgesindeki 8 hatalı örnek dosyayı içeren test fikstürü. *(Yeni katmanlardan en az biri doğrudan proje sahibi tarafından kodlanıp ayrı commit ile belgelenecektir.)*
2. **Deneysel Ölçüm:** 40–60 dosyalık iki kişi kör etiketli AI veri kümesi (Cohen's kappa), kural geliştirmede kullanılmamış ayrılmış benchmark ölçümü, 3 satırlık kesinlik/duyarlılık karşılaştırma tablosu ve `policy-13` altında ≥40 vakalık LLM triyaj değerlendirmesi.
3. **Raporlama:** Güncel mimari akış şeması (yapılmayan katmanlar farklı renkle işaretlenmiş), geliştirme yöntemi ve yapay zekâ kullanımı bölümü ile eksiksiz Türkçe Proje Raporu.
