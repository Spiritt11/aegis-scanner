# Kod standartları (ajanlar uyar, şef kontrol eder)

Projenin kendi kuralları (`AGENTS.md`, linter, tip kontrolü) her zaman geçerlidir; bu dosya onların
üstüne eklenir. Bir madde projenin kuralıyla çelişirse proje kuralı kazanır ve şef durumu kullanıcıya
söyler.

## 1. Okunabilirlik
- İsimler ne yaptığını söylesin: `calculate_total_price`, `x2` değil. Bool'lar `is_`/`has_` ile başlasın.
- Bir fonksiyon tek iş yapsın; ~30 satırı veya 3 seviye iç içe bloğu geçiyorsa böl.
- Erken dönüş (guard clause) kullan; `else` merdiveni kurma.
- Sihirli sayı/metin yok: adlandırılmış sabit kullan.
- Yorum *neden*i anlatsın; *ne*yi kod zaten anlatıyor. Herkese açık sınıf/fonksiyonlarda kısa docstring.

## 2. Normalizasyon
İki anlamı var, ikisi de geçerli:
- **Kod tutarlılığı:** aynı repoda tek isimlendirme stili, tek formatlayıcı ayarı, tek hata yönetimi
  biçimi, tek import düzeni. Yeni kod çevresindeki kodun stiline uyar.
- **Veri normalizasyonu:** aynı bilgi tek yerde tutulur. Veritabanı şemaları en az 3NF olur
  (tekrar eden sütun grubu yok, kısmi/geçişli bağımlılık yok); türetilebilen değer saklanmaz,
  hesaplanır. Yapılandırma sabitleri tek modülde tanımlanır, kopyalanmaz. Girdi (metin, yol, tarih)
  sisteme girerken bir kez normalize edilir (ör. `strip`, küçük harf, mutlak yol) ve içeride hep o biçim kullanılır.

## 3. Tekrar yok (DRY)
- Aynı veya neredeyse aynı fonksiyon ikinci kez tanımlanmaz. Yazmadan önce repoda ara
  (`grep -rn "def <benzer_isim>"`); varsa onu kullan veya genelleştir.
- Üç yerde benzer blok varsa ortak yardımcıya ya da taban sınıfa taşı.
- Kopyala-yapıştır testler yerine parametreli test kullan.

## 4. Sınıf tasarımı: soyutlama, kalıtım, çok biçimlilik
Birden fazla *türü* olan bir kavram varsa (ör. farklı rapor biçimleri, farklı ödeme yöntemleri,
farklı dosya ayrıştırıcıları) sınıflarla modelle:

- **Soyutlama:** ortak sözleşmeyi soyut taban sınıf tanımlar (`abc.ABC` + `@abstractmethod`).
  Çağıran kod yalnızca bu sözleşmeyi bilir.
- **Kalıtım:** ortak davranış taban sınıfta bir kez yazılır; alt sınıflar yalnızca farklı olanı yazar.
  Kalıtım "bir türüdür" ilişkisi içindir; sadece kod paylaşmak için kalıtım kurma (o zaman bileşim kullan).
  Hiyerarşi sığ kalsın (genelde 1–2 seviye).
- **Çok biçimlilik:** türe göre `if/elif isinstance(...)` veya `if kind == "pdf"` zinciri yerine her alt
  sınıf aynı metodu kendi biçimiyle uygular; çağıran tek satırla `obj.render()` der.

```python
from abc import ABC, abstractmethod


class Report(ABC):
    """Bir bulgu listesini belirli bir biçimde dışa aktarır."""

    def export(self, findings: list[Finding]) -> str:
        ordered = sorted(findings, key=lambda f: (f.file, f.line))  # ortak davranış: bir kez
        return self._render(ordered)

    @abstractmethod
    def _render(self, findings: list[Finding]) -> str:
        """Alt sınıf yalnızca biçimi tanımlar."""


class JsonReport(Report):
    def _render(self, findings: list[Finding]) -> str:
        return json.dumps([f.to_dict() for f in findings], sort_keys=True)


class MarkdownReport(Report):
    def _render(self, findings: list[Finding]) -> str:
        return "\n".join(f"- `{f.file}:{f.line}` {f.title}" for f in findings)


def write_report(report: Report, findings: list[Finding]) -> str:
    return report.export(findings)  # türü bilmeden çalışır
```

Ne zaman sınıf **kurma**: tek bir varyantı olan, durumu olmayan küçük bir dönüşüm için düz fonksiyon
daha okunabilir. Gelecekte belki lazım olur diye boş soyutlama ekleme; amaç tekrarı ve tür
dallanmasını yok etmek, katman sayısını artırmak değil.

## Şefin kontrol listesi
- [ ] İsimler açık, fonksiyonlar kısa ve tek amaçlı, iç içe derinlik makul.
- [ ] Çevredeki kodla aynı stil; aynı bilgi/sabit iki yerde tanımlanmamış; şema normal biçimde.
- [ ] Yeni fonksiyonların repoda bir benzeri yok (grep ile kontrol edildi).
- [ ] Tür dallanması (`isinstance`/`kind ==` zinciri) çok biçimlilikle değiştirilmiş; soyut taban
      sınıf ortak sözleşmeyi tanımlıyor; kalıtım yalnızca "bir türüdür" ilişkisinde.
- [ ] Gereksiz soyutlama yok (tek alt sınıflı taban sınıf, hiçbir şey yapmayan sarmalayıcı).
- [ ] Testler yeni davranışı ve hata yollarını kapsıyor; lint/tip/test komutları şef tarafından çalıştırıldı.
