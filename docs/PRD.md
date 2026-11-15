# PRD — AI Destekli Kod Güvenlik Tarayıcısı

| Alan | Değer |
|---|---|
| Ürün adı (çalışma) | Aegis Scanner |
| Sürüm | 0.1 (MVP) |
| Durum | Onaylandı — Faz 1'e geçildi |
| Son güncelleme | 2026-11-14 |
| Sahip | spoti |

---

## 1. Problem

Klasik statik analiz (SAST) araçları yüksek hacimde bulgu üretir ve bunların önemli bir kısmı
yanlış pozitiftir. Bu nedenle geliştiriciler bulguları incelemeyi bırakır ("alert fatigue").
Buna karşılık yalnızca LLM'e dayanan tarayıcılar; doğrulanamayan, tekrarlanamayan ve
kanıtsız sonuçlar üretir.

**Fırsat:** Deterministik kanıtı (Semgrep) LLM muhakemesiyle birleştiren, her bulgunun
kanıt zincirini saklayan ve gürültüyü azaltan bir tarayıcı.

**Temel tasarım ilkesi:** LLM bulgu *üretmez*, bulgu *doğrular ve açıklar*.
Tespit Semgrep kurallarından gelir; LLM yalnızca bağlamı toplar, yanlış pozitifi ayıklar,
etki analizini yazar. Böylece sonuç tekrar üretilebilir ve denetlenebilir kalır.

---

## 2. Hedef kullanıcılar

| Persona | İhtiyaç | Başarı ölçütü |
|---|---|---|
| **Geliştirici (birincil)** | Commit öncesi hızlı, gürültüsüz uyarı | 30 sn altında, eyleme dönük ≤10 bulgu |
| **CI/Platform mühendisi** | Deterministik kapı (gate), makine okunur çıktı | Aynı commit → aynı sonuç; SARIF çıktısı |
| **Güvenlik analisti** | Önceliklendirilmiş, kanıtlı triyaj kuyruğu | Her bulguda dosya/satır/veri akışı kanıtı |
| **Denetçi / yönetici** | "Neden bu bulgu var/ yok" sorusuna yanıt | Karar gerekçesi ve model/araç sürümü kayıtlı |

---

## 3. Kullanıcı senaryoları

### US-1 — Yerel ön tarama
Geliştirici `aegis scan .` çalıştırır. Semgrep hızlı kural setiyle taranır; LLM yalnızca
şüpheli bulguları triyaj eder. Terminalde önceliklendirilmiş kısa liste ve `report.md`
üretilir. Ağ erişimi kapalıysa (`--offline`) yalnızca deterministik sonuç verilir.

### US-2 — CI kapısı
CI, `aegis scan --format sarif --fail-on high` çalıştırır. LLM adımı Sabit `--no-llm`
modunda veya bütçe sınırıyla çalışır. Yeni eklenen yüksek önem dereceli bulgu varsa iş
başarısız olur; çıktı GitHub Code Scanning'e yüklenir.

### US-3 — Analist triyajı
Analist, `aegis scan --baseline main` ile yalnızca yeni/değişen bulguları görür ve
`aegis triage` ile mevcut rapor üzerindeki bulguları triyaj kuyruğundan geçirir. Her
bulguda: kural kimliği, veri akışı (source → sink), LLM'in yanlış pozitif gerekçesi
(varsa) ve düzeltme önerisi bulunur. Analist bir bulguyu `false_positive` olarak
işaretler; bu karar ChromaDB'de geri bildirim olarak saklanır.

### US-4 — Bilgi tabanlı açıklama
Yeni bir kural devreye alındığında sistem, kuralın CWE/OWASP karşılığını ve önceki benzer
bulguların nasıl sonuçlandığını vektör aramasıyla getirir; böylece tutarlı gerekçe üretir.

---

## 4. Kapsam

### 4.1 MVP (v0.1) — dahil
- CLI: `scan`, `triage`, `rules list`, `version`
- Yerel dizin veya git diff taraması (yalnızca **Python** ve **JavaScript/TypeScript** dosyaları)
- Semgrep entegrasyonu: hazır kural setleri + repoya özel kural dizini
- Bulgu normalizasyonu (ortak `Finding` şeması)
- LLM triyaj katmanı: yanlış pozitif ayıklama, CWE etiketleme, düzeltme önerisi,
  güven skoru — hepsi **kanıta bağlı** ve şema doğrulamalı
- ChromaDB: kod parçası ve geçmiş karar indeksi (yerel, persistent)
- Raporlama: `json`, `sarif`, `md`
- Bütçe ve güvenlik kontrolleri: token/maliyet limiti, secret redaksiyonu, `--offline`
- Yapılandırma: `aegis.toml` + `.env` (secret'lar yalnızca ortam değişkeni)

### 4.2 MVP dışı (bilinçli olarak yok)
- Otomatik düzeltme commit'i veya PR açma (yalnızca öneri metni)
- SAST dışı tarama: DAST, ağ taraması, container imaj taraması
- Python/JS dışındaki diller (Go, Java, C# vb. — v0.2)
- Çok kullanıcılı SaaS, web arayüzü, kimlik doğrulama
- Agent'ın kendi başına exploit/ PoC çalıştırması (**kalıcı olarak yasak**)
- Yerel model barındırma (v0.2'de değerlendirilecek)

### 4.3 v0.2 adayları
Go/Java desteği, yerel embedding modeli, IDE (VS Code) eklentisi, kurum içi kural
paylaşımı, SBOM/dependency taraması, artımlı indeksleme.

---

## 5. Fonksiyonel gereksinimler

| ID | Gereksinim | Öncelik |
|---|---|---|
| FR-01 | `aegis scan <path>` verilen dizini tarar; sonuçları deterministik sırada döner | P0 |
| FR-02 | Semgrep çalıştırma izole edilir; hata/ zaman aşımı kontrollü raporlanır | P0 |
| FR-03 | Tüm bulgular tek bir `Finding` şemasına normalize edilir (kural, CWE, konum, kanıt, önem) | P0 |
| FR-04 | LLM triyajı yalnızca `Finding` + sınırlı kod bağlamı ile yapılır; çıktı JSON şemasına uymazsa bulgu `unverified` işaretlenir | P0 |
| FR-05 | Tarama çıktısındaki dosya içerikleri LLM'e gönderilmeden önce secret redaksiyonundan geçer | P0 |
| FR-06 | Rapor `json`/`sarif`/`md` formatlarında üretilir; rapor metadata'sı araç+model sürümünü içerir | P0 |
| FR-07 | `--offline` bayrağı ağ çağrılarını tamamen kapatır | P0 |
| FR-08 | Token/maliyet bütçesi aşılırsa LLM adımı durur, deterministik sonuçlar korunur | P0 |
| FR-09 | `--fail-on {none,low,medium,high,critical}` CI kapı davranışını belirler | P1 |
| FR-10 | ChromaDB'de geçmiş kararlar saklanır ve benzer bulgularda geri getirilir | P1 |
| FR-11 | `aegis triage --baseline <ref>` yalnızca yeni/değişen bulguları gösterir | P1 |
| FR-12 | Repo özel Semgrep kuralları `rules/` altından yüklenir, şema doğrulanır | P1 |
| FR-13 | Her LLM kararı için gerekçe + kanıt referansı kaydedilir (audit log) | P1 |
| FR-14 | `aegis rules list/validate` kural envanterini ve geçerliliğini gösterir | P2 |

---

## 6. Fonksiyonel olmayan gereksinimler

### 6.1 Güvenilirlik ve tekrarlanabilirlik
- Aynı girdi + aynı Semgrep sürümü + `--no-llm` → **bayt düzeyinde kararlı** JSON çıktısı (sıralama, zaman damgası hariç).
- LLM katmanı sabit `temperature=0` ve kayıtlı model kimliğiyle çalışır; model sürümü raporda yer alır.
- Harici servis hatasında tarama **başarısız olmaz**; ilgili bulgular `unverified` olarak işaretlenir.

### 6.2 Performans
- 50k satır Python deposu, `--no-llm`: ≤ 60 sn (lokal).
- LLM triyajı: bulgu başına ≤ 5 sn ortalama; eşzamanlılık üst sınırı yapılandırılabilir (varsayılan 4).
- Bellek: 500 MB üst sınır (indeksleme hariç).

### 6.3 Maliyet
- Varsayılan bütçe: tarama başına 0,25 USD ve 100k token; aşımda sert duruş.
- LLM'e gönderilen bağlam: bulgu başına ≤ 200 satır / ≤ 6k token (progressive disclosure).

### 6.4 Gizlilik
- Varsayılan olarak yalnızca bulgu çevresindeki kod parçaları gönderilir; tam repo asla gönderilmez.
- `--offline` ve `AEGIS_ALLOW_NETWORK=false` ile hiçbir dış çağrı yapılmaz.
- ChromaDB verisi yerel dizinde tutulur, `.gitignore` ile hariç tutulur.

### 6.5 Güvenlik (ürünün kendisi için)
- Taranan kod **güvenilmeyen veri** olarak ele alınır: prompt injection, talimat taklidi ve
  gizli talimat içeren yorumlar engellenir (sistem prompt'u + içerik sınırlama + çıktı şeması).
- Semgrep alt süreci shell üzerinden değil, argüman listesiyle çalıştırılır (komut enjeksiyonu yok).
- Taranan kod **asla çalıştırılmaz**, import edilmez, eval edilmez.
- API anahtarları yalnızca ortam değişkeninden okunur; loglara ve rapora yazılmaz.
- Rapor çıktısı secret içermez (redaksiyon testi zorunlu).

### 6.6 Bakım
- Python 3.11+ (geliştirme ortamı 3.15), `uv` veya `pip` + `venv`.
- Bağımlılıklar kilitlenir; `pip-audit` CI'da çalışır.
- Test kapsamı: `core` modüllerinde ≥ %85, genel ≥ %75.

---

## 7. Mimari ön kararlar (Faz 1'de ADR'ye dönüşecek)

| # | Karar | Gerekçe |
|---|---|---|
| A1 | Tespit = Semgrep, muhakeme = LLM | Tekrarlanabilirlik + açıklanabilirlik |
| A2 | CrewAI yalnızca *triyaj* orkestrasyonunda; çekirdek tarama düz Python | Determinizm ve test edilebilirlik |
| A3 | ChromaDB yerel/persistent, tek koleksiyon + metadata filtreleme | Basitlik; çoklu koleksiyon v0.2 |
| A4 | Bulgu şeması sürümlenmiş (`schema_version`) | Rapor uyumluluğu ve geriye dönük uyum |
| A5 | LLM çıktısı zorunlu JSON şeması + doğrulama; uymazsa `unverified` | Halüsinasyonu bulguya dönüştürmemek |
| A6 | Ağ erişimi varsayılan olarak opt-in değil, opt-out | Kurumsal kullanım ve gizlilik |

---

## 8. Risk analizi

| Risk | Olasılık | Etki | Azaltım |
|---|---|---|---|
| **Prompt injection** (taranan kod içinde talimat) | Yüksek | Yüksek | Kod her zaman `untrusted_data` bloğunda; sistem talimatı önceliği; çıktı şema doğrulaması; araç çağrısı yok |
| LLM halüsinasyonu → sahte bulgu | Yüksek | Yüksek | LLM bulgu üretemez; yalnızca mevcut bulguyu sınıflar |
| Yanlış pozitif yükü azalmaz | Orta | Orta | Baseline + geri bildirim döngüsü; ölçülen FP oranı hedefi |
| Maliyet patlaması | Orta | Orta | Token bütçesi, bağlam sınırı, eşzamanlılık sınırı |
| ChromaDB'ye secret/kod sızması | Orta | Yüksek | Redaksiyon, yerel depo, `.gitignore`, indeks temizleme komutu |
| CrewAI sürüm kırılmaları / non-determinizm | Orta | Orta | Sürüm kilidi, ince adaptör katmanı, çekirdek akışın CrewAI'sız çalışması |
| Semgrep kural seti lisansı | Düşük | Orta | Yalnızca izin verilen lisanslı setler; lisans dosyasında belgele |
| Taraflı değerlendirme (kendi bulgularını "temiz" ilan etme) | Orta | Yüksek | Altın test seti + insan incelemesi; metrikler Bölüm 9'da |
| Taranan reponun devasa olması | Orta | Düşük | Dosya boyutu/ sayısı sınırı, `.semgrepignore` desteği |

---

## 9. Başarı ölçütleri (MVP kabul kriterleri)

1. Altın test setinde (≥ 30 bilinen zafiyet + ≥ 30 temiz örnek) **recall ≥ 0.85**, LLM triyajı sonrası **precision ≥ 0.80**.
2. Aynı girdide iki `--no-llm` çalıştırması arasında **fark = 0** (zaman damgası hariç).
3. Hiçbir test raporunda API anahtarı/secret görünmüyor (otomatik test).
4. 50k satırlık örnek depoda `--no-llm` tarama ≤ 60 sn.
5. Tüm P0 gereksinimleri test kapsamında; CI'da lint + typecheck + test + audit yeşil.
6. LLM şema ihlali oranı < %5 ve bu durumlar `unverified` olarak raporlanıyor.

---

## 10. Açık kararlar (Faz 1'de kapatıldı)

| # | Soru | Alınan karar |
|---|---|---|
| O1 | LLM sağlayıcısı | Sağlayıcı-bağımsız `LLMClient` adaptörü: OpenAI-compatible varsayılan, Anthropic ve Ollama destekli (`API.md` §4) |
| O2 | Embedding modeli | v0.1'de ChromaDB varsayılan yerel/sağlayıcı modeli; v0.2'de `sentence-transformers` (`DATABASE.md` §6) |
| O3 | Paket yönetimi | `uv` + `pyproject.toml` (`TECH_STACK.md` §1, §2) |
| O4 | CLI framework | `typer` (`TECH_STACK.md` §1) |
| O5 | ChromaDB kullanım amacı | Yalnızca geçmiş kararlar (v0.1); tam kod indeksi v0.2 (`DATABASE.md` §3) |
| O6 | CrewAI rol seti | Opsiyonel hızlandırıcı (`crew` extra), çekirdek `triage_finding()` fonksiyonunu sarar (`ARCHITECTURE.md` §6.1) |
