# ADR-0001: İlk Mimari — Deterministik Çekirdek + Olasılıksal Triyaj

## Status
Accepted (2026-11-14)

## Context

AI destekli bir güvenlik tarayıcısı iki farklı şekilde inşa edilebilir:

**A) LLM-merkezli:** LLM kodu okur, zafiyet bulur, rapor üretir.
**B) Deterministik-merkezli:** Kural motoru (Semgrep) bulgu üretir; LLM yalnızca
doğrular, açıklar ve önceliklendirir.

Bu karar ürünün tüm karakterini belirlediği için ADR olarak kaydedilmiştir.

Kısıtlar:
- Kurumsal kullanımda "neden bu bulgu var / neden yok" sorusuna yanıt verilebilmeli.
- Aynı commit iki kez tarandığında aynı sonuç alınmalı (CI kapısı güvenilir olmalı).
- Model değiştiğinde geçmiş sonuçlar anlamsızlaşmamalı.
- LLM halüsinasyonu asla "yeni zafiyet" olarak raporlanmamalı.

## Decision

**B seçildi.** Mimari iki katmana ayrılır:

1. **Deterministik çekirdek** (Semgrep + normalizasyon + raporlama): saf Python, LLM'siz
   tam çalışır, sürümlenmiş kural setine bağlıdır.
2. **Olasılıksal triyaj** (LLM + ChromaDB benzerlik): yalnızca mevcut `Finding` üzerinde
   sınıflandırma yapar; yeni bulgu üretemez; şema doğrulamalıdır; devre dışı bırakılabilir.

CrewAI, triyaj katmanının **opsiyonel** orkestrasyonudur. `crew.py` içindeki roller
deterministik `triage_finding()` fonksiyonunu çağırır — farklı bir muhakeme katmanı eklemez.
CrewAI kaldırıldığında sistem tam işlevsel kalır.

## Alternatives

| Alternatif | Neden seçilmedi |
|---|---|
| **Saf LLM tarayıcı** | Tekrarlanamaz, kanıtsız, pahalı; halüsinasyon bulguya dönüşür |
| **Saf Semgrep** (LLM'siz) | Mevcut sorunu çözmez: yanlış pozitif yükü ve bağlamsız açıklama |
| **LLM + Semgrep eşit ortak** | Sorumluluk sınırı belirsiz; iki kaynaktan gelen bulgular çelişir |
| **LangChain/LangGraph orkestrasyon** | CrewAI tercih edildi; iki orkestrasyon katmanı karmaşıklık yaratır |
| **CrewAI merkezli tasarım** | Determinizm ve test edilebilirlik kaybolur; sürüm kırılmaları çekirdeği vurur |

## Consequences

### Olumlu
- `--no-llm` modunda **bayt düzeyinde kararlı** çıktı → CI kapısı güvenilir.
- Her bulgu kanıt zinciri taşır → denetlenebilir.
- Model değişimi geçmiş sonuçları geçersiz kılmaz (tespit Semgrep'e bağlı).
- LLM/ChromaDB/CrewAI çökse bile araç çalışır (zarif bozulma).
- Test stratejisi basit: tespit katmanı mock'lanabilir, triyaj katmanı izole test edilir.

### Olumsuz / kabul edilen maliyet
- **Semgrep zorunlu bağımlılık.** Kurulu değilse araç çalışmaz (açık hata verir).
- **Kural seti kapsamı = tespit kapsamı.** Semgrep kuralı olmayan zafiyet bulunamaz.
  Bu bilinçli bir sınırdır: yanlış pozitif üretmektense kapsamı belgelemek tercih edildi.
- **Yenilikçi/bağlamsal zafiyetler** (iş mantığı hataları) MVP'de tespit edilemez.
- Triyaj kalitesi LLM'e bağlı; `unverified` oranı izlenmeli (PRD §9.6).

### İzleme
- `--no-llm` determinizm testi CI'da zorunlu.
- `unverified` oranı < %5 hedefi; aşılırsa prompt/şema gözden geçirilir.
- Semgrep kural seti güncellemeleri CHANGELOG'da ayrıca duyurulur.

## References
- `docs/PRD.md` §7 (A1, A2), §8 (riskler)
- `docs/ARCHITECTURE.md` §1 (P1, P2), §6 (CrewAI sınırı)
