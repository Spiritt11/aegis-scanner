# ADR-0002: Veri Depolama — ChromaDB + Append-only Audit Log

## Status
Accepted (2026-11-14)

## Context

Aegis'in saklaması gereken veri:

1. **Geçmiş triyaj kararları** — benzer bulgularda tutarlı karar vermek için (semantik arama).
2. **Audit kaydı** — "bu karar neden verildi?" sorusuna aylar sonra yanıt verebilmek.
3. **Embedding'ler** — kod parçası özetlerinin vektörleri.

Kısıtlar:
- Tek kullanıcılı, yerel CLI. Sunucu/servis kurulumu kabul edilemez.
- Veri gizli olabilir; varsayılan olarak buluta gönderilmemeli.
- Veri **türetilebilir**: bulgu + karar yeniden üretilebilir → ACID zorunlu değil.
- Semantik arama ürün değerinin parçası (benzer bulgu → tutarlı karar).

Bu aynı zamanda Blueprint §12'deki "minimum kurulum" ilkesiyle uyumlu olmalıdır.

## Decision

**İki parçalı depolama:**

1. **ChromaDB** (gömülü, persistent, `.aegis/chroma/`) — *arama indeksi*.
   > **Güncelleme (2026-12-09, D-P6):** depolama konumu repo içindeki `.aegis/` değil, kullanıcı durum
   > dizinidir (`$XDG_STATE_HOME/aegis/repos/<anahtar>/{chroma,audit}`); taranan repo güvenilmeyen veridir.
   > Ayrıntı: `docs/DATABASE.md` §2, `docs/SECURITY.md` §1.7.
   Tek koleksiyon (`findings`), `metadata.repo_id` ile proje izolasyonu.
2. **Append-only JSONL audit log** (`.aegis/audit/YYYY-MM-DD.jsonl`) — *doğruluk kaynağı*.

İlişkisel veritabanı **kullanılmaz**. Hedef uygulamanın veritabanına **erişilmez**.

Temel ilke: *ChromaDB kaybolabilir, audit log kaybolmamalı.* ChromaDB silinirse
`aegis index rebuild --from-audit` ile yeniden inşa edilir.

## Alternatives

| Alternatif | Neden seçilmedi |
|---|---|
| **SQLite + `sqlite-vec`** | Cazip (tek dosya, ACID) ama vektör eklentisi ekosistemi ChromaDB kadar olgun değil; MVP'de risk |
| **PostgreSQL + pgvector** | Sunucu kurulumu gerekir; tek kullanıcılı CLI için ağır operasyonel yük |
| **FAISS** | Sadece indeks; metadata filtreleme ve persistence elle yazılmalı |
| **Sadece JSON/JSONL** | Semantik arama yok; her sorguda tam tarama |
| **Bulut vektör DB (Pinecone vb.)** | Gizlilik ve ağ bağımlılığı; `--offline` hedefiyle çelişir |
| **Çoklu ChromaDB koleksiyonu** | v0.1 için gereksiz; metadata filtresi yeterli |

## Consequences

### Olumlu
- **Sıfır kurulum:** `pip install` ile gelir, sunucu yok.
- **Gizlilik:** Veri yerel diskte; `--offline` tam çalışır.
- **Türetilebilirlik:** Audit log'dan indeks yeniden inşa edilebilir.
- **Basit operasyon:** `aegis index clear/stats/rebuild` yeterli.
- **Katman ayrımı korunur:** Depolama `persistence/` adaptöründe izole; yarın `pgvector`'a
  geçiş yalnızca adaptörü değiştirir (ARCHITECTURE §10).

### Olumsuz / kabul edilen maliyet
- **Transactional bütünlük yok.** ChromaDB yazımı yarıda kalırsa indeks eksik olabilir;
  audit log doğru kalır. Kabul edildi: indeks türetilebilir.
- **Embedding boyutu disk maliyeti.** 10k bulgu ~50-100 MB. Kabul edilebilir (DATABASE §8).
- **`repo_id` disiplini zorunlu.** Filtresiz sorgu projeler arası kirlilik yaratır;
  kod incelemesinde reddedilir ve test ile korunur.
- **ChromaDB sürüm kırılmaları.** `>=0.5,<0.7` aralığına kilitlendi; major geçişte
  `rebuild` prosedürü var.
- **Semantik aramanın doğruluğu embedding modeline bağlı.** Kötü model → yanlış benzer
  kararlar. Azaltım: `min_confidence` eşiği ve `verdict != uncertain` filtresi.

### İzleme
- `test_no_absolute_paths_in_store`, `test_store_never_contains_secrets`,
  `test_gitignore_covers_aegis_dir` zorunlu testler.
- İndeks boyutu `aegis index stats` ile izlenir; 500 MB üstünde uyarı.

## References
- `docs/DATABASE.md` (tam şema ve yaşam döngüsü)
- `docs/PRD.md` §7 (A3, A4), §8 (ChromaDB kirlenme riski)
- `docs/ARCHITECTURE.md` §10 (genişleme noktaları)
