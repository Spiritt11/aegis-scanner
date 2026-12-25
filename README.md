# Aegis Scanner

Deterministik çekirdek (Semgrep) + olasılıksal LLM triyajı ile çalışan AI destekli kod güvenlik tarayıcısı.

> **Temel ilke:** LLM bulgu *üretmez*, yalnızca Semgrep bulgularını doğrular, açıklar ve önceliklendirir.

## Kurulum

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
# Opsiyonel ChromaDB ve CrewAI desteği:
# pip install -e ".[store,crew]"
```

Harici tarayıcı:
- `semgrep` (`>=1.60`) sistemde kurulu olmalıdır (`pipx install semgrep` veya `uv tool install semgrep`).

## Hızlı Başlangıç

```bash
# Çevrimdışı / ağ kapalı deterministik tarama (yerel --rules dizini zorunlu)
aegis scan src/ --no-llm --offline --rules rules/ --format md

# Çevrimiçi deterministik tarama (Semgrep kayıt kuralları + Aegis kuralları, LLM olmadan)
aegis scan src/ --no-llm --format md

# Çevrimdışı CI kapısı (SARIF çıktısı + yüksek önem derecesinde exit 1)
aegis scan src/ --no-llm --offline --rules rules/ --format sarif --fail-on high --output reports/aegis.sarif

# Yapılandırma doğrulama
aegis config validate
```

> **Çevrimdışı notu:** `--offline` veya `AEGIS_ALLOW_NETWORK=false` etkin olduğunda `--config auto` kullanılamadığı için yerel `--rules <dizin>` verilmelidir. Aegis, Semgrep'in çevrimdışı ortamda güncelleme kontrolü yüzünden 10 saniye takılmasını önlemek için alt süreçlerde `SEMGREP_ENABLE_VERSION_CHECK=0` (ve çevrimdışı modda ayrıca `SEMGREP_SEND_METRICS=off`) değerini otomatik ayarlar.

## Benchmarklar ve Değerlendirme

- Regresyon benchmark cevap anahtarları ve hazırlanma yöntemi: [benchmarks/README.md](benchmarks/README.md)
- AI üretimi kör değerlendirme kümesi protokolü: [benchmarks/ai_corpus/README.md](benchmarks/ai_corpus/README.md)

## Geliştirme

```bash
pytest
ruff check src tests
mypy
lint-imports
```

Detaylar için `docs/` altındaki dokümanlara bakın.

## Güvenlik ve Lisans

Güvenlik açığı bildirimi için [SECURITY.md](SECURITY.md). Lisans: [MIT](LICENSE).
