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
# Çevrimdışı / deterministik tarama (LLM olmadan)
aegis scan src/ --no-llm --format md

# CI kapısı (SARIF çıktısı + yüksek önem derecesinde exit 1)
aegis scan src/ --no-llm --format sarif --fail-on high --output reports/aegis.sarif

# Yapılandırma doğrulama
aegis config validate
```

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
