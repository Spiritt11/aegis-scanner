# TECH_STACK — Aegis Scanner

| Alan | Değer |
|---|---|
| Sürüm | 0.1 |
| Durum | Onaylandı — Faz 2 uygulamasına hazır |
| Karar kayıtları | `docs/adr/` |

---

## 1. Özet tablo

| Katman | Seçim | Sürüm politikası | Gerekçe |
|---|---|---|---|
| Dil | **Python** | `>=3.11,<3.16` | CrewAI, ChromaDB ve Semgrep entegrasyonu olgun; geliştirme ortamı 3.15 |
| Paket/ortam | **uv** | güncel stabil | Kilitli, hızlı, `pyproject.toml` tek kaynak (ADR-0002) |
| CLI | **typer** | `>=0.12` | Tip ipuçlarından argüman/help üretimi; test edilebilirlik |
| Tespit | **Semgrep** (harici binary) | `>=1.60` pinlenir | Kural tabanlı, deterministik, geniş dil desteği |
| Vektör DB | **ChromaDB** | `>=0.5,<0.7` | Gömülü/persistent, sunucu gerektirmez (ADR-0002) |
| Agent orkestrasyon | **CrewAI** (opsiyonel) | `>=0.70,<0.90` | Faz 2 hızlandırıcı; çekirdek değil (ADR-0001) |
| LLM erişimi | Sağlayıcı-bağımsız adaptör | — | OpenAI-compatible varsayılan; Anthropic/Ollama adaptörü |
| HTTP | **httpx** | `>=0.27` | Timeout ve async desteği; `requests`'ten daha kontrollü |
| Veri modeli | **pydantic v2** | `>=2.6` | Şema doğrulama + JSON şeması üretimi (LLM çıktı doğrulaması) |
| Yapılandırma | **pydantic-settings** + `tomllib` | stdlib + `>=2.2` | `aegis.toml` + env; secret yalnızca env |
| Test | **pytest** + `pytest-cov` + `pytest-asyncio` | güncel | Standart; fixture ekosistemi |
| Lint/format | **ruff** | güncel | Tek araç; format + lint |
| Tip kontrolü | **mypy --strict** | güncel | LLM çıktı sınırlarında tip güvenliği |
| Katman kontrolü | **import-linter** | güncel | Mimari sözleşmeyi CI'da zorlar |
| Bağımlılık güvenliği | **pip-audit** | güncel | Bilinen CVE taraması |

---

## 2. Bağımlılık politikası

1. **Önce stdlib.** Yeni bağımlılık yalnızca stdlib ile makul olmayan bir iş için eklenir.
2. **Tek amaçlı, bakımlı, lisansı uyumlu.** Lisans `docs/THIRD_PARTY.md`'de listelenir.
3. **Sürüm aralığı + kilit dosyası.** `pyproject.toml` aralık, `uv.lock` kesin sürüm.
4. **Güvenlik yamaları otomatik.** `pip-audit` CI'da çalışır; yüksek CVE'de build kırılır.
5. **CrewAI izole.** `[project.optional-dependencies] crew = [...]` — kurulmadan da çalışır.
6. **Yeni bağımlılık = insan onayı.** Agent kendi başına paket ekleyemez (Blueprint §10.2).

### 2.1 `pyproject.toml` iskeleti

```toml
[project]
name = "aegis-scanner"
requires-python = ">=3.11,<3.16"
dependencies = [
  "typer>=0.12",
  "pydantic>=2.6",
  "pydantic-settings>=2.2",
  "httpx>=0.27",
  "chromadb>=0.5,<0.7",
  "rich>=13.7",
]

[project.optional-dependencies]
crew = ["crewai>=0.70,<0.90"]
dev  = ["pytest", "pytest-cov", "pytest-asyncio", "ruff", "mypy",
        "import-linter", "pip-audit", "types-*"]

[project.scripts]
aegis = "aegis.cli:app"

[tool.ruff]
line-length = 100
target-version = "py311"

[tool.mypy]
strict = true
files = ["src/aegis"]

[tool.pytest.ini_options]
addopts = "-ra --strict-markers"
testpaths = ["tests"]
markers = ["unit", "integration", "security", "slow", "network"]

[tool.importlinter]
root_package = "aegis"
```

---

## 3. Neden bu araçlar — ve neden *değil*

| Seçim | Alternatif | Neden bu? |
|---|---|---|
| typer | `click` / `argparse` | Tip ipuçları tek kaynak; `argparse` çok elle, `click` dekoratör gürültüsü |
| pydantic v2 | dataclasses + elle doğrulama | LLM çıktı doğrulaması ve JSON şeması üretimi yerleşik |
| ChromaDB | `FAISS` / `pgvector` / `sqlite-vec` | Sunucusuz, persistent, metadata filtreleme; MVP'de ağır altyapı gereksiz |
| CrewAI | LangGraph / AutoGen / elle asyncio | Kullanıcı tercihi + rol soyutlaması; **ama** çekirdek dışında tutuldu |
| ruff | flake8 + black + isort | Tek araç, tek config, 10x hızlı |
| uv | pip + poetry | Hız + kilit + `pyproject` tek kaynak |
| Semgrep | Bandit / CodeQL | Çok dilli, kural yazımı kolay, JSON çıktısı; CodeQL lisans/kurulum ağır |
| httpx | requests | Async + timeout + mock kolaylığı |

**Kullanmayacaklarımız (bilinçli):**
- **Django/FastAPI:** MVP'de HTTP sunucusu yok, CLI yeterli. Gerekirse v0.3.
- **Celery/Redis:** Eşzamanlılık `asyncio.Semaphore` ile yeterli; dağıtık kuyruk gereksiz.
- **LangChain:** CrewAI ile örtüşür; iki orkestrasyon katmanı karmaşıklık yaratır.
- **Docker (geliştirme):** Bu ortamda yok; native `uv` yeterli. CI'da gerekirse imaj.

---

## 4. Geliştirme ortamı (bu makine)

| Araç | Durum | Not |
|---|---|---|
| Python | ✅ 3.15.0 | `requires-python` üst sınırı 3.16 ile uyumlu |
| git | ✅ 2.55.0 | — |
| uv | ❌ kurulu değil | Faz 2'de `curl -LsSf https://astral.sh/uv/install.sh \| sh` |
| Semgrep | ❌ kurulu değil | `uv tool install semgrep` veya `pipx` |
| Node | ❌ yok | Gerekmiyor (saf Python) |
| Docker | ❌ yok | Gerekmiyor |

> **Önemli:** Semgrep kurulmadan `scan` çalışmaz. Bu yüzden Faz 2'de
> `scripts/setup.sh` semgrep varlığını kontrol eder ve yoksa **anlaşılır hata** verir.

---

## 5. Test stratejisi (özet — detay `docs/TESTING.md`, Faz 2)

| Seviye | Kapsam | Araç | Ağ? |
|---|---|---|---|
| Unit | `domain`, `normalize`, `redact`, `sarif`, `budget` | pytest | Hayır |
| Integration | `scan_pipeline` uçtan uca (sahte semgrep + sahte LLM) | pytest | Hayır (mock) |
| Security | prompt injection, secret sızması, komut enjeksiyonu | pytest | Hayır |
| Contract | LLM JSON şeması uyumu | pytest + pydantic | Hayır |
| Live (opsiyonel) | gerçek Semgrep + gerçek LLM | pytest `-m network` | Evet |

**Sahte semgrep:** `tests/fixtures/semgrep/*.json` — gerçek Semgrep çıktısının kaydedilmiş
örnekleri. Böylece CI'da Semgrep kurulumu gerekmez ve testler deterministik kalır.

---

## 6. Sürüm ve release politikası

- **SemVer.** `0.x` döneminde kırıcı değişiklik olabilir; `Finding` şeması `schema_version` taşır.
- **CHANGELOG.md** her kullanıcı-görünür değişiklikte güncellenir (Keep a Changelog).
- **Model pinleme:** Raporda `model_id` + `semgrep_version` yer alır; tekrarlanabilirlik için.
- **Release kapısı:** dogfooding (`aegis scan src/ --no-llm`) temiz olmalı.
