# TESTING — Aegis Scanner

## 1. Test Piramidi ve Marker'lar

| Marker | Kapsam | Ağ Erişimi | Komut |
|---|---|---|---|
| `unit` | `domain`, `config`, `normalize`, `redact`, `reporting`, `budget`, `cli`, `llm`, `semgrep` | Hayır | `.venv/bin/pytest -m unit` |
| `integration` | `scan_pipeline`, `triage_pipeline` (sahte Semgrep + sahte LLM) | Hayır (mock) | `.venv/bin/pytest -m integration` |
| `security` | Prompt injection (`<untrusted_code>`), secret redaksiyonu, path traversal, `.gitignore` | Hayır | `.venv/bin/pytest -m security` |
| `slow` | Büyük girdi / performans testleri | Hayır | `.venv/bin/pytest -m slow` |
| `network` | Canlı Semgrep + gerçek LLM API testleri (varsayılan koşuda hariç) | Evet | `.venv/bin/pytest -m network` |

## 2. Kapsam Hedefleri

- `domain/` ve `app/`: **≥ %85**
- Genel proje toplamı: **≥ %75**
- Ölçüm komutu: `./scripts/test.sh`

## 3. Determinizm ve Altın Test Seti Kuralları

1. `--no-llm` modunda aynı girdi iki kez tarandığında JSON çıktısı (yalnızca `duration_ms` ve zaman damgası hariç) **bayt düzeyinde eşit** olmalıdır.
2. Tüm dış sınırlar (`SemgrepRunner`, `LLMClient`, `DecisionStore`) testlerde sahte/mock adaptörlerle izole edilir.
3. Başarısız bir test CI'ı geçirmek için asla silinmez veya gevşetilmez.
