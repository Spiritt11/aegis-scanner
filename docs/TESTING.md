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

## 4. Triage Kalite Ölçümü (LLM, isteğe bağlı)
- Etiketli sentetik vakalar: `tests/fixtures/triage_eval/cases.json` (üçüncü taraf kod içermez).
  Her vaka için `accepted` = kabul edilen **nihai** karar(lar) (Aegis politikaları uygulandıktan sonra).
  Set dengelidir: "her şeye gerçek açık" diyen de, "her şeye şüpheli" diyen de kaybeder.
- Ölçüm mantığı `aegis.app.triage_eval` içindedir ve sahte LLM ile birim testlidir
  (`tests/unit/test_triage_eval.py`); CI'da gerçek LLM çağrısı yapılmaz.
- Gerçek modellerle karşılaştırma (ağ opt-in, yalnızca sentetik vakalar gönderilir):
  ```bash
  AEGIS_ALLOW_NETWORK=true .venv/bin/python scripts/triage_eval.py \
      --model <model-a> --model <model-b> --details --output reports/triage-eval.md
  ```
- Triage prompt'u veya varsayılan model değiştirilmeden önce ve sonra bu ölçüm çalıştırılmalı;
  sonuç PR açıklamasına eklenmelidir.

## 5. Tespit Benchmark'ı (PyGoat, LLM'siz)
- Cevap anahtarı: `benchmarks/pygoat.json` — PyGoat'taki (OWASP, kasıtlı açıklı uygulama) kod seviyesi
  açıkların dosya/satır listesi; PyGoat kodu içermez, commit sabitlenmiştir. Kapsam dışılar (`out_of_scope`) ayrıca
  listelenir (HTML şablon XSS'i, mantık açıkları, bağımlılık sürümleri).
- Ölçüm (benchmark kodu çalıştırılmaz/import edilmez, yalnızca taranır):
  ```bash
  mkdir -p ~/aegis-bench && cd ~/aegis-bench
  git clone https://github.com/adeyosemanputra/pygoat.git && git -C pygoat checkout 2aa4cc1
  aegis scan pygoat --no-llm --format json --output pygoat.json
  python <aegis>/scripts/bench_score.py <aegis>/benchmarks/pygoat.json pygoat.json --prefix pygoat/
  ```
- İkinci benchmark: `benchmarks/dvpwa.json` (DVPWA, aiohttp, commit `4a8f4a4`); aynı komutlarla
  (`https://github.com/anxolerd/dvpwa.git`, `--prefix dvpwa/`). Geçmiş: 2/5 (%40) → 5/5 (%100), 2026-11-19.
- Üçüncü benchmark: `benchmarks/vulpy.json` (Vulpy, Flask, commit `5249cc8`; yalnızca `bad/` taranır:
  `aegis scan vulpy/bad ...`, `--prefix vulpy/`, `https://github.com/fportantier/vulpy.git`). Geçmiş: 6/14 (%43) →
  11/14 (%79), 2026-11-19. `vulpy/good` (düzeltilmiş sürüm) yanlış alarm kontrolü için ayrıca taranır.
- Skor yalnızca **tespit** (recall) ölçer; triage kararlarını ölçmez. Kural ekleyen/değiştiren her PR'da önce ve
  sonra çalıştırılmalı, sonuç PR açıklamasına eklenmeli. Geçmiş: 12/18 (%67) → 17/18 (%94), 2026-11-18.
- Kural testleri: `semgrep --test` `paths:` filtrelerini uygulamaz; dosya adına bağlı kurallar (ör. Django
  `settings.py`) ayrıca gerçek bir taramayla test edilir (`tests/integration/test_semgrep_rules.py`).
