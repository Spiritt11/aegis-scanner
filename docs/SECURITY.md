# SECURITY — Aegis Scanner

## 1. Tehdit Modeli ve Temel İlkeler

1. **Taranan kod = güvenilmeyen veri:** Hedef repodaki hiçbir dosya çalıştırılmaz, `importlib` ile yüklenmez veya `eval`/`exec` edilmez.
2. **LLM bulgu üretemez:** Tespit yalnızca deterministik Semgrep kurallarına dayanır; LLM yalnızca mevcut `Finding` üzerinde triyaj ve açıklama yapar.
3. **Prompt injection savunması:**
   - Kod `<untrusted_code>...</untrusted_code>` bloğunda verilir ve içerideki `</untrusted_code>` kaçışları etkisizleştirilir (`&lt;/untrusted_code&gt;`).
   - Güvenilir prompt başlığına giren, taranan repodan gelen alanlar (`rule_id`, `cwe`, dosya yolu) de temizlenir: kontrol karakterleri ve satır ayırıcıları boşluğa çevrilir, ayraç etiketleri etkisizleştirilir, uzunluk 500 karakterle sınırlanır. Ayraç eşleşmesi büyük/küçük harfe ve etiketin içindeki boşluğa bakmaz (`</UNTRUSTED_CODE>`, `</untrusted_code >`).
   - LLM'in araç çağırma (tool-calling) yetkisi yoktur.
   - Çıktı Pydantic v2 JSON şeması ile doğrulanır; uymazsa bulgu `unverified` işaretlenir.
4. **Severity bütünlüğü:** `high` ve `critical` önem dereceli bulgular LLM tarafından asla düşürülemez
   ve `false_positive` ile bastırılamaz (`uncertain`'a çevrilir); yalnızca analist override'ı bastırabilir.
   Koddaki "bu güvenli / iç araç" türü yorumlar prompt'ta kanıt sayılmaz.
   medium/low bulgularda LLM `false_positive`'i de `true_positive` gibi kanıt ister: bulgunun kendi dosyasında,
   bağlamda görünen bir satırı gösteren kanıt yoksa karar `uncertain`'a çevrilir (kod içinde uygulanır, yalnızca
   prompt'ta istenmez); kanıtsız bir model cümlesi bir bulguyu `--fail-on` dışına çıkaramaz.
   Kod bağlamı boşsa (dosya yok/okunamıyor/kök dışında) LLM hiç çağrılmaz; bulgu `unverified` olur ve bu sonuç
   önbellekte doğrulanmış karar olarak kullanılmaz.
5. **Secret hijyeni:**
   - `aegis.toml` içinde `api_key`, `secret`, `password`, `token` alanları `ConfigError` ile reddedilir.
   - Tüm kod bağlamları ve gerekçeler LLM çağrısı ve audit log öncesinde `redact()` filtresinden geçer. JSON/dict biçimli secret'lar (`{"password": "..."}`, `cfg["token"] = "..."`) ve `Authorization: Basic` maskelenir; yalnızca bir secret'ı *okuyan* kod (`password = request.form["password"]`, `os.environ[...]`, `get_password()`) maskelenmez, çünkü veri akışı triyaj için gereklidir.
   - Yapılandırma hataları (`ConfigError`) ve `AegisConfig.__repr__` API anahtarını, taban URL'yi veya reddedilen değeri göstermez; yalnızca alan yolu ve neden yazılır.
6. **Alt süreç ve dosya sistemi sınırları:**
   - Semgrep ve git yalnızca `subprocess.run(..., shell=False)` ve argüman listesi ile çalıştırılır.
   - Hedef yollar `workspace_root` dışına çıkamaz (`TargetError`).
   - Ağ erişimi varsayılan olarak kapalıdır (`security.allow_network = false`).

## 2. Güvenlik Testleri ve Denetim

- Güvenlik testleri: `.venv/bin/pytest -m security`
- Bağımlılık CVE taraması: `.venv/bin/pip-audit`
- Statik kod ve mimari denetim: `./scripts/lint.sh`
