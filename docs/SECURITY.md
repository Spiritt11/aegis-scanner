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
   medium/low bulgularda LLM `false_positive`'i de kanıt ister: bulgunun kendi dosyasında, bağlamda görünen,
   boş ya da yorum olmayan bir **kod satırını** gösteren kanıt yoksa karar `uncertain`'a çevrilir (kod içinde
   uygulanır, yalnızca prompt'ta istenmez). Bu, yalnızca alıntılanan satırın görünür bir kod satırı olduğunu
   denetler; satırın bulguyu gerçekten zararsız kıldığını **kanıtlamaz** (model gerekçesi doğrulanmamış kalır).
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
7. **Taranan repo güvenilmeyen veridir: güvenilir durumu o belirlemez (D-P6):** repodaki hiçbir şey,
   Aegis'in güvenilir durumu nereden okuyacağına ya da repo dışında nereye yazacağına karar veremez ve
   Aegis repoya konabilecek durumu güvenilir saymaz.
   - **Durum repoda değil, kullanıcı durum dizinindedir:** audit log / LLM karar önbelleği ve ChromaDB
     karar deposu varsayılan olarak `$XDG_STATE_HOME/aegis` (yoksa `~/.local/state/aegis`) altında,
     tarama kökünün yolundan türeyen repo başına bir alt dizindedir. Anahtar git remote'tan değil
     yoldan türer (`.git/config` repoya aittir). Repodaki bir `.aegis/audit` — sahte `false_positive`
     kayıtlarıyla — hiçbir zaman önbellek olarak okunmaz. Eski `<repo>/.aegis/` dizinleri artık
     kullanılmaz (önbellek bir kez yeniden kurulur).
   - **Repo yapılandırması yolları dışarı yönlendiremez:** tarama kökündeki `aegis.toml` kök dışındaki
     bir dosyaya symlink olamaz; `report.output`, `scan.rules_dir`, `scan.targets` symlink'ler
     izlendikten sonra da kökün içinde kalmalıdır ve `store.path` **hiç ayarlanamaz** (repo içindeki
     bir dizin bile olmaz: repoya konmuş bir ChromaDB "benzer geçmiş kararlar" olarak istemi
     belirlerdi). İhlal `ConfigError` (exit 2); hata yalnızca alanı adlandırır. Store yolunu
     kullanıcı kendi config dosyasında (repo dışında, `--config`) ya da gerçek `AEGIS_STORE_PATH`
     ortam değişkeninde verir; bu güvenilir kaynaklardan gelen `store.path` mutlak olmalıdır: göreli (ya da `~` ile
     başlayan) değer taranan repoya çözülürdü, bu yüzden hata vermeden yok sayılır (varsayılan durum dizini + tek sabit
     uyarı, değer yazılmaz). "Kökün içinde" kararı, yolun yazıldığı biçime göre ve kökün takma adlarını (mantıksal
     `$PWD`, köke symlink, yeniden adlandırılmış bağlama noktası) kök sayarak verilir: köke bir takma adla
     yazılan `--config` / `--output` repo kurallarından kaçamaz. Çözülemeyen yol kapalı tarafa düşer. Yerel `.env`
     yol türündeki `AEGIS_*` değişkenlerini
     (`AEGIS_STORE_PATH`, `*_PATH`/`*_DIR`/`*_OUTPUT`/`*_FILE`) ayarlayamaz; kullanıcının kendi
     `~/.config/aegis/.env` dosyası, gerçek ortam değişkenleri ve komut satırı seçenekleri yetkili kalır.
   - **Durum dizini özeldir ve yazılabilirliği baştan denenir:** Aegis'in yarattığı durum dizinleri `0o700` modundadır
     (audit log kaynak parçaları içerir; var olan dizinler `chmod` edilmez). Dizin yazılamıyorsa `scan`/`triage`
     ilk LLM isteğinden önce `ConfigError` ile durur (harcama ve sonuç kaybı olmaz); sonradan tek bir audit
     kaydı yazılamazsa çalıştırma sürer ve tek bir uyarı eklenir.
   - **Rapor yazımı symlink izlemez:** kök içinde yazılmış bir çıktı yolu (`--output`, `report.output`,
     `aegis triage` çıktısı) bir symlink ile kök dışına çıkıyorsa yazma reddedilir (exit 2); rapor,
     tahmin edilemeyen adlı, `O_EXCL` ile açılan bir kardeş dosyaya yazılıp yeniden adlandırılır (önceden
     konmuş `.rapor.json.tmp` symlink'i yazmayı yönlendiremez).
   - Bilinen sınır: repo içindeki `rules/` dizini tespit kuralı olarak kullanılmaya devam eder (tasarım).

## 2. Güvenlik Testleri ve Denetim

- Güvenlik testleri: `.venv/bin/pytest -m security`
- Bağımlılık CVE taraması: `.venv/bin/pip-audit`
- Statik kod ve mimari denetim: `./scripts/lint.sh`
