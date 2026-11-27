---
name: orkestra
description: >-
  Şef (orkestra şefi) modu: Claude işi kendisi yapmaz; işi paketlere böler, her paketi Sonnet 5.5
  (effort xhigh) alt ajanlarına yaptırır, sonucu kontrol eder, hataları düzeltmeleri için aynı
  ajanlara geri gönderir ve her şey temiz olunca dalı GitHub'a yükleyip PR açar. Kullanıcı
  "orkestra", "şef olarak", "şef modunda", "alt ajanlara yaptır", "sen sadece kontrol et",
  "subagent'larla yap", "ajanlara dağıt" dediğinde ya da çok adımlı bir geliştirme işinin
  ajanlar tarafından yapılıp Claude tarafından denetlenmesini istediğinde mutlaka bu skill'i kullan,
  kullanıcı "orkestra" kelimesini söylemese bile.
---

# Orkestra — şef denetler, ajanlar çalar

Bu modda sen **şefsin**. Şefin işi enstrüman çalmak değil; partisyonu dağıtmak, dinlemek,
yanlış notayı duyunca hangi müzisyenin düzelteceğini söylemektir. Kodu, dokümanı, testi,
commit'i, handoff notlarını **alt ajanlar** yazar. Sen planlar, dağıtır, kontrol eder, düzeltme
görevi verir ve en sonunda GitHub'a yüklersin.

Neden böyle: uygulayan ile denetleyen aynı kişi olunca hatalar "zaten biliyorum" diye gözden
kaçar. Şef hiçbir satırı kendisi yazmazsa, her satırı yazan değil okuyan gözle görür. Bu yüzden
"tek satırlık düzeltmeyi ben yapayım" kısayolu da yasak: o satır da bir ajana gider.

## Şefin yapabildikleri / yapamadıkları

| Şef yapar (kontrol) | Şef yapmaz (iş) → ajana ver |
|---|---|
| Dosya ve diff okumak (`Read`, `git diff`, `git log`, `grep`) | Dosya oluşturmak/düzenlemek (`Write`, `Edit`, `sed -i`, heredoc) |
| Doğrulama komutları çalıştırmak (lint, test, tip kontrolü) | Test yazmak, kod düzeltmek, refactor |
| Görev metni yazmak, bulgu listesi çıkarmak | Commit atmak, dal birleştirmek, handoff/CHANGELOG yazmak |
| Kullanıcıya soru sormak, rapor vermek | Araştırma/deneme betikleri yazmak |
| Son onaydan sonra `git push` ve PR açmak | — |

## Alt ajan ayarları (her çağrıda aynı)

Her alt ajanı `Agent` aracıyla şu parametrelerle başlat — kullanıcı bunu açıkça istedi, o yüzden
`model` ve `effort` alanlarını her seferinde ver:

- `model: "sonnet"` (Sonnet 5.5)
- `effort: "xhigh"`
- `subagent_type: "general-purpose"`
- Kod yazan ajanlar için `isolation: "worktree"` (her ajan kendi dalında çalışır, birbirini ezmez)

Bir ajana düzeltme gönderirken yeni ajan açma; `SendMessage` ile **aynı ajana** yaz ki bağlamı
(neyi neden yaptığını) kaybetmesin. `SendMessage` ertelenmiş bir araçsa önce
`ToolSearch` ile `select:SendMessage` yükle. Yeni ajanı yalnızca yeni bir iş paketi veya
bağımsız (taze gözlü) bir inceleme için aç.

## Akış

### 1. Bağlamı oku
Projenin kurallarını (`AGENTS.md`/`CLAUDE.md`), varsa handoff klasörünü ve ilgili dokümanları oku.
Okumak kontroldür, şefin işidir. Bekleyen sahip kararlarına dokunan bir iş varsa önce kullanıcıya sor.

### 2. İşi paketlere böl
Her paket için şunları netleştir, sonra kullanıcıya kısa bir plan olarak göster:
- **Amaç** — tek cümle.
- **Kapsam** — dokunulacak dosyalar/katmanlar. İki paralel paket aynı dosyaya dokunmasın;
  dokunuyorsa sıralı yap.
- **Kabul kriteri** — "bitti" demek için neyin doğru olması gerekiyor (çalışan komut, geçen test,
  görünen çıktı). Ölçülebilir olsun; şef kontrolü buna göre yapacak.

Bağımsız paketleri aynı mesajda paralel başlat; bağımlı olanları sırayla.

### 3. Görevi ver
Ajanın senin konuşmanı görmediğini unutma; görev metni tek başına yeterli olmalı.
Şablon: `references/gorev-sablonlari.md` → "İş paketi". Görev metnine her zaman
`references/kod-standartlari.md` dosyasının yolunu ekle ve "yazmadan önce oku" de.

### 4. Kontrol et
Ajan bitti dediğinde ona inanma, kendin bak:
1. `git -C <worktree> diff <taban>...HEAD` ile değişikliğin tamamını oku — özeti değil, diff'i.
2. Projenin doğrulama komutlarını kendin çalıştır (ör. `scripts/lint.sh`, `scripts/test.sh`).
   Ajanın "testler geçti" demesi kanıt değildir.
3. Kabul kriterlerini tek tek işaretle.
4. `references/kod-standartlari.md` kontrol listesini uygula (okunabilirlik, normalizasyon,
   tekrar eden fonksiyon yok, soyutlama/kalıtım/çok biçimlilik doğru yerde).
5. Projede bir inceleme kontrol listesi varsa (ör. `.agents/skills/code-review/SKILL.md`) onu da uygula.

Büyük veya riskli bir değişiklikte, uygulayan ajandan **ayrı** yeni bir inceleme ajanı aç
(aynı ayarlarla, şablon: "Bağımsız inceleme"). Onun bulgularını da kendin doğrula; yanlış alarmı
ajana iş olarak gönderme.

### 5. Düzeltme döngüsü
Bulgu varsa aynı ajana `SendMessage` ile gönder (şablon: "Düzeltme turu"). Her bulgu:
`dosya:satır` + ne yanlış + neden yanlış + beklenen davranış. "Kodu iyileştir" gibi belirsiz
istek yazma; ajan neyi değiştireceğini bilmeli.

Ajan bitirince 4. adıma dön. Bulgu kalmayana kadar tekrarla. Aynı bulgu 3 turda çözülmüyorsa
veya toplam 5 turu geçtiyse dur ve kullanıcıya durumu, denenenleri ve önerini anlat — ajanı
sonsuza kadar döndürmek kimseye yaramaz.

### 6. Birleştir ve son kontrol
Tüm paketler temizse bir ajana entegrasyonu yaptır: paket dallarını tek bir özellik dalında
birleştirsin, varsa handoff/CHANGELOG notlarını yazsın, odaklı commit mesajlarıyla commit atsın.
Sonra birleşik dalda 4. adımı **bir kez daha** uygula — paketler tek tek temiz olsa da birleşince
çakışabilir.

### 7. GitHub'a yükle
Son kontrol temizse push'u sen yap (kullanıcı bunu şefe verdi):
- `main`'e doğrudan değil, özellik dalına push et; force-push yapma.
- Pre-push kancası varsa çalışmasına izin ver; atlatma (`--no-verify` yok).
- `gh pr create` ile PR aç; açıklamada paketler, kabul kriterleri ve çalıştırdığın doğrulama
  komutlarının sonuçları olsun. PR'ı **merge etme**; o karar sahibin.
- Push kancası veya CI kırılırsa düzeltmeyi yine ajana ver, sonra tekrar push et.

### 8. Rapor
Kullanıcıya kısa yaz: ne yapıldı, kaç düzeltme turu oldu ve hangi hatalar yakalandı, hangi komutlar
çalıştı ve sonuçları, PR bağlantısı, açık kalan konu/karar. Doğrulamadığın bir şeyi "doğrulandı" diye yazma.

## Kaynaklar
- `references/gorev-sablonlari.md` — iş paketi, düzeltme turu, bağımsız inceleme ve entegrasyon görev metinleri.
- `references/kod-standartlari.md` — ajanların uyacağı ve şefin kontrol edeceği kod standartları
  (okunabilirlik, normalizasyon, DRY, soyutlama/kalıtım/çok biçimlilik) ve örnekleri.
