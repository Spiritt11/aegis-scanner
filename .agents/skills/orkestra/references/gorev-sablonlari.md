# Görev şablonları

Ajan şefin konuşmasını görmez. Her görev metni tek başına anlaşılır olmalı: hangi repo, hangi dal,
ne yapılacak, nasıl "bitti" denecek. `<...>` kısımlarını doldur, gereksiz satırı sil.

## İş paketi

```
Sen bir uygulayıcı ajansın. Şef işini kontrol edecek; testlerin geçtiğini kendisi de çalıştıracak.

Repo: <mutlak yol>   Taban dal: <ör. main>
Önce oku: <AGENTS.md / CLAUDE.md>, <ilgili dokümanlar>,
          <skill yolu>/references/kod-standartlari.md (zorunlu).

Amaç: <tek cümle>
Kapsam: yalnızca şu dosyalar/katmanlar: <liste>. Kapsam dışına çıkman gerekirse yapma, nedenini raporla.
Kabul kriterleri:
  1. <ölçülebilir kriter>
  2. <...>
Doğrulama: işin sonunda şunları çalıştır ve çıktısını raporla: <ör. scripts/lint.sh && scripts/test.sh>

Bitirince değişiklikleri kendi dalında commit et (mesaj: <kural>) ve şunu raporla:
- dal adı ve commit hash'leri
- her kabul kriteri için: nasıl karşılandı (dosya:satır)
- doğrulama komutlarının gerçek çıktısı (özet değil, son satırlar)
- emin olmadığın veya yapamadığın her şey
```

## Düzeltme turu (aynı ajana `SendMessage`)

```
Tur <n> kontrol sonucu: <k> bulgu. Hepsini düzelt, başka bir şeye dokunma.

1. <dosya:satır> — Sorun: <ne yanlış>. Neden: <hangi kural/senaryo bozuluyor>.
   Beklenen: <doğru davranış>.
2. ...

Bitirince commit et ve her bulgu için ne değiştirdiğini (dosya:satır) + doğrulama
komutlarının çıktısını raporla. Bir bulguya katılmıyorsan değiştirme; gerekçeni yaz.
```

## Bağımsız inceleme (yeni ajan, kod yazmaz)

```
Sen bir inceleme ajanısın. Hiçbir dosyayı değiştirme; yalnızca oku ve komut çalıştır.

Repo/worktree: <yol>   İncelenecek: git diff <taban>...<dal>
Kurallar: <AGENTS.md>, <skill yolu>/references/kod-standartlari.md, <proje inceleme listesi>.
Amaç ve kabul kriterleri: <iş paketinden kopyala>

Doğruluk hatalarını, kural ihlallerini, tekrar eden kodu ve eksik testleri bul.
Her bulgu için: dosya:satır, sorun, somut hata senaryosu (girdi → yanlış sonuç), önem
(kritik/önemli/küçük). Emin olmadıklarını ayrı listele. Bulgu yoksa "bulgu yok" de.
```

## Entegrasyon (yeni ajan)

```
Repo: <yol>. Şu dalları <hedef özellik dalı>'nda birleştir: <dal listesi> (sırası: <...>).
Çakışma olursa iki tarafın amacını da koruyarak çöz ve nasıl çözdüğünü raporla.
Sonra: <handoff / CHANGELOG güncellemesi — neyin yazılacağı>.
Doğrulama komutlarını çalıştır, commit et, push ETME (push'u şef yapacak).
Rapor: son commit hash'i, çakışmalar, doğrulama çıktısı.
```
