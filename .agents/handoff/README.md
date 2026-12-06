# Handoff — Aegis Scanner

Bu klasör, projeye **sıfırdan gelen bir agent'ın (veya geliştiricinin) kaldığı yerden devam
edebilmesi** için tutulur. Kodun ve `docs/`'un *ne* olduğunu anlatmaz; onlar zaten kendini
anlatır. Burada **neler olduğu, nerede kalındığı, ne kararlaştırıldığı ve sırada ne olduğu** var.

## Okuma sırası (ilk oturumda ~10 dk)

1. [STATE.md](STATE.md) — **Şu an** projenin durumu: sürüm, dal, CI, açık işler. Önce bunu oku.
2. [NEXT.md](NEXT.md) — Öncelik sırasına göre yapılacaklar ve her birinin kabul kriteri.
3. [DECISIONS.md](DECISIONS.md) — Alınmış kararlar ve **proje sahibinin onayını bekleyen** kararlar.
   Bekleyen bir kararı kendin verme; sor.
4. [LESSONS.md](LESSONS.md) — Harici incelemelerin (Qodo) bulduğu tüm hatalar ve bunlardan çıkan
   hata türleri + süreç dersleri. Kod yazmadan önce oku; aynı hataları tekrar yapma.
5. [HISTORY.md](HISTORY.md) — Başlangıçtan bugüne kronolojik geçmiş ve **oturum günlüğü**.
6. [FIELD_TESTS.md](FIELD_TESTS.md) — Gerçek repolarda yapılan denemelerin sonuçları ve
   triage kalitesi hakkında gözlemler.

Ardından projenin kalıcı kuralları için: [AGENTS.md](../../AGENTS.md), [docs/PRD.md](../../docs/PRD.md),
[docs/ARCHITECTURE.md](../../docs/ARCHITECTURE.md), [docs/adr/](../../docs/adr/).

## Bu klasörü güncel tutma kuralı (zorunlu)

Her çalışma oturumunun sonunda, iş bitti demeden önce:

1. **[HISTORY.md](HISTORY.md) → "Oturum günlüğü"** bölümünün sonuna yeni bir kayıt ekle
   (tarih, ne yapıldı, commit/PR, doğrulama sonucu). Eski kayıtları silme veya değiştirme.
2. **[STATE.md](STATE.md)**'yi baştan güncelle (bu dosya her zaman *şimdiki* durumu gösterir).
3. Bir iş bittiyse [NEXT.md](NEXT.md)'den çıkar; yeni iş doğduysa ekle.
4. Yeni bir karar alındıysa veya karar beklemeye girdiyse [DECISIONS.md](DECISIONS.md)'ye yaz.
5. Harici veya bağımsız inceleme (inceleme alt ajanı, Qodo vb.) yeni hata bulduysa [LESSONS.md](LESSONS.md)'ye ekle; yeni bir hata
   *türü* ise `.agents/skills/code-review/SKILL.md` kontrol listesine de ekle.

Yazarken: tarihleri mutlak yaz (`2026-11-17`, "dün" değil). Bir şeyi doğrulamadıysan
"doğrulandı" yazma. Secret, API anahtarı veya üçüncü tarafların kodunu/kişisel bilgilerini
buraya koyma (bu klasör GitHub'a gider).

## Proje sahibi hakkında (çalışma tarzı)

- Proje sahibi (GitHub: `Spiritt11`) Türkçe konuşur; yanıtları Türkçe ver.
- Amacı: kodun **git'e gitmeden önce** Qodo kalitesinde kontrol edilmesi ve uzun vadede
  Aegis'in kendisinin Qodo kadar iyi bir araç olması (bkz. DECISIONS.md D-P1).
- Qodo planı bitti (2026-12-06): PR'lara artık `qodo-code-review[bot]` incelemesi gelmiyor, `/review` işe yaramıyor.
  Hedef "Qodo kalitesinde kontrol" olarak kalır; ön kontrol bağımsız inceleme alt ajanı (orkestra skill'i) + şefin diff
  okuması + lint/test + pre-push (dogfood) + CI ile yapılır (DECISIONS.md D11).
- Kafası karıştığında net bir **öneri** ister, seçenek listesi değil.
