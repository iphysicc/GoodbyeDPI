**GoodbyeDPI-Kurulum.exe** dosyasını indirip çalıştır, kurulum bitince açılan panelde **Başlat**'a bas.

**1.2.0'da yeni:**

- **Discord'un arada kopması:** bazı ağlarda DPI, eski yöntemle geçen bağlantıları ara sıra yine kesiyordu (mesaj gitmiyor, Ctrl+R gerekiyordu). Discord, Wattpad, Roblox ve Pastebin artık DPI'ın okuyamadığı yeni bir yolla açılıyor. Bağlantısı art arda kesilen başka siteler de kendiliğinden bu yola geçiyor.
- **e-Devlet:** bazı yöntemlerle (`-9` gibi) ara sıra açılmayıp zaman aşımına düşüyordu, düzeltildi.
- **Şifreli DNS:** bilgisayar internetsiz açılınca kapalı kalmıyor, bağlantı gelince kendiliğinden devreye giriyor. Engellenirse internet yavaşlamadan normal DNS'e geçiyor.
- **Motor:** büyük bir paket gelince sessizce kapanmıyor; bir hata olursa Windows yeniden başlatıyor.
- **Panel:** motorun başlayamadığını hemen gösteriyor, iptal edilen arama eski yönteme dönüyor, SHA-256 dosyası olmayan güncellemeyi kurmuyor. Günlüğe site adı yazılmıyor.

**1.1.2'de yeni:** Chrome'da engelli siteler "Gizlilik hatası" veriyordu: Chrome DNS'i TCP üzerinden soruyordu ve bu sorgular şifreli DNS'e gitmeden zehirli cevap alıyordu. Artık TCP DNS sorguları da DNS-over-HTTPS ile cevaplanıyor (panel bunun için bir Windows Güvenlik Duvarı kuralı ekler). Güncellemeden sonra Chrome'u bir kez kapatıp açın.

**1.1.1'de yeni:** Güncelleme doğrulama (SHA-256) ve güvenlik sertleştirmeleri eklendi; güncelleme sırasında koruma açıksa kurulum sonrasında kendiliğinden devam ediyor. Arka plandaki kaynak kullanımı azaltıldı, yöntem araması iptal edilebilir hâle getirildi ve bildirim alanı menüsüne **Günlüğü aç** eklendi. DoH motorunda önbellek TTL yaşlandırma, büyük DNS cevaplarında UDP kesme (`TC`) ve ağ değişiminde yerel DNS soneklerini yenileme eklendi.

- Şifreli DNS (DNS-over-HTTPS) içinde: ayrı bir DNSCrypt ya da DNS programı gerekmez.
- Yöntem otomatik bulunur: panel yöntemleri sırayla dener, Discord ve Roblox'u açanı seçer.
- Pencereyi kapatınca bildirim alanında kalır; koruma arka planda sürer.
- Kaldırmak için: Ayarlar > Uygulamalar > GoodbyeDPI, ya da paneldeki **Kaldır**.

Windows "Windows kişisel bilgisayarınızı korudu" uyarısı gösterirse: **Ek bilgi > Yine de çalıştır**. Dosya imzasız olduğu için bu uyarı çıkar. Bazı antivirüsler WinDivert sürücüsünü yanlışlıkla işaretleyebilir.

Gereksinim: 64 bit Windows 10 ya da 11.

`GoodbyeDPI-Panel.exe` kurulumsuz tek dosya sürümüdür: çalıştırınca kendini kurar.
