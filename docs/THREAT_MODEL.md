# DigCastle Tehdit Modeli

Bu belge, DigCastle'ın hangi saldırganlara karşı hangi hedefleri korumayı amaçladığını ve
hangi durumlarda koruma sağlamadığını açıklar. Güvenlik iddiaları bu kapsamla sınırlıdır.

## 1. Korunan varlıklar

- Düz metin dosya içeriği (şifreleme öncesi ve açma sonrası hariç).
- Parola modunda kullanıcının parolası.
- Rastgele dosya anahtarı ve türetilmiş anahtar şifreleme anahtarı (KEK).
- Alıcı modunda `.dckey` özel anahtarı ve ondan türetilen sırlar.
- Kasa dosyasının bütünlüğü (başlık, sarmalanmış anahtar ve tüm içerik parçaları).
- Sistem denetimi sonuçlarının doğruluğu (erişilebilen göstergeler ölçüsünde).

## 2. Korunma amaçlanan tehditler

### 2.1 Saklama hâlindeki saldırgan (şifreli kasa ele geçirildi)

**Varsayım:** Saldırgan `.dcastle` dosyasının bir veya daha fazla kopyasına sahiptir; parolayı,
`.dckey` dosyasını veya şifre çözme sırasındaki işlem belleğini ele geçirmemiştir.

**Amaçlar ve sağlanan önlemler:**

- **Gizlilik:** AES-256-GCM içerik şifrelemesi. Dosya anahtarı rastgeledir ve her dosya için
  yenidir. Parola modunda anahtar Argon2id ile türetilen KEK ile, hibrit modda X25519 +
  ML-KEM-768 ortak sırlarından HKDF-SHA-256 ile türetilen KEK ile sarılır.
- **Bütünlük ve kurcalama tespiti:** Her parça, tam başlık, parça indeksi ve son-parça bayrağıyla
  AEAD ilişkili verisine bağlanır. Tek bit değişimi, parça takası, kesme veya sona veri ekleme
  kimlik doğrulamayı başarısız kılar.
- **Başlık bütünlüğü:** Sarmalanmış anahtar, başlık öneki AAD olarak kullanılarak AES-256-GCM ile
  korunur. Argon2 maliyet parametreleri veya hibrit alanlar değiştirilirse anahtar açılmaz.
- **Kuantum sonrası anahtar değişimi:** Alıcı modu X25519 ve ML-KEM-768'ı birleştirir. Klasik
  bilgisayarların X25519'u kırması beklenmez; yeterince güçlü bir kuantum bilgisayarı Shor
  algoritmasıyla X25519'u çözebilir. ML-KEM-768 kafes tabanlıdır ve bilinen kuantum saldırılarına
  karşı tasarlanmıştır. İkisinin ortak sırlarının HKDF ile birleştirilmesi, tek bir bileşenin
  beklenmedik biçimde zayıflaması durumunda diğerinin korumasını sürdürmeyi hedefler.
- **Çevrimdışı parola tahminine direnç:** Argon2id, bellek ve işlem maliyetiyle deneme hızını
  düşürür. Yeni kasalarda varsayılan **256 MiB / 4 tur**'dur (CLI/GUI'de yapılandırılamaz);
  dosyadan okunan parametreler güvenli aralıklarla sınırlandırılır. Eski 64 MiB / 3 tur kasaları
  başlıklarındaki parametrelerle açılmaya devam eder.
- **Parola politikası ve rastgele üretici:** Yeni kasalarda en az 25 karakter, yeterli karakter
  türü çeşitliliği ve tekrar sınırı istenir. `Rastgele öner` işletim sistemi RNG'siyle 40 karakterlik
  bir parola üretir. Bu politika kaba kuvvet/dictionary saldırılarını zorlaştırır; yine de kullanıcının
  seçtiği öngörülebilir bir parola cümlesinin entropisini garanti edemez.

### 2.2 Yetkisiz yerel kullanıcı / diğer hesaplar

- Unix'te özel anahtar dosyası `0600` ile oluşturulur; hedef çıktılar `0600` geçici dosya
  üzerinden yazılır. Anahtarlar `mlock` ile kilitlenmeye çalışılır; Linux'ta `PR_SET_DUMPABLE=0`
  ve `RLIMIT_CORE=0` sıradan kullanıcıların hata ayıklayıcı eklemesini ve çekirdek dökümünü
  zorlaştırır.
- Windows'ta özel anahtar sıradan bir dosyadır; koruma, kullanıcı hesabının dosya sistemi ACL'lerine
  ve işletim sisteminin hesap güvenliğine dayanır. Uygulama dosyaya ek bir şifreleme uygulamaz.
- Aynı kullanıcı hesabıyla çalışan kötü amaçlı bir süreç, kullanıcının dosyalarına erişebildiği
  gibi işlem belleğini de okuyabilir. DigCastle bu saldırganı güvenilir kabul etmez; ancak buna
  karşı tam bir garanti veremez (bkz. Bölüm 3).

### 2.3 Kuantum bilgisayarıyla geçmiş trafiğin/disk kaydının çözülmesi

Alıcı modunda, kasa dosyası bugün kopyalanıp yıllar sonra kuantum bilgisayarıyla saldırılırsa
X25519 bileşeni tek başına yeterli olmayabilir. Hedef, ML-KEM-768 bileşeninin bu senaryoda
gizliliği korumasıdır. Bu, "kuantum bilgisayar hiçbir koşulda kıramaz" şeklinde mutlak bir iddia
değildir; ML-KEM'in kriptografik varsayımlarına ve doğru uygulanmasına dayanır.

### 2.4 Kullanıcının bilinçli olarak dışa aktardığı parola (USB / pano)

- **USB'ye kaydet** düğmesi, yalnızca kullanıcının seçtiği klasöre parolayı **düz metin** olarak
  yazar. Bu dosya şifreli değildir; USB'yi veya dosyayı ele geçiren, kopyalayan ya da yedekleyen
  herkes o anahtarla şifrelenmiş kasaları açabilir. Bu, gizlilik garantisi değil kullanıcıya kolaylık
  sağlayan bir dışa aktarma özelliğidir. USB güvenli saklanmalı, kasadan ayrı tutulmalı ve kayıp
  hâlinde etkilenen kasalar yeniden şifrelenmelidir.
- **Kopyala** düğmesi parolayı işletim sistemi panosuna koyar. Pano, aynı oturumdaki diğer
  uygulamalarca okunabilir. DigCastle 30 saniye sonra panoyu **yalnızca hâlâ aynı parolayı
  içeriyorsa** temizler (karşılaştırma SHA-256 özetiyle yapılır; kullanıcı bu arada başka bir şey
  kopyaladıysa panosuna dokunulmaz). Uygulama kapanırken ve **Oturumu kilitle** ile aynı koşullu
  temizlik yeniden denenir. Pano erişilemezse kopyalama egui üzerinden yapılır ve otomatik temizlik
  olmadan kullanıcı uyarılır. İşletim sisteminin pano geçmişi, bulut senkronizasyonu veya ekran
  görüntüsü gibi dış kopyalar bu temizliğin dışındadır; parola en fazla 30 saniye panoda kalabilir.
- `Rastgele öner` parolayı kullanıcının görebilmesi için açar; açık parolalar **15 saniye** sonra
  otomatik gizlenir. **Göster** ile açılan parolalar için de aynı süre geçerlidir. **Gizle** veya
  Esc ile süre beklenmeden gizlenebilir. Bu yalnızca görsel maskelemedir: omuz üstünden izleme, ekran
  yakalama ve ekran görüntüsü araçları kapsam dışıdır.
- **Oturumu kilitle** (Ctrl/Cmd+L) parola alanlarını sıfırlar, formları temizler ve izlenen panoyu
  temizlemeyi dener. Çalışan bir arka plan işlemi varsa kilit devre dışıdır; işlem kendi parola
  kopyasını `Zeroizing` ile işi bitince sıfırlar.

## 3. Kapsam dışı tehditler

Aşağıdaki durumlarda DigCastle güvenlik garantisi vermez:

- **Ayrıcalıklı yerel saldırgan:** root, Administrator, SYSTEM, çekirdek modülü, hipervizör veya
  donanım yönetim konsolu erişimi. Bu saldırgan kilitli sayfaları okuyabilir, hata ayıklayıcı
  ekleyebilir, I/O'yu izleyebilir veya süreci değiştirebilir.
- **Soğuk önyükleme, DMA, donanım anahtarı çıkarımı, güç/yan kanal saldırıları.** RAM'deki
  kilitli sayfalar bu fiziksel saldırılara karşı dayanıklı değildir.
- **Ele geçirilmiş uç nokta:** Kötü amaçlı yazılım, tuş kaydedici, ekran yakalama, dosya sistemi
  filtre sürücüsü, zararlı tarayıcı eklentisi, güvenilmeyen güncelleme veya tedarik zinciri
  saldırısı. Düz metin dosya kullanım sırasında zorunlu olarak işletim sistemine görünür.
- **Zayıf veya öngörülebilir parolalar:** Çevrimdışı tahmin (brute force / dictionary) saldırıları.
  25 karakter politikası ve Argon2id yalnızca deneme maliyetini artırır; ortak kullanılan, sızmış
  veya tahmin edilebilir bir parola cümlesi yine kırılabilir. Rastgele 40 karakterlik üretici ve
  güvenli bir parola yöneticisi tercih edilmelidir.
- **Özel anahtarın veya parolanın kaybı/çalınması:** DigCastle parola kurtarma, anahtar emaneti,
  arka kapı veya anahtar iptali mekanizması içermez. `.dckey` dosyasını ele geçiren kişi, o
  anahtarla şifrelenmiş tüm kasaları açabilir.
- **Gönderenin kimliğinin doğrulanması:** Alıcı modu, ortak anahtarı bilen herkesin geçerli bir
  kasa üretmesine izin verir. Dijital imza yoktur. Alıcı, kasanın gerçekten beklediği kişiden
  geldiğini bu biçimden doğrulayamaz; bunun için ayrı bir imza/kanal güvenliği gerekir.
- **İleriye dönük gizlilik (forward secrecy):** `.dckey` ele geçirilirse geçmişte o anahtarla
  şifrelenmiş tüm kasalar açılabilir. DigCastle otomatik anahtar rotasyonu yapmaz.
- **Üst veri gizliliği:** Kasa dosyası düz metin boyutunu, koruma modunu, Argon2 maliyetini ve
  hibrit modda alıcı parmak izini açıkça gösterir. Orijinal dosya adı kasa içinde yoktur; ancak
  dosya sistemi adları, erişim zamanları ve dosya boyutu ayrı kanallardan sızabilir.
- **Güvenli silme (shredding):** Kaynak dosya silinmez. SSD'lerde, günlük dosya sistemlerinde,
  yedeklerde veya bulut senkronizasyonunda kalan kopyalar için garanti yoktur.
- **Ağ/anonymity/inkâr edilebilirlik:** DigCastle ağ trafiği gizlemez, anonimlik veya makul
  inkâr edilebilirlik sağlamaz.
- **Bağımsız denetim:** Bu kod tabanı bağımsız bir kriptografi veya güvenlik denetiminden
  geçmemiştir. Bilinen standart yapı taşlarının doğru birleştirildiği hedeflenmiştir; bu, hata
  olmadığı anlamına gelmez.
- **Askeri seviye / akreditasyon iddiası:** "Askeri seviye", "sertifikalı" veya "hükümet onaylı"
  gibi ifadeler bağımsız laboratuvar değerlendirmesi, akreditasyon, donanım güven kökü ve süreç
  denetimi gerektirir. DigCastle bunlardan hiçbirini iddia etmez. Sertleştirilmiş profil bir
  mühendislik hedefidir, resmi bir güvenlik derecesi değildir.
- **Kuantum sonrası mutlaklık:** Parola modu hibrit KEM kullanmaz; güvenliği parolanın
  entropisine ve Argon2id'ye dayanır. AES-256 ve ML-KEM-768 için bilinen kuantum saldırıları
  pratik değildir; ancak kriptografide mutlak "kırılamaz" iddiası yapılamaz.

## 4. Bellek korumasının kapsamı

Uygulama süreci içinde:

- Kısa ömürlü anahtar tamponları `LockedBytes` içinde ayrı sayfalarda tutulur (Windows
  `VirtualAlloc` + `VirtualLock`, Unix `mmap` + `mlock`). Sayfa kilidi işletim sistemi kotası
  nedeniyle başarısız olursa tampon yine özel sayfadadır ve serbest bırakılırken volatile yazmayla
  sıfırlanır.
- Parolaların bulunduğu arayüz alanları işlem başlatılırken temizlenir; arka plan iş parçacığı
  işini bitirdiğinde kendi kopyasını sıfırlar. Parolalar günlüklere yazılmaz.
- Unix'te çekirdek dökümleri `RLIMIT_CORE=0` ile kapatılır; Linux'ta ayrıca `PR_SET_DUMPABLE=0`
  uygulanır. Windows'ta ölümcül hata istemleri `SetErrorMode` ile bastırılır. Kurumsal olarak
  yapılandırılmış Windows Hata Raporlama yerel dökümleri veya çekirdek düzeyindeki bellek
  yakalama araçları bu önlemleri aşabilir.
- Anahtar türetme (Argon2id) ve AES-GCM uygulamaları kendi iç çalışma belleklerini kullanır;
  bunların işletim sistemi tarafından sayfa dışına atılması tamamen engellenemez. Kilitli
  tamponlar yalnızca DigCastle'ın sahip olduğu kısa ömürlü sırları kapsar.

**Sonuç:** Bellek koruması, sırların ömrünü ve yanlışlıkla kalıcı hâle gelme yüzeyini azaltır;
ayrıcalıklı bir saldırgana, soğuk önyüklemeye veya ele geçirilmiş bir işletim sistemine karşı
güvenlik sınırı değildir.

## 5. Sistem denetiminin kapsamı

- Denetim **salt-okunur** tasarlanmıştır. Sabit ve güvenilir sistem komutları (Windows'ta
  PowerShell `Get-*` sorguları; Unix'te `lsblk`, `ufw status`, `firewall-cmd --state`,
  `nft list ruleset`, `fdesetup status`, `csrutil status`, `spctl --status` gibi) yalnızca durum
  okumak için çalıştırılır. Girdi olarak kullanıcı verisi verilmez; kabuk kullanılmaz.
- Windows'taki **Yönetici olarak yeniden başlat** düğmesi `ShellExecuteW("runas")` çağırır ve
  işletim sisteminin UAC onayını gerektirir. Kullanıcı onaylamazsa yeni süreç başlamaz.
- Sonuçlar, aracın bulunmaması, yetki yetersizliği, Legacy BIOS, sanallaştırma veya işletim
  sisteminin yerelleştirilmiş/özelleştirilmiş çıktısı nedeniyle **Bilinmiyor** olabilir.
- Bu modül bir antivirüs, EDR, rootkit tespit/temizleme aracı, güvenlik açığı tarayıcısı, sızma
  testi veya uyumluluk sertifikasyonu değildir. Yalnızca seçili yapılandırma göstergelerini
  raporlar. "Geçti" sonucu ilgili göstergenin o an okunabildiği kadar uygun olduğunu belirtir.
- SSH yapılandırması `PermitRootLogin` için ana dosya ve `sshd_config.d/*.conf` parçalarındaki ilk
  değere göre sezgisel olarak okunur; `Match` blokları ve tüm `Include` kalıpları hesaba
  katılmaz. Sonuç bir başlangıç noktasıdır.
- Linux'ta dm-crypt/LUKS varlığı yalnızca bir `crypt` türü blok aygıtı görülmesiyle kontrol edilir;
  kök birimin ve tüm veri birimlerinin şifreli olduğunu kanıtlamaz. Windows'ta BitLocker yalnızca
  sistem sürücüsü için sorgulanır. macOS'ta yalnızca FileVault durumu okunur.
- Windows'ta Microsoft Defender gerçek zamanlı koruma durumu `Get-MpComputerStatus` ile okunur.
  Defender kaldırılmışsa, üçüncü taraf bir ürün kullanılıyorsa veya cmdlet erişilemiyorsa sonuç
  "Bilinmiyor" olur; bu bir antivirüs değerlendirmesi değildir.

## 6. Şifreleme sonrası doğrulama ve otomatik denetim

- Yeni kasa yazıldıktan sonra başlık, parça çerçeveleri ve tam dosya boyu anahtarsız doğrulanır.
- Parola modunda, parola hâlâ çağıranın bellek tamponundayken kasa yeniden çözülür ve **tüm AEAD
  etiketleri** yeniden doğrulanır. Düz metin yalnızca `std::io::sink()` hedefine gider; diskte geçici
  bir düz metin dosyası oluşturulmaz.
- Hibrit modda alıcının özel anahtarı şifreleme sırasında yoktur. Bu nedenle yalnızca yapısal
  doğrulama yapılabilir; GCM etiketleri ancak alıcı `.dckey` ile açtığında doğrulanır. "Yapı
  doğrulandı" sonucu, şifreli metnin bütünlüğünün kriptografik olarak doğrulandığı anlamına gelmez.
- Doğrulama, disk/denetleyici hatası veya yazma sırasında bozulma gibi arızaları erken yakalamayı
  amaçlar; kötü amaçlı bir yerel saldırganın aynı anda dosyayı değiştirmesine karşı ek bir garanti
  değildir. Değişen dosya sonraki açma/doğrulamada reddedilir.
- Doğrulamanın ardından sistem güvenlik denetimi otomatik başlar. Bu denetim salt-okunur sistem
  göstergelerini raporlar; kasa bütünlüğü doğrulamasının yerine geçmez ve bağımsız bir güvenlik
  değerlendirmesi değildir. Masaüstü arayüzünde sonuçlar başarı ekranında ve Sistem Denetimi
  sekmesinde görünür. CLI yalnızca kasa doğrulamasını otomatik yapar; sistem denetimi için
  `digcastle-cli audit` ayrıca çalıştırılmalıdır.

## 7. Varsayımlar ve sınırlamalar

- İşletim sisteminin rastgele sayı üreteci (`OsRng`) güvenilirdir.
- Kullanılan Rust kütüphaneleri doğru uygulanmıştır ve `Cargo.lock` ile sabitlenmiş sürümler
  kullanılır. Tedarik zinciri güvenliği kullanıcı/dağıtıcı sorumluluğundadır.
- Kullanıcı, `.dckey` dosyasını ve parolayı güvenli bir yerde saklar; bunları güvenilmeyen
  kanallardan paylaşmaz.
- Kullanıcı, sistem saatinden, dosya sistemi bütünlüğünden ve işletim sisteminin kendi
  güvenlik güncellemelerinden sorumludur.
- Aynı dosya için eşzamanlı şifreleme/açma işlemleri desteklenir (benzersiz geçici dosyalar ve
  üzerine yazmayan hedefleme sayesinde); ancak tek bir kullanıcının aynı anda aynı hedef adı
  için yarışması `OutputExists` hatasına yol açabilir.

## 8. Doğrulama yaklaşımı

- Biçim ayrıştırma ve değişmezler için birim testleri; başlık alanı taşmaları ve güvenli olmayan
  Argon2 parametreleri reddedilir.
- Parola ve hibrit mod için çok parçalı, boş, tam parçalı ve rastgele veriyle gidiş-dönüş
  entegrasyon testleri.
- Kurcalama testleri: başlık sihri, Argon2 parametresi, alıcı parmak izi, geçici açık anahtar,
  şifreli metin biti, parça takası, kesme, sona veri ekleme, yanlış parola/anahtar, yanlış mod.
- Çıktı dosyası bırakmama ve mevcut hedefin üzerine yazmama testleri.
- 25 karakter politikası, rastgele üreticinin uzunluğu/karakter çeşitliliği, USB parola kaydının
  benzersiz adı/uyarısı/izinleri ve geçersiz hedeflerin reddi testleri.
- Şifreleme sonrası doğrulama testleri: geçerli kasada tam AEAD doğrulaması, yanlış parolayla
  reddetme, çerçeveyi bozmayan bir bit değişiminin yalnızca AEAD doğrulamasında yakalanması,
  kesilmiş/sona veri eklenmiş kasaların yapısal doğrulamada reddedilmesi.
- Tam 100 MiB sınırı için isteğe bağlı yavaş test.
- Windows üzerinde gerçek arayüzle uçtan uca elle senaryo testi.

Bu testler, bilinen hata sınıflarına karşı güven verir; biçimsel doğrulama veya bağımsız
kriptografik denetim yerine geçmez.
