# DigCastle Kasa Biçimi — Sürüm 1

Bu belge, DigCastle'ın `.dcastle` kasa dosyalarının ve `.dckey` / `.dcpub` anahtar
dosyalarının bayt düzeyindeki biçimini tanımlar. Tüm çok baytlı tam sayılar **büyük
endian**'dır. Uygulama sürümü 1 için biçim sabittir; bilinmeyen sürüm, mod, bayrak veya
şifre paketi reddedilir.

## 1. Sabitler

| Ad | Değer |
| --- | --- |
| Sihirli baytlar | ASCII `DIGCSTL1` (8 bayt) |
| Biçim sürümü | 1 |
| Parça düz metin boyutu | 1.048.576 bayt (1 MiB) |
| Azami düz metin boyutu | 104.857.600 bayt (100 MiB) |
| Azami kasa dosyası boyutu (girdi denetimi) | 104.923.136 bayt (100 MiB + 64 KiB) |
| GCM etiketi | 16 bayt |
| Taban nonce | 12 bayt |
| Tuz | 16 bayt |
| Sarmalanmış dosya anahtarı | 48 bayt (32 bayt anahtar + 16 bayt etiket) |
| Varsayılan Argon2id belleği | 262.144 KiB (256 MiB) |
| Varsayılan Argon2id turu | 4 |
| Kabul edilen Argon2id belleği | 8.192 – 524.288 KiB |
| Kabul edilen Argon2id turu | 1 – 20 |
| Paralellik | 1 (biçimde ayrı alan yoktur) |
| Argon2 sürümü | 0x13, Argon2id |

## 2. Kasa başlığı

Başlık iki bölümden oluşur: **önek** ve **sarmalanmış anahtar**. Önek, anahtar sarmalama
AEAD'sinin ilişkili verisidir. Sarmalanmış anahtar da dâhil tüm başlık, içerik parçalarının
AEAD ilişkili verisidir.

### 2.1 Önek (bütün modlarda ortak 60 bayt)

| Ofset | Uzunluk | Alan | Açıklama |
| ---: | ---: | --- | --- |
| 0 | 8 | `magic` | `DIGCSTL1` |
| 8 | 1 | `version` | 1 |
| 9 | 1 | `mode` | 1 = parola, 2 = hibrit alıcı |
| 10 | 1 | `suite` | 1 = Argon2id + AES-256-GCM, 2 = X25519 + ML-KEM-768 + AES-256-GCM |
| 11 | 1 | `flags` | 0 (ayrılmış) |
| 12 | 4 | `chunk_size` | 1.048.576 |
| 16 | 8 | `plaintext_len` | Düz metin uzunluğu, en fazla 104.857.600 |
| 24 | 12 | `base_nonce` | Parça nonce türetimi için rastgele taban |
| 36 | 16 | `salt` | Parola modunda Argon2id tuzu; hibrit modda HKDF tuzu |
| 52 | 4 | `argon_mem_kib` | Parola modunda Argon2id bellek maliyeti; hibrit modda 0 |
| 56 | 4 | `argon_iters` | Parola modunda Argon2id tur sayısı; hibrit modda 0 |

`mode` ile `suite` birbirini tutmalıdır. `flags` sıfır olmalıdır. `chunk_size` tam olarak
1.048.576 olmalıdır. Parola modunda Argon2id parametreleri yukarıdaki güvenli aralıklarda
olmalıdır; hibrit modda iki Argon2 alanı da sıfır olmalıdır.

### 2.2 Moda özgü önek alanları

**Parola modu (mod 1):** ek alan yoktur. Önek 60 bayttır.

**Hibrit mod (mod 2):** önekin sonuna 1.152 bayt eklenir:

| Öneke göre ofset | Uzunluk | Alan | Açıklama |
| ---: | ---: | --- | --- |
| 60 | 32 | `recipient_fingerprint` | Alıcı parmak izi |
| 92 | 32 | `ephemeral_x25519` | Geçici X25519 açık anahtarı |
| 124 | 1.088 | `mlkem_ciphertext` | ML-KEM-768 şifreli metni (kapsülleme) |

Hibrit önek 1.212 bayttır. Alıcının X25519 açık anahtarı ve ML-KEM kapsülleme anahtarı
başlıkta saklanmaz; alıcı bunları kendi `.dckey` dosyasından türetir ve parmak iziyle
doğrular.

### 2.3 Sarmalanmış anahtar ve tam başlık

Önekin hemen ardından 48 bayt gelir:

```
wrapped_key[0..32]  = AES-256-GCM ciphertext of the 32-byte random file key
wrapped_key[32..48] = 16-byte GCM authentication tag
```

| Mod | Önek | Tam başlık (`H`) |
| --- | ---: | ---: |
| Parola | 60 | 108 |
| Hibrit | 1.212 | 1.260 |

Anahtar sarmalama AES-256-GCM ile şöyle yapılır:

- Anahtar: KEK (32 bayt, aşağıda türetilir)
- Nonce: 12 bayt sıfır (`00…00`). Her kasa için KEK rastgele tuz ve rastgele dosya anahtarı
  nedeniyle benzersizdir; bu nonce yalnızca tek bir anahtar sarmalama işleminde kullanılır.
- Düz metin: rastgele 32 baytlık dosya anahtarı.
- İlişkili veri: kasa başlığının sarmalanmış anahtar öncesindeki tüm önek baytları.

Başlığın kurallı (kanonik) yazımı zorunludur: ayrıştırıcı, alanlardan yeniden serileştirdiği
öneki girdi baytlarıyla karşılaştırır. Bu, aynı anlamı taşıyan farklı bayt dizilerinin AAD
uyuşmazlığına yol açmasını engeller.

## 3. Anahtar türetme

### 3.1 Parola modu

```
KEK = Argon2id(
    password = UTF-8 parola baytları,
    salt     = başlık.salt (16 bayt),
    m        = başlık.argon_mem_kib KiB,
    t        = başlık.argon_iters,
    p        = 1,
    version  = 0x13,
    output   = 32 bayt
)
```

**Yeni kasa parola politikası (uygulama kuralı; biçimde ayrı alan yoktur):**

- En az **25 karakter** (`chars().count()`) ve en fazla 1.024 UTF-8 bayt.
- En az 4/8 puanlık açıklanabilir değerlendirme: 25+ karakter +2, 32+ karakter +1, 40+ karakter +1;
  küçük harf, büyük harf, rakam, simge ve boşluk türlerinden en az 2'si +1, en az 3'ü +1, en az 4'ü +1;
  en az 12 benzersiz karakter ve %55 benzersizlik oranı +1; en az 3 farklı, 2+ karakterli sözcük +1
  (puan 8'de sınırlanır). Bu, politika kapısıdır; kriptografik entropi kanıtı değildir.
- Varsayılan Argon2id maliyeti işlem başına **256 MiB bellek ve 4 tur** olur; parametreler başlıkta
  saklanır. Yeni şifreleme yalnızca bu politikayı geçen parolaları kabul eder.
- **Geriye uyumluluk:** çözme sırasında bu yeni politika uygulanmaz. Daha önce 64 MiB / 3 tur ve
  daha kısa parolayla üretilmiş v1 kasaları, başlıklarındaki parametreler kullanılarak açılmaya devam
  eder. Yanlış parola, anahtar sarmalaması açılamadığında tek tip `UnlockFailed` hatası verir.

### 3.2 Hibrit mod

Alıcı parmak izi:

```
fingerprint = SHA-256(
    "DigCastle/hybrid-recipient/v1" ||
    x25519_public (32 bayt) ||
    mlkem_encapsulation_key (1.184 bayt)
)
```

Şifreleme:

1. 32 baytlık rastgele geçici X25519 özel anahtarı üretilir; açık anahtarı başlığa yazılır.
2. `X25519_shared = X25519(geçici_özel, alıcı_x25519_açık)` hesaplanır.
3. `ML-KEM-768.Encapsulate(alıcı_mlkem_açık)` çağrılır; 1.088 baytlık şifreli metin başlığa
   yazılır ve 32 baytlık ortak sır elde edilir.
4. KEK türetilir:

```
IKM  = X25519_shared (32) || ML-KEM_shared (32)
salt = başlık.salt (16)
info = "DigCastle/v1/hybrid-kek" (23 bayt) ||
       recipient_fingerprint (32) ||
       ephemeral_x25519 (32) ||
       mlkem_ciphertext (1.088)

KEK  = HKDF-SHA-256-Extract(salt, IKM) → Expand(info, 32)
```

5. Rastgele dosya anahtarı bu KEK ile sarmalanır.

Çözme:

1. Özel anahtardan açık anahtar türetilir; parmak izi başlıktakiyle karşılaştırılır. Uyuşmazsa
   `WrongIdentity` döner. Bu, yanlış kimlikle AEAD denemesi yapılmasını önler.
2. Geçici X25519 açık anahtarıyla X25519 paylaşılan sırrı hesaplanır.
3. ML-KEM-768 şifreli metni, özel anahtarla çözümlenir (decapsulate).
4. Aynı HKDF girdileriyle KEK türetilir ve dosya anahtarı açılır.

ML-KEM uygulaması RustCrypto `ml-kem` paketidir (FIPS 203 ML-KEM-768). X25519 için
`x25519-dalek` kullanılır. Ara paylaşılan sırlar ve türetilmiş KEK, kullanımdan sonra
sıfırlanır; sırlar kilitlenebilir bellek tamponlarında tutulur.

## 4. İçerik parçaları

Başlıktan sonra içerik, parçalar hâlinde sırayla yazılır. Parça sayısı:

```
chunk_count = 1                                 , plaintext_len == 0 ise
chunk_count = ceil(plaintext_len / 1.048.576)   , aksi hâlde
```

Yani 0 baytlık dosya tek bir boş son parçayla, tam 1 MiB'lık dosya tek bir son parçayla
temsil edilir. Her parça çerçevesi:

```
u32_be  plaintext_chunk_len   (0..=1.048.576)
[u8; plaintext_chunk_len + 16] AES-256-GCM ciphertext+tag
```

- `plaintext_chunk_len`, son parça dışında tam olarak 1.048.576 olmalıdır; son parça
  `plaintext_len mod 1.048.576` (0 ise 0) olmalıdır. Çözme sırasında bildirilen uzunluk
  beklenenle uyuşmazsa hata verilir.
- Anahtar: sarmalanmış anahtardan açılan rastgele 32 baytlık dosya anahtarı.
- Nonce (12 bayt): `base_nonce` kopyalanır; son 8 baytı, parça indeksinin (`u64` büyük endian)
  son 8 baytıyla XOR'lanır. İlk 4 bayt değişmez. Farklı indeksler farklı nonce üretir.
- İlişkili veri: `raw_header || chunk_index_u64_be || final_flag_u8`.
  - `raw_header`: başlığın tamamı (önek + sarmalanmış anahtar).
  - `final_flag`: son parça için `0x01`, diğerleri için `0x00`.

Bu bağlama sayesinde başlık, sarmalanmış anahtar, parça sırası veya son-parça bilgisi
değiştirilirse GCM kimlik doğrulaması başarısız olur. Çözme işlemi son parçadan sonra bir
bayt daha okumayı dener; veri varsa `TrailingData` hatası verir.

## 5. Şifre çözme ve çıktı kuralları

1. Girdi normal bir dosya olmalıdır; kasa dosyası 104.923.136 baytı aşamaz.
2. Başlık ayrıştırılır ve yukarıdaki değişmezler doğrulanır.
3. İstenen mod (parola ya da hibrit) başlıktaki modla uyuşmalıdır.
4. Anahtar açılır. Parola modunda yanlış parola, hibrit modda uyuşmayan kimlik veya değiştirilmiş
   başlık bu aşamada reddedilir.
5. Hedef klasörde özel bir geçici dosya (`.digcastle-*.part`, Unix'te `0600`) oluşturulur.
   Parçalar sırayla çözülür, doğrulanır ve geçici dosyaya yazılır.
6. Tüm parçalar doğrulandıktan ve son-parça bayrağı denetlendikten sonra dosya `fsync` edilir
   ve hedefe **üzerine yazmadan** taşınır (`persist_noclobber`).
7. Herhangi bir hata durumunda geçici dosya silinir; hedef dosya oluşmaz. Var olan hedefin
   üzerine hiçbir koşulda yazılmaz.

Kasa dosyası orijinal dosya adını, MIME türünü veya değiştirme zamanını saklamaz. Düz metin
boyutu, koruma modu ve hibrit modda alıcı parmak izi başlıktan okunabilir.

### 5.1 Şifreleme sonrası doğrulama

Yeni kasa diskte `fsync` edildikten sonra, dosya biçimini değiştirmeyen iki doğrulama yapılır:

1. **Yapısal doğrulama (`verify_container_layout`, anahtarsız):** başlığı yeniden ayrıştırır; tam
   dosya boyunu `başlık + Σ(4 + parça_düz_metin_uzunluğu + 16)` ile karşılaştırır; her parça
   çerçevesindeki uzunluk önekini beklenen değerle doğrular, şifreli gövdeyi atlayarak ilerler ve
   son parçadan sonra veri olmadığını kontrol eder. Başlık/çerçeve bozulmasını veya kesilmeyi
   yakalar; şifreli metin bitlerinin kimlik doğrulamasını yapamaz.
2. **Tam AEAD doğrulaması (`verify_passphrase_container`, yalnızca parola modu):** başlıktaki
   Argon2id parametreleriyle KEK'i yeniden türetir, sarmalanmış dosya anahtarını açar ve tüm parçaları
   `decrypt_chunks` ile çözerek GCM etiketlerini yeniden doğrular. Düz metin `std::io::sink()`
   hedefine yazılır; diske **hiçbir düz metin çıktısı yazılmaz**. Parola bu işlem boyunca yalnızca
   çağıranın bellek tamponunda kalır.

Hibrit modda alıcının özel anahtarı şifreleme anında mevcut olmadığından tam AEAD doğrulaması
yapılamaz; yapısal doğrulama yapılır ve içerik etiketleri açma sırasında alıcının `.dckey` dosyasıyla
doğrulanır. Doğrulama başarısızsa masaüstü arayüzü hata gösterir; CLI hata koduyla döner.

Masaüstü arayüzü ayrıca başarılı şifrelemenin ardından salt-okunur **sistem güvenlik denetimini**
otomatik çalıştırır ve sonucu başarı ekranında özetler. Bu, kasa biçiminin bir parçası değildir.

### 5.2 USB'ye isteğe bağlı düz metin parola kaydı

Arayüzdeki **USB'ye kaydet** düğmesi yalnızca kullanıcı bir klasör seçtiğinde çalışır ve seçilen
klasöre `DigCastle-parola-YYYYMMDD-HHMMSS.txt` (aynı saniyede çakışma varsa `-2`, `-3`…) adlı bir
dosya yazar. İçerik UTF-8 metindir: oluşturulma zamanı (UTC), isteğe bağlı hedef kasa dosya adı,
`PAROLA:` satırının ardından parolanın kendisi ve düz metin uyarısı. Dosya `create_new` ile açılır,
mevcut dosyaların üzerine yazılmaz; Unix'te izin `0600`'dür. Yazma hatasında yarım dosya silinir.
Bu kayıt **şifrelenmemiştir** ve kasa biçiminin parçası değildir; kayıp veya çalınması o kasayı
açmaya yeter. GUI bu işlemi asla otomatik yapmaz.

### 5.3 Pano, parola görünürlüğü ve oturum kilidi (arayüz davranışı)

Bu davranışlar kasa biçimini değiştirmez:

- **Kopyala:** parola işletim sistemi panosuna yazılır. Arayüz yalnızca parolanın SHA-256 özetini
  ve bir son kullanma zamanını saklar. **30 saniye** sonra pano hâlâ aynı metni içeriyorsa temizlenir;
  kullanıcı farklı bir içerik kopyalamışsa panosuna dokunulmaz. Pano API'si kullanılamazsa egui
  panosuna yazılır ve otomatik temizliğin devre dışı olduğu bildirilir.
- **Göster / Rastgele öner:** açık parola alanları **15 saniye** sonra otomatik gizlenir. **Gizle**
  veya Esc süreyi bekletmeden gizler.
- **Oturumu kilitle (Ctrl/Cmd+L):** parola alanları sıfırlanır, formlar temizlenir, sekme Şifrele'ye
  döner ve izlenen pano güvenli biçimde temizlenmeyi dener. Arka plan işlemi sürerken kilit
  kullanılamaz; işçi iş parçacığı kendi parola kopyasını `Zeroizing` ile bırakır.

## 6. Anahtar dosyaları

### 6.1 `.dcpub` — ortak anahtar (1.224 bayt)

| Ofset | Uzunluk | Alan |
| ---: | ---: | --- |
| 0 | 8 | ASCII `DGCPUB01` |
| 8 | 32 | X25519 açık anahtarı |
| 40 | 1.184 | ML-KEM-768 kapsülleme anahtarı (FIPS 203 kodlaması) |

Parmak izi dosyada saklanmaz; yükleme sırasında yukarıdaki formülle yeniden hesaplanır.
Dosya paylaşılabilir; gizli bilgi içermez.

### 6.2 `.dckey` — özel anahtar (2.440 bayt)

| Ofset | Uzunluk | Alan |
| ---: | ---: | --- |
| 0 | 8 | ASCII `DGCKEY01` |
| 8 | 32 | X25519 özel anahtarı |
| 40 | 2.400 | ML-KEM-768 çözümleme anahtarı (FIPS 203 kodlaması) |

Dosya sahibi dışında kimseyle paylaşılmamalıdır. Unix'te üretim izni `0600`, ortak anahtar
için `0644`'tür. Anahtarlar yeni dosyaya atomik olarak, mevcut dosyaların üzerine yazılmadan
kaydedilir. Özel anahtar okunurken dosya tamponu sıfırlanır; ayrıştırılan sırlar kilitlenebilir
bellek tamponlarında tutulur.

## 7. Sürüm 1'in bilinçli sınırları

- Tek parça boyutu ve tek şifre paketi sabittir; algoritma çevikliği yoktur. Gelecekteki bir
  sürüm yeni bir `version` / `suite` değeri kullanmalıdır.
- Alıcı modu **göndereni kimlik doğrulamaz**. Ortak anahtarı bilen herkes bu alıcıya geçerli bir
  kasa şifreleyebilir. Gönderen doğrulaması veya imza gerekiyorsa ayrı bir mekanizma kullanın.
- Başlık sürümü, modu ve parmak izi parola gerektirmeden görülebilir. Bunlar hassas üst veri
  sayılıyorsa kasa dosyasını güvenilmeyen taraflara açık biçimde vermeyin.
- Biçim, ileriye dönük gizlilik (forward secrecy) sağlamaz: `.dckey` ele geçirilirse o anahtarla
  şifrelenmiş tüm geçmiş kasalar açılabilir. Anahtar rotasyonu ve yok etme kullanıcı sorumluluğudur.
- Parola modu çevrimdışı tahmin saldırılarına açıktır. Argon2id maliyeti deneme hızını düşürür
  ancak zayıf parolaları kurtarmaz.
