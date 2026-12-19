# Güvenlik Politikası

DigCastle bir dosya şifreleme ve salt-okunur sistem denetimi aracıdır; bağımsız bir
kriptografi denetiminden geçmemiştir. Bir güvenlik açığı bulduysanız lütfen sorumlu
ifşa ilkelerine uygun hareket edin:

1. Açığı herkese açık bir konu (issue) altında paylaşmayın.
2. Etkilenen sürümü, işletim sistemini, yeniden üretme adımlarını ve varsa en küçük
   kavram kanıtını (PoC) yalnızca proje sahibine iletin.
3. Gerçek parola, özel anahtar (.dckey) veya kişisel dosya içeriği eklemeyin;
   yeniden üretim için kendi oluşturduğunuz test verilerini kullanın.

Bu depo bir hata ödülü programı sunmaz. Bildirilen sorunlar, etkisi doğrulandıktan
sonra düzeltilene kadar gizli tutulmaya çalışılır.

## Kapsam

Güvenlik modeli ve bilinen sınırlar [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)
belgesinde açıklanmıştır. Özellikle şunlar bu projenin güvenlik hedefleri **dışındadır**:
root/yönetici veya çekirdek düzeyinde ele geçirilmiş bir uç noktaya karşı koruma,
soğuk önyükleme / DMA saldırıları, güçlü olmayan parolaların çevrimdışı kırılması,
kaynak dosyanın güvenli biçimde silinmesi ve sistem denetimi ekranının bir sızma testi
veya antivirüs ürünü olarak kullanılması.

## Kriptografik bağımlılıklar

Kullanılan temel kütüphaneler `Cargo.lock` içinde sabitlenmiştir:

- `ml-kem` (RustCrypto, FIPS 203 ML-KEM-768)
- `x25519-dalek`
- `aes-gcm`
- `argon2`
- `hkdf`, `sha2`
- `zeroize`

Bu kütüphanelerde bir güvenlik sorunu tespit ederseniz lütfen ilgili üst projeye de
bildirin. DigCastle'ın kendi kodundaki hatalar için yukarıdaki gizli bildirim sürecini
kullanın.
