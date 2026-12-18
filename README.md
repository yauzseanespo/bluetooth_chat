# Bluetooth Chat (`v0.1.0`)

[![CI](https://github.com/yauzseanespo/bluetooth_chat/actions/workflows/ci.yml/badge.svg)](https://github.com/yauzseanespo/bluetooth_chat/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Rust, Tauri ve Kotlin (Android) ile geliştirilmiş; **Ed25519 kimlik doğrulamalı X25519 (`0x04`)** otomatik anahtar değişimi, kalıcı **TOFU (`TrustedPeers`)** MITM koruması, **AES-256-GCM** uçtan uca şifreleme, **6 haneli simetrik SAS** doğrulama kodu, **64 paketlik `ReplayGuard`** tekrarlama koruması, **şifreli küçük dosya/görsel aktarımı (`0x03`)**, **Android Dual-Role (Central + Peripheral)** telefon↔telefon desteği ve **yerel şifreli sohbet geçmişi** sunan çapraz platform BLE (Bluetooth Low Energy) mesajlaşma uygulaması.

> **Sürüm Notu:** Workspace bileşenleri (`bluetooth_core`, `desktop`, `mobile_bridge` ve Android `versionName`) `v0.1.0` sürümünde hizalıdır (`minSdk 26` / `targetSdk 34`).

---

## Öne Çıkan Özellikler

- **İmzalı & Otomatik Anahtar Değişimi (`0x04` + `0x01` uyumu):** BLE bağlantısı kurulduğu anda cihazlar kalıcı Ed25519 kimlikleriyle imzalanmış geçici X25519 anahtarlarını (`0x04`, 129 bayt) otomatik değişir; `SHA-256("bluetooth_chat_x25519_v1" || shared_secret)` ile 256-bit oturum anahtarı türetilir. Eski istemciler için `0x01` geriye dönük uyumluluğu korunur.
- **Kalıcı TOFU (`TrustedPeers`), 6 Haneli SAS ve MITM Engeli:**
  - İki uç aynı 6 haneli doğrulama kodunu (`compute_sas_code`) üretir ve **Cihazı Onayla** / **SAS Onayla** ile cihaz kimliğini kalıcı olarak kaydeder (`trusted_peers.json` / `trusted_peers.txt`).
  - Daha önce onaylanmış bir cihazın Ed25519 anahtarı değişirse (`KeyMismatch`), kullanıcıya kırmızı MITM uyarısı gösterilir ve yeniden onaylanana kadar şifreli mesaj/dosya gönderimi engellenir.
- **AES-256-GCM + AAD Sayaç + `ReplayGuard`:** Her `0x02` mesajı ve `0x03` dosyası 96-bit rastgele nonce ve AES-GCM AAD'ye bağlanmış monotonik 64-bit sayaç taşır; 64 paketlik kayan pencereli `ReplayGuard` yalnızca kimlik doğrulaması geçtikten sonra güncellenir.
- **Downgrade & Ön-El-Sıkışma Korumaları:** Şifreli mod aktifken el sıkışma tamamlanmadan gönderim yapılamaz (**pre-handshake send guard**) ve şifresiz (`Plain`) paketler hem Masaüstü hem Android tarafında reddedilir.
- **Şifreli Küçük Dosya ve Görsel Aktarımı (`0x03`):**
  - Tek çerçeveli BLE aktarımı için **14 KB** boyut sınırına kadar güvenli dosya/görsel gönderimi (`sanitize_filename` ile dizin geçişi koruması).
  - Masaüstü ve Android sohbet balonlarında desteklenen görsellerde (`.png`, `.jpg`, `.jpeg`, `.gif`, `.webp`) satır içi önizleme; Android'de çok parçalı aktarımlar için canlı yüzde ilerleme çubuğu (`ProgressBar`).
- **Windows PC / Linux PC ↔ Android ve Android ↔ Android Dual-Role BLE:**
  - **Windows Peripheral & Central (`windows_ble_peripheral.rs`, `windows_ble.rs`):** Ayrı NRPA yayıncısı açmadan yalnızca `GattServiceProvider::StartAdvertisingWithParameters` (`IsConnectable=true`, `IsDiscoverable=true`, `Protection=Plain`, best-effort `ServiceData=BCHT`) ile yayın yapar; `notify_lock` ile sıralı bildirim akış kontrolü, `WriteValueWithResultAndOptionAsync` + `GattWriteOption::WriteWithResponse` zorunluluğu, `write_lock` serileştirmesi ve `GattSession::MaxPduSize - 3` dinamik MTU (`20..244` bayt) sunar.
  - **Linux Peripheral & Central (`linux_ble_peripheral.rs`, `linux_ble.rs`):** BlueZ D-Bus (`bluer 0.17`) üzerinden hem BLE Central (tarama, `WriteOp::Request` ile yanıtlı yazma, `write_lock`, dinamik MTU, Notify akışı) hem BLE Peripheral (BlueZ GATT Server + LE Peripheral reklamı, `notify_lock` ve kopma temizliği) desteği sunar.
  - **Android Dual-Role (`BleSessionManager.kt`, `MainActivity.kt`):**
    - Hem BLE Central hem `BluetoothLeAdvertiser` + `BluetoothGattServer` (Peripheral) modunu destekler (`BLUETOOTH_ADVERTISE` izni dahil).
    - Taramada `if (!result.isConnectable) return` ile bağlanılamaz NRPA paketlerini eler; `CHAT` (`⭐`), bağlanılabilir `NAMED` (`🖥️`) ve opsiyonel **Tüm bağlanılabilir BLE cihazları** (`OTHER`) sınıflandırması sunar.
    - Adım adım `[BLE]` yaşam döngüsü UI logları, **8 sn bağlantı zaman aşımı (watchdog)** + otomatik Peripheral geri başlatma, **300 ms gecikmeli `discoverServices()`**, **1.5 sn RPA kimlik adresi yönlendirmesi** (`getConnectedDevices(GATT)` + `bondedDevices` tercihi) ve ekran döndürmede oturum sürekliliği sağlar.
    - API 33+ (`TIRAMISU`) ve eski sürümler için `WRITE_TYPE_DEFAULT` zorunluluğu, iş parçacığı güvenli `ArrayDeque<ByteArray>` yazma/bildirim kuyruğu ve **3 sn callback zaman aşımı** kurtarması ile paket düşmesi/kilitlenmeyi önler.
- **Yerel Şifreli Sohbet Geçmişi (Encrypted-at-Rest):**
  - Masaüstü: `.bluetooth_chat/history.enc` (`identity.key`'den türetilen anahtar + `btchat-history-aad-v1` AAD).
  - Android: `filesDir/chat_history.enc` + `filesDir/local_history.key` ve `AndroidManifest.xml` üzerinde `android:allowBackup="false"`.
- **Masaüstü Mock Modu:** Donanımsız geliştirme ve testler için üst çubuktan tek tıkla **Mock Modu** açılabilir.

---

## Hızlı Kullanım Rehberi (Windows PC ↔ Android / Android ↔ Android)

1. **Yayın Başlatan Cihazda (PC veya Android):** **Yayın Başlat (Peripheral)** butonuna basın.
2. **Bağlanan Cihazda (Android veya PC):**
   - Android'de **BLE Tara (10s)** butonuna basın; Bluetooth Chat servisini yayınlayan cihazlar en üstte (`⭐`), bağlanılabilir isimli cihazlar (ör. bilgisayar adınız) altında (`🖥️`) listelenir. Gerekirse **Tüm bağlanılabilir BLE cihazları** kutusunu işaretleyebilirsiniz.
   - PC'de **Cihazları Tara (BLE)** butonuna basıp yayın yapan Android cihazı seçin.
3. **Otomatik `0x04` El Sıkışma:** Bağlantı kurulduğunda iki cihaz Ed25519 imzalı X25519 anahtarlarını otomatik değişir ve ekranda aynı **6 haneli SAS kodunu** gösterir.
4. **Cihaz Onayı:** Her iki ekrandaki 6 haneli SAS kodunun eşleştiğini doğrulayıp **Cihazı Onayla (SAS Eşleşti)** / **SAS Onayla** butonuna basın.
5. **Mesajlaşma & Dosya Paylaşımı:** Şifreli metin mesajları gönderin veya 📎 butonuyla 14 KB'a kadar küçük dosya/görsel paylaşın.

---

## Proje Mimarisi

```text
bluetooth_chat/
├── .github/workflows/
│   ├── ci.yml                      # CI: Clippy, Rust & Android testleri, Windows .exe ve Android .apk artefaktları
│   └── release.yml                 # Tag (`v*`) ile otomatik GitHub Release yayını (.exe + .apk)
├── LICENSE                         # MIT Lisansı
├── core/                           # Ortak Rust kütüphanesi (bluetooth_core, v0.1.0)
│   ├── src/bluetooth.rs            # BluetoothAdapter trait (dinamik MTU, bağlantı durumu) + MockAdapter
│   ├── src/windows_ble.rs          # Windows BLE Central (WriteWithResponse, write_lock, Uncached GATT, MaxPduSize)
│   ├── src/windows_ble_peripheral.rs # Windows BLE Peripheral (GattServiceProvider, notify_lock, FIFO mpsc worker)
│   ├── src/linux_ble.rs            # Linux BLE Central (BlueZ/bluer, WriteOp::Request, write_lock, Notify, MTU)
│   ├── src/linux_ble_peripheral.rs # Linux BLE Peripheral (BlueZ GATT Server + LE Advertisement, notify_lock)
│   ├── src/encryption.rs           # X25519, Ed25519, TrustedPeers (TOFU), 6 haneli SAS, AES-256-GCM (AAD), ReplayGuard
│   ├── src/framing.rs              # 5-byte MTU çerçeveleme (5sn/60sn timeout) + 0x01 / 0x02 / 0x03 / 0x04 protokolü
│   ├── src/history.rs              # AES-256-GCM korumalı yerel sohbet geçmişi (EncryptedHistoryStore)
│   └── src/tests.rs                # Çekirdek birim testleri (çapraz-dil vektörler, MTU, WriteOption, Notify, Linux/Windows)
├── desktop/                        # Tauri v1.5 masaüstü uygulaması (Windows & Linux gerçek BLE + Mock Modu + TOFU, v0.1.0)
├── dist/index.html                 # Masaüstü arayüzü (tek dosyalı HTML/CSS/JS, SAS/MITM onay kartı, görsel önizleme)
├── mobile_bridge/                  # Flutter FFI köprüsü (flutter_rust_bridge uyumlu API, 0x04/0x03/0x01, v0.1.0)
└── android/                        # Yerel Android Dual-Role BLE uygulaması (minSdk 26, targetSdk 34, v0.1.0)
    ├── gradlew / gradlew.bat       # Gradle Wrapper (8.7)
    └── app/src/
        ├── main/AndroidManifest.xml
        ├── main/java/com/bluetooth/chat/
        │   ├── BleSessionManager.kt # Dual-Role BLE oturumu, RPA fallback, 8sn watchdog, WRITE_TYPE_DEFAULT kuyruğu
        │   ├── CryptoAndFraming.kt  # X25519, Ed25519 (0x04), TOFU, 0x02/0x03, tarama/RPA sınıflandırma yardımcıları
        │   └── MainActivity.kt      # isConnectable tarama UI, sohbet baloncukları, görsel önizleme, ilerleme çubuğu
        └── test/java/com/bluetooth/chat/
            └── CryptoAndFramingTest.kt # 16 JUnit4 testi (çapraz-dil vektörler, RPA, tarama sınıflandırma dahil)
```

---

## BLE GATT UUID'leri ve Tel (Wire) Protokolü

### GATT UUID'leri (Nordic UART Uyumlu)
- **Service UUID:** `6E400001-B5A3-F393-E0A9-E50E24DCCA9E`
- **RX Characteristic (Write):** `6E400002-B5A3-F393-E0A9-E50E24DCCA9E`
- **TX Characteristic (Notify):** `6E400003-B5A3-F393-E0A9-E50E24DCCA9E`

### Katman 1: 5-Byte MTU Çerçeveleme (Framing)
Her uygulama paketi müzakere edilen BLE ATT MTU payload boyutuna göre (`20..244` bayt) parçalanır:
- Başlık (5 bayt): `flags (1B)` | `seq_index (2B LE)` | `total_chunks (2B LE)` | `payload`
- Koruma sınırları: en fazla `1024` parça (`MAX_FRAME_CHUNKS`), parça arası **`5 sn` hareketsizlik** zaman aşımı ve **`60 sn` toplam birleştirme süresi** sınırı.

### Katman 2: Uygulama Paket Tipleri
Birleştirilen paketin ilk baytı protokol tipini belirler:

| Tip | Format | Açıklama |
|-----|--------|----------|
| `0x04` | `0x04 \|\| 32B Ed25519 Kimlik \|\| 32B X25519 Geçici \|\| 64B Ed25519 İmza` (129B) | İmzalı kimlik doğrulamalı el sıkışma. İmza `btchat-hs-v1 \|\| ephemeral_x25519_pub` üzerinde doğrulanır; kalıcı Ed25519 kimliği TOFU (`TrustedPeers`) ile denetlenir ve simetrik **6 haneli SAS** kodu hesaplanır. |
| `0x01` | `0x01 \|\| 32B X25519 Açık Anahtar` (33B) | Geriye dönük uyumlu imzasız X25519 el sıkışma (`Unverified` / `Legacy 0x01`). |
| `0x02` | `0x02 \|\| 8B Sayaç (BE) \|\| 12B Nonce \|\| Ciphertext+Tag` | Şifreli metin mesajı. 8 baytlık sayaç AES-256-GCM AAD olarak bağlanır ve `ReplayGuard` ile doğrulanır. |
| `0x03` | `0x03 \|\| 8B Sayaç (BE) \|\| 12B Nonce \|\| Ciphertext+Tag` | Şifreli dosya/görsel aktarımı (maks. 14 KB). AAD olarak `0x03 \|\| 8B Sayaç` bağlanır; iç yük `2B dosya_adı_uzunluğu (BE) \|\| temizlenmiş UTF-8 ad \|\| ham baytlar` biçimindedir. |

---

## Derleme, Test ve Kalite Kapıları

### Rust Workspace (`core`, `desktop`, `mobile_bridge`)
```bash
# Tüm lint kontrolleri (sıfır uyarı politikası)
cargo clippy --workspace --all-targets -- -D warnings

# Tüm birim testleri (Windows: 32 test, Linux: 27 test)
cargo test --workspace

# Masaüstü uygulamasını geliştirme modunda başlat (Windows / Linux)
cargo run -p desktop

# Taşınabilir release ikilisi üret (Windows .exe / Linux x86_64)
cargo build -p desktop --release --features custom-protocol
```
- **Linux sistem gereksinimleri (Ubuntu/Debian):** `sudo apt-get install -y bluez libdbus-1-dev pkg-config libwebkit2gtk-4.0-dev libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev` (çalışma zamanında `bluetoothd` servisinin aktif olması gerekir).

### Android Uygulaması (`android/`)
```bash
cd android
# Linux / macOS
./gradlew testDebugUnitTest assembleDebug

# Windows PowerShell
.\gradlew.bat testDebugUnitTest assembleDebug
```
- `CryptoAndFramingTest.kt` içinde **16 JUnit4 testi** (Rust `bluetooth_core` ile birebir aynı sabit X25519/SAS `756807` ve Ed25519 `0x04` vektörleri, RPA kimlik seçimi ve tarama sınıflandırması dahil) yer alır.

### İmzalı Android Release APK Derleme (Opsiyonel)
Anahtar dosyası repoya eklenmez (`*.jks` / `*.keystore` `.gitignore` kapsamındadır). İmzalı `app-release.apk` üretmek için şu ortam değişkenlerini tanımlayın:
```bash
ANDROID_KEYSTORE_PATH=/path/to/release.keystore
ANDROID_KEYSTORE_PASSWORD=...
ANDROID_KEY_ALIAS=...
ANDROID_KEY_PASSWORD=...
./gradlew assembleRelease
```

---

## GitHub Actions CI & Releases

- **Sürekli Entegrasyon ([ci.yml](.github/workflows/ci.yml)):** Her `push` ve `pull_request` çalışmasında Linux (`ubuntu-22.04`) ve Windows (`windows-latest`) üzerinde `cargo check`, `cargo clippy -- -D warnings`, `cargo test --workspace`, Windows release `.exe`, Linux release ikilisi ve Android `./gradlew testDebugUnitTest assembleDebug` adımlarını çalıştırıp artefaktları yükler.
- **Otomatik Sürüm Yayını ([release.yml](.github/workflows/release.yml)):** `v*` biçiminde bir Git etiketi (ör. `git tag v0.1.0 && git push origin v0.1.0`) gönderildiğinde Windows taşınabilir `.exe`, Linux `x86_64` ikilisi ve Android `.apk` dosyalarını (GitHub Secrets içinde `ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD` tanımlıysa imzalı `app-release.apk`, aksi halde `app-debug.apk`) otomatik olarak **GitHub Releases** sayfasında yayınlar.

---

## Lisans

Bu proje [MIT Lisansı](LICENSE) altında sunulmaktadır.
