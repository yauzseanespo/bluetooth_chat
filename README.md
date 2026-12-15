# Bluetooth Chat (`v0.1.0`)

Rust, Tauri ve Kotlin (Android) ile geliştirilmiş; **Ed25519 kimlik doğrulamalı X25519 (`0x04`)** otomatik anahtar değişimi, kalıcı **TOFU (`TrustedPeers`)** MITM koruması, **AES-256-GCM** uçtan uca şifreleme, **6 haneli simetrik SAS** doğrulama kodu, **64 paketlik `ReplayGuard`** tekrarlama koruması, **şifreli küçük dosya/görsel aktarımı (`0x03`)** ve **yerel şifreli sohbet geçmişi** sunan çapraz platform BLE (Bluetooth Low Energy) mesajlaşma uygulaması.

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
- **Dinamik BLE MTU & WinRT Dayanıklılığı:**
  - Windows Central (`GattSession::MaxPduSize`), Windows Peripheral (abone istemcilerin minimum `MaxPduSize` değeri) ve Android (`requestMtu(512)`) arasında `20..244` bayt dinamik MTU müzakeresi.
  - `FrameAssembler`: maks. `1024` parça sınırı, parça arası **`5 sn` hareketsizlik (inactivity)** zaman aşımı ve **`60 sn` toplam transfer üst sınırı**.
  - Windows'ta aktif BLE tarama (`BluetoothLEScanningMode::Active`), `CHAT_SERVICE_UUID` öncelikli sıralama, önbelleksiz (`Uncached`) GATT servis keşfi, `ConnectionStatusChanged` kopma tespiti ve FIFO `mpsc` Peripheral GATT yazma işçisi.
- **Yerel Şifreli Sohbet Geçmişi (Encrypted-at-Rest):**
  - Masaüstü: `.bluetooth_chat/history.enc` (`identity.key`'den türetilen anahtar + `btchat-history-aad-v1` AAD).
  - Android: `filesDir/chat_history.enc` + `filesDir/local_history.key` ve `AndroidManifest.xml` üzerinde `android:allowBackup="false"`.
- **Platform Deneyimi:**
  - **Masaüstü (`desktop`):** Gerçek BLE'de 150 ms arka plan `ble-event` push mimarisi + donanımsız testler için **Mock Modu**.
  - **Android (`android`):** Ekran döndürmede (`isChangingConfigurations`) canlı BLE bağlantısını, oturum anahtarını ve mesajları koruyan `BleSessionManager`, yuvarlatılmış sohbet baloncukları ve görsel önizleme.

---

## Hızlı Kullanım Rehberi (Windows PC ↔ Android)

1. **PC tarafında (`desktop`):** Uygulamayı açın ve sol panelden **Yayın Başlat (Peripheral)** butonuna tıklayın (veya Android cihaz taramak için **Cihazları Tara (BLE)** kullanın).
2. **Android tarafında:** **BLE Tara (10s)** butonuna basın; `CHAT_SERVICE_UUID` yayınlayan PC listenin en üstünde vurgulanır (`⭐ Bluetooth Chat PC`).
3. **Otomatik `0x04` El Sıkışma:** Bağlantı kurulduğunda iki cihaz Ed25519 imzalı X25519 anahtarlarını otomatik değişir ve ekranda aynı **6 haneli SAS kodunu** gösterir.
4. **Cihaz Onayı:** Her iki ekrandaki 6 haneli SAS kodunun eşleştiğini doğrulayıp **Cihazı Onayla (SAS Eşleşti)** / **SAS Onayla** butonuna basın.
5. **Mesajlaşma & Dosya Paylaşımı:** Şifreli metin mesajları gönderin veya 📎 butonuyla 14 KB'a kadar küçük dosya/görsel paylaşın.
6. **Donanımsız Test (Mock Modu):** Masaüstünde üst çubuktaki **Mock Modu** onay kutusunu işaretleyerek gerçek BLE adaptörü olmadan tam şifreli akışı deneyebilirsiniz.

---

## Proje Mimarisi

```text
bluetooth_chat/
├── .github/workflows/ci.yml      # CI/CD: Clippy, Rust & Android testleri, Windows .exe ve Android .apk
├── core/                         # Ortak Rust kütüphanesi (bluetooth_core, v0.1.0)
│   ├── src/bluetooth.rs          # BluetoothAdapter trait (dinamik MTU, bağlantı durumu) + MockAdapter
│   ├── src/windows_ble.rs        # Windows BLE Central (WinRT GATT Client, aktif tarama, GattSession MTU)
│   ├── src/windows_ble_peripheral.rs # Windows BLE Peripheral (FIFO mpsc write worker, MaxPduSize, notify kontrolü)
│   ├── src/encryption.rs         # X25519, Ed25519, TrustedPeers (TOFU), 6 haneli SAS, AES-256-GCM (AAD), ReplayGuard
│   ├── src/framing.rs            # 5-byte MTU çerçeveleme (5sn/60sn timeout) + 0x01 / 0x02 / 0x03 / 0x04 protokolü
│   ├── src/history.rs            # AES-256-GCM korumalı yerel sohbet geçmişi (EncryptedHistoryStore)
│   └── src/tests.rs              # 13 çekirdek birim testi (çapraz-dil SAS & 0x04 vektörleri dahil)
├── desktop/                      # Tauri v1.5 masaüstü uygulaması (Windows gerçek BLE + Mock Modu + TOFU, v0.1.0)
├── dist/index.html               # Masaüstü arayüzü (tek dosyalı HTML/CSS/JS, SAS/MITM onay kartı, görsel önizleme)
├── mobile_bridge/                # Flutter FFI köprüsü (flutter_rust_bridge uyumlu API, 0x04/0x03/0x01, v0.1.0)
└── android/                      # Yerel Android BLE istemci uygulaması (minSdk 26, targetSdk 34, v0.1.0)
    └── app/src/
        ├── main/AndroidManifest.xml
        ├── main/java/com/bluetooth/chat/
        │   ├── BleSessionManager.kt # Yaşam döngüsünden bağımsız BLE/kripto/sohbet oturumu
        │   ├── CryptoAndFraming.kt  # X25519, Ed25519 (0x04), TOFU TrustedPeersStore, 0x02/0x03, FrameAssembler
        │   └── MainActivity.kt      # Sohbet baloncukları, satır içi görsel önizleme, ilerleme çubuğu, TOFU UI
        └── test/java/com/bluetooth/chat/
            └── CryptoAndFramingTest.kt # Rust ile eşleşen çapraz-dil kripto/vektör JUnit4 testleri
```

---

## BLE GATT UUID'leri ve Tel (Wire) Protokolü

### GATT UUID'leri (Nordic UART Uyumlu)
- **Service UUID:** `6E400001-B5A3-F393-E0A9-E50E24DCCA9E`
- **RX Characteristic (Write / Write Without Response):** `6E400002-B5A3-F393-E0A9-E50E24DCCA9E`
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

# Tüm birim testleri (25 test: bluetooth_core 13, desktop 7, mobile_bridge 5)
cargo test --workspace

# Masaüstü uygulamasını geliştirme modunda başlat
cargo run -p desktop

# Taşınabilir (portable) tek dosya Windows .exe üret
cargo build -p desktop --release --features custom-protocol
```

### Android Uygulaması (`android/`)
```bash
cd android
gradle testDebugUnitTest
gradle assembleDebug
```
- `CryptoAndFramingTest.kt` içinde 5 JUnit4 testi (Rust `bluetooth_core` ile birebir aynı sabit X25519/SAS `756807` ve Ed25519 `0x04` vektörleri dahil) yer alır.

---

## GitHub Actions Çıktıları (Artifacts)

Her `push` ve `pull_request` çalışmasında [ci.yml](.github/workflows/ci.yml) otomatik olarak:
1. Linux (`ubuntu-22.04`) ve Windows (`windows-latest`) üzerinde `cargo check --workspace`, **`cargo clippy --workspace --all-targets -- -D warnings`** ve **`cargo test --workspace`** adımlarını çalıştırır,
2. Windows üzerinde `cargo build --release -p desktop --features custom-protocol` çıktısını **`bluetooth-chat-windows-desktop`** (`target/release/desktop.exe`) artifact'ı olarak yükler,
3. Android JUnit4 birim testlerini (`gradle testDebugUnitTest`) geçirip debug APK'yı (`gradle assembleDebug`) **`bluetooth-chat-android-apk`** (`app-debug.apk`) artifact'ı olarak yükler.

---

## Lisans

MIT
