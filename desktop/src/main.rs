#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use bluetooth_core::bluetooth::{BluetoothAdapter, BluetoothDevice, MockAdapter};
use bluetooth_core::encryption::{
    compute_sas_code, decrypt_message, encrypt_message, generate_key, identity_fingerprint,
    HandshakeHello, IdentityKeyPair, KeyExchangePair, PeerTrustStatus, TrustedPeers,
};
use bluetooth_core::framing::{chunk_message, FrameAssembler};
#[cfg(target_os = "windows")]
use bluetooth_core::windows_ble::WindowsBleAdapter;
#[cfg(target_os = "windows")]
use bluetooth_core::windows_ble_peripheral::WindowsBlePeripheral;
use serde::Serialize;

const DEFAULT_BLE_MTU: usize = 20;

#[derive(Debug, Clone, Serialize)]
struct HandshakeResult {
    session_key_hex: String,
    sas_code: String,
    peer_fingerprint: String,
    local_fingerprint: String,
    peer_identity_hex: String,
    trust_status: PeerTrustStatus,
}

struct AppState {
    real_adapter: Arc<dyn BluetoothAdapter + Send + Sync>,
    mock_adapter: Arc<MockAdapter>,
    #[cfg(target_os = "windows")]
    peripheral: WindowsBlePeripheral,
    identity: IdentityKeyPair,
    trusted_peers: Mutex<TrustedPeers>,
    trusted_peers_path: PathBuf,
    session_key: Mutex<[u8; 32]>,
    kx_pair: Mutex<KeyExchangePair>,
    assembler: Mutex<FrameAssembler>,
}

impl AppState {
    fn adapter(&self, use_mock: bool) -> &(dyn BluetoothAdapter + Send + Sync) {
        if use_mock {
            self.mock_adapter.as_ref()
        } else {
            self.real_adapter.as_ref()
        }
    }

    /// True when the real (non-mock) path should go through the local GATT server.
    fn peripheral_active(&self, use_mock: bool) -> bool {
        #[cfg(target_os = "windows")]
        {
            !use_mock && self.peripheral.is_advertising()
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = use_mock;
            false
        }
    }
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_to_bytes32(hex: &str) -> Result<[u8; 32], String> {
    let trimmed = hex.trim();
    if trimmed.len() != 64 {
        return Err("Key must be 64 hex characters (32 bytes)".to_string());
    }
    let mut out = [0u8; 32];
    for (i, chunk) in trimmed.as_bytes().chunks(2).enumerate() {
        let s = std::str::from_utf8(chunk).map_err(|_| "Invalid UTF-8 in hex string".to_string())?;
        out[i] = u8::from_str_radix(s, 16).map_err(|_| format!("Invalid hex byte '{s}'"))?;
    }
    Ok(out)
}

/// Feeds each received BLE packet (one GATT write/notify) into the assembler and
/// returns every message that became complete.
fn reassemble_packets(
    assembler: &mut FrameAssembler,
    packets: &[Vec<u8>],
) -> Result<Vec<Vec<u8>>, String> {
    let mut completed = Vec::new();
    for packet in packets {
        if let Some(msg) = assembler.push_chunk(packet)? {
            completed.push(msg);
        }
    }
    Ok(completed)
}

#[tauri::command]
fn get_session_key(state: tauri::State<'_, AppState>) -> Result<String, String> {
    let key = state
        .session_key
        .lock()
        .map_err(|_| "Session key lock poisoned".to_string())?;
    Ok(bytes_to_hex(&*key))
}

#[tauri::command]
fn set_session_key(hex_key: String, state: tauri::State<'_, AppState>) -> Result<(), String> {
    let parsed = hex_to_bytes32(&hex_key)?;
    let mut key = state
        .session_key
        .lock()
        .map_err(|_| "Session key lock poisoned".to_string())?;
    *key = parsed;
    Ok(())
}

#[tauri::command]
fn get_public_key(state: tauri::State<'_, AppState>) -> Result<String, String> {
    let kx = state
        .kx_pair
        .lock()
        .map_err(|_| "Key exchange lock poisoned".to_string())?;
    Ok(bytes_to_hex(&kx.public_bytes()))
}

#[tauri::command]
fn complete_key_exchange(
    peer_public_hex: String,
    state: tauri::State<'_, AppState>,
) -> Result<String, String> {
    let peer_pub = hex_to_bytes32(&peer_public_hex)?;
    let shared = {
        let kx = state
            .kx_pair
            .lock()
            .map_err(|_| "Key exchange lock poisoned".to_string())?;
        kx.derive_shared_key(&peer_pub)
    };
    let mut key = state
        .session_key
        .lock()
        .map_err(|_| "Session key lock poisoned".to_string())?;
    *key = shared;
    Ok(bytes_to_hex(&shared))
}

#[tauri::command]
async fn discover_devices(
    use_mock: bool,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<BluetoothDevice>, String> {
    Ok(state.adapter(use_mock).discover().await)
}

fn app_data_dir() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    base.join(".bluetooth_chat")
}

#[tauri::command]
fn get_identity_fingerprint(state: tauri::State<'_, AppState>) -> String {
    identity_fingerprint(&state.identity.public_bytes())
}

#[tauri::command]
fn approve_peer(
    address: String,
    peer_identity_hex: String,
    state: tauri::State<'_, AppState>,
) -> Result<(), String> {
    let peer_id = hex_to_bytes32(&peer_identity_hex)?;
    let mut trusted = state
        .trusted_peers
        .lock()
        .map_err(|_| "Trusted peers lock poisoned".to_string())?;
    trusted.approve(address, peer_id);
    trusted.save(&state.trusted_peers_path)
}

#[tauri::command]
async fn connect_device(
    device: BluetoothDevice,
    use_mock: bool,
    state: tauri::State<'_, AppState>,
) -> Result<HandshakeResult, String> {
    let adapter = state.adapter(use_mock);
    adapter.connect(&device).await?;

    // Automatic X25519 + Ed25519 signed handshake upon connection
    let kx = KeyExchangePair::generate();
    let local_hello = HandshakeHello::create(&state.identity, &kx);
    let hello_bytes = serde_json::to_vec(&local_hello)
        .map_err(|e| format!("Failed to serialize HandshakeHello: {e}"))?;

    for frame in chunk_message(&hello_bytes, DEFAULT_BLE_MTU)? {
        adapter.send(&frame).await?;
    }

    let packets = adapter.receive().await.unwrap_or_default();
    let mut hs_assembler = FrameAssembler::new();
    let peer_hello_opt = reassemble_packets(&mut hs_assembler, &packets)?
        .into_iter()
        .find_map(|bytes| serde_json::from_slice::<HandshakeHello>(&bytes).ok());

    let local_fp = identity_fingerprint(&state.identity.public_bytes());

    if let Some(peer_hello) = peer_hello_opt {
        peer_hello.verify()?;
        let shared_key = kx.derive_shared_key(&peer_hello.ephemeral_x25519_pub);
        {
            let mut key = state
                .session_key
                .lock()
                .map_err(|_| "Session key lock poisoned".to_string())?;
            *key = shared_key;
        }
        let sas_code = compute_sas_code(
            &state.identity.public_bytes(),
            &peer_hello.identity_pub,
            &shared_key,
        );
        let peer_fp = identity_fingerprint(&peer_hello.identity_pub);
        let trust_status = state
            .trusted_peers
            .lock()
            .map_err(|_| "Trusted peers lock poisoned".to_string())?
            .check(&device.address, &peer_hello.identity_pub);

        Ok(HandshakeResult {
            session_key_hex: bytes_to_hex(&shared_key),
            sas_code,
            peer_fingerprint: peer_fp,
            local_fingerprint: local_fp,
            peer_identity_hex: bytes_to_hex(&peer_hello.identity_pub),
            trust_status,
        })
    } else {
        let current_key = *state
            .session_key
            .lock()
            .map_err(|_| "Session key lock poisoned".to_string())?;
        Ok(HandshakeResult {
            session_key_hex: bytes_to_hex(&current_key),
            sas_code: "------".to_string(),
            peer_fingerprint: "Bekleniyor".to_string(),
            local_fingerprint: local_fp,
            peer_identity_hex: String::new(),
            trust_status: PeerTrustStatus::Unverified,
        })
    }
}

#[tauri::command]
async fn send_message(
    message: String,
    encrypted: bool,
    use_mock: bool,
    state: tauri::State<'_, AppState>,
) -> Result<(), String> {
    let payload = if encrypted {
        let key = {
            *state
                .session_key
                .lock()
                .map_err(|_| "Session key lock poisoned".to_string())?
        };
        let (nonce, ciphertext) = encrypt_message(&key, message.as_bytes())?;
        let mut buf = Vec::with_capacity(nonce.len() + ciphertext.len());
        buf.extend_from_slice(&nonce);
        buf.extend_from_slice(&ciphertext);
        buf
    } else {
        message.into_bytes()
    };

    let frames = chunk_message(&payload, DEFAULT_BLE_MTU)?;

    if state.peripheral_active(use_mock) {
        #[cfg(target_os = "windows")]
        for frame in &frames {
            state.peripheral.notify(frame)?;
        }
        return Ok(());
    }

    let adapter = state.adapter(use_mock);
    for frame in frames {
        adapter.send(&frame).await?;
    }
    Ok(())
}

#[tauri::command]
async fn receive_messages(
    encrypted: bool,
    use_mock: bool,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<String>, String> {
    let packets: Vec<Vec<u8>> = if state.peripheral_active(use_mock) {
        #[cfg(target_os = "windows")]
        {
            state.peripheral.take_received()
        }
        #[cfg(not(target_os = "windows"))]
        {
            Vec::new()
        }
    } else {
        state.adapter(use_mock).receive().await?
    };

    if packets.is_empty() {
        return Ok(Vec::new());
    }

    let completed = {
        let mut assembler = state
            .assembler
            .lock()
            .map_err(|_| "Assembler lock poisoned".to_string())?;
        reassemble_packets(&mut assembler, &packets)?
    };

    if completed.is_empty() {
        return Ok(Vec::new());
    }

    let key = if encrypted {
        Some(
            *state
                .session_key
                .lock()
                .map_err(|_| "Session key lock poisoned".to_string())?,
        )
    } else {
        None
    };

    let mut messages = Vec::with_capacity(completed.len());
    for bytes in completed {
        let text = match key {
            Some(ref k) => {
                if bytes.len() < 12 {
                    format!("[Hata: AES-GCM nonce için yetersiz uzunluk ({} byte)]", bytes.len())
                } else {
                    let (nonce, ciphertext) = bytes.split_at(12);
                    match decrypt_message(k, nonce, ciphertext) {
                        Ok(pt) => String::from_utf8_lossy(&pt).to_string(),
                        Err(e) => format!("[Çözme hatası: {e}]"),
                    }
                }
            }
            None => String::from_utf8_lossy(&bytes).to_string(),
        };
        messages.push(text);
    }
    Ok(messages)
}

#[tauri::command]
fn start_peripheral(state: tauri::State<'_, AppState>) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        state.peripheral.start()
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = state;
        Err("BLE Peripheral mode is only supported on Windows".to_string())
    }
}

#[tauri::command]
fn stop_peripheral(state: tauri::State<'_, AppState>) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        state.peripheral.stop()
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = state;
        Ok(())
    }
}

#[tauri::command]
fn is_peripheral_advertising(state: tauri::State<'_, AppState>) -> bool {
    #[cfg(target_os = "windows")]
    {
        state.peripheral.is_advertising()
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = state;
        false
    }
}

fn create_real_adapter() -> Arc<dyn BluetoothAdapter + Send + Sync> {
    #[cfg(target_os = "windows")]
    {
        Arc::new(WindowsBleAdapter::new())
    }
    #[cfg(not(target_os = "windows"))]
    {
        Arc::new(MockAdapter::new())
    }
}

fn main() {
    let data_dir = app_data_dir();
    let identity = IdentityKeyPair::load_or_create(&data_dir.join("identity.key"))
        .unwrap_or_else(|_| IdentityKeyPair::generate());
    let trusted_peers_path = data_dir.join("trusted_peers.json");
    let trusted_peers = TrustedPeers::load_or_default(&trusted_peers_path);

    let state = AppState {
        real_adapter: create_real_adapter(),
        mock_adapter: Arc::new(MockAdapter::new()),
        #[cfg(target_os = "windows")]
        peripheral: WindowsBlePeripheral::new(),
        identity,
        trusted_peers: Mutex::new(trusted_peers),
        trusted_peers_path,
        session_key: Mutex::new(generate_key()),
        kx_pair: Mutex::new(KeyExchangePair::generate()),
        assembler: Mutex::new(FrameAssembler::new()),
    };

    tauri::Builder::default()
        .manage(state)
        .invoke_handler(tauri::generate_handler![
            get_session_key,
            set_session_key,
            get_public_key,
            complete_key_exchange,
            get_identity_fingerprint,
            approve_peer,
            discover_devices,
            connect_device,
            send_message,
            receive_messages,
            start_peripheral,
            stop_peripheral,
            is_peripheral_advertising
        ])
        .run(tauri::generate_context!())
        .expect("failed to run tauri app");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_key_roundtrip_and_validation() {
        let key = generate_key();
        let hex = bytes_to_hex(&key);
        assert_eq!(hex.len(), 64);
        assert_eq!(hex_to_bytes32(&hex).unwrap(), key);

        assert!(hex_to_bytes32("abcd").is_err());
        assert!(hex_to_bytes32(&"zz".repeat(32)).is_err());
    }

    #[test]
    fn desktop_x25519_chunked_encrypted_roundtrip() {
        let alice_kx = KeyExchangePair::generate();
        let bob_kx = KeyExchangePair::generate();

        let alice_key = alice_kx.derive_shared_key(&bob_kx.public_bytes());
        let bob_key = bob_kx.derive_shared_key(&alice_kx.public_bytes());
        assert_eq!(alice_key, bob_key);

        let message = "Desktop Tauri MTU + X25519 + AES-256-GCM test mesaji!";
        let (nonce, ciphertext) = encrypt_message(&alice_key, message.as_bytes()).unwrap();
        let mut payload = Vec::new();
        payload.extend_from_slice(&nonce);
        payload.extend_from_slice(&ciphertext);

        let chunks = chunk_message(&payload, DEFAULT_BLE_MTU).unwrap();
        assert!(chunks.len() > 1);

        // Packets are delivered one-by-one (as separate GATT writes), never concatenated.
        let mut assembler = FrameAssembler::new();
        let completed = reassemble_packets(&mut assembler, &chunks).unwrap();
        assert_eq!(completed.len(), 1);
        let assembled = &completed[0];

        let (r_nonce, r_cipher) = assembled.split_at(12);
        let decrypted = decrypt_message(&bob_key, r_nonce, r_cipher).unwrap();
        assert_eq!(String::from_utf8(decrypted).unwrap(), message);
    }

    #[test]
    fn reassemble_multiple_messages_with_short_last_chunk() {
        // Two messages whose last chunks are shorter than the MTU – the old
        // `raw.chunks(mtu)` logic would mis-split these when concatenated.
        let m1 = b"Ilk mesaj: kisa son parca!".to_vec();
        let m2 = b"Ikinci".to_vec();
        let mut packets = chunk_message(&m1, DEFAULT_BLE_MTU).unwrap();
        packets.extend(chunk_message(&m2, DEFAULT_BLE_MTU).unwrap());

        let mut assembler = FrameAssembler::new();
        let completed = reassemble_packets(&mut assembler, &packets).unwrap();
        assert_eq!(completed, vec![m1, m2]);
    }
}
