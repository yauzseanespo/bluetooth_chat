#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use bluetooth_core::bluetooth::{BluetoothAdapter, BluetoothDevice, MockAdapter};
use bluetooth_core::encryption::{
    compute_sas_code, decrypt_message, encrypt_message, generate_key, identity_fingerprint,
    IdentityKeyPair, KeyExchangePair, PeerTrustStatus, TrustedPeers,
};
use bluetooth_core::framing::{
    chunk_message, decode_protocol_packet, encode_encrypted_packet, encode_handshake_packet,
    DecodedPacket, FrameAssembler,
};
#[cfg(target_os = "windows")]
use bluetooth_core::windows_ble::WindowsBleAdapter;
#[cfg(target_os = "windows")]
use bluetooth_core::windows_ble_peripheral::WindowsBlePeripheral;
use serde::Serialize;

const DEFAULT_BLE_MTU: usize = 20;

#[derive(Debug, Clone, Serialize)]
struct HandshakeResult {
    handshake_ready: bool,
    sas_code: String,
    local_fingerprint: String,
    trust_status: PeerTrustStatus,
}

#[derive(Debug, Clone, Serialize)]
struct EncryptionStatus {
    handshake_ready: bool,
    local_fingerprint: String,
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
    handshake_ready: Mutex<bool>,
    last_replied_peer: Mutex<Option<[u8; 32]>>,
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

    fn reset_handshake_session(&self) {
        if let Ok(mut kx) = self.kx_pair.lock() {
            *kx = KeyExchangePair::generate();
        }
        if let Ok(mut ready) = self.handshake_ready.lock() {
            *ready = false;
        }
        if let Ok(mut replied) = self.last_replied_peer.lock() {
            *replied = None;
        }
        if let Ok(mut asm) = self.assembler.lock() {
            asm.reset();
        }
    }
}

#[cfg(test)]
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

async fn send_framed_payload(
    payload: &[u8],
    use_mock: bool,
    state: &AppState,
) -> Result<(), String> {
    let frames = chunk_message(payload, DEFAULT_BLE_MTU)?;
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

/// Processes a `0x01 + 32-byte X25519 pubkey` handshake packet: derives & stores `session_key`,
/// marks the session encrypted, and returns `Some(local_0x01_reply)` if we haven't replied to this peer key yet.
fn handle_incoming_handshake(
    peer_pub: [u8; 32],
    kx_pair: &Mutex<KeyExchangePair>,
    session_key: &Mutex<[u8; 32]>,
    handshake_ready: &Mutex<bool>,
    last_replied_peer: &Mutex<Option<[u8; 32]>>,
) -> Result<Option<Vec<u8>>, String> {
    let (shared, local_pub) = {
        let kx = kx_pair
            .lock()
            .map_err(|_| "Key exchange lock poisoned".to_string())?;
        (kx.derive_shared_key(&peer_pub), kx.public_bytes())
    };

    {
        let mut key = session_key
            .lock()
            .map_err(|_| "Session key lock poisoned".to_string())?;
        *key = shared;
    }
    {
        let mut ready = handshake_ready
            .lock()
            .map_err(|_| "Handshake ready lock poisoned".to_string())?;
        *ready = true;
    }

    let mut replied = last_replied_peer
        .lock()
        .map_err(|_| "Handshake reply lock poisoned".to_string())?;
    if *replied == Some(peer_pub) {
        Ok(None)
    } else {
        *replied = Some(peer_pub);
        Ok(Some(encode_handshake_packet(&local_pub)))
    }
}

fn app_data_dir() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    base.join(".bluetooth_chat")
}

#[tauri::command]
fn get_encryption_status(state: tauri::State<'_, AppState>) -> EncryptionStatus {
    let ready = state.handshake_ready.lock().map(|g| *g).unwrap_or(false);
    EncryptionStatus {
        handshake_ready: ready,
        local_fingerprint: identity_fingerprint(&state.identity.public_bytes()),
    }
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
async fn discover_devices(
    use_mock: bool,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<BluetoothDevice>, String> {
    Ok(state.adapter(use_mock).discover().await)
}

#[tauri::command]
async fn connect_device(
    device: BluetoothDevice,
    use_mock: bool,
    state: tauri::State<'_, AppState>,
) -> Result<HandshakeResult, String> {
    let adapter = state.adapter(use_mock);
    adapter.connect(&device).await?;
    state.reset_handshake_session();

    // Automatically initiate `0x01 + 32-byte X25519 Public Key` handshake
    let local_pub = {
        let kx = state
            .kx_pair
            .lock()
            .map_err(|_| "Key exchange lock poisoned".to_string())?;
        kx.public_bytes()
    };

    if use_mock {
        // In loopback mock mode our own `0x01` packet is echoed back; prevent infinite echo reply.
        if let Ok(mut replied) = state.last_replied_peer.lock() {
            *replied = Some(local_pub);
        }
    }

    let hs_pkt = encode_handshake_packet(&local_pub);
    for frame in chunk_message(&hs_pkt, DEFAULT_BLE_MTU)? {
        adapter.send(&frame).await?;
    }

    // Drain immediate response if already available (e.g. MockAdapter loopback)
    let packets = adapter.receive().await.unwrap_or_default();
    let completed = {
        let mut assembler = state
            .assembler
            .lock()
            .map_err(|_| "Assembler lock poisoned".to_string())?;
        reassemble_packets(&mut assembler, &packets)?
    };

    let mut sas_code = "------".to_string();
    for msg in completed {
        if let Ok(DecodedPacket::Handshake(peer_pub)) = decode_protocol_packet(&msg) {
            let reply = handle_incoming_handshake(
                peer_pub,
                &state.kx_pair,
                &state.session_key,
                &state.handshake_ready,
                &state.last_replied_peer,
            )?;
            if let Some(reply_pkt) = reply {
                send_framed_payload(&reply_pkt, use_mock, &state).await?;
            }
            let shared = *state
                .session_key
                .lock()
                .map_err(|_| "Session key lock poisoned".to_string())?;
            sas_code = compute_sas_code(&local_pub, &peer_pub, &shared);
        }
    }

    let ready = state.handshake_ready.lock().map(|g| *g).unwrap_or(false);
    Ok(HandshakeResult {
        handshake_ready: ready,
        sas_code,
        local_fingerprint: identity_fingerprint(&state.identity.public_bytes()),
        trust_status: if ready {
            PeerTrustStatus::Trusted
        } else {
            PeerTrustStatus::Unverified
        },
    })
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
        encode_encrypted_packet(&nonce, &ciphertext)
    } else {
        message.into_bytes()
    };

    send_framed_payload(&payload, use_mock, &state).await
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

    let mut messages = Vec::new();
    let mut pending_replies: Vec<Vec<u8>> = Vec::new();

    for bytes in completed {
        match decode_protocol_packet(&bytes) {
            Ok(DecodedPacket::Handshake(peer_pub)) => {
                if let Some(reply_pkt) = handle_incoming_handshake(
                    peer_pub,
                    &state.kx_pair,
                    &state.session_key,
                    &state.handshake_ready,
                    &state.last_replied_peer,
                )? {
                    pending_replies.push(reply_pkt);
                }
            }
            Ok(DecodedPacket::Encrypted { nonce, ciphertext }) => {
                let key = *state
                    .session_key
                    .lock()
                    .map_err(|_| "Session key lock poisoned".to_string())?;
                match decrypt_message(&key, nonce, ciphertext) {
                    Ok(pt) => messages.push(String::from_utf8_lossy(&pt).to_string()),
                    Err(e) => messages.push(format!("[Çözme hatası: {e}]")),
                }
            }
            Ok(DecodedPacket::Plain(raw)) => {
                if !encrypted {
                    messages.push(String::from_utf8_lossy(raw).to_string());
                } else if raw.len() >= 12 {
                    // Legacy fallback without 0x02 prefix
                    let key = *state
                        .session_key
                        .lock()
                        .map_err(|_| "Session key lock poisoned".to_string())?;
                    let (nonce, ciphertext) = raw.split_at(12);
                    match decrypt_message(&key, nonce, ciphertext) {
                        Ok(pt) => messages.push(String::from_utf8_lossy(&pt).to_string()),
                        Err(e) => messages.push(format!("[Çözme hatası: {e}]")),
                    }
                }
            }
            Err(e) => messages.push(format!("[Protokol hatası: {e}]")),
        }
    }

    for reply_pkt in pending_replies {
        send_framed_payload(&reply_pkt, use_mock, &state).await?;
    }

    Ok(messages)
}

#[tauri::command]
fn start_peripheral(state: tauri::State<'_, AppState>) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        state.reset_handshake_session();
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
        state.reset_handshake_session();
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
        handshake_ready: Mutex::new(false),
        last_replied_peer: Mutex::new(None),
        assembler: Mutex::new(FrameAssembler::new()),
    };

    tauri::Builder::default()
        .manage(state)
        .invoke_handler(tauri::generate_handler![
            get_encryption_status,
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
    fn desktop_auto_0x01_handshake_and_0x02_encrypted_roundtrip() {
        let android_kx = KeyExchangePair::generate();
        let pc_kx = Mutex::new(KeyExchangePair::generate());
        let pc_session_key = Mutex::new([0u8; 32]);
        let pc_ready = Mutex::new(false);
        let pc_replied = Mutex::new(None);

        // Android sends 0x01 + androidPubKey in 20-byte MTU frames
        let android_hs = encode_handshake_packet(&android_kx.public_bytes());
        let hs_chunks = chunk_message(&android_hs, DEFAULT_BLE_MTU).unwrap();

        let mut pc_assembler = FrameAssembler::new();
        let completed = reassemble_packets(&mut pc_assembler, &hs_chunks).unwrap();
        assert_eq!(completed.len(), 1);

        let reply_pkt = match decode_protocol_packet(&completed[0]).unwrap() {
            DecodedPacket::Handshake(peer_pub) => handle_incoming_handshake(
                peer_pub,
                &pc_kx,
                &pc_session_key,
                &pc_ready,
                &pc_replied,
            )
            .unwrap()
            .expect("PC must auto-generate 0x01 reply"),
            other => panic!("Unexpected packet: {other:?}"),
        };
        assert!(*pc_ready.lock().unwrap());

        // Duplicate 0x01 from same peer key must not trigger infinite ping-pong reply
        let dup_reply = handle_incoming_handshake(
            android_kx.public_bytes(),
            &pc_kx,
            &pc_session_key,
            &pc_ready,
            &pc_replied,
        )
        .unwrap();
        assert!(dup_reply.is_none());

        // Android processes PC's 0x01 reply and derives identical session key
        let pc_pub = match decode_protocol_packet(&reply_pkt).unwrap() {
            DecodedPacket::Handshake(pub_key) => pub_key,
            other => panic!("Unexpected reply packet: {other:?}"),
        };
        let android_session_key = android_kx.derive_shared_key(&pc_pub);
        assert_eq!(android_session_key, *pc_session_key.lock().unwrap());

        // Android sends 0x02 + 12-byte nonce + AES-256-GCM ciphertext
        let message = "Desktop Tauri 0x02 otomatik sifreli mesaj testi!";
        let (nonce, ciphertext) = encrypt_message(&android_session_key, message.as_bytes()).unwrap();
        let enc_pkt = encode_encrypted_packet(&nonce, &ciphertext);
        let msg_chunks = chunk_message(&enc_pkt, DEFAULT_BLE_MTU).unwrap();
        assert!(msg_chunks.len() > 1);

        let completed_msgs = reassemble_packets(&mut pc_assembler, &msg_chunks).unwrap();
        assert_eq!(completed_msgs.len(), 1);

        match decode_protocol_packet(&completed_msgs[0]).unwrap() {
            DecodedPacket::Encrypted { nonce, ciphertext } => {
                let pt = decrypt_message(&pc_session_key.lock().unwrap(), nonce, ciphertext).unwrap();
                assert_eq!(String::from_utf8(pt).unwrap(), message);
            }
            other => panic!("Expected Encrypted packet, got {other:?}"),
        }
    }

    #[test]
    fn reassemble_multiple_messages_with_short_last_chunk() {
        let m1 = b"Ilk mesaj: kisa son parca!".to_vec();
        let m2 = b"Ikinci".to_vec();
        let mut packets = chunk_message(&m1, DEFAULT_BLE_MTU).unwrap();
        packets.extend(chunk_message(&m2, DEFAULT_BLE_MTU).unwrap());

        let mut assembler = FrameAssembler::new();
        let completed = reassemble_packets(&mut assembler, &packets).unwrap();
        assert_eq!(completed, vec![m1, m2]);
    }
}
