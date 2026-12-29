#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use bluetooth_core::bluetooth::{BluetoothAdapter, BluetoothDevice, MockAdapter};
use bluetooth_core::encryption::{
    compute_sas_code, decrypt_message_with_aad, encrypt_message_with_aad, generate_key,
    identity_fingerprint, HandshakeHello, IdentityKeyPair, KeyExchangePair, PeerTrustStatus,
    ReplayGuard, TrustedPeers,
};
use bluetooth_core::framing::{
    chunk_message, decode_file_inner_payload, decode_protocol_packet, encode_encrypted_file_packet,
    encode_encrypted_packet, encode_file_inner_payload, encode_handshake_packet,
    encode_signed_handshake_packet, file_packet_aad, sanitize_filename, DecodedPacket,
    FrameAssembler, MAX_TRANSFER_FILE_BYTES,
};
use bluetooth_core::history::{
    derive_history_storage_key, detect_audio_mime, detect_image_mime, encode_base64, now_unix_ms,
    ChatHistoryEntry, EncryptedHistoryStore,
};
use bluetooth_core::sos::SosSignalEvent;
#[cfg(target_os = "windows")]
use bluetooth_core::windows_ble::WindowsBleAdapter as PlatformBleAdapter;
#[cfg(target_os = "windows")]
use bluetooth_core::windows_ble_peripheral::WindowsBlePeripheral as PlatformBlePeripheral;
#[cfg(target_os = "windows")]
use bluetooth_core::windows_sos::WindowsSosListener as PlatformSosListener;
#[cfg(target_os = "linux")]
use bluetooth_core::linux_ble::LinuxBleAdapter as PlatformBleAdapter;
#[cfg(target_os = "linux")]
use bluetooth_core::linux_ble_peripheral::LinuxBlePeripheral as PlatformBlePeripheral;
#[cfg(target_os = "linux")]
use bluetooth_core::linux_sos::LinuxSosListener as PlatformSosListener;
use serde::Serialize;
use tauri::Manager;

#[cfg(test)]
const DEFAULT_BLE_MTU: usize = 20;

#[derive(Debug, Clone, Serialize)]
struct HandshakeResult {
    handshake_ready: bool,
    sas_code: String,
    local_fingerprint: String,
    trust_status: PeerTrustStatus,
    peer_fingerprint: String,
    handshake_authenticated: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
struct EncryptionStatus {
    handshake_ready: bool,
    sas_code: String,
    local_fingerprint: String,
    peripheral_clients: usize,
    central_connected: bool,
    peer_fingerprint: String,
    trust_status: PeerTrustStatus,
    handshake_authenticated: bool,
}

#[derive(Debug, Clone, Serialize)]
struct ReceivedFileEvent {
    filename: String,
    size: usize,
    saved_path: String,
    image_data_url: Option<String>,
    audio_data_url: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
struct DrainOutcome {
    messages: Vec<String>,
    files: Vec<ReceivedFileEvent>,
}

#[derive(Debug, Clone, Serialize)]
struct HistoryItemView {
    timestamp_ms: u64,
    direction: String,
    text: String,
    attachment_name: Option<String>,
    attachment_path: Option<String>,
    image_data_url: Option<String>,
    audio_data_url: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct BlePushEvent {
    messages: Vec<String>,
    files: Vec<ReceivedFileEvent>,
    status: EncryptionStatus,
}

struct AppState {
    real_adapter: Arc<dyn BluetoothAdapter + Send + Sync>,
    mock_adapter: Arc<MockAdapter>,
    #[cfg(any(target_os = "windows", target_os = "linux"))]
    peripheral: Arc<PlatformBlePeripheral>,
    #[cfg(any(target_os = "windows", target_os = "linux"))]
    had_peripheral_client: Mutex<bool>,
    #[cfg(any(target_os = "windows", target_os = "linux"))]
    sos_listener: Arc<PlatformSosListener>,
    central_connected: AtomicBool,
    encrypt_enabled: AtomicBool,
    identity: IdentityKeyPair,
    trusted_peers: Mutex<TrustedPeers>,
    trusted_peers_path: PathBuf,
    history: EncryptedHistoryStore,
    downloads_dir: PathBuf,
    session_key: Mutex<[u8; 32]>,
    kx_pair: Mutex<KeyExchangePair>,
    handshake_ready: Mutex<bool>,
    sas_code: Mutex<String>,
    tx_seq: AtomicU64,
    replay_guard: Mutex<ReplayGuard>,
    last_replied_peer: Mutex<Option<[u8; 32]>>,
    active_peer_id: Mutex<Option<String>>,
    peer_identity_pub: Mutex<Option<[u8; 32]>>,
    peer_fingerprint: Mutex<String>,
    trust_status: Mutex<PeerTrustStatus>,
    handshake_authenticated: Mutex<bool>,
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
        #[cfg(any(target_os = "windows", target_os = "linux"))]
        {
            !use_mock && self.peripheral.is_advertising()
        }
        #[cfg(not(any(target_os = "windows", target_os = "linux")))]
        {
            let _ = use_mock;
            false
        }
    }

    fn active_mtu(&self, use_mock: bool) -> usize {
        #[cfg(any(target_os = "windows", target_os = "linux"))]
        let mtu = if self.peripheral_active(use_mock) {
            self.peripheral.negotiated_mtu()
        } else {
            self.adapter(use_mock).negotiated_mtu()
        };
        #[cfg(not(any(target_os = "windows", target_os = "linux")))]
        let mtu = self.adapter(use_mock).negotiated_mtu();
        mtu.clamp(20, 244)
    }

    fn ensure_handshake_ready(&self) -> Result<(), String> {
        check_send_allowed(&self.handshake_ready, &self.trust_status)
    }

    fn process_signed_handshake(
        &self,
        hello: &HandshakeHello,
    ) -> Result<SignedHandshakeOutcome, String> {
        handle_incoming_signed_handshake(
            hello,
            &self.identity,
            &self.kx_pair,
            &self.session_key,
            &self.handshake_ready,
            &self.sas_code,
            &self.tx_seq,
            &self.replay_guard,
            &self.last_replied_peer,
            &self.trusted_peers,
            &self.active_peer_id,
            &self.peer_identity_pub,
            &self.peer_fingerprint,
            &self.trust_status,
            &self.handshake_authenticated,
        )
    }

    fn process_legacy_handshake(&self, peer_pub: [u8; 32]) -> Result<Option<Vec<u8>>, String> {
        handle_incoming_handshake(
            peer_pub,
            &self.kx_pair,
            &self.session_key,
            &self.handshake_ready,
            &self.sas_code,
            &self.tx_seq,
            &self.replay_guard,
            &self.last_replied_peer,
            &self.peer_identity_pub,
            &self.peer_fingerprint,
            &self.trust_status,
            &self.handshake_authenticated,
        )
    }

    fn reset_handshake_session(&self) {
        if let Ok(mut kx) = self.kx_pair.lock() {
            *kx = KeyExchangePair::generate();
        }
        if let Ok(mut ready) = self.handshake_ready.lock() {
            *ready = false;
        }
        if let Ok(mut sas) = self.sas_code.lock() {
            sas.clear();
        }
        self.tx_seq.store(0, Ordering::SeqCst);
        if let Ok(mut guard) = self.replay_guard.lock() {
            guard.reset();
        }
        if let Ok(mut replied) = self.last_replied_peer.lock() {
            *replied = None;
        }
        if let Ok(mut peer_id) = self.active_peer_id.lock() {
            *peer_id = None;
        }
        if let Ok(mut peer_pub) = self.peer_identity_pub.lock() {
            *peer_pub = None;
        }
        if let Ok(mut fp) = self.peer_fingerprint.lock() {
            fp.clear();
        }
        if let Ok(mut trust) = self.trust_status.lock() {
            *trust = PeerTrustStatus::Unverified;
        }
        if let Ok(mut auth) = self.handshake_authenticated.lock() {
            *auth = false;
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

#[cfg(test)]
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
/// returns every message that became complete. Malformed individual packets reset the
/// current partial message without dropping remaining valid packets in the batch.
fn reassemble_packets(assembler: &mut FrameAssembler, packets: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut completed = Vec::new();
    for packet in packets {
        match assembler.push_chunk(packet) {
            Ok(Some(msg)) => completed.push(msg),
            Ok(None) => {}
            Err(_) => assembler.reset(),
        }
    }
    completed
}

fn bytes_hex_prefix(bytes: &[u8], n: usize) -> String {
    bytes.iter().take(n).map(|b| format!("{b:02x}")).collect()
}

fn bytes_hex_suffix(bytes: &[u8], n: usize) -> String {
    let start = bytes.len().saturating_sub(n);
    bytes[start..]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn maybe_log_dbg_key(state: &AppState, was_ready: bool, proto: &str, use_mock: bool) {
    if was_ready || !state.handshake_ready.lock().map(|g| *g).unwrap_or(false) {
        return;
    }
    if let Ok(key) = state.session_key.lock() {
        let line = format!(
            "[DBG-KEY] AES-256 key[0..8]={} (proto={}, mtu={}B)",
            bytes_hex_prefix(key.as_slice(), 8),
            proto,
            state.active_mtu(use_mock)
        );
        println!("{line}");
    }
}

fn check_send_allowed(
    handshake_ready: &Mutex<bool>,
    trust_status: &Mutex<PeerTrustStatus>,
) -> Result<(), String> {
    let ready = *handshake_ready
        .lock()
        .map_err(|_| "Handshake ready lock poisoned".to_string())?;
    if !ready {
        return Err(
            "X25519 el sıkışması henüz tamamlanmadı; şifreli gönderim bekleniyor.".to_string(),
        );
    }
    let trust = *trust_status
        .lock()
        .map_err(|_| "Trust status lock poisoned".to_string())?;
    if trust == PeerTrustStatus::KeyMismatch {
        return Err(
            "GÜVENLİK UYARISI: Karşı cihazın Ed25519 kimlik anahtarı değişti (olası MITM)! Gönderim engellendi; SAS kodunu doğrulayıp yeniden onaylayın veya bağlantıyı kesin."
                .to_string(),
        );
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum PlainPacketOutcome {
    AcceptText(String),
    RejectDowngrade(String),
}

fn evaluate_plain_packet(raw: &[u8], encrypted: bool) -> PlainPacketOutcome {
    if encrypted {
        PlainPacketOutcome::RejectDowngrade(
            "[Güvenlik: Şifreli modda şifresiz (plaintext) paket reddedildi]".to_string(),
        )
    } else {
        PlainPacketOutcome::AcceptText(String::from_utf8_lossy(raw).to_string())
    }
}

async fn send_framed_payload(
    payload: &[u8],
    use_mock: bool,
    state: &AppState,
) -> Result<(), String> {
    let frames = chunk_message(payload, state.active_mtu(use_mock))?;
    if state.peripheral_active(use_mock) {
        #[cfg(any(target_os = "windows", target_os = "linux"))]
        {
            let peripheral = Arc::clone(&state.peripheral);
            tauri::async_runtime::spawn_blocking(move || -> Result<(), String> {
                for frame in &frames {
                    peripheral.notify(frame)?;
                }
                Ok(())
            })
            .await
            .map_err(|e| format!("Peripheral notify task failed: {e}"))??;
        }
        return Ok(());
    }

    let adapter = state.adapter(use_mock);
    for frame in frames {
        adapter.send(&frame).await?;
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum SignedHandshakeOutcome {
    InvalidSignature(String),
    Accepted {
        reply_packet: Option<Vec<u8>>,
        trust_status: PeerTrustStatus,
    },
}

/// Processes a `0x04` Ed25519-signed handshake packet: verifies the Ed25519 signature FIRST,
/// derives the shared X25519 session key, computes SAS over Ed25519 identity keys, evaluates TOFU
/// `TrustedPeers` status, and returns a signed `0x04` reply if we haven't replied to this ephemeral key yet.
#[allow(clippy::too_many_arguments)]
fn handle_incoming_signed_handshake(
    hello: &HandshakeHello,
    local_identity: &IdentityKeyPair,
    kx_pair: &Mutex<KeyExchangePair>,
    session_key: &Mutex<[u8; 32]>,
    handshake_ready: &Mutex<bool>,
    sas_out: &Mutex<String>,
    tx_seq: &AtomicU64,
    replay_guard: &Mutex<ReplayGuard>,
    last_replied_peer: &Mutex<Option<[u8; 32]>>,
    trusted_peers: &Mutex<TrustedPeers>,
    active_peer_id: &Mutex<Option<String>>,
    peer_identity_pub_out: &Mutex<Option<[u8; 32]>>,
    peer_fingerprint_out: &Mutex<String>,
    trust_status_out: &Mutex<PeerTrustStatus>,
    handshake_authenticated_out: &Mutex<bool>,
) -> Result<SignedHandshakeOutcome, String> {
    if hello.verify().is_err() {
        return Ok(SignedHandshakeOutcome::InvalidSignature(
            "[Güvenlik: Ed25519 el sıkışma imzası geçersiz (olası MITM)!]".to_string(),
        ));
    }

    let already_ready = *handshake_ready
        .lock()
        .map_err(|_| "Handshake ready lock poisoned".to_string())?;
    if already_ready {
        let current_status = *trust_status_out
            .lock()
            .map_err(|_| "Trust status lock poisoned".to_string())?;
        return Ok(SignedHandshakeOutcome::Accepted {
            reply_packet: None,
            trust_status: current_status,
        });
    }

    let (shared, local_reply_hello) = {
        let kx = kx_pair
            .lock()
            .map_err(|_| "Key exchange lock poisoned".to_string())?;
        (
            kx.derive_shared_key(&hello.ephemeral_x25519_pub)?,
            HandshakeHello::create(local_identity, &kx),
        )
    };

    let sas = compute_sas_code(
        &local_identity.public_bytes(),
        &hello.identity_pub,
        &shared,
    );

    let peer_key_id = active_peer_id
        .lock()
        .map_err(|_| "Active peer ID lock poisoned".to_string())?
        .clone()
        .unwrap_or_else(|| "peripheral-peer".to_string());

    let status = {
        let peers = trusted_peers
            .lock()
            .map_err(|_| "Trusted peers lock poisoned".to_string())?;
        let direct = peers.check(&peer_key_id, &hello.identity_pub);
        if direct == PeerTrustStatus::Trusted
            || (peer_key_id == "peripheral-peer" && peers.is_known_identity(&hello.identity_pub))
        {
            PeerTrustStatus::Trusted
        } else if direct == PeerTrustStatus::KeyMismatch {
            PeerTrustStatus::KeyMismatch
        } else {
            PeerTrustStatus::Unverified
        }
    };

    {
        let mut key = session_key
            .lock()
            .map_err(|_| "Session key lock poisoned".to_string())?;
        *key = shared;
    }
    {
        let mut sas_guard = sas_out
            .lock()
            .map_err(|_| "SAS lock poisoned".to_string())?;
        *sas_guard = sas;
    }
    tx_seq.store(0, Ordering::SeqCst);
    {
        let mut guard = replay_guard
            .lock()
            .map_err(|_| "Replay guard lock poisoned".to_string())?;
        guard.reset();
    }
    {
        let mut peer_pub = peer_identity_pub_out
            .lock()
            .map_err(|_| "Peer identity lock poisoned".to_string())?;
        *peer_pub = Some(hello.identity_pub);
    }
    {
        let mut fp = peer_fingerprint_out
            .lock()
            .map_err(|_| "Peer fingerprint lock poisoned".to_string())?;
        *fp = identity_fingerprint(&hello.identity_pub);
    }
    {
        let mut trust = trust_status_out
            .lock()
            .map_err(|_| "Trust status lock poisoned".to_string())?;
        *trust = status;
    }
    {
        let mut auth = handshake_authenticated_out
            .lock()
            .map_err(|_| "Handshake authenticated lock poisoned".to_string())?;
        *auth = true;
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
    let reply_packet = if *replied == Some(hello.ephemeral_x25519_pub) {
        None
    } else {
        *replied = Some(hello.ephemeral_x25519_pub);
        Some(encode_signed_handshake_packet(&local_reply_hello)?)
    };

    Ok(SignedHandshakeOutcome::Accepted {
        reply_packet,
        trust_status: status,
    })
}

/// Processes a legacy `0x01 + 32-byte X25519 pubkey` handshake packet: derives & stores `session_key`,
/// computes the symmetric 6-digit SAS code, resets anti-replay counters, marks the session unauthenticated,
/// and returns `Some(local_0x01_reply)` if we haven't replied to this peer key yet.
#[allow(clippy::too_many_arguments)]
fn handle_incoming_handshake(
    peer_pub: [u8; 32],
    kx_pair: &Mutex<KeyExchangePair>,
    session_key: &Mutex<[u8; 32]>,
    handshake_ready: &Mutex<bool>,
    sas_out: &Mutex<String>,
    tx_seq: &AtomicU64,
    replay_guard: &Mutex<ReplayGuard>,
    last_replied_peer: &Mutex<Option<[u8; 32]>>,
    peer_identity_pub_out: &Mutex<Option<[u8; 32]>>,
    peer_fingerprint_out: &Mutex<String>,
    trust_status_out: &Mutex<PeerTrustStatus>,
    handshake_authenticated_out: &Mutex<bool>,
) -> Result<Option<Vec<u8>>, String> {
    let already_ready = *handshake_ready
        .lock()
        .map_err(|_| "Handshake ready lock poisoned".to_string())?;
    if already_ready {
        return Ok(None);
    }

    let (shared, local_pub) = {
        let kx = kx_pair
            .lock()
            .map_err(|_| "Key exchange lock poisoned".to_string())?;
        (kx.derive_shared_key(&peer_pub)?, kx.public_bytes())
    };

    let sas = compute_sas_code(&local_pub, &peer_pub, &shared);

    {
        let mut key = session_key
            .lock()
            .map_err(|_| "Session key lock poisoned".to_string())?;
        *key = shared;
    }
    {
        let mut sas_guard = sas_out
            .lock()
            .map_err(|_| "SAS lock poisoned".to_string())?;
        *sas_guard = sas;
    }
    tx_seq.store(0, Ordering::SeqCst);
    {
        let mut guard = replay_guard
            .lock()
            .map_err(|_| "Replay guard lock poisoned".to_string())?;
        guard.reset();
    }
    {
        let mut peer_id_pub = peer_identity_pub_out
            .lock()
            .map_err(|_| "Peer identity lock poisoned".to_string())?;
        *peer_id_pub = None;
    }
    {
        let mut fp = peer_fingerprint_out
            .lock()
            .map_err(|_| "Peer fingerprint lock poisoned".to_string())?;
        *fp = "Legacy 0x01 (imzasız)".to_string();
    }
    {
        let mut trust = trust_status_out
            .lock()
            .map_err(|_| "Trust status lock poisoned".to_string())?;
        *trust = PeerTrustStatus::Unverified;
    }
    {
        let mut auth = handshake_authenticated_out
            .lock()
            .map_err(|_| "Handshake authenticated lock poisoned".to_string())?;
        *auth = false;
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

fn approve_peer_in_store(
    trusted_peers: &Mutex<TrustedPeers>,
    trusted_peers_path: &std::path::Path,
    active_peer_id: &Mutex<Option<String>>,
    peer_identity_pub: &Mutex<Option<[u8; 32]>>,
    trust_status_out: &Mutex<PeerTrustStatus>,
) -> Result<(), String> {
    let pub_key = peer_identity_pub
        .lock()
        .map_err(|_| "Peer identity lock poisoned".to_string())?
        .ok_or_else(|| "Onaylanacak doğrulanmış (0x04) Ed25519 cihaz kimliği yok.".to_string())?;
    let key_id = active_peer_id
        .lock()
        .map_err(|_| "Active peer ID lock poisoned".to_string())?
        .clone()
        .unwrap_or_else(|| "peripheral-peer".to_string());
    {
        let mut peers = trusted_peers
            .lock()
            .map_err(|_| "Trusted peers lock poisoned".to_string())?;
        peers.approve(key_id, pub_key);
        peers.save(trusted_peers_path)?;
    }
    let mut status = trust_status_out
        .lock()
        .map_err(|_| "Trust status lock poisoned".to_string())?;
    *status = PeerTrustStatus::Trusted;
    Ok(())
}

fn app_data_dir() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    base.join(".bluetooth_chat")
}

fn compute_encryption_status(state: &AppState) -> EncryptionStatus {
    #[cfg(any(target_os = "windows", target_os = "linux"))]
    let peripheral_clients = {
        let count = state.peripheral.subscribed_client_count();
        if let Ok(mut had_client) = state.had_peripheral_client.lock() {
            if count > 0 {
                *had_client = true;
            } else if *had_client {
                // Subscribed BLE client disconnected; reset handshake state cleanly.
                *had_client = false;
                state.reset_handshake_session();
            }
        }
        count
    };
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    let peripheral_clients = 0usize;

    let ready = state.handshake_ready.lock().map(|g| *g).unwrap_or(false);
    let sas_code = state
        .sas_code
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    let peer_fingerprint = state
        .peer_fingerprint
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    let trust_status = state
        .trust_status
        .lock()
        .map(|g| *g)
        .unwrap_or(PeerTrustStatus::Unverified);
    let handshake_authenticated = state
        .handshake_authenticated
        .lock()
        .map(|g| *g)
        .unwrap_or(false);
    EncryptionStatus {
        handshake_ready: ready,
        sas_code,
        local_fingerprint: identity_fingerprint(&state.identity.public_bytes()),
        peripheral_clients,
        central_connected: state.central_connected.load(Ordering::SeqCst),
        peer_fingerprint,
        trust_status,
        handshake_authenticated,
    }
}

#[tauri::command]
fn get_encryption_status(state: tauri::State<'_, AppState>) -> EncryptionStatus {
    compute_encryption_status(&state)
}

#[tauri::command]
fn approve_current_peer(state: tauri::State<'_, AppState>) -> Result<EncryptionStatus, String> {
    approve_peer_in_store(
        &state.trusted_peers,
        &state.trusted_peers_path,
        &state.active_peer_id,
        &state.peer_identity_pub,
        &state.trust_status,
    )?;
    Ok(compute_encryption_status(&state))
}

#[tauri::command]
async fn disconnect_device(
    use_mock: bool,
    state: tauri::State<'_, AppState>,
) -> Result<(), String> {
    if !use_mock {
        state.central_connected.store(false, Ordering::SeqCst);
    }
    state.reset_handshake_session();
    state.adapter(use_mock).disconnect().await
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
    if let Ok(mut peer_id) = state.active_peer_id.lock() {
        *peer_id = Some(device.address.to_ascii_uppercase());
    }
    if !use_mock {
        state.central_connected.store(true, Ordering::SeqCst);
    }

    let (local_ephem_pub, hs_pkt) = {
        let kx = state
            .kx_pair
            .lock()
            .map_err(|_| "Key exchange lock poisoned".to_string())?;
        let hello = HandshakeHello::create(&state.identity, &kx);
        (kx.public_bytes(), encode_signed_handshake_packet(&hello)?)
    };

    if use_mock {
        if let Ok(mut replied) = state.last_replied_peer.lock() {
            *replied = Some(local_ephem_pub);
        }
    }

    for frame in chunk_message(&hs_pkt, state.active_mtu(use_mock))? {
        adapter.send(&frame).await?;
    }

    let packets = adapter.receive().await.unwrap_or_default();
    let completed = {
        let mut assembler = state
            .assembler
            .lock()
            .map_err(|_| "Assembler lock poisoned".to_string())?;
        reassemble_packets(&mut assembler, &packets)
    };

    for msg in completed {
        let was_ready = state.handshake_ready.lock().map(|g| *g).unwrap_or(false);
        match decode_protocol_packet(&msg) {
            Ok(DecodedPacket::SignedHandshake(hello)) => {
                match state.process_signed_handshake(&hello)? {
                    SignedHandshakeOutcome::InvalidSignature(err_msg) => {
                        return Err(err_msg);
                    }
                    SignedHandshakeOutcome::Accepted { reply_packet, .. } => {
                        maybe_log_dbg_key(&state, was_ready, "0x04", use_mock);
                        if let Some(reply_pkt) = reply_packet {
                            send_framed_payload(&reply_pkt, use_mock, &state).await?;
                        }
                    }
                }
            }
            Ok(DecodedPacket::Handshake(peer_pub)) => {
                if let Some(reply_pkt) = state.process_legacy_handshake(peer_pub)? {
                    maybe_log_dbg_key(&state, was_ready, "0x01", use_mock);
                    send_framed_payload(&reply_pkt, use_mock, &state).await?;
                }
            }
            _ => {}
        }
    }

    let ready = state.handshake_ready.lock().map(|g| *g).unwrap_or(false);
    let sas_code = state
        .sas_code
        .lock()
        .map(|g| if g.is_empty() { "------".to_string() } else { g.clone() })
        .unwrap_or_else(|_| "------".to_string());
    let trust_status = state
        .trust_status
        .lock()
        .map(|g| *g)
        .unwrap_or(PeerTrustStatus::Unverified);
    let peer_fingerprint = state
        .peer_fingerprint
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    let handshake_authenticated = state
        .handshake_authenticated
        .lock()
        .map(|g| *g)
        .unwrap_or(false);

    Ok(HandshakeResult {
        handshake_ready: ready,
        sas_code,
        local_fingerprint: identity_fingerprint(&state.identity.public_bytes()),
        trust_status,
        peer_fingerprint,
        handshake_authenticated,
    })
}

#[tauri::command]
async fn send_message(
    message: String,
    encrypted: bool,
    use_mock: bool,
    state: tauri::State<'_, AppState>,
) -> Result<(), String> {
    state.encrypt_enabled.store(encrypted, Ordering::SeqCst);
    let (seq_num, payload) = if encrypted {
        state.ensure_handshake_ready()?;
        let key = {
            *state
                .session_key
                .lock()
                .map_err(|_| "Session key lock poisoned".to_string())?
        };
        let seq = state.tx_seq.fetch_add(1, Ordering::SeqCst) + 1;
        let (nonce, ciphertext) =
            encrypt_message_with_aad(&key, &seq.to_be_bytes(), message.as_bytes())?;
        (seq, encode_encrypted_packet(seq, &nonce, &ciphertext))
    } else {
        (0u64, message.clone().into_bytes())
    };

    send_framed_payload(&payload, use_mock, &state).await?;
    let dbg_line = format!(
        "[DBG-TX] sent_len={} first8={} last8={} seq={} mtu={}",
        payload.len(),
        bytes_hex_prefix(&payload, 8),
        bytes_hex_suffix(&payload, 8),
        seq_num,
        state.active_mtu(use_mock)
    );
    println!("{dbg_line}");
    let _ = state
        .history
        .append(ChatHistoryEntry::text_message("sent", message));
    Ok(())
}

#[tauri::command]
async fn send_file(
    filename: String,
    data: Vec<u8>,
    encrypted: bool,
    use_mock: bool,
    state: tauri::State<'_, AppState>,
) -> Result<String, String> {
    if !encrypted {
        return Err(
            "Dosya/görsel aktarımı (0x03) güvenlik gereği yalnızca AES-256-GCM şifreli modda çalışır."
                .to_string(),
        );
    }
    state.ensure_handshake_ready()?;
    if data.is_empty() {
        return Err("Boş dosya gönderilemez.".to_string());
    }
    if data.len() > MAX_TRANSFER_FILE_BYTES {
        return Err(format!(
            "Dosya çok büyük: {} bayt (BLE limiti: {} bayt / {} KB).",
            data.len(),
            MAX_TRANSFER_FILE_BYTES,
            MAX_TRANSFER_FILE_BYTES / 1024
        ));
    }

    state.encrypt_enabled.store(true, Ordering::SeqCst);
    let clean_name = sanitize_filename(&filename);
    let inner = encode_file_inner_payload(&clean_name, &data)?;
    let key = *state
        .session_key
        .lock()
        .map_err(|_| "Session key lock poisoned".to_string())?;
    let seq = state.tx_seq.fetch_add(1, Ordering::SeqCst) + 1;
    let aad = file_packet_aad(seq);
    let (nonce, ciphertext) = encrypt_message_with_aad(&key, &aad, &inner)?;
    let payload = encode_encrypted_file_packet(seq, &nonce, &ciphertext);

    send_framed_payload(&payload, use_mock, &state).await?;

    let saved_copy = save_received_or_sent_copy(&state.downloads_dir, &clean_name, &data).ok();
    let icon = if detect_audio_mime(&clean_name).is_some() {
        "🎙️"
    } else if detect_image_mime(&clean_name).is_some() {
        "📷"
    } else {
        "📎"
    };
    let label = format!("{icon} {} ({} B)", clean_name, data.len());
    let _ = state.history.append(ChatHistoryEntry::file_message(
        "sent",
        label,
        clean_name.clone(),
        saved_copy,
    ));
    Ok(clean_name)
}

fn save_received_or_sent_copy(
    downloads_dir: &std::path::Path,
    clean_name: &str,
    data: &[u8],
) -> Result<String, String> {
    fs::create_dir_all(downloads_dir)
        .map_err(|e| format!("Dosya dizini oluşturulamadı: {e}"))?;
    let dest = downloads_dir.join(format!("{}_{}", now_unix_ms(), clean_name));
    fs::write(&dest, data).map_err(|e| format!("Dosya kaydedilemedi: {e}"))?;
    Ok(dest.to_string_lossy().to_string())
}

fn maybe_build_image_data_url(filename: &str, bytes: &[u8]) -> Option<String> {
    let mime = detect_image_mime(filename)?;
    if bytes.len() <= MAX_TRANSFER_FILE_BYTES {
        Some(format!("data:{mime};base64,{}", encode_base64(bytes)))
    } else {
        None
    }
}

fn maybe_build_audio_data_url(filename: &str, bytes: &[u8]) -> Option<String> {
    let mime = detect_audio_mime(filename)?;
    if bytes.len() <= MAX_TRANSFER_FILE_BYTES {
        Some(format!("data:{mime};base64,{}", encode_base64(bytes)))
    } else {
        None
    }
}

#[tauri::command]
fn get_chat_history(state: tauri::State<'_, AppState>) -> Result<Vec<HistoryItemView>, String> {
    let entries = state.history.load()?;
    let views = entries
        .into_iter()
        .map(|e| {
            let file_bytes = match (&e.attachment_name, &e.attachment_path) {
                (Some(_), Some(path)) => fs::read(path).ok(),
                _ => None,
            };
            let image_data_url = match (&e.attachment_name, &file_bytes) {
                (Some(name), Some(bytes)) => maybe_build_image_data_url(name, bytes),
                _ => None,
            };
            let audio_data_url = match (&e.attachment_name, &file_bytes) {
                (Some(name), Some(bytes)) => maybe_build_audio_data_url(name, bytes),
                _ => None,
            };
            HistoryItemView {
                timestamp_ms: e.timestamp_ms,
                direction: e.direction,
                text: e.text,
                attachment_name: e.attachment_name,
                attachment_path: e.attachment_path,
                image_data_url,
                audio_data_url,
            }
        })
        .collect();
    Ok(views)
}

#[tauri::command]
fn clear_chat_history(state: tauri::State<'_, AppState>) -> Result<(), String> {
    state.history.clear()
}

async fn drain_incoming_ble(
    state: &AppState,
    encrypted: bool,
    use_mock: bool,
) -> Result<DrainOutcome, String> {
    let packets: Vec<Vec<u8>> = if state.peripheral_active(use_mock) {
        #[cfg(any(target_os = "windows", target_os = "linux"))]
        {
            state.peripheral.take_received()
        }
        #[cfg(not(any(target_os = "windows", target_os = "linux")))]
        {
            Vec::new()
        }
    } else {
        state.adapter(use_mock).receive().await?
    };

    if packets.is_empty() {
        return Ok(DrainOutcome::default());
    }

    let completed = {
        let mut assembler = state
            .assembler
            .lock()
            .map_err(|_| "Assembler lock poisoned".to_string())?;
        reassemble_packets(&mut assembler, &packets)
    };

    if completed.is_empty() {
        return Ok(DrainOutcome::default());
    }

    let mut outcome = DrainOutcome::default();
    let mut pending_replies: Vec<Vec<u8>> = Vec::new();

    for bytes in completed {
        match decode_protocol_packet(&bytes) {
            Ok(DecodedPacket::SignedHandshake(hello)) => {
                let was_ready = state.handshake_ready.lock().map(|g| *g).unwrap_or(false);
                match state.process_signed_handshake(&hello)? {
                    SignedHandshakeOutcome::InvalidSignature(warning) => {
                        outcome.messages.push(warning);
                    }
                    SignedHandshakeOutcome::Accepted { reply_packet, .. } => {
                        maybe_log_dbg_key(state, was_ready, "0x04", use_mock);
                        if let Some(reply_pkt) = reply_packet {
                            pending_replies.push(reply_pkt);
                        }
                    }
                }
            }
            Ok(DecodedPacket::Handshake(peer_pub)) => {
                let was_ready = state.handshake_ready.lock().map(|g| *g).unwrap_or(false);
                if let Some(reply_pkt) = state.process_legacy_handshake(peer_pub)? {
                    maybe_log_dbg_key(state, was_ready, "0x01", use_mock);
                    pending_replies.push(reply_pkt);
                }
            }
            Ok(DecodedPacket::Encrypted {
                seq,
                seq_aad,
                nonce,
                ciphertext,
            }) => {
                let trust = *state
                    .trust_status
                    .lock()
                    .map_err(|_| "Trust status lock poisoned".to_string())?;
                if trust == PeerTrustStatus::KeyMismatch {
                    outcome.messages.push(
                        "[Güvenlik: MITM (KeyMismatch) nedeniyle gelen paket engellendi]"
                            .to_string(),
                    );
                    continue;
                }
                let dbg_rx = format!(
                    "[DBG-RX] recv_len={} first8={} last8={} seq={}",
                    bytes.len(),
                    bytes_hex_prefix(&bytes, 8),
                    bytes_hex_suffix(&bytes, 8),
                    seq
                );
                println!("{dbg_rx}");
                let key = *state
                    .session_key
                    .lock()
                    .map_err(|_| "Session key lock poisoned".to_string())?;
                match decrypt_message_with_aad(&key, &seq_aad, nonce, ciphertext) {
                    Ok(pt) => {
                        let accepted = state
                            .replay_guard
                            .lock()
                            .map_err(|_| "Replay guard lock poisoned".to_string())?
                            .accept(seq);
                        if accepted {
                            let text = String::from_utf8_lossy(&pt).to_string();
                            let _ = state
                                .history
                                .append(ChatHistoryEntry::text_message("recv", text.clone()));
                            outcome.messages.push(text);
                        } else {
                            outcome.messages.push(format!(
                                "[Güvenlik: Tekrarlanan (replay) paket engellendi (seq={seq})]"
                            ));
                        }
                    }
                    Err(e) => outcome.messages.push(format!("[Çözme hatası: {e}]")),
                }
            }
            Ok(DecodedPacket::EncryptedFile {
                seq,
                aad,
                nonce,
                ciphertext,
            }) => {
                let trust = *state
                    .trust_status
                    .lock()
                    .map_err(|_| "Trust status lock poisoned".to_string())?;
                if trust == PeerTrustStatus::KeyMismatch {
                    outcome.messages.push(
                        "[Güvenlik: MITM (KeyMismatch) nedeniyle gelen paket engellendi]"
                            .to_string(),
                    );
                    continue;
                }
                let key = *state
                    .session_key
                    .lock()
                    .map_err(|_| "Session key lock poisoned".to_string())?;
                match decrypt_message_with_aad(&key, &aad, nonce, ciphertext) {
                    Ok(pt) => {
                        let accepted = state
                            .replay_guard
                            .lock()
                            .map_err(|_| "Replay guard lock poisoned".to_string())?
                            .accept(seq);
                        if !accepted {
                            outcome.messages.push(format!(
                                "[Güvenlik: Tekrarlanan (replay) dosya paketi engellendi (seq={seq})]"
                            ));
                        } else {
                            match decode_file_inner_payload(&pt) {
                                Ok((fname, file_bytes)) => {
                                    match save_received_or_sent_copy(
                                        &state.downloads_dir,
                                        &fname,
                                        &file_bytes,
                                    ) {
                                        Ok(saved_path) => {
                                            let image_data_url =
                                                maybe_build_image_data_url(&fname, &file_bytes);
                                            let audio_data_url =
                                                maybe_build_audio_data_url(&fname, &file_bytes);
                                            let icon = if audio_data_url.is_some() {
                                                "🎙️"
                                            } else if image_data_url.is_some() {
                                                "📷"
                                            } else {
                                                "📎"
                                            };
                                            let summary =
                                                format!("{icon} {} ({} B)", fname, file_bytes.len());
                                            let _ = state.history.append(
                                                ChatHistoryEntry::file_message(
                                                    "recv",
                                                    summary,
                                                    fname.clone(),
                                                    Some(saved_path.clone()),
                                                ),
                                            );
                                            outcome.files.push(ReceivedFileEvent {
                                                filename: fname,
                                                size: file_bytes.len(),
                                                saved_path,
                                                image_data_url,
                                                audio_data_url,
                                            });
                                        }
                                        Err(e) => outcome
                                            .messages
                                            .push(format!("[Dosya kayıt hatası: {e}]")),
                                    }
                                }
                                Err(e) => {
                                    outcome.messages.push(format!("[Dosya paketi hatası: {e}]"))
                                }
                            }
                        }
                    }
                    Err(e) => outcome.messages.push(format!("[Dosya çözme hatası: {e}]")),
                }
            }
            Ok(DecodedPacket::Plain(raw)) => match evaluate_plain_packet(raw, encrypted) {
                PlainPacketOutcome::AcceptText(text) => {
                    let _ = state
                        .history
                        .append(ChatHistoryEntry::text_message("recv", text.clone()));
                    outcome.messages.push(text);
                }
                PlainPacketOutcome::RejectDowngrade(warning) => {
                    outcome.messages.push(warning);
                }
            },
            Err(e) => outcome.messages.push(format!("[Protokol hatası: {e}]")),
        }
    }

    for reply_pkt in pending_replies {
        send_framed_payload(&reply_pkt, use_mock, state).await?;
    }

    Ok(outcome)
}

#[tauri::command]
async fn receive_messages(
    encrypted: bool,
    use_mock: bool,
    state: tauri::State<'_, AppState>,
) -> Result<DrainOutcome, String> {
    state.encrypt_enabled.store(encrypted, Ordering::SeqCst);
    drain_incoming_ble(&state, encrypted, use_mock).await
}

#[tauri::command]
async fn start_peripheral(state: tauri::State<'_, AppState>) -> Result<(), String> {
    #[cfg(any(target_os = "windows", target_os = "linux"))]
    {
        state.reset_handshake_session();
        if let Ok(mut had) = state.had_peripheral_client.lock() {
            *had = false;
        }
        let peripheral = Arc::clone(&state.peripheral);
        tauri::async_runtime::spawn_blocking(move || peripheral.start())
            .await
            .map_err(|e| format!("Peripheral start task failed: {e}"))?
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        let _ = state;
        Err("BLE Peripheral mode is only supported on Windows and Linux".to_string())
    }
}

#[tauri::command]
fn stop_peripheral(state: tauri::State<'_, AppState>) -> Result<(), String> {
    #[cfg(any(target_os = "windows", target_os = "linux"))]
    {
        state.reset_handshake_session();
        if let Ok(mut had) = state.had_peripheral_client.lock() {
            *had = false;
        }
        state.peripheral.stop()
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        let _ = state;
        Ok(())
    }
}

#[tauri::command]
fn is_peripheral_advertising(state: tauri::State<'_, AppState>) -> bool {
    #[cfg(any(target_os = "windows", target_os = "linux"))]
    {
        state.peripheral.is_advertising()
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        let _ = state;
        false
    }
}

#[tauri::command]
async fn start_sos_listener(state: tauri::State<'_, AppState>) -> Result<(), String> {
    #[cfg(any(target_os = "windows", target_os = "linux"))]
    {
        let listener = Arc::clone(&state.sos_listener);
        tauri::async_runtime::spawn_blocking(move || listener.start())
            .await
            .map_err(|e| format!("SOS listener start task failed: {e}"))?
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        let _ = state;
        Err("SOS BLE pasif dinleme yalnızca Windows ve Linux üzerinde desteklenir".to_string())
    }
}

#[tauri::command]
fn stop_sos_listener(state: tauri::State<'_, AppState>) -> Result<(), String> {
    #[cfg(any(target_os = "windows", target_os = "linux"))]
    {
        state.sos_listener.stop()
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        let _ = state;
        Ok(())
    }
}

#[tauri::command]
fn is_sos_listening(state: tauri::State<'_, AppState>) -> bool {
    #[cfg(any(target_os = "windows", target_os = "linux"))]
    {
        state.sos_listener.is_listening()
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        let _ = state;
        false
    }
}

#[tauri::command]
fn get_sos_signals(state: tauri::State<'_, AppState>) -> Vec<SosSignalEvent> {
    #[cfg(any(target_os = "windows", target_os = "linux"))]
    {
        state.sos_listener.signals()
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        let _ = state;
        Vec::new()
    }
}

#[tauri::command]
fn clear_sos_signals(state: tauri::State<'_, AppState>) {
    #[cfg(any(target_os = "windows", target_os = "linux"))]
    {
        state.sos_listener.clear();
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        let _ = state;
    }
}

fn create_real_adapter() -> Arc<dyn BluetoothAdapter + Send + Sync> {
    #[cfg(any(target_os = "windows", target_os = "linux"))]
    {
        Arc::new(PlatformBleAdapter::new())
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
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
    let history_key = derive_history_storage_key(&identity);
    let history = EncryptedHistoryStore::new(data_dir.join("history.enc"), history_key);
    let downloads_dir = data_dir.join("received_files");

    let state = AppState {
        real_adapter: create_real_adapter(),
        mock_adapter: Arc::new(MockAdapter::new()),
        #[cfg(any(target_os = "windows", target_os = "linux"))]
        peripheral: Arc::new(PlatformBlePeripheral::new()),
        #[cfg(any(target_os = "windows", target_os = "linux"))]
        had_peripheral_client: Mutex::new(false),
        #[cfg(any(target_os = "windows", target_os = "linux"))]
        sos_listener: Arc::new(PlatformSosListener::new()),
        central_connected: AtomicBool::new(false),
        encrypt_enabled: AtomicBool::new(true),
        identity,
        trusted_peers: Mutex::new(trusted_peers),
        trusted_peers_path,
        history,
        downloads_dir,
        session_key: Mutex::new(generate_key()),
        kx_pair: Mutex::new(KeyExchangePair::generate()),
        handshake_ready: Mutex::new(false),
        sas_code: Mutex::new(String::new()),
        tx_seq: AtomicU64::new(0),
        replay_guard: Mutex::new(ReplayGuard::new()),
        last_replied_peer: Mutex::new(None),
        active_peer_id: Mutex::new(None),
        peer_identity_pub: Mutex::new(None),
        peer_fingerprint: Mutex::new(String::new()),
        trust_status: Mutex::new(PeerTrustStatus::Unverified),
        handshake_authenticated: Mutex::new(false),
        assembler: Mutex::new(FrameAssembler::new()),
    };

    tauri::Builder::default()
        .manage(state)
        .setup(|app| {
            let handle = app.handle();
            std::thread::spawn(move || {
                let mut last_status: Option<EncryptionStatus> = None;
                loop {
                    std::thread::sleep(Duration::from_millis(150));
                    let state = handle.state::<AppState>();
                    let central_disconnected = if state.central_connected.load(Ordering::SeqCst)
                        && !state.real_adapter.is_connected()
                    {
                        state.central_connected.store(false, Ordering::SeqCst);
                        state.reset_handshake_session();
                        true
                    } else {
                        false
                    };
                    let active = state.peripheral_active(false)
                        || state.central_connected.load(Ordering::SeqCst);
                    if !active {
                        if last_status.is_some() || central_disconnected {
                            let status = compute_encryption_status(&state);
                            last_status = None;
                            let _ = handle.emit_all(
                                "ble-event",
                                BlePushEvent {
                                    messages: Vec::new(),
                                    files: Vec::new(),
                                    status,
                                },
                            );
                        }
                        continue;
                    }

                    let encrypted = state.encrypt_enabled.load(Ordering::SeqCst);
                    let drained = tauri::async_runtime::block_on(drain_incoming_ble(
                        &state, encrypted, false,
                    ))
                    .unwrap_or_default();
                    let status = compute_encryption_status(&state);
                    let status_changed =
                        central_disconnected || last_status.as_ref() != Some(&status);

                    if !drained.messages.is_empty() || !drained.files.is_empty() || status_changed {
                        last_status = Some(status.clone());
                        let _ = handle.emit_all(
                            "ble-event",
                            BlePushEvent {
                                messages: drained.messages,
                                files: drained.files,
                                status,
                            },
                        );
                    }
                }
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_encryption_status,
            approve_current_peer,
            get_chat_history,
            clear_chat_history,
            discover_devices,
            connect_device,
            disconnect_device,
            send_message,
            send_file,
            receive_messages,
            start_peripheral,
            stop_peripheral,
            is_peripheral_advertising,
            start_sos_listener,
            stop_sos_listener,
            is_sos_listening,
            get_sos_signals,
            clear_sos_signals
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
    fn desktop_auto_0x01_handshake_sas_and_0x02_replay_protected_roundtrip() {
        let android_kx = KeyExchangePair::generate();
        let pc_kx = Mutex::new(KeyExchangePair::generate());
        let pc_session_key = Mutex::new([0u8; 32]);
        let pc_ready = Mutex::new(false);
        let pc_sas = Mutex::new(String::new());
        let pc_tx_seq = AtomicU64::new(0);
        let pc_replay = Mutex::new(ReplayGuard::new());
        let pc_replied = Mutex::new(None);
        let pc_peer_id_pub = Mutex::new(None);
        let pc_peer_fp = Mutex::new(String::new());
        let pc_trust = Mutex::new(PeerTrustStatus::Unverified);
        let pc_auth = Mutex::new(false);

        // Android sends 0x01 + androidPubKey in 20-byte MTU frames
        let android_hs = encode_handshake_packet(&android_kx.public_bytes());
        let hs_chunks = chunk_message(&android_hs, DEFAULT_BLE_MTU).unwrap();

        let mut pc_assembler = FrameAssembler::new();
        let completed = reassemble_packets(&mut pc_assembler, &hs_chunks);
        assert_eq!(completed.len(), 1);

        let reply_pkt = match decode_protocol_packet(&completed[0]).unwrap() {
            DecodedPacket::Handshake(peer_pub) => handle_incoming_handshake(
                peer_pub,
                &pc_kx,
                &pc_session_key,
                &pc_ready,
                &pc_sas,
                &pc_tx_seq,
                &pc_replay,
                &pc_replied,
                &pc_peer_id_pub,
                &pc_peer_fp,
                &pc_trust,
                &pc_auth,
            )
            .unwrap()
            .expect("PC must auto-generate 0x01 reply"),
            other => panic!("Unexpected packet: {other:?}"),
        };
        assert!(*pc_ready.lock().unwrap());
        assert!(!*pc_auth.lock().unwrap());
        assert_eq!(*pc_trust.lock().unwrap(), PeerTrustStatus::Unverified);
        assert_eq!(*pc_peer_fp.lock().unwrap(), "Legacy 0x01 (imzasız)");
        assert_eq!(pc_sas.lock().unwrap().len(), 6);

        // Duplicate 0x01 from same peer key must not trigger infinite ping-pong reply
        let dup_reply = handle_incoming_handshake(
            android_kx.public_bytes(),
            &pc_kx,
            &pc_session_key,
            &pc_ready,
            &pc_sas,
            &pc_tx_seq,
            &pc_replay,
            &pc_replied,
            &pc_peer_id_pub,
            &pc_peer_fp,
            &pc_trust,
            &pc_auth,
        )
        .unwrap();
        assert!(dup_reply.is_none());

        // Android processes PC's 0x01 reply and derives identical session key + SAS code
        let pc_pub = match decode_protocol_packet(&reply_pkt).unwrap() {
            DecodedPacket::Handshake(pub_key) => pub_key,
            other => panic!("Unexpected reply packet: {other:?}"),
        };
        let android_session_key = android_kx.derive_shared_key(&pc_pub).unwrap();
        assert_eq!(android_session_key, *pc_session_key.lock().unwrap());
        let android_sas = compute_sas_code(&android_kx.public_bytes(), &pc_pub, &android_session_key);
        assert_eq!(android_sas, *pc_sas.lock().unwrap());

        // Android sends 0x02 + seq=1 + 12-byte nonce + AES-256-GCM ciphertext
        let message = "Desktop Tauri 0x02 SAS + Replay Korumali mesaj testi!";
        let seq: u64 = 1;
        let (nonce, ciphertext) =
            encrypt_message_with_aad(&android_session_key, &seq.to_be_bytes(), message.as_bytes())
                .unwrap();
        let enc_pkt = encode_encrypted_packet(seq, &nonce, &ciphertext);
        let msg_chunks = chunk_message(&enc_pkt, DEFAULT_BLE_MTU).unwrap();
        assert!(msg_chunks.len() > 1);

        let completed_msgs = reassemble_packets(&mut pc_assembler, &msg_chunks);
        assert_eq!(completed_msgs.len(), 1);

        match decode_protocol_packet(&completed_msgs[0]).unwrap() {
            DecodedPacket::Encrypted {
                seq,
                seq_aad,
                nonce,
                ciphertext,
            } => {
                let pt = decrypt_message_with_aad(
                    &pc_session_key.lock().unwrap(),
                    &seq_aad,
                    nonce,
                    ciphertext,
                )
                .unwrap();
                assert!(pc_replay.lock().unwrap().accept(seq));
                assert!(!pc_replay.lock().unwrap().accept(seq));
                assert_eq!(String::from_utf8(pt).unwrap(), message);
            }
            other => panic!("Expected Encrypted packet, got {other:?}"),
        }
    }

    #[test]
    fn reassemble_multiple_messages_and_survive_corrupted_packet() {
        let m1 = b"Ilk mesaj: kisa son parca!".to_vec();
        let m2 = b"Ikinci gecerli mesaj".to_vec();
        let mut packets = chunk_message(&m1, DEFAULT_BLE_MTU).unwrap();
        packets.push(vec![0xFF, 0x00]);
        packets.extend(chunk_message(&m2, DEFAULT_BLE_MTU).unwrap());

        let mut assembler = FrameAssembler::new();
        let completed = reassemble_packets(&mut assembler, &packets);
        assert_eq!(completed, vec![m1, m2]);
    }

    #[test]
    fn desktop_0x03_file_transfer_and_preview_roundtrip() {
        let key = generate_key();
        let png_bytes = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 9, 8, 7];
        let inner = encode_file_inner_payload("ekran_goruntusu.png", &png_bytes).unwrap();
        let seq = 1u64;
        let aad = file_packet_aad(seq);
        let (nonce, ct) = encrypt_message_with_aad(&key, &aad, &inner).unwrap();
        let pkt = encode_encrypted_file_packet(seq, &nonce, &ct);
        let chunks = chunk_message(&pkt, DEFAULT_BLE_MTU).unwrap();

        let mut assembler = FrameAssembler::new();
        let completed = reassemble_packets(&mut assembler, &chunks);
        assert_eq!(completed.len(), 1);

        let mut replay = ReplayGuard::new();
        match decode_protocol_packet(&completed[0]).unwrap() {
            DecodedPacket::EncryptedFile {
                seq: rx_seq,
                aad: rx_aad,
                nonce: rx_nonce,
                ciphertext: rx_ct,
            } => {
                let pt = decrypt_message_with_aad(&key, &rx_aad, rx_nonce, rx_ct).unwrap();
                assert!(replay.accept(rx_seq));
                let (fname, data) = decode_file_inner_payload(&pt).unwrap();
                assert_eq!(fname, "ekran_goruntusu.png");
                assert_eq!(data, png_bytes);
                let preview = maybe_build_image_data_url(&fname, &data).unwrap();
                assert!(preview.starts_with("data:image/png;base64,"));
                assert!(maybe_build_audio_data_url(&fname, &data).is_none());
                let voice_url = maybe_build_audio_data_url("ses_notu.m4a", b"fake-aac").unwrap();
                assert!(voice_url.starts_with("data:audio/mp4;base64,"));
            }
            other => panic!("Expected EncryptedFile, got {other:?}"),
        }
    }

    #[test]
    fn encrypted_mode_rejects_plaintext_and_legacy_downgrade_packets() {
        let expected_err =
            "[Güvenlik: Şifreli modda şifresiz (plaintext) paket reddedildi]".to_string();

        // Plaintext packet must be rejected in encrypted mode
        assert_eq!(
            evaluate_plain_packet(b"merhaba duz metin", true),
            PlainPacketOutcome::RejectDowngrade(expected_err.clone())
        );

        // Legacy >=12-byte unframed payload must also be rejected in encrypted mode
        let legacy_like = vec![0xAAu8; 32];
        assert_eq!(
            evaluate_plain_packet(&legacy_like, true),
            PlainPacketOutcome::RejectDowngrade(expected_err)
        );

        // Unencrypted mode still accepts plaintext
        assert_eq!(
            evaluate_plain_packet(b"merhaba duz metin", false),
            PlainPacketOutcome::AcceptText("merhaba duz metin".to_string())
        );
    }

    #[test]
    fn pre_handshake_send_guard_blocks_until_ready() {
        let ready = Mutex::new(false);
        let trust = Mutex::new(PeerTrustStatus::Unverified);
        let err = check_send_allowed(&ready, &trust).unwrap_err();
        assert_eq!(
            err,
            "X25519 el sıkışması henüz tamamlanmadı; şifreli gönderim bekleniyor."
        );

        *ready.lock().unwrap() = true;
        assert!(check_send_allowed(&ready, &trust).is_ok());

        *trust.lock().unwrap() = PeerTrustStatus::KeyMismatch;
        let mitm_err = check_send_allowed(&ready, &trust).unwrap_err();
        assert!(mitm_err.contains("GÜVENLİK UYARISI"));
    }

    #[test]
    fn signed_0x04_handshake_tofu_lifecycle_and_mitm_rejection() {
        let pc_identity = IdentityKeyPair::generate();
        let android_identity = IdentityKeyPair::generate();
        let android_kx = KeyExchangePair::generate();

        let pc_kx = Mutex::new(KeyExchangePair::generate());
        let pc_session_key = Mutex::new([0u8; 32]);
        let pc_ready = Mutex::new(false);
        let pc_sas = Mutex::new(String::new());
        let pc_tx_seq = AtomicU64::new(0);
        let pc_replay = Mutex::new(ReplayGuard::new());
        let pc_replied = Mutex::new(None);
        let trusted_path = std::env::temp_dir().join(format!(
            "btchat_desktop_tofu_test_{}.json",
            std::process::id()
        ));
        let _ = fs::remove_file(&trusted_path);
        let trusted_peers = Mutex::new(TrustedPeers::default());
        let active_peer_id = Mutex::new(Some("AA:BB:CC:DD:EE:FF".to_string()));
        let peer_id_pub = Mutex::new(None);
        let peer_fp = Mutex::new(String::new());
        let trust_status = Mutex::new(PeerTrustStatus::Unverified);
        let handshake_auth = Mutex::new(false);

        // 1) Tampered 0x04 signature must be rejected without setting handshake_ready
        let mut tampered_hello = HandshakeHello::create(&android_identity, &android_kx);
        tampered_hello.signature[0] ^= 0x01;
        let bad_outcome = handle_incoming_signed_handshake(
            &tampered_hello,
            &pc_identity,
            &pc_kx,
            &pc_session_key,
            &pc_ready,
            &pc_sas,
            &pc_tx_seq,
            &pc_replay,
            &pc_replied,
            &trusted_peers,
            &active_peer_id,
            &peer_id_pub,
            &peer_fp,
            &trust_status,
            &handshake_auth,
        )
        .unwrap();
        assert_eq!(
            bad_outcome,
            SignedHandshakeOutcome::InvalidSignature(
                "[Güvenlik: Ed25519 el sıkışma imzası geçersiz (olası MITM)!]".to_string()
            )
        );
        assert!(!*pc_ready.lock().unwrap());
        assert!(!*handshake_auth.lock().unwrap());

        // 2) Valid 0x04 handshake from unknown peer -> Unverified, authenticated, SAS matches
        let valid_hello = HandshakeHello::create(&android_identity, &android_kx);
        let wire_bytes = encode_signed_handshake_packet(&valid_hello).unwrap();
        assert_eq!(wire_bytes.len(), 129);
        let decoded_hello = match decode_protocol_packet(&wire_bytes).unwrap() {
            DecodedPacket::SignedHandshake(h) => h,
            other => panic!("Expected SignedHandshake, got {other:?}"),
        };

        let ok_outcome = handle_incoming_signed_handshake(
            &decoded_hello,
            &pc_identity,
            &pc_kx,
            &pc_session_key,
            &pc_ready,
            &pc_sas,
            &pc_tx_seq,
            &pc_replay,
            &pc_replied,
            &trusted_peers,
            &active_peer_id,
            &peer_id_pub,
            &peer_fp,
            &trust_status,
            &handshake_auth,
        )
        .unwrap();
        let reply_pkt = match ok_outcome {
            SignedHandshakeOutcome::Accepted {
                reply_packet: Some(pkt),
                trust_status: st,
            } => {
                assert_eq!(st, PeerTrustStatus::Unverified);
                pkt
            }
            other => panic!("Expected Accepted with reply, got {other:?}"),
        };
        assert!(*pc_ready.lock().unwrap());
        assert!(*handshake_auth.lock().unwrap());
        assert_eq!(
            *peer_fp.lock().unwrap(),
            identity_fingerprint(&android_identity.public_bytes())
        );

        // Android verifies PC's 0x04 reply and derives identical key + SAS
        let pc_hello = match decode_protocol_packet(&reply_pkt).unwrap() {
            DecodedPacket::SignedHandshake(h) => h,
            other => panic!("Expected SignedHandshake reply, got {other:?}"),
        };
        pc_hello.verify().unwrap();
        let android_key = android_kx
            .derive_shared_key(&pc_hello.ephemeral_x25519_pub)
            .unwrap();
        assert_eq!(android_key, *pc_session_key.lock().unwrap());
        let android_sas = compute_sas_code(
            &android_identity.public_bytes(),
            &pc_hello.identity_pub,
            &android_key,
        );
        assert_eq!(android_sas, *pc_sas.lock().unwrap());

        // 3) User approves peer -> persisted as Trusted
        approve_peer_in_store(
            &trusted_peers,
            &trusted_path,
            &active_peer_id,
            &peer_id_pub,
            &trust_status,
        )
        .unwrap();
        assert_eq!(*trust_status.lock().unwrap(), PeerTrustStatus::Trusted);
        assert!(check_send_allowed(&pc_ready, &trust_status).is_ok());

        // Reconnect in peripheral mode ("peripheral-peer") with same identity -> recognized via is_known_identity
        *pc_ready.lock().unwrap() = false;
        *active_peer_id.lock().unwrap() = None;
        *pc_replied.lock().unwrap() = None;
        let periph_hello =
            HandshakeHello::create(&android_identity, &KeyExchangePair::generate());
        match handle_incoming_signed_handshake(
            &periph_hello,
            &pc_identity,
            &pc_kx,
            &pc_session_key,
            &pc_ready,
            &pc_sas,
            &pc_tx_seq,
            &pc_replay,
            &pc_replied,
            &trusted_peers,
            &active_peer_id,
            &peer_id_pub,
            &peer_fp,
            &trust_status,
            &handshake_auth,
        )
        .unwrap()
        {
            SignedHandshakeOutcome::Accepted { trust_status: st, .. } => {
                assert_eq!(st, PeerTrustStatus::Trusted);
            }
            other => panic!("Expected Trusted peripheral peer, got {other:?}"),
        }

        // 4) Impostor with different Ed25519 identity at known Central address -> KeyMismatch blocks send
        let impostor_identity = IdentityKeyPair::generate();
        let impostor_hello =
            HandshakeHello::create(&impostor_identity, &KeyExchangePair::generate());
        *pc_ready.lock().unwrap() = false;
        *active_peer_id.lock().unwrap() = Some("AA:BB:CC:DD:EE:FF".to_string());
        *pc_replied.lock().unwrap() = None;
        match handle_incoming_signed_handshake(
            &impostor_hello,
            &pc_identity,
            &pc_kx,
            &pc_session_key,
            &pc_ready,
            &pc_sas,
            &pc_tx_seq,
            &pc_replay,
            &pc_replied,
            &trusted_peers,
            &active_peer_id,
            &peer_id_pub,
            &peer_fp,
            &trust_status,
            &handshake_auth,
        )
        .unwrap()
        {
            SignedHandshakeOutcome::Accepted { trust_status: st, .. } => {
                assert_eq!(st, PeerTrustStatus::KeyMismatch);
            }
            other => panic!("Expected KeyMismatch, got {other:?}"),
        }
        assert_eq!(*trust_status.lock().unwrap(), PeerTrustStatus::KeyMismatch);
        assert!(check_send_allowed(&pc_ready, &trust_status).is_err());

        let _ = fs::remove_file(&trusted_path);
    }

    #[test]
    fn duplicate_handshake_while_ready_does_not_overwrite_session_key() {
        let pc_identity = IdentityKeyPair::generate();
        let peer_identity = IdentityKeyPair::generate();
        let peer_kx_1 = KeyExchangePair::generate();
        let peer_kx_2 = KeyExchangePair::generate();

        let pc_kx = Mutex::new(KeyExchangePair::generate());
        let pc_session_key = Mutex::new([0u8; 32]);
        let pc_ready = Mutex::new(false);
        let pc_sas = Mutex::new(String::new());
        let pc_tx_seq = AtomicU64::new(0);
        let pc_replay = Mutex::new(ReplayGuard::new());
        let pc_replied = Mutex::new(None);
        let trusted_peers = Mutex::new(TrustedPeers::default());
        let active_peer_id = Mutex::new(Some("11:22:33:44:55:66".to_string()));
        let peer_id_pub = Mutex::new(None);
        let peer_fp = Mutex::new(String::new());
        let trust_status = Mutex::new(PeerTrustStatus::Unverified);
        let handshake_auth = Mutex::new(false);

        let hello_1 = HandshakeHello::create(&peer_identity, &peer_kx_1);
        match handle_incoming_signed_handshake(
            &hello_1,
            &pc_identity,
            &pc_kx,
            &pc_session_key,
            &pc_ready,
            &pc_sas,
            &pc_tx_seq,
            &pc_replay,
            &pc_replied,
            &trusted_peers,
            &active_peer_id,
            &peer_id_pub,
            &peer_fp,
            &trust_status,
            &handshake_auth,
        )
        .unwrap()
        {
            SignedHandshakeOutcome::Accepted {
                reply_packet: Some(_),
                ..
            } => {}
            other => panic!("Expected initial Accepted reply, got {other:?}"),
        }
        let original_key = *pc_session_key.lock().unwrap();
        let original_sas = pc_sas.lock().unwrap().clone();
        assert!(*pc_ready.lock().unwrap());

        // Advance tx_seq to verify active session counters are not reset either
        pc_tx_seq.store(5, Ordering::SeqCst);

        // Second 0x04 handshake with a DIFFERENT ephemeral key while handshake_ready == true
        let hello_2 = HandshakeHello::create(&peer_identity, &peer_kx_2);
        match handle_incoming_signed_handshake(
            &hello_2,
            &pc_identity,
            &pc_kx,
            &pc_session_key,
            &pc_ready,
            &pc_sas,
            &pc_tx_seq,
            &pc_replay,
            &pc_replied,
            &trusted_peers,
            &active_peer_id,
            &peer_id_pub,
            &peer_fp,
            &trust_status,
            &handshake_auth,
        )
        .unwrap()
        {
            SignedHandshakeOutcome::Accepted {
                reply_packet: None, ..
            } => {}
            other => panic!("Expected duplicate handshake to be ignored, got {other:?}"),
        }
        assert_eq!(*pc_session_key.lock().unwrap(), original_key);
        assert_eq!(*pc_sas.lock().unwrap(), original_sas);
        assert_eq!(pc_tx_seq.load(Ordering::SeqCst), 5);

        // Legacy 0x01 duplicate while handshake_ready == true must also be ignored
        let legacy_dup = handle_incoming_handshake(
            peer_kx_2.public_bytes(),
            &pc_kx,
            &pc_session_key,
            &pc_ready,
            &pc_sas,
            &pc_tx_seq,
            &pc_replay,
            &pc_replied,
            &peer_id_pub,
            &peer_fp,
            &trust_status,
            &handshake_auth,
        )
        .unwrap();
        assert!(legacy_dup.is_none());
        assert_eq!(*pc_session_key.lock().unwrap(), original_key);

        assert_eq!(bytes_hex_prefix(&[0x0a, 0xbc, 0x12, 0xff], 2), "0abc");
        assert_eq!(bytes_hex_suffix(&[0x0a, 0xbc, 0x12, 0xff], 2), "12ff");
    }
}
