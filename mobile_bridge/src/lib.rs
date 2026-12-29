use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use bluetooth_core::bluetooth::{BluetoothAdapter, BluetoothDevice, MockAdapter};
use bluetooth_core::encryption::{
    compute_sas_code, decrypt_message, decrypt_message_with_aad, encrypt_message_with_aad,
    generate_key, identity_fingerprint, HandshakeHello, IdentityKeyPair, KeyExchangePair,
    PeerTrustStatus, ReplayGuard, TrustedPeers,
};
use bluetooth_core::framing::{
    chunk_message, decode_file_inner_payload, decode_protocol_packet, encode_encrypted_file_packet,
    encode_encrypted_packet, encode_file_inner_payload, encode_signed_handshake_packet,
    file_packet_aad, DecodedPacket, FrameAssembler,
};
#[cfg(target_os = "windows")]
use bluetooth_core::windows_ble::WindowsBleAdapter;
use flutter_rust_bridge::StreamSink;
use serde::{Deserialize, Serialize};
use tokio::runtime::Runtime;

/// Serializable device model exposed across the Flutter FFI bridge.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BridgeDevice {
    pub name: String,
    pub address: String,
}

impl From<BluetoothDevice> for BridgeDevice {
    fn from(d: BluetoothDevice) -> Self {
        Self {
            name: d.name,
            address: d.address,
        }
    }
}

impl From<BridgeDevice> for BluetoothDevice {
    fn from(d: BridgeDevice) -> Self {
        Self {
            name: d.name,
            address: d.address,
        }
    }
}

/// Handshake output returned to Flutter upon BLE connection.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BridgeHandshakeResult {
    pub session_key: Vec<u8>,
    pub sas_code: String,
    pub peer_fingerprint: String,
    pub local_fingerprint: String,
    pub peer_identity_pub: Vec<u8>,
    pub trusted: bool,
    pub key_mismatch: bool,
}

struct BridgeState {
    runtime: Runtime,
    real_adapter: Arc<dyn BluetoothAdapter + Send + Sync>,
    mock_adapter: Arc<MockAdapter>,
    stream_sink: Mutex<Option<StreamSink<String>>>,
    identity: IdentityKeyPair,
    trusted_peers: Mutex<TrustedPeers>,
    session_key: Mutex<[u8; 32]>,
    kx_pair: Mutex<KeyExchangePair>,
    tx_seq: AtomicU64,
    replay_guard: Mutex<ReplayGuard>,
    assembler: Mutex<FrameAssembler>,
}

impl BridgeState {
    fn new() -> Self {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("failed to create tokio runtime for mobile_bridge");

        #[cfg(target_os = "windows")]
        let real_adapter: Arc<dyn BluetoothAdapter + Send + Sync> =
            Arc::new(WindowsBleAdapter::new());
        #[cfg(not(target_os = "windows"))]
        let real_adapter: Arc<dyn BluetoothAdapter + Send + Sync> = Arc::new(MockAdapter::new());

        Self {
            runtime,
            real_adapter,
            mock_adapter: Arc::new(MockAdapter::new()),
            stream_sink: Mutex::new(None),
            identity: IdentityKeyPair::generate(),
            trusted_peers: Mutex::new(TrustedPeers::default()),
            session_key: Mutex::new(generate_key()),
            kx_pair: Mutex::new(KeyExchangePair::generate()),
            tx_seq: AtomicU64::new(0),
            replay_guard: Mutex::new(ReplayGuard::new()),
            assembler: Mutex::new(FrameAssembler::new()),
        }
    }

    fn adapter(&self, use_mock: bool) -> &(dyn BluetoothAdapter + Send + Sync) {
        if use_mock {
            self.mock_adapter.as_ref()
        } else {
            self.real_adapter.as_ref()
        }
    }

    fn reset_session_counters(&self) {
        self.tx_seq.store(0, Ordering::SeqCst);
        if let Ok(mut guard) = self.replay_guard.lock() {
            guard.reset();
        }
        if let Ok(mut asm) = self.assembler.lock() {
            asm.reset();
        }
    }
}

static BRIDGE_STATE: OnceLock<BridgeState> = OnceLock::new();

fn state() -> &'static BridgeState {
    BRIDGE_STATE.get_or_init(BridgeState::new)
}

#[no_mangle]
pub extern "C" fn hello() -> i32 {
    let _ = state();
    42
}

/// Registers a Flutter `StreamSink` to receive incoming chat messages.
pub fn init_bridge(sink: StreamSink<String>, use_mock: bool) -> Result<(), String> {
    let st = state();
    let mut guard = st
        .stream_sink
        .lock()
        .map_err(|_| "Stream sink mutex poisoned".to_string())?;
    *guard = Some(sink);
    let mode = if use_mock { "mock" } else { "ble" };
    if let Some(ref s) = *guard {
        s.add(format!("Bridge initialized ({mode} mode)"));
    }
    Ok(())
}

/// Scans for nearby Bluetooth devices.
pub fn discover_devices(use_mock: bool) -> Result<Vec<BridgeDevice>, String> {
    let st = state();
    let devices = st
        .runtime
        .block_on(st.adapter(use_mock).discover())
        .into_iter()
        .map(BridgeDevice::from)
        .collect();
    Ok(devices)
}

/// Connects to the selected Bluetooth device and initiates an automatic `0x04` signed handshake.
pub fn connect_device(name: String, address: String, use_mock: bool) -> Result<(), String> {
    let _ = connect_and_handshake(name, address, use_mock)?;
    Ok(())
}

/// Connects to the device, performs the standard `0x04` Ed25519-signed handshake (or accepts
/// legacy `0x01`), derives the AES-256-GCM session key, and computes the 6-digit SAS code.
pub fn connect_and_handshake(
    name: String,
    address: String,
    use_mock: bool,
) -> Result<BridgeHandshakeResult, String> {
    let st = state();
    let dev = BluetoothDevice {
        name,
        address: address.clone(),
    };
    let adapter = st.adapter(use_mock);
    st.runtime.block_on(adapter.connect(&dev))?;
    st.reset_session_counters();

    let kx = KeyExchangePair::generate();
    let local_pub = kx.public_bytes();
    let hello = HandshakeHello::create(&st.identity, &kx);
    let hs_pkt = encode_signed_handshake_packet(&hello)?;
    for frame in chunk_message(&hs_pkt, 20)? {
        st.runtime.block_on(adapter.send(&frame))?;
    }

    let packets = st.runtime.block_on(adapter.receive()).unwrap_or_default();
    let mut assembler = FrameAssembler::new();
    enum ReceivedHandshake {
        Signed(HandshakeHello),
        Legacy([u8; 32]),
    }
    let mut received_hs: Option<ReceivedHandshake> = None;
    for packet in &packets {
        if let Ok(Some(full)) = assembler.push_chunk(packet) {
            match decode_protocol_packet(&full) {
                Ok(DecodedPacket::SignedHandshake(peer_hello)) => {
                    peer_hello.verify()?;
                    received_hs = Some(ReceivedHandshake::Signed(peer_hello));
                }
                Ok(DecodedPacket::Handshake(peer_pub)) => {
                    received_hs = Some(ReceivedHandshake::Legacy(peer_pub));
                }
                _ => {}
            }
        }
    }

    let local_fp = identity_fingerprint(&st.identity.public_bytes());
    let result = match received_hs {
        Some(ReceivedHandshake::Signed(peer_hello)) => {
            let shared = kx.derive_shared_key(&peer_hello.ephemeral_x25519_pub)?;
            *st.session_key
                .lock()
                .map_err(|_| "Session key mutex poisoned".to_string())? = shared;
            let sas_code = compute_sas_code(
                &st.identity.public_bytes(),
                &peer_hello.identity_pub,
                &shared,
            );
            let peer_fp = identity_fingerprint(&peer_hello.identity_pub);
            let trust = st
                .trusted_peers
                .lock()
                .map_err(|_| "Trusted peers mutex poisoned".to_string())?
                .check(&address, &peer_hello.identity_pub);
            BridgeHandshakeResult {
                session_key: shared.to_vec(),
                sas_code,
                peer_fingerprint: peer_fp,
                local_fingerprint: local_fp,
                peer_identity_pub: peer_hello.identity_pub.to_vec(),
                trusted: trust == PeerTrustStatus::Trusted,
                key_mismatch: trust == PeerTrustStatus::KeyMismatch,
            }
        }
        Some(ReceivedHandshake::Legacy(peer_pub)) => {
            let shared = kx.derive_shared_key(&peer_pub)?;
            *st.session_key
                .lock()
                .map_err(|_| "Session key mutex poisoned".to_string())? = shared;
            let sas_code = compute_sas_code(&local_pub, &peer_pub, &shared);
            let peer_fp = identity_fingerprint(&peer_pub);
            let trust = st
                .trusted_peers
                .lock()
                .map_err(|_| "Trusted peers mutex poisoned".to_string())?
                .check(&address, &peer_pub);
            BridgeHandshakeResult {
                session_key: shared.to_vec(),
                sas_code,
                peer_fingerprint: peer_fp,
                local_fingerprint: local_fp,
                peer_identity_pub: peer_pub.to_vec(),
                trusted: trust == PeerTrustStatus::Trusted,
                key_mismatch: trust == PeerTrustStatus::KeyMismatch,
            }
        }
        None => {
            let current = *st
                .session_key
                .lock()
                .map_err(|_| "Session key mutex poisoned".to_string())?;
            BridgeHandshakeResult {
                session_key: current.to_vec(),
                sas_code: "------".to_string(),
                peer_fingerprint: "Pending".to_string(),
                local_fingerprint: local_fp,
                peer_identity_pub: Vec::new(),
                trusted: false,
                key_mismatch: false,
            }
        }
    };

    *st.kx_pair
        .lock()
        .map_err(|_| "Key exchange mutex poisoned".to_string())? = kx;

    Ok(result)
}

/// Disconnects the active Bluetooth session and resets anti-replay counters.
pub fn disconnect_device(use_mock: bool) -> Result<(), String> {
    let st = state();
    st.reset_session_counters();
    st.runtime.block_on(st.adapter(use_mock).disconnect())
}

/// Approves a peer's public key after 6-digit SAS / QR verification.
pub fn approve_peer(address: String, peer_identity_pub: Vec<u8>) -> Result<(), String> {
    let peer_arr: [u8; 32] = peer_identity_pub
        .try_into()
        .map_err(|_| "Peer public key must be 32 bytes".to_string())?;
    state()
        .trusted_peers
        .lock()
        .map_err(|_| "Trusted peers mutex poisoned".to_string())?
        .approve(address, peer_arr);
    Ok(())
}

/// Returns this device's Ed25519 identity fingerprint for QR / SAS verification.
pub fn get_identity_fingerprint() -> String {
    identity_fingerprint(&state().identity.public_bytes())
}

/// Sends a plain UTF-8 message over the active Bluetooth connection.
pub fn send_plain_message(message: String, use_mock: bool) -> Result<(), String> {
    let st = state();
    st.runtime
        .block_on(st.adapter(use_mock).send(message.as_bytes()))
}

/// Encrypts `message` with replay-protected `0x02 || seq (8B) || nonce (12B) || ciphertext` and sends it.
pub fn send_encrypted_message(
    message: String,
    key: Vec<u8>,
    use_mock: bool,
) -> Result<Vec<u8>, String> {
    let key_arr: [u8; 32] = key
        .try_into()
        .map_err(|_| "Encryption key must be exactly 32 bytes".to_string())?;
    let st = state();
    let seq = st.tx_seq.fetch_add(1, Ordering::SeqCst) + 1;
    let (nonce, ciphertext) =
        encrypt_message_with_aad(&key_arr, &seq.to_be_bytes(), message.as_bytes())?;
    let payload = encode_encrypted_packet(seq, &nonce, &ciphertext);

    st.runtime.block_on(st.adapter(use_mock).send(&payload))?;
    Ok(payload)
}

/// Receives pending BLE packets from the active adapter, preserving per-packet boundaries,
/// and forwards each packet's UTF-8 text to the Flutter sink if set.
pub fn receive_messages(use_mock: bool) -> Result<Vec<Vec<u8>>, String> {
    let st = state();
    let packets = st.runtime.block_on(st.adapter(use_mock).receive())?;
    if !packets.is_empty() {
        if let Ok(guard) = st.stream_sink.lock() {
            if let Some(ref sink) = *guard {
                for pkt in &packets {
                    sink.add(String::from_utf8_lossy(pkt).to_string());
                }
            }
        }
    }
    Ok(packets)
}

/// Generates a random 32-byte AES-256-GCM session key.
pub fn generate_encryption_key() -> Vec<u8> {
    generate_key().to_vec()
}

/// Decrypts either a standard `0x02 || seq (8B) || nonce (12B) || ciphertext` packet (with AAD & anti-replay)
/// or a legacy `12-byte nonce || ciphertext` payload.
pub fn decrypt_payload(key: Vec<u8>, payload: Vec<u8>) -> Result<String, String> {
    let key_arr: [u8; 32] = key
        .try_into()
        .map_err(|_| "Encryption key must be exactly 32 bytes".to_string())?;

    if let Ok(DecodedPacket::Encrypted {
        seq,
        seq_aad,
        nonce,
        ciphertext,
    }) = decode_protocol_packet(&payload)
    {
        let plaintext = decrypt_message_with_aad(&key_arr, &seq_aad, nonce, ciphertext)?;
        let accepted = state()
            .replay_guard
            .lock()
            .map_err(|_| "Replay guard mutex poisoned".to_string())?
            .accept(seq);
        if !accepted {
            return Err(format!("Replay packet rejected (seq={seq})"));
        }
        return String::from_utf8(plaintext).map_err(|e| format!("Invalid UTF-8 plaintext: {e}"));
    }

    if payload.len() < 12 {
        return Err("Encrypted payload too short to contain 12-byte nonce".to_string());
    }
    let (nonce, ciphertext) = payload.split_at(12);
    let plaintext = decrypt_message(&key_arr, nonce, ciphertext)?;
    String::from_utf8(plaintext).map_err(|e| format!("Invalid UTF-8 plaintext: {e}"))
}

/// Returns this device's 32-byte X25519 public key for key exchange.
pub fn get_public_key() -> Vec<u8> {
    state()
        .kx_pair
        .lock()
        .map(|kx| kx.public_bytes().to_vec())
        .unwrap_or_default()
}

/// Derives a shared 32-byte AES-256-GCM session key from the peer's 32-byte X25519 public key.
pub fn derive_shared_session_key(peer_public_key: Vec<u8>) -> Result<Vec<u8>, String> {
    let peer_arr: [u8; 32] = peer_public_key
        .try_into()
        .map_err(|_| "Peer public key must be exactly 32 bytes".to_string())?;
    let st = state();
    st.reset_session_counters();
    let shared = st
        .kx_pair
        .lock()
        .map_err(|_| "Key exchange mutex poisoned".to_string())?
        .derive_shared_key(&peer_arr)?;
    Ok(shared.to_vec())
}

/// Encrypts `message` as a `0x02` replay-protected packet, splits it into BLE MTU frames,
/// sends each frame, and returns chunk count.
pub fn send_framed_encrypted_message(
    message: String,
    key: Vec<u8>,
    mtu: usize,
    use_mock: bool,
) -> Result<usize, String> {
    let key_arr: [u8; 32] = key
        .try_into()
        .map_err(|_| "Encryption key must be exactly 32 bytes".to_string())?;
    let st = state();
    let seq = st.tx_seq.fetch_add(1, Ordering::SeqCst) + 1;
    let (nonce, ciphertext) =
        encrypt_message_with_aad(&key_arr, &seq.to_be_bytes(), message.as_bytes())?;
    let payload = encode_encrypted_packet(seq, &nonce, &ciphertext);

    let frames = chunk_message(&payload, mtu)?;
    let count = frames.len();
    for frame in frames {
        st.runtime.block_on(st.adapter(use_mock).send(&frame))?;
    }
    Ok(count)
}

/// Decoded file/image payload received over a `0x03` encrypted BLE transfer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BridgeDecodedFile {
    pub filename: String,
    pub data: Vec<u8>,
}

/// Encrypts `(filename, data)` as a `0x03` replay-protected file packet, splits into BLE MTU frames,
/// sends each frame, and returns chunk count.
pub fn send_framed_encrypted_file(
    filename: String,
    data: Vec<u8>,
    key: Vec<u8>,
    mtu: usize,
    use_mock: bool,
) -> Result<usize, String> {
    let key_arr: [u8; 32] = key
        .try_into()
        .map_err(|_| "Encryption key must be exactly 32 bytes".to_string())?;
    let inner = encode_file_inner_payload(&filename, &data)?;
    let st = state();
    let seq = st.tx_seq.fetch_add(1, Ordering::SeqCst) + 1;
    let aad = file_packet_aad(seq);
    let (nonce, ciphertext) = encrypt_message_with_aad(&key_arr, &aad, &inner)?;
    let payload = encode_encrypted_file_packet(seq, &nonce, &ciphertext);

    let frames = chunk_message(&payload, mtu)?;
    let count = frames.len();
    for frame in frames {
        st.runtime.block_on(st.adapter(use_mock).send(&frame))?;
    }
    Ok(count)
}

/// Decrypts a reassembled `0x03` encrypted file packet with AAD & anti-replay verification.
pub fn decrypt_file_payload(key: Vec<u8>, payload: Vec<u8>) -> Result<BridgeDecodedFile, String> {
    let key_arr: [u8; 32] = key
        .try_into()
        .map_err(|_| "Encryption key must be exactly 32 bytes".to_string())?;
    match decode_protocol_packet(&payload)? {
        DecodedPacket::EncryptedFile {
            seq,
            aad,
            nonce,
            ciphertext,
        } => {
            let plaintext = decrypt_message_with_aad(&key_arr, &aad, nonce, ciphertext)?;
            let accepted = state()
                .replay_guard
                .lock()
                .map_err(|_| "Replay guard mutex poisoned".to_string())?
                .accept(seq);
            if !accepted {
                return Err(format!("Replay file packet rejected (seq={seq})"));
            }
            let (filename, data) = decode_file_inner_payload(&plaintext)?;
            Ok(BridgeDecodedFile { filename, data })
        }
        _ => Err("Expected 0x03 encrypted file packet".to_string()),
    }
}

/// Feeds one incoming BLE chunk into the bridge frame assembler; returns complete payload when ready.
pub fn push_incoming_chunk(chunk: Vec<u8>) -> Result<Option<Vec<u8>>, String> {
    let st = state();
    let mut assembler = st
        .assembler
        .lock()
        .map_err(|_| "Frame assembler mutex poisoned".to_string())?;
    assembler.push_chunk(&chunk)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;

    static TEST_LOCK: StdMutex<()> = StdMutex::new(());

    #[test]
    fn bridge_mock_plain_and_encrypted_flow() {
        let _guard = TEST_LOCK.lock().unwrap();
        assert_eq!(hello(), 42);

        let devices = discover_devices(true).expect("discover");
        assert_eq!(devices.len(), 1);
        let dev = &devices[0];
        assert_eq!(dev.name, "MockDevice");

        connect_device(dev.name.clone(), dev.address.clone(), true).expect("connect");

        // Plain message test (packet boundaries preserved and buffer drained)
        send_plain_message("Merhaba Flutter".to_string(), true).expect("send plain");
        let received = receive_messages(true).expect("receive plain");
        assert_eq!(received.len(), 1);
        assert_eq!(String::from_utf8_lossy(&received[0]), "Merhaba Flutter");
        assert!(receive_messages(true).expect("drained").is_empty());

        // 0x02 replay-protected encrypted message round-trip
        let key = generate_encryption_key();
        assert_eq!(key.len(), 32);
        let payload =
            send_encrypted_message("Gizli Mobil Mesaj".to_string(), key.clone(), true)
                .expect("send encrypted");
        assert_eq!(payload[0], 0x02);
        let decrypted = decrypt_payload(key.clone(), payload.clone()).expect("decrypt");
        assert_eq!(decrypted, "Gizli Mobil Mesaj");

        // Replaying the same 0x02 payload must be rejected!
        assert!(decrypt_payload(key, payload).is_err());
    }

    #[test]
    fn bridge_invalid_key_and_payload_errors() {
        assert!(send_encrypted_message("test".into(), vec![1, 2, 3], true).is_err());
        assert!(decrypt_payload(vec![0u8; 32], vec![1, 2, 3]).is_err());
        assert!(derive_shared_session_key(vec![1, 2, 3]).is_err());
    }

    #[test]
    fn bridge_x25519_and_mtu_framing_roundtrip() {
        let _guard = TEST_LOCK.lock().unwrap();
        let bridge_pub = get_public_key();
        assert_eq!(bridge_pub.len(), 32);

        let peer_kx = KeyExchangePair::generate();
        let bridge_pub_arr: [u8; 32] = bridge_pub.try_into().unwrap();
        let peer_shared = peer_kx.derive_shared_key(&bridge_pub_arr).unwrap();
        let bridge_shared = derive_shared_session_key(peer_kx.public_bytes().to_vec()).unwrap();
        assert_eq!(peer_shared.to_vec(), bridge_shared);

        // Encrypt as 0x02 packet (seq=1) & chunk at 20-byte BLE MTU, then reassemble via push_incoming_chunk
        let text = "Flutter BLE MTU + X25519 + 0x02 anti-replay testi!";
        let seq: u64 = 1;
        let (nonce, ciphertext) =
            encrypt_message_with_aad(&peer_shared, &seq.to_be_bytes(), text.as_bytes()).unwrap();
        let payload = encode_encrypted_packet(seq, &nonce, &ciphertext);

        let chunks = chunk_message(&payload, 20).unwrap();
        assert!(chunks.len() > 1);

        let mut assembled = None;
        for c in chunks {
            assembled = push_incoming_chunk(c).unwrap();
        }
        let full_payload = assembled.expect("complete payload");
        let decrypted = decrypt_payload(bridge_shared.clone(), full_payload.clone()).unwrap();
        assert_eq!(decrypted, text);

        // Replay of the exact same reassembled 0x02 payload must fail
        assert!(decrypt_payload(bridge_shared, full_payload).is_err());
    }

    #[test]
    fn bridge_auto_0x01_handshake_sas_and_approve() {
        let _guard = TEST_LOCK.lock().unwrap();
        let hs = connect_and_handshake("MockDevice".into(), "00:11:22:33:44:55".into(), true)
            .expect("handshake");
        assert_eq!(hs.session_key.len(), 32);
        assert_eq!(hs.sas_code.len(), 6);
        assert_eq!(hs.peer_identity_pub.len(), 32);
        assert!(!hs.local_fingerprint.is_empty());
        assert!(!hs.key_mismatch);

        approve_peer("00:11:22:33:44:55".into(), hs.peer_identity_pub.clone())
            .expect("approve");
        assert!(disconnect_device(true).is_ok());
    }

    #[test]
    fn bridge_encrypted_0x03_file_roundtrip() {
        let _guard = TEST_LOCK.lock().unwrap();
        let _ = disconnect_device(true);
        let key = generate_encryption_key();
        let raw_bytes = vec![10, 20, 30, 40, 50];

        let count = send_framed_encrypted_file(
            "../notlar.txt".into(),
            raw_bytes.clone(),
            key.clone(),
            20,
            true,
        )
        .expect("send framed file");
        assert!(count >= 2);

        let frames = receive_messages(true).expect("receive frames");
        assert_eq!(frames.len(), count);

        let mut assembled = None;
        for f in frames {
            assembled = push_incoming_chunk(f).unwrap();
        }
        let full = assembled.expect("reassembled 0x03 file");
        assert_eq!(full[0], 0x03);

        let decoded = decrypt_file_payload(key.clone(), full.clone()).expect("decrypt file");
        assert_eq!(decoded.filename, "notlar.txt");
        assert_eq!(decoded.data, raw_bytes);

        // Replay of the exact same 0x03 file packet must fail
        assert!(decrypt_file_payload(key, full).is_err());
    }
}
