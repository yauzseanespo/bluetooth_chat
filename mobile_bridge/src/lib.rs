use std::sync::{Arc, Mutex, OnceLock};

use bluetooth_core::bluetooth::{BluetoothAdapter, BluetoothDevice, MockAdapter};
use bluetooth_core::encryption::{
    compute_sas_code, decrypt_message, encrypt_message, generate_key, identity_fingerprint,
    HandshakeHello, IdentityKeyPair, KeyExchangePair, PeerTrustStatus, TrustedPeers,
};
use bluetooth_core::framing::{chunk_message, FrameAssembler};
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
    kx_pair: KeyExchangePair,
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
            kx_pair: KeyExchangePair::generate(),
            assembler: Mutex::new(FrameAssembler::new()),
        }
    }

    fn adapter(&self, use_mock: bool) -> &dyn BluetoothAdapter {
        if use_mock {
            self.mock_adapter.as_ref()
        } else {
            self.real_adapter.as_ref()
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

/// Connects to the selected Bluetooth device and initiates an automatic X25519 + Ed25519 handshake.
pub fn connect_device(name: String, address: String, use_mock: bool) -> Result<(), String> {
    let _ = connect_and_handshake(name, address, use_mock)?;
    Ok(())
}

/// Connects to the device, performs an automatic X25519 + Ed25519 handshake, derives the
/// HKDF-SHA256 AES-256-GCM session key, and returns the 6-digit SAS code and trust status.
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

    let kx = KeyExchangePair::generate();
    let local_hello = HandshakeHello::create(&st.identity, &kx);
    let hello_bytes = serde_json::to_vec(&local_hello)
        .map_err(|e| format!("Failed to serialize HandshakeHello: {e}"))?;
    for frame in chunk_message(&hello_bytes, 20)? {
        st.runtime.block_on(adapter.send(&frame))?;
    }

    let packets = st.runtime.block_on(adapter.receive()).unwrap_or_default();
    let mut assembler = FrameAssembler::new();
    let mut peer_hello_opt = None;
    for packet in &packets {
        if let Ok(Some(full)) = assembler.push_chunk(packet) {
            if let Ok(parsed) = serde_json::from_slice::<HandshakeHello>(&full) {
                peer_hello_opt = Some(parsed);
            }
        }
    }

    let local_fp = identity_fingerprint(&st.identity.public_bytes());
    if let Some(peer_hello) = peer_hello_opt {
        peer_hello.verify()?;
        let shared = kx.derive_shared_key(&peer_hello.ephemeral_x25519_pub);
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
        Ok(BridgeHandshakeResult {
            session_key: shared.to_vec(),
            sas_code,
            peer_fingerprint: peer_fp,
            local_fingerprint: local_fp,
            peer_identity_pub: peer_hello.identity_pub.to_vec(),
            trusted: trust == PeerTrustStatus::Trusted,
            key_mismatch: trust == PeerTrustStatus::KeyMismatch,
        })
    } else {
        let current = *st
            .session_key
            .lock()
            .map_err(|_| "Session key mutex poisoned".to_string())?;
        Ok(BridgeHandshakeResult {
            session_key: current.to_vec(),
            sas_code: "------".to_string(),
            peer_fingerprint: "Pending".to_string(),
            local_fingerprint: local_fp,
            peer_identity_pub: Vec::new(),
            trusted: false,
            key_mismatch: false,
        })
    }
}

/// Approves a peer's Ed25519 identity key after SAS / QR verification.
pub fn approve_peer(address: String, peer_identity_pub: Vec<u8>) -> Result<(), String> {
    let peer_arr: [u8; 32] = peer_identity_pub
        .try_into()
        .map_err(|_| "Peer Ed25519 public key must be 32 bytes".to_string())?;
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

/// Encrypts `message` with AES-256-GCM (`12-byte nonce || ciphertext`) and sends it.
pub fn send_encrypted_message(
    message: String,
    key: Vec<u8>,
    use_mock: bool,
) -> Result<Vec<u8>, String> {
    let key_arr: [u8; 32] = key
        .try_into()
        .map_err(|_| "Encryption key must be exactly 32 bytes".to_string())?;
    let (nonce, ciphertext) = encrypt_message(&key_arr, message.as_bytes())?;

    let mut payload = Vec::with_capacity(nonce.len() + ciphertext.len());
    payload.extend_from_slice(&nonce);
    payload.extend_from_slice(&ciphertext);

    let st = state();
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

/// Decrypts a `12-byte nonce || ciphertext` payload using the 32-byte session key.
pub fn decrypt_payload(key: Vec<u8>, payload: Vec<u8>) -> Result<String, String> {
    let key_arr: [u8; 32] = key
        .try_into()
        .map_err(|_| "Encryption key must be exactly 32 bytes".to_string())?;
    if payload.len() < 12 {
        return Err("Encrypted payload too short to contain 12-byte nonce".to_string());
    }
    let (nonce, ciphertext) = payload.split_at(12);
    let plaintext = decrypt_message(&key_arr, nonce, ciphertext)?;
    String::from_utf8(plaintext).map_err(|e| format!("Invalid UTF-8 plaintext: {e}"))
}

/// Returns this device's 32-byte X25519 public key for key exchange.
pub fn get_public_key() -> Vec<u8> {
    state().kx_pair.public_bytes().to_vec()
}

/// Derives a shared 32-byte AES-256-GCM session key from the peer's 32-byte X25519 public key.
pub fn derive_shared_session_key(peer_public_key: Vec<u8>) -> Result<Vec<u8>, String> {
    let peer_arr: [u8; 32] = peer_public_key
        .try_into()
        .map_err(|_| "Peer public key must be exactly 32 bytes".to_string())?;
    Ok(state().kx_pair.derive_shared_key(&peer_arr).to_vec())
}

/// Encrypts `message`, splits it into BLE MTU frames, sends each frame, and returns chunk count.
pub fn send_framed_encrypted_message(
    message: String,
    key: Vec<u8>,
    mtu: usize,
    use_mock: bool,
) -> Result<usize, String> {
    let key_arr: [u8; 32] = key
        .try_into()
        .map_err(|_| "Encryption key must be exactly 32 bytes".to_string())?;
    let (nonce, ciphertext) = encrypt_message(&key_arr, message.as_bytes())?;

    let mut payload = Vec::with_capacity(nonce.len() + ciphertext.len());
    payload.extend_from_slice(&nonce);
    payload.extend_from_slice(&ciphertext);

    let frames = chunk_message(&payload, mtu)?;
    let count = frames.len();
    let st = state();
    for frame in frames {
        st.runtime.block_on(st.adapter(use_mock).send(&frame))?;
    }
    Ok(count)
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

        // Encrypted message round-trip via fresh key & payload verification
        let key = generate_encryption_key();
        assert_eq!(key.len(), 32);
        let payload =
            send_encrypted_message("Gizli Mobil Mesaj".to_string(), key.clone(), true)
                .expect("send encrypted");
        let decrypted = decrypt_payload(key, payload).expect("decrypt");
        assert_eq!(decrypted, "Gizli Mobil Mesaj");
    }

    #[test]
    fn bridge_invalid_key_and_payload_errors() {
        assert!(send_encrypted_message("test".into(), vec![1, 2, 3], true).is_err());
        assert!(decrypt_payload(vec![0u8; 32], vec![1, 2, 3]).is_err());
        assert!(derive_shared_session_key(vec![1, 2, 3]).is_err());
    }

    #[test]
    fn bridge_x25519_and_mtu_framing_roundtrip() {
        let bridge_pub = get_public_key();
        assert_eq!(bridge_pub.len(), 32);

        let peer_kx = KeyExchangePair::generate();
        let bridge_pub_arr: [u8; 32] = bridge_pub.try_into().unwrap();
        let peer_shared = peer_kx.derive_shared_key(&bridge_pub_arr);
        let bridge_shared = derive_shared_session_key(peer_kx.public_bytes().to_vec()).unwrap();
        assert_eq!(peer_shared.to_vec(), bridge_shared);

        // Encrypt & chunk at 20-byte BLE MTU, then reassemble via push_incoming_chunk
        let text = "Flutter BLE MTU + X25519 uçtan uca şifreli mesaj testi!";
        let (nonce, ciphertext) = encrypt_message(&peer_shared, text.as_bytes()).unwrap();
        let mut payload = Vec::new();
        payload.extend_from_slice(&nonce);
        payload.extend_from_slice(&ciphertext);

        let chunks = chunk_message(&payload, 20).unwrap();
        assert!(chunks.len() > 1);

        let mut assembled = None;
        for c in chunks {
            assembled = push_incoming_chunk(c).unwrap();
        }
        let full_payload = assembled.expect("complete payload");
        let decrypted = decrypt_payload(bridge_shared, full_payload).unwrap();
        assert_eq!(decrypted, text);
    }

    #[test]
    fn bridge_auto_handshake_sas_and_approve() {
        let _guard = TEST_LOCK.lock().unwrap();
        let hs = connect_and_handshake("MockDevice".into(), "00:11:22:33:44:55".into(), true)
            .expect("handshake");
        assert_eq!(hs.session_key.len(), 32);
        assert_eq!(hs.sas_code.len(), 6);
        assert!(!hs.local_fingerprint.is_empty());
        assert!(!hs.key_mismatch);

        approve_peer("00:11:22:33:44:55".into(), hs.peer_identity_pub.clone())
            .expect("approve");
        let hs2 = connect_and_handshake("MockDevice".into(), "00:11:22:33:44:55".into(), true)
            .expect("handshake 2");
        assert!(hs2.trusted);
    }
}
