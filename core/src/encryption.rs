use std::collections::HashMap;
use std::fs;
use std::path::Path;

use aes_gcm::{
    aead::{Aead, AeadCore, KeyInit, OsRng, Payload},
    Aes256Gcm, Key, Nonce,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

const HANDSHAKE_DOMAIN: &[u8] = b"btchat-hs-v1";
const X25519_KDF_DOMAIN: &[u8] = b"bluetooth_chat_x25519_v1";
const SAS_DOMAIN: &[u8] = b"btchat-sas-v1";

/// X25519 key-exchange pair for deriving a shared 256-bit AES-GCM session key.
pub struct KeyExchangePair {
    secret: StaticSecret,
    public: PublicKey,
}

impl KeyExchangePair {
    /// Generate a fresh X25519 key pair using `OsRng`.
    pub fn generate() -> Self {
        let secret = StaticSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&secret);
        Self { secret, public }
    }

    /// Reconstruct an X25519 key pair from 32 secret scalar bytes (primarily for deterministic tests).
    pub fn from_secret_bytes(secret_bytes: [u8; 32]) -> Self {
        let secret = StaticSecret::from(secret_bytes);
        let public = PublicKey::from(&secret);
        Self { secret, public }
    }

    /// Return the 32-byte public key to send to the peer.
    pub fn public_bytes(&self) -> [u8; 32] {
        *self.public.as_bytes()
    }

    /// Derive a 32-byte AES-256-GCM session key via `SHA-256("bluetooth_chat_x25519_v1" || shared_secret)`.
    /// Rejects non-contributory (low-order / all-zero) X25519 shared secrets.
    pub fn derive_shared_key(&self, peer_public_bytes: &[u8; 32]) -> Result<[u8; 32], String> {
        let peer_public = PublicKey::from(*peer_public_bytes);
        let shared = self.secret.diffie_hellman(&peer_public);
        if !shared.was_contributory() {
            return Err(
                "Invalid X25519 peer public key (non-contributory / all-zero shared secret)"
                    .to_string(),
            );
        }
        let mut hasher = Sha256::new();
        hasher.update(X25519_KDF_DOMAIN);
        hasher.update(shared.as_bytes());
        Ok(hasher.finalize().into())
    }
}

/// Persistent Ed25519 identity key pair for device authentication and MITM protection.
#[derive(Clone)]
pub struct IdentityKeyPair {
    signing_key: SigningKey,
}

impl IdentityKeyPair {
    /// Generate a fresh Ed25519 identity key pair.
    pub fn generate() -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        Self { signing_key }
    }

    /// Reconstruct from 32-byte secret scalar bytes.
    pub fn from_bytes(secret: &[u8; 32]) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(secret),
        }
    }

    /// Export 32-byte secret key for persistent storage.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.signing_key.to_bytes()
    }

    /// Load an existing Ed25519 key pair from `path`, or create and persist a new one.
    pub fn load_or_create(path: &Path) -> Result<Self, String> {
        if path.exists() {
            let bytes = fs::read(path).map_err(|e| format!("Failed to read identity key: {e}"))?;
            let arr: [u8; 32] = bytes
                .try_into()
                .map_err(|_| "Corrupted identity key file (expected 32 bytes)".to_string())?;
            return Ok(Self::from_bytes(&arr));
        }

        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create identity key directory: {e}"))?;
        }
        let pair = Self::generate();
        fs::write(path, pair.to_bytes())
            .map_err(|e| format!("Failed to persist identity key: {e}"))?;
        Ok(pair)
    }

    /// Return the 32-byte Ed25519 public verifying key.
    pub fn public_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    /// Sign `message` with this device's Ed25519 identity key.
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing_key.sign(message).to_bytes()
    }

    /// Verify a 64-byte Ed25519 signature against `public_key`.
    pub fn verify(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> Result<(), String> {
        let vk = VerifyingKey::from_bytes(public_key)
            .map_err(|e| format!("Invalid Ed25519 public key: {e}"))?;
        let sig = Signature::from_bytes(signature);
        vk.verify(message, &sig)
            .map_err(|_| "Ed25519 handshake signature verification failed (possible MITM)".to_string())
    }
}

/// Signed handshake packet exchanged immediately upon BLE connection.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HandshakeHello {
    pub identity_pub: [u8; 32],
    pub ephemeral_x25519_pub: [u8; 32],
    pub signature: Vec<u8>,
}

impl HandshakeHello {
    fn signed_payload(ephemeral_x25519_pub: &[u8; 32]) -> Vec<u8> {
        let mut msg = Vec::with_capacity(HANDSHAKE_DOMAIN.len() + 32);
        msg.extend_from_slice(HANDSHAKE_DOMAIN);
        msg.extend_from_slice(ephemeral_x25519_pub);
        msg
    }

    /// Create and sign a `HandshakeHello` binding an ephemeral X25519 key to a persistent Ed25519 identity.
    pub fn create(identity: &IdentityKeyPair, kx: &KeyExchangePair) -> Self {
        let ephemeral = kx.public_bytes();
        let payload = Self::signed_payload(&ephemeral);
        let sig = identity.sign(&payload);
        Self {
            identity_pub: identity.public_bytes(),
            ephemeral_x25519_pub: ephemeral,
            signature: sig.to_vec(),
        }
    }

    /// Verify the Ed25519 signature on a received `HandshakeHello`.
    pub fn verify(&self) -> Result<(), String> {
        let sig_arr: [u8; 64] = self
            .signature
            .clone()
            .try_into()
            .map_err(|_| "Invalid handshake signature length (expected 64 bytes)".to_string())?;
        let payload = Self::signed_payload(&self.ephemeral_x25519_pub);
        IdentityKeyPair::verify(&self.identity_pub, &payload, &sig_arr)
    }
}

/// Compute a symmetric 6-digit Short Authentication String (SAS) code for out-of-band / QR verification.
/// Both peers derive the exact same 6-digit code regardless of role order.
pub fn compute_sas_code(
    local_identity: &[u8; 32],
    peer_identity: &[u8; 32],
    shared_key: &[u8; 32],
) -> String {
    let (first, second) = if local_identity <= peer_identity {
        (local_identity, peer_identity)
    } else {
        (peer_identity, local_identity)
    };
    let mut hasher = Sha256::new();
    hasher.update(SAS_DOMAIN);
    hasher.update(first);
    hasher.update(second);
    hasher.update(shared_key);
    let digest = hasher.finalize();
    let val = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 1_000_000;
    format!("{val:06}")
}

/// Compute a short colon-separated SHA-256 fingerprint of an Ed25519 identity key (for QR / UI display).
pub fn identity_fingerprint(identity_pub: &[u8; 32]) -> String {
    let digest = Sha256::digest(identity_pub);
    digest[0..8]
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Verification status of a peer's Ed25519 identity key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PeerTrustStatus {
    /// First time seeing this device; user must confirm the 6-digit SAS / QR code.
    Unverified,
    /// Identity matches previously approved key.
    Trusted,
    /// Identity key changed since last approval (potential MITM attack!).
    KeyMismatch,
}

/// Persistent store mapping Bluetooth device addresses to trusted Ed25519 public keys.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct TrustedPeers {
    peers: HashMap<String, [u8; 32]>,
}

impl TrustedPeers {
    pub fn load_or_default(path: &Path) -> Self {
        fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create trusted peers directory: {e}"))?;
        }
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| format!("Failed to serialize trusted peers: {e}"))?;
        fs::write(path, json).map_err(|e| format!("Failed to save trusted peers: {e}"))
    }

    pub fn check(&self, address: &str, peer_identity: &[u8; 32]) -> PeerTrustStatus {
        match self.peers.get(address) {
            None => PeerTrustStatus::Unverified,
            Some(saved) if saved == peer_identity => PeerTrustStatus::Trusted,
            Some(_) => PeerTrustStatus::KeyMismatch,
        }
    }

    pub fn approve(&mut self, address: String, peer_identity: [u8; 32]) {
        self.peers.insert(address, peer_identity);
    }

    pub fn is_known_identity(&self, peer_identity: &[u8; 32]) -> bool {
        self.peers.values().any(|k| k == peer_identity)
    }
}

/// Generate a cryptographically secure random 256-bit (32-byte) AES-GCM key.
pub fn generate_key() -> [u8; 32] {
    Aes256Gcm::generate_key(OsRng).into()
}

/// Encrypt `plaintext` with AES-256-GCM using a fresh random 96-bit nonce.
/// Returns `(nonce, ciphertext_with_auth_tag)`.
pub fn encrypt_message(key: &[u8; 32], plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    let ciphertext = cipher
        .encrypt(&nonce, plaintext)
        .map_err(|e| format!("AES-GCM encryption failed: {e}"))?;
    Ok((nonce.to_vec(), ciphertext))
}

/// Decrypt `ciphertext` with AES-256-GCM and verify its authentication tag.
pub fn decrypt_message(key: &[u8; 32], nonce: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, String> {
    if nonce.len() != 12 {
        return Err(format!("Invalid nonce length: expected 12 bytes, got {}", nonce.len()));
    }
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let nonce = Nonce::from_slice(nonce);
    cipher
        .decrypt(nonce, ciphertext)
        .map_err(|e| format!("AES-GCM decryption failed: {e}"))
}

/// Encrypt `plaintext` with AES-256-GCM binding `aad` (e.g. monotonic sequence number) to the tag.
pub fn encrypt_message_with_aad(
    key: &[u8; 32],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    let ciphertext = cipher
        .encrypt(&nonce, Payload { msg: plaintext, aad })
        .map_err(|e| format!("AES-GCM encryption failed: {e}"))?;
    Ok((nonce.to_vec(), ciphertext))
}

/// Decrypt `ciphertext` with AES-256-GCM verifying both the authentication tag and `aad`.
pub fn decrypt_message_with_aad(
    key: &[u8; 32],
    aad: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, String> {
    if nonce.len() != 12 {
        return Err(format!("Invalid nonce length: expected 12 bytes, got {}", nonce.len()));
    }
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let nonce = Nonce::from_slice(nonce);
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|e| format!("AES-GCM decryption failed: {e}"))
}

/// 64-packet sliding-window anti-replay guard (RFC 6479 / WireGuard style).
/// Sequence numbers start at `1`; `0` is always rejected.
/// Call `accept(seq)` **only after** AEAD authentication succeeds so forged packets cannot advance the window.
#[derive(Debug, Default, Clone, Copy)]
pub struct ReplayGuard {
    highest_seq: u64,
    window_bitmap: u64,
}

impl ReplayGuard {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reset(&mut self) {
        self.highest_seq = 0;
        self.window_bitmap = 0;
    }

    /// Returns `true` and records `seq` if it is fresh and within the 64-packet window.
    pub fn accept(&mut self, seq: u64) -> bool {
        if seq == 0 {
            return false;
        }
        if seq > self.highest_seq {
            let shift = seq - self.highest_seq;
            self.window_bitmap = if shift >= 64 {
                1
            } else {
                (self.window_bitmap << shift) | 1
            };
            self.highest_seq = seq;
            true
        } else {
            let diff = self.highest_seq - seq;
            if diff >= 64 {
                return false;
            }
            let mask = 1u64 << diff;
            if (self.window_bitmap & mask) != 0 {
                return false;
            }
            self.window_bitmap |= mask;
            true
        }
    }
}
