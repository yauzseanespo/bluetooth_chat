use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::encryption::{decrypt_message_with_aad, encrypt_message_with_aad, IdentityKeyPair};

const HISTORY_KDF_DOMAIN: &[u8] = b"btchat-local-history-v1";
pub const HISTORY_AAD: &[u8] = b"btchat-history-aad-v1";
pub const MAX_HISTORY_ENTRIES: usize = 500;

/// Derives a dedicated 256-bit AES-GCM local storage key from the device's persistent Ed25519 identity secret.
pub fn derive_history_storage_key(identity: &IdentityKeyPair) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(HISTORY_KDF_DOMAIN);
    hasher.update(identity.to_bytes());
    hasher.finalize().into()
}

/// Returns current UNIX epoch timestamp in milliseconds.
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Encodes raw bytes as standard RFC 4648 Base64 (used for inline image data URLs in UI).
pub fn encode_base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Returns an image MIME type if `filename` has a supported image extension.
pub fn detect_image_mime(filename: &str) -> Option<&'static str> {
    let lower = filename.to_ascii_lowercase();
    if lower.ends_with(".png") {
        Some("image/png")
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        Some("image/jpeg")
    } else if lower.ends_with(".gif") {
        Some("image/gif")
    } else if lower.ends_with(".webp") {
        Some("image/webp")
    } else {
        None
    }
}

/// Returns an audio MIME type if `filename` has a supported voice-note / audio extension.
pub fn detect_audio_mime(filename: &str) -> Option<&'static str> {
    let lower = filename.to_ascii_lowercase();
    if lower.ends_with(".m4a") || lower.ends_with(".mp4") {
        Some("audio/mp4")
    } else if lower.ends_with(".aac") {
        Some("audio/aac")
    } else if lower.ends_with(".webm") {
        Some("audio/webm")
    } else if lower.ends_with(".ogg") || lower.ends_with(".opus") {
        Some("audio/ogg")
    } else if lower.ends_with(".wav") {
        Some("audio/wav")
    } else if lower.ends_with(".mp3") {
        Some("audio/mpeg")
    } else if lower.ends_with(".3gp") {
        Some("audio/3gpp")
    } else {
        None
    }
}

/// One persisted chat message or file transfer record stored encrypted on disk.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChatHistoryEntry {
    pub timestamp_ms: u64,
    pub direction: String,
    pub text: String,
    pub attachment_name: Option<String>,
    pub attachment_path: Option<String>,
}

impl ChatHistoryEntry {
    pub fn text_message(direction: &str, text: String) -> Self {
        Self {
            timestamp_ms: now_unix_ms(),
            direction: direction.to_string(),
            text,
            attachment_name: None,
            attachment_path: None,
        }
    }

    pub fn file_message(
        direction: &str,
        text: String,
        filename: String,
        saved_path: Option<String>,
    ) -> Self {
        Self {
            timestamp_ms: now_unix_ms(),
            direction: direction.to_string(),
            text,
            attachment_name: Some(filename),
            attachment_path: saved_path,
        }
    }
}

/// Thread-safe AES-256-GCM encrypted local chat history store (`12-byte Nonce || Ciphertext+Tag`).
pub struct EncryptedHistoryStore {
    path: PathBuf,
    storage_key: [u8; 32],
    lock: Mutex<()>,
}

impl EncryptedHistoryStore {
    pub fn new(path: PathBuf, storage_key: [u8; 32]) -> Self {
        Self {
            path,
            storage_key,
            lock: Mutex::new(()),
        }
    }

    fn load_unlocked(&self) -> Result<Vec<ChatHistoryEntry>, String> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let blob =
            fs::read(&self.path).map_err(|e| format!("Failed to read encrypted history: {e}"))?;
        if blob.is_empty() {
            return Ok(Vec::new());
        }
        if blob.len() < 12 + 16 {
            return Err("Corrupted encrypted history file (too short)".to_string());
        }
        let (nonce, ciphertext) = blob.split_at(12);
        let plain = decrypt_message_with_aad(&self.storage_key, HISTORY_AAD, nonce, ciphertext)?;
        serde_json::from_slice(&plain)
            .map_err(|e| format!("Failed to parse decrypted chat history: {e}"))
    }

    fn save_unlocked(&self, entries: &[ChatHistoryEntry]) -> Result<(), String> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create history directory: {e}"))?;
        }
        let slice = if entries.len() > MAX_HISTORY_ENTRIES {
            &entries[entries.len() - MAX_HISTORY_ENTRIES..]
        } else {
            entries
        };
        let json = serde_json::to_vec(slice)
            .map_err(|e| format!("Failed to serialize chat history: {e}"))?;
        let (nonce, ciphertext) = encrypt_message_with_aad(&self.storage_key, HISTORY_AAD, &json)?;
        let mut blob = Vec::with_capacity(12 + ciphertext.len());
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&ciphertext);
        let file_name = self
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("history.enc");
        let tmp_path = self.path.with_file_name(format!(
            ".{file_name}.{}.{}.tmp",
            std::process::id(),
            now_unix_ms()
        ));
        {
            use std::io::Write;
            let mut file = fs::File::create(&tmp_path)
                .map_err(|e| format!("Failed to create temp encrypted history file: {e}"))?;
            if let Err(e) = file.write_all(&blob).and_then(|()| file.sync_all()) {
                let _ = fs::remove_file(&tmp_path);
                return Err(format!("Failed to write temp encrypted history: {e}"));
            }
        }
        if let Err(e) = fs::rename(&tmp_path, &self.path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("Failed to atomically replace encrypted history: {e}"));
        }
        Ok(())
    }

    pub fn load(&self) -> Result<Vec<ChatHistoryEntry>, String> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| "History store mutex poisoned".to_string())?;
        self.load_unlocked()
    }

    pub fn append(&self, entry: ChatHistoryEntry) -> Result<(), String> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| "History store mutex poisoned".to_string())?;
        let mut entries = self.load_unlocked()?;
        entries.push(entry);
        self.save_unlocked(&entries)
    }

    pub fn clear(&self) -> Result<(), String> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| "History store mutex poisoned".to_string())?;
        if self.path.exists() {
            fs::remove_file(&self.path)
                .map_err(|e| format!("Failed to delete encrypted history: {e}"))?;
        }
        Ok(())
    }
}
