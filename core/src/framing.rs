use std::time::{Duration, Instant};

use crate::encryption::HandshakeHello;

/// Header size in bytes: flags (1) + seq_index (2 LE) + total_chunks (2 LE).
pub const FRAME_HEADER_SIZE: usize = 5;

/// Maximum number of chunks allowed in a single framed message (protects against malformed headers
/// while supporting up to 256 KiB encrypted media transfers even at fallback 20-byte ATT MTU).
pub const MAX_FRAME_CHUNKS: u16 = 20_000;

/// Default reassembly inactivity timeout before discarding an incomplete multi-chunk message.
pub const DEFAULT_ASSEMBLER_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum total duration allowed for assembling a single multi-chunk message.
pub const MAX_ASSEMBLY_DURATION: Duration = Duration::from_secs(180);

/// 1-byte protocol prefix after frame reassembly: `0x01 || 32-byte X25519 Public Key`.
pub const PACKET_TYPE_HANDSHAKE: u8 = 0x01;

/// 1-byte protocol prefix after frame reassembly: `0x02 || 8-byte Counter (BE) || 12-byte Nonce || AES-256-GCM Ciphertext`.
pub const PACKET_TYPE_ENCRYPTED_MSG: u8 = 0x02;

/// 1-byte protocol prefix after frame reassembly: `0x03 || 8-byte Counter (BE) || 12-byte Nonce || AES-256-GCM(2B name_len BE || UTF-8 name || bytes)`.
pub const PACKET_TYPE_ENCRYPTED_FILE: u8 = 0x03;

/// 1-byte protocol prefix after frame reassembly: `0x04 || 32-byte Ed25519 Identity Pub || 32-byte X25519 Ephemeral Pub || 64-byte Ed25519 Signature` (129 bytes).
pub const PACKET_TYPE_SIGNED_HANDSHAKE: u8 = 0x04;

/// Maximum raw file/media size (256 KiB) transferable in a single framed BLE message.
/// Fits comfortably below `MAX_FRAME_CHUNKS` (20,000) even at fallback 20-byte ATT MTU (`15` payload bytes/frame)
/// and transfers in a few seconds at negotiated MTU (185–244 bytes).
pub const MAX_TRANSFER_FILE_BYTES: usize = 256 * 1024;

/// Sanitizes an untrusted filename, stripping directory components and unsafe characters.
pub fn sanitize_filename(name: &str) -> String {
    let base = name
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .trim()
        .trim_start_matches('.');
    let mut cleaned: String = base
        .chars()
        .filter(|c| !c.is_control() && *c != '\0' && *c != ':' && *c != '*' && *c != '?' && *c != '"' && *c != '<' && *c != '>' && *c != '|')
        .collect();
    while cleaned.len() > 180 {
        cleaned.pop();
    }
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "file.bin".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Builds the 9-byte domain-separated AES-GCM AAD (`0x03 || 8-byte seq BE`) for file packets.
pub fn file_packet_aad(seq: u64) -> [u8; 9] {
    let mut aad = [0u8; 9];
    aad[0] = PACKET_TYPE_ENCRYPTED_FILE;
    aad[1..9].copy_from_slice(&seq.to_be_bytes());
    aad
}

/// Packs `(filename, raw_bytes)` into the plaintext inner payload of a `0x03` file packet:
/// `2-byte filename_len (BE) || sanitized UTF-8 filename || raw file bytes`.
pub fn encode_file_inner_payload(filename: &str, data: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() > MAX_TRANSFER_FILE_BYTES {
        return Err(format!(
            "File too large for BLE transfer: {} bytes (max {} bytes)",
            data.len(),
            MAX_TRANSFER_FILE_BYTES
        ));
    }
    let clean_name = sanitize_filename(filename);
    let name_bytes = clean_name.as_bytes();
    let name_len = u16::try_from(name_bytes.len())
        .map_err(|_| "Filename too long".to_string())?;
    let mut buf = Vec::with_capacity(2 + name_bytes.len() + data.len());
    buf.extend_from_slice(&name_len.to_be_bytes());
    buf.extend_from_slice(name_bytes);
    buf.extend_from_slice(data);
    Ok(buf)
}

/// Unpacks `(sanitized_filename, raw_bytes)` from the decrypted inner payload of a `0x03` file packet.
pub fn decode_file_inner_payload(plaintext: &[u8]) -> Result<(String, Vec<u8>), String> {
    if plaintext.len() < 3 {
        return Err("Decrypted file payload too short".to_string());
    }
    let name_len = u16::from_be_bytes([plaintext[0], plaintext[1]]) as usize;
    if name_len == 0 || plaintext.len() < 2 + name_len {
        return Err("Invalid filename length in decrypted file payload".to_string());
    }
    let raw_name = std::str::from_utf8(&plaintext[2..2 + name_len])
        .map_err(|_| "Invalid UTF-8 filename in file payload".to_string())?;
    let clean_name = sanitize_filename(raw_name);
    let data = &plaintext[2 + name_len..];
    if data.len() > MAX_TRANSFER_FILE_BYTES {
        return Err(format!(
            "Received file exceeds max allowed size ({} > {})",
            data.len(),
            MAX_TRANSFER_FILE_BYTES
        ));
    }
    Ok((clean_name, data.to_vec()))
}

/// Encodes a 33-byte automatic X25519 handshake packet (`0x01 || pub_key`).
pub fn encode_handshake_packet(public_key: &[u8; 32]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(33);
    pkt.push(PACKET_TYPE_HANDSHAKE);
    pkt.extend_from_slice(public_key);
    pkt
}

/// Encodes a 129-byte Ed25519-signed handshake packet:
/// `0x04 (1B) || identity_pub (32B) || ephemeral_x25519_pub (32B) || signature (64B)`.
pub fn encode_signed_handshake_packet(hello: &HandshakeHello) -> Result<Vec<u8>, String> {
    if hello.signature.len() != 64 {
        return Err(format!(
            "Invalid handshake signature length: expected 64 bytes, got {}",
            hello.signature.len()
        ));
    }
    let mut pkt = Vec::with_capacity(129);
    pkt.push(PACKET_TYPE_SIGNED_HANDSHAKE);
    pkt.extend_from_slice(&hello.identity_pub);
    pkt.extend_from_slice(&hello.ephemeral_x25519_pub);
    pkt.extend_from_slice(&hello.signature);
    Ok(pkt)
}

/// Encodes a replay-protected encrypted chat packet (`0x02 || 8-byte seq BE || 12-byte nonce || ciphertext`).
pub fn encode_encrypted_packet(seq: u64, nonce: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(1 + 8 + nonce.len() + ciphertext.len());
    pkt.push(PACKET_TYPE_ENCRYPTED_MSG);
    pkt.extend_from_slice(&seq.to_be_bytes());
    pkt.extend_from_slice(nonce);
    pkt.extend_from_slice(ciphertext);
    pkt
}

/// Encodes a replay-protected encrypted file packet (`0x03 || 8-byte seq BE || 12-byte nonce || ciphertext`).
pub fn encode_encrypted_file_packet(seq: u64, nonce: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(1 + 8 + nonce.len() + ciphertext.len());
    pkt.push(PACKET_TYPE_ENCRYPTED_FILE);
    pkt.extend_from_slice(&seq.to_be_bytes());
    pkt.extend_from_slice(nonce);
    pkt.extend_from_slice(ciphertext);
    pkt
}

/// Parsed application-level packet after `FrameAssembler` reassembly.
#[derive(Debug, PartialEq, Eq)]
pub enum DecodedPacket<'a> {
    Handshake([u8; 32]),
    SignedHandshake(HandshakeHello),
    Encrypted {
        seq: u64,
        seq_aad: [u8; 8],
        nonce: &'a [u8],
        ciphertext: &'a [u8],
    },
    EncryptedFile {
        seq: u64,
        aad: [u8; 9],
        nonce: &'a [u8],
        ciphertext: &'a [u8],
    },
    Plain(&'a [u8]),
}

/// Parses the 1-byte protocol prefix (`0x01` handshake, `0x02` encrypted message, `0x03` encrypted file, or plain fallback).
pub fn decode_protocol_packet(bytes: &[u8]) -> Result<DecodedPacket<'_>, String> {
    match bytes.first().copied() {
        Some(PACKET_TYPE_HANDSHAKE) => {
            if bytes.len() != 33 {
                return Err(format!(
                    "Invalid handshake packet length: expected 33 bytes, got {}",
                    bytes.len()
                ));
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(&bytes[1..33]);
            Ok(DecodedPacket::Handshake(key))
        }
        Some(PACKET_TYPE_ENCRYPTED_MSG) => {
            if bytes.len() < 1 + 8 + 12 {
                return Err(format!(
                    "Encrypted packet too short for 8-byte counter + 12-byte nonce: {} bytes",
                    bytes.len()
                ));
            }
            let mut seq_aad = [0u8; 8];
            seq_aad.copy_from_slice(&bytes[1..9]);
            let seq = u64::from_be_bytes(seq_aad);
            Ok(DecodedPacket::Encrypted {
                seq,
                seq_aad,
                nonce: &bytes[9..21],
                ciphertext: &bytes[21..],
            })
        }
        Some(PACKET_TYPE_ENCRYPTED_FILE) => {
            if bytes.len() < 1 + 8 + 12 {
                return Err(format!(
                    "Encrypted file packet too short for 8-byte counter + 12-byte nonce: {} bytes",
                    bytes.len()
                ));
            }
            let mut seq_bytes = [0u8; 8];
            seq_bytes.copy_from_slice(&bytes[1..9]);
            let seq = u64::from_be_bytes(seq_bytes);
            Ok(DecodedPacket::EncryptedFile {
                seq,
                aad: file_packet_aad(seq),
                nonce: &bytes[9..21],
                ciphertext: &bytes[21..],
            })
        }
        Some(PACKET_TYPE_SIGNED_HANDSHAKE) => {
            if bytes.len() != 129 {
                return Err(format!(
                    "Invalid signed handshake packet length: expected 129 bytes, got {}",
                    bytes.len()
                ));
            }
            let mut identity_pub = [0u8; 32];
            identity_pub.copy_from_slice(&bytes[1..33]);
            let mut ephemeral_x25519_pub = [0u8; 32];
            ephemeral_x25519_pub.copy_from_slice(&bytes[33..65]);
            let signature = bytes[65..129].to_vec();
            Ok(DecodedPacket::SignedHandshake(HandshakeHello {
                identity_pub,
                ephemeral_x25519_pub,
                signature,
            }))
        }
        _ => Ok(DecodedPacket::Plain(bytes)),
    }
}

const FLAG_LAST_CHUNK: u8 = 0x01;

/// Splits `data` into BLE MTU-sized chunks with a 5-byte framing header.
/// `max_packet_size` must be strictly greater than `FRAME_HEADER_SIZE` (e.g. 20 for default BLE ATT MTU).
pub fn chunk_message(data: &[u8], max_packet_size: usize) -> Result<Vec<Vec<u8>>, String> {
    if max_packet_size <= FRAME_HEADER_SIZE {
        return Err(format!(
            "max_packet_size ({max_packet_size}) must be > {FRAME_HEADER_SIZE}"
        ));
    }

    let max_payload = max_packet_size - FRAME_HEADER_SIZE;
    let total_chunks = if data.is_empty() {
        1
    } else {
        data.len().div_ceil(max_payload)
    };

    if total_chunks > u16::MAX as usize {
        return Err(format!("Message too large: requires {total_chunks} chunks"));
    }

    let total_u16 = total_chunks as u16;
    let mut frames = Vec::with_capacity(total_chunks);

    if data.is_empty() {
        let mut frame = Vec::with_capacity(FRAME_HEADER_SIZE);
        frame.push(FLAG_LAST_CHUNK);
        frame.extend_from_slice(&0u16.to_le_bytes());
        frame.extend_from_slice(&1u16.to_le_bytes());
        frames.push(frame);
        return Ok(frames);
    }

    for (idx, chunk) in data.chunks(max_payload).enumerate() {
        let seq = idx as u16;
        let is_last = idx + 1 == total_chunks;
        let flags = if is_last { FLAG_LAST_CHUNK } else { 0 };

        let mut frame = Vec::with_capacity(FRAME_HEADER_SIZE + chunk.len());
        frame.push(flags);
        frame.extend_from_slice(&seq.to_le_bytes());
        frame.extend_from_slice(&total_u16.to_le_bytes());
        frame.extend_from_slice(chunk);
        frames.push(frame);
    }

    Ok(frames)
}

/// Reassembles incoming framed chunks into complete messages.
pub struct FrameAssembler {
    expected_total: Option<u16>,
    received_count: u16,
    slots: Vec<Option<Vec<u8>>>,
    started_at: Option<Instant>,
    last_chunk_at: Option<Instant>,
    timeout: Duration,
    max_total_duration: Duration,
}

impl Default for FrameAssembler {
    fn default() -> Self {
        Self {
            expected_total: None,
            received_count: 0,
            slots: Vec::new(),
            started_at: None,
            last_chunk_at: None,
            timeout: DEFAULT_ASSEMBLER_TIMEOUT,
            max_total_duration: MAX_ASSEMBLY_DURATION,
        }
    }
}

impl FrameAssembler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_timeout(timeout: Duration) -> Self {
        Self {
            timeout,
            ..Self::default()
        }
    }

    pub fn with_timeouts(timeout: Duration, max_total_duration: Duration) -> Self {
        Self {
            timeout,
            max_total_duration,
            ..Self::default()
        }
    }

    /// Resets the assembler state.
    pub fn reset(&mut self) {
        self.expected_total = None;
        self.received_count = 0;
        self.slots.clear();
        self.started_at = None;
        self.last_chunk_at = None;
    }

    /// Pushes one raw BLE packet. Returns `Ok(Some(full_message))` when all chunks have arrived.
    pub fn push_chunk(&mut self, frame: &[u8]) -> Result<Option<Vec<u8>>, String> {
        if frame.len() < FRAME_HEADER_SIZE {
            return Err(format!("Frame too short: {} bytes", frame.len()));
        }

        let timed_out_inactivity = self
            .last_chunk_at
            .is_some_and(|last| last.elapsed() > self.timeout);
        let timed_out_total = self
            .started_at
            .is_some_and(|started| started.elapsed() > self.max_total_duration);
        if timed_out_inactivity || timed_out_total {
            self.reset();
        }

        let _flags = frame[0];
        let seq = u16::from_le_bytes([frame[1], frame[2]]);
        let total = u16::from_le_bytes([frame[3], frame[4]]);
        let payload = &frame[FRAME_HEADER_SIZE..];

        if total == 0 || total > MAX_FRAME_CHUNKS || seq >= total {
            return Err(format!(
                "Invalid frame header: seq={seq}, total={total} (max={MAX_FRAME_CHUNKS})"
            ));
        }

        match self.expected_total {
            None => {
                self.expected_total = Some(total);
                self.slots = vec![None; total as usize];
                self.started_at = Some(Instant::now());
            }
            Some(prev_total) if prev_total != total => {
                // Previous message likely lost a packet; reset and start assembling the new message cleanly.
                self.reset();
                self.expected_total = Some(total);
                self.slots = vec![None; total as usize];
                self.started_at = Some(Instant::now());
            }
            _ => {}
        }

        self.last_chunk_at = Some(Instant::now());

        let idx = seq as usize;
        if self.slots[idx].is_none() {
            self.slots[idx] = Some(payload.to_vec());
            self.received_count += 1;
        }

        if self.received_count == total {
            let mut full = Vec::new();
            for slot in self.slots.drain(..) {
                full.extend_from_slice(&slot.unwrap_or_default());
            }
            self.reset();
            Ok(Some(full))
        } else {
            Ok(None)
        }
    }
}
