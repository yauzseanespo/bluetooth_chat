use std::collections::{HashSet, VecDeque};

use serde::{Deserialize, Serialize};

/// BLE Manufacturer Specific Data Company ID (`0xFFFF`, unassigned/testing).
pub const SOS_MANUFACTURER_ID: u16 = 0xFFFF;
/// 4-byte protocol magic distinguishing SOS beacons from regular chat packets (`b"BCHT"`).
pub const SOS_MAGIC: &[u8; 4] = b"SOS1";
/// Fixed SOS header size: 4B magic + 2B msg_id + 1B ttl + 1B status_flags + 1B battery = 9 bytes.
pub const SOS_HEADER_BYTES: usize = 9;
/// Maximum UTF-8 byte length for the short emergency note (`9 + 15 = 24 bytes`).
pub const SOS_MAX_NOTE_BYTES: usize = 15;
/// Hard cap for Manufacturer Specific Data payload (`3B Flags + 4B Mfg header + 24B = 31B`).
pub const SOS_MAX_PAYLOAD_BYTES: usize = SOS_HEADER_BYTES + SOS_MAX_NOTE_BYTES;
/// Default mesh relay Time-To-Live hop count.
pub const SOS_DEFAULT_TTL: u8 = 3;
/// Default LRU capacity for `SosSeenCache` flood control.
pub const SOS_SEEN_CAPACITY: usize = 50;

/// Status bitmask flags.
pub const SOS_FLAG_TRAPPED: u8 = 0x01;
pub const SOS_FLAG_INJURED: u8 = 0x02;
pub const SOS_FLAG_MEDICAL_WATER: u8 = 0x04;
pub const SOS_FLAG_SAFE: u8 = 0x08;

/// Truncates a UTF-8 string so its byte length is at most `max_bytes`,
/// never splitting a multi-byte UTF-8 character boundary.
pub fn truncate_utf8_to_max_bytes(input: &str, max_bytes: usize) -> &str {
    let trimmed = input.trim();
    if trimmed.len() <= max_bytes {
        return trimmed;
    }
    let mut end = max_bytes;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    &trimmed[..end]
}

/// Connectionless 31-byte legacy BLE SOS beacon packet (max 24-byte Manufacturer Data payload).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SosPacket {
    pub msg_id: u16,
    pub ttl: u8,
    pub status_flags: u8,
    pub battery: u8,
    pub note: String,
}

impl SosPacket {
    /// Creates a new SOS packet with default `ttl = 3`, clamped `battery` (`0..=100`),
    /// and UTF-8 safe `note` capped at `SOS_MAX_NOTE_BYTES` (15 bytes).
    pub fn new(msg_id: u16, status_flags: u8, battery: u8, note: impl AsRef<str>) -> Self {
        Self {
            msg_id,
            ttl: SOS_DEFAULT_TTL,
            status_flags,
            battery: battery.min(100),
            note: truncate_utf8_to_max_bytes(note.as_ref(), SOS_MAX_NOTE_BYTES).to_string(),
        }
    }

    /// Encodes the packet into the BLE Manufacturer Specific Data payload (`9..=24` bytes).
    /// Always enforces the hard 24-byte cap so the full BLE advertising PDU never exceeds 31 bytes.
    pub fn encode(&self) -> Vec<u8> {
        let note_slice = truncate_utf8_to_max_bytes(&self.note, SOS_MAX_NOTE_BYTES);
        let note_bytes = note_slice.as_bytes();
        let mut out = Vec::with_capacity(SOS_HEADER_BYTES + note_bytes.len());
        out.extend_from_slice(SOS_MAGIC);
        out.extend_from_slice(&self.msg_id.to_be_bytes());
        out.push(self.ttl);
        out.push(self.status_flags);
        out.push(self.battery.min(100));
        out.extend_from_slice(note_bytes);
        debug_assert!(out.len() <= SOS_MAX_PAYLOAD_BYTES);
        out
    }

    /// Decodes a BLE Manufacturer Specific Data payload into an `SosPacket`.
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() < SOS_HEADER_BYTES {
            return Err(format!(
                "SOS paketi çok kısa: {} byte (en az {} byte gerekir)",
                bytes.len(),
                SOS_HEADER_BYTES
            ));
        }
        if bytes.len() > SOS_MAX_PAYLOAD_BYTES {
            return Err(format!(
                "SOS paketi 31-byte BLE limitini aşıyor: {} > {} byte",
                bytes.len(),
                SOS_MAX_PAYLOAD_BYTES
            ));
        }
        if &bytes[0..4] != SOS_MAGIC {
            return Err("Geçersiz SOS magic öneki (SOS1 bekleniyor)".to_string());
        }

        let msg_id = u16::from_be_bytes([bytes[4], bytes[5]]);
        let ttl = bytes[6];
        let status_flags = bytes[7];
        let battery = bytes[8].min(100);
        let note_str = std::str::from_utf8(&bytes[SOS_HEADER_BYTES..])
            .map_err(|e| format!("SOS notu geçersiz UTF-8: {e}"))?;

        Ok(Self {
            msg_id,
            ttl,
            status_flags,
            battery,
            note: note_str.to_string(),
        })
    }

    /// Produces a relayed copy with `ttl - 1`, or `None` if `ttl == 0` (must not be relayed further).
    pub fn decrement_ttl(&self) -> Option<Self> {
        if self.ttl == 0 {
            return None;
        }
        let mut next = self.clone();
        next.ttl -= 1;
        Some(next)
    }

    /// Formats the status bitmask as a human-readable Turkish label list.
    pub fn format_status_text(&self) -> String {
        format_sos_status_flags(self.status_flags)
    }
}

/// Converts a status bitmask (`0x01..0x08`) into a human-readable Turkish summary.
pub fn format_sos_status_flags(flags: u8) -> String {
    let mut labels = Vec::new();
    if (flags & SOS_FLAG_TRAPPED) != 0 {
        labels.push("Enkaz/Mahsur");
    }
    if (flags & SOS_FLAG_INJURED) != 0 {
        labels.push("Yaralı");
    }
    if (flags & SOS_FLAG_MEDICAL_WATER) != 0 {
        labels.push("Tıbbi/Su");
    }
    if (flags & SOS_FLAG_SAFE) != 0 {
        labels.push("Güvenli");
    }
    if labels.is_empty() {
        "Acil Yardım".to_string()
    } else {
        labels.join(" • ")
    }
}

/// Captured SOS beacon signal observed by a passive BLE scanner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SosSignalEvent {
    pub msg_id: u16,
    pub ttl: u8,
    pub status_flags: u8,
    pub status_text: String,
    pub battery: u8,
    pub note: String,
    pub rssi: i16,
    pub source_address: String,
    pub last_seen_ms: u64,
}

impl SosSignalEvent {
    pub fn from_packet(pkt: &SosPacket, rssi: i16, source_address: String, now_ms: u64) -> Self {
        Self {
            msg_id: pkt.msg_id,
            ttl: pkt.ttl,
            status_flags: pkt.status_flags,
            status_text: pkt.format_status_text(),
            battery: pkt.battery,
            note: pkt.note.clone(),
            rssi,
            source_address,
            last_seen_ms: now_ms,
        }
    }
}

/// Bounded LRU-style seen-ID cache preventing cellular mesh broadcast storms.
#[derive(Debug)]
pub struct SosSeenCache {
    capacity: usize,
    order: VecDeque<u16>,
    seen: HashSet<u16>,
    own_ids: HashSet<u16>,
}

impl SosSeenCache {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            order: VecDeque::with_capacity(capacity.max(1)),
            seen: HashSet::with_capacity(capacity.max(1)),
            own_ids: HashSet::new(),
        }
    }

    pub fn register_own(&mut self, msg_id: u16) {
        self.own_ids.insert(msg_id);
        self.mark_seen(msg_id);
    }

    pub fn is_own(&self, msg_id: u16) -> bool {
        self.own_ids.contains(&msg_id)
    }

    pub fn contains(&self, msg_id: u16) -> bool {
        self.seen.contains(&msg_id)
    }

    /// Inserts `msg_id` if absent, evicting the oldest ID when full. Returns `true` if newly seen.
    pub fn mark_seen(&mut self, msg_id: u16) -> bool {
        if self.seen.contains(&msg_id) {
            return false;
        }
        if self.order.len() >= self.capacity {
            if let Some(oldest) = self.order.pop_front() {
                self.seen.remove(&oldest);
            }
        }
        self.order.push_back(msg_id);
        self.seen.insert(msg_id);
        true
    }

    /// Returns `true` iff this packet is NOT locally originated, has NOT been seen before,
    /// and still has `ttl > 0`. Marks `msg_id` as seen when returning `true`.
    pub fn should_relay(&mut self, msg_id: u16, ttl: u8) -> bool {
        if ttl == 0 || self.own_ids.contains(&msg_id) {
            return false;
        }
        self.mark_seen(msg_id)
    }
}

impl Default for SosSeenCache {
    fn default() -> Self {
        Self::new(SOS_SEEN_CAPACITY)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sos_encode_decode_roundtrip_and_fixed_wire_vector() {
        let pkt = SosPacket::new(
            0x1234,
            SOS_FLAG_TRAPPED | SOS_FLAG_INJURED,
            78,
            "Ali K.",
        );
        let raw = pkt.encode();
        assert_eq!(raw.len(), 9 + 6);
        assert!(raw.len() <= SOS_MAX_PAYLOAD_BYTES);
        // Fixed cross-language wire vector: "SOS1" + 0x1234 + ttl=3 + flags=0x03 + bat=78 + "Ali K."
        assert_eq!(
            raw,
            vec![
                b'S', b'O', b'S', b'1', 0x12, 0x34, 0x03, 0x03, 78, b'A', b'l', b'i', b' ', b'K',
                b'.'
            ]
        );

        let decoded = SosPacket::decode(&raw).expect("valid SOS packet must decode");
        assert_eq!(decoded, pkt);
        assert_eq!(decoded.format_status_text(), "Enkaz/Mahsur • Yaralı");
    }

    #[test]
    fn sos_utf8_truncation_respects_char_boundaries_and_24b_hard_cap() {
        // Multi-byte Turkish characters (2 bytes each in UTF-8)
        let long_turkish = "Şükrü Çağlayan Öztürk";
        let pkt = SosPacket::new(0xBEEF, SOS_FLAG_MEDICAL_WATER, 150, long_turkish);
        let encoded = pkt.encode();

        assert!(
            encoded.len() <= SOS_MAX_PAYLOAD_BYTES,
            "payload {}B must fit within 24B (31B BLE legacy PDU)",
            encoded.len()
        );
        assert!(pkt.note.len() <= SOS_MAX_NOTE_BYTES);
        assert_eq!(pkt.battery, 100, "battery must clamp to 100");

        let decoded = SosPacket::decode(&encoded).expect("truncated UTF-8 must remain valid");
        assert_eq!(decoded.note, pkt.note);
        assert_eq!(decoded.note, "Şükrü Çağl");
        assert_eq!(decoded.note.len(), 15);

        // Even if struct is constructed manually with oversized note, encode() still hard-caps <= 24B.
        let manual = SosPacket {
            msg_id: 42,
            ttl: 3,
            status_flags: SOS_FLAG_SAFE,
            battery: 255,
            note: "🚨🚨🚨🚨🚨🚨🚨🚨".to_string(), // 4-byte emojis: 32 bytes
        };
        let manual_encoded = manual.encode();
        assert_eq!(manual_encoded.len(), 9 + 12); // 3 emojis = 12 bytes <= 15
        assert!(manual_encoded.len() <= SOS_MAX_PAYLOAD_BYTES);
        let manual_decoded = SosPacket::decode(&manual_encoded).unwrap();
        assert_eq!(manual_decoded.note, "🚨🚨🚨");
        assert_eq!(manual_decoded.battery, 100);
    }

    #[test]
    fn sos_ttl_decrement_and_validation() {
        let p3 = SosPacket::new(7, SOS_FLAG_TRAPPED, 50, "Blok B");
        let p2 = p3.decrement_ttl().expect("ttl 3 -> 2");
        assert_eq!(p2.ttl, 2);
        let p1 = p2.decrement_ttl().expect("ttl 2 -> 1");
        assert_eq!(p1.ttl, 1);
        let p0 = p1.decrement_ttl().expect("ttl 1 -> 0");
        assert_eq!(p0.ttl, 0);
        assert!(p0.decrement_ttl().is_none(), "ttl 0 must stop relaying");

        // Reject invalid magic, too-short, and >24B payloads
        assert!(SosPacket::decode(b"BCHT\x00\x01\x03\x01\x50").is_err());
        assert!(SosPacket::decode(b"SOS1\x00\x01").is_err());
        let oversized = vec![b'S', b'O', b'S', b'1', 0, 1, 3, 1, 50]
            .into_iter()
            .chain(std::iter::repeat_n(b'A', 16))
            .collect::<Vec<u8>>();
        assert_eq!(oversized.len(), 25);
        assert!(SosPacket::decode(&oversized).is_err());
    }

    #[test]
    fn sos_seen_cache_lru_eviction_and_loop_suppression() {
        let mut cache = SosSeenCache::new(3);
        cache.register_own(100);
        assert!(!cache.should_relay(100, 3), "must never relay own packet");
        assert!(!cache.should_relay(200, 0), "must not relay ttl=0");

        assert!(cache.should_relay(1, 3));
        assert!(!cache.should_relay(1, 2), "duplicate msg_id must be suppressed");
        assert!(cache.should_relay(2, 3));
        assert!(cache.should_relay(3, 3)); // evicts 100 from seen (own_ids still blocks 100)
        assert!(!cache.should_relay(100, 3), "own_ids still blocks own msg_id");
        assert!(cache.should_relay(4, 3)); // evicts 1
        assert!(cache.should_relay(1, 3), "evicted old msg_id can re-enter after LRU capacity");
    }
}
