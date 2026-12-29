use std::collections::{HashSet, VecDeque};

use serde::{Deserialize, Serialize};

/// BLE Manufacturer Specific Data Company ID (`0xFFFF`, unassigned/testing).
pub const SOS_MANUFACTURER_ID: u16 = 0xFFFF;
/// 4-byte protocol magic for compact SOS v1 packets without GPS (`9B header + max 15B note = 24B`).
pub const SOS_MAGIC: &[u8; 4] = b"SOS1";
/// 4-byte protocol magic for SOS v2 packets with 6-byte quantized GPS (`15B header + max 9B note = 24B`).
pub const SOS2_MAGIC: &[u8; 4] = b"SOS2";
/// Fixed SOS1 header size: 4B magic + 2B msg_id + 1B ttl + 1B status_flags + 1B battery = 9 bytes.
pub const SOS_HEADER_BYTES: usize = 9;
/// Compact quantized GPS coordinate block size in SOS2: 3B lat_u24 (BE) + 3B lon_u24 (BE) = 6 bytes (~1.2–2.4m precision).
pub const SOS_GPS_BYTES: usize = 6;
/// Fixed SOS2 header size (`9B + 6B GPS = 15 bytes`).
pub const SOS2_HEADER_BYTES: usize = SOS_HEADER_BYTES + SOS_GPS_BYTES;
/// Maximum UTF-8 byte length for the short emergency note in SOS1 (`9 + 15 = 24 bytes`).
pub const SOS_MAX_NOTE_BYTES: usize = 15;
/// Maximum UTF-8 byte length for the short emergency note in SOS2 (`15 + 9 = 24 bytes`).
pub const SOS2_MAX_NOTE_BYTES: usize = 9;
/// Hard cap for Manufacturer Specific Data payload (`3B Flags + 4B Mfg header + 24B = 31B`).
pub const SOS_MAX_PAYLOAD_BYTES: usize = SOS_HEADER_BYTES + SOS_MAX_NOTE_BYTES;
/// 24-bit unsigned integer maximum (`0xFF_FFFF = 16,777,215`) used for GPS quantization.
const GPS_U24_MAX: f64 = 16_777_215.0;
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
    trimmed[..end].trim_end()
}

/// Compact WGS-84 GPS coordinate carried in `SOS2` beacons (quantized to 24 bits per axis: ~1.2–2.4m precision).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct SosLocation {
    pub lat: f64,
    pub lon: f64,
}

impl SosLocation {
    pub fn new(lat: f64, lon: f64) -> Option<Self> {
        if !lat.is_finite() || !lon.is_finite() || !(-90.0..=90.0).contains(&lat) || !(-180.0..=180.0).contains(&lon) {
            return None;
        }
        Some(Self { lat, lon })
    }

    pub fn encode_6bytes(self) -> [u8; SOS_GPS_BYTES] {
        let clamped_lat = if self.lat.is_finite() {
            self.lat.clamp(-90.0, 90.0)
        } else {
            0.0
        };
        let clamped_lon = if self.lon.is_finite() {
            self.lon.clamp(-180.0, 180.0)
        } else {
            0.0
        };
        let lat_u24 = (((clamped_lat + 90.0) / 180.0) * GPS_U24_MAX).round() as u32;
        let lon_u24 = (((clamped_lon + 180.0) / 360.0) * GPS_U24_MAX).round() as u32;
        let lat_q = lat_u24.min(0x00FF_FFFF);
        let lon_q = lon_u24.min(0x00FF_FFFF);
        [
            ((lat_q >> 16) & 0xFF) as u8,
            ((lat_q >> 8) & 0xFF) as u8,
            (lat_q & 0xFF) as u8,
            ((lon_q >> 16) & 0xFF) as u8,
            ((lon_q >> 8) & 0xFF) as u8,
            (lon_q & 0xFF) as u8,
        ]
    }

    pub fn decode_6bytes(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() < SOS_GPS_BYTES {
            return Err("SOS2 GPS alanı 6 byte olmalıdır".to_string());
        }
        let lat_q = ((bytes[0] as u32) << 16) | ((bytes[1] as u32) << 8) | (bytes[2] as u32);
        let lon_q = ((bytes[3] as u32) << 16) | ((bytes[4] as u32) << 8) | (bytes[5] as u32);
        let lat = (lat_q as f64 / GPS_U24_MAX) * 180.0 - 90.0;
        let lon = (lon_q as f64 / GPS_U24_MAX) * 360.0 - 180.0;
        Ok(Self { lat, lon })
    }
}

/// Connectionless 31-byte legacy BLE SOS beacon packet (max 24-byte Manufacturer Data payload).
/// Supports both `SOS1` (no GPS, up to 15B note) and `SOS2` (6B GPS + up to 9B note).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SosPacket {
    pub msg_id: u16,
    pub ttl: u8,
    pub status_flags: u8,
    pub battery: u8,
    pub note: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<SosLocation>,
}

impl SosPacket {
    /// Creates a new `SOS1` packet (without GPS) with default `ttl = 3`, clamped `battery` (`0..=100`),
    /// and UTF-8 safe `note` capped at `SOS_MAX_NOTE_BYTES` (15 bytes).
    pub fn new(msg_id: u16, status_flags: u8, battery: u8, note: impl AsRef<str>) -> Self {
        Self::new_with_location(msg_id, status_flags, battery, note, None)
    }

    /// Creates a new SOS packet: `SOS2` if `location` is `Some` (note capped at 9B), or `SOS1` if `None` (15B).
    pub fn new_with_location(
        msg_id: u16,
        status_flags: u8,
        battery: u8,
        note: impl AsRef<str>,
        location: Option<SosLocation>,
    ) -> Self {
        let valid_loc = location.and_then(|l| SosLocation::new(l.lat, l.lon));
        let max_note = if valid_loc.is_some() {
            SOS2_MAX_NOTE_BYTES
        } else {
            SOS_MAX_NOTE_BYTES
        };
        Self {
            msg_id,
            ttl: SOS_DEFAULT_TTL,
            status_flags,
            battery: battery.min(100),
            note: truncate_utf8_to_max_bytes(note.as_ref(), max_note).to_string(),
            location: valid_loc,
        }
    }

    /// Encodes the packet into the BLE Manufacturer Specific Data payload (`9..=24` bytes for `SOS1`,
    /// `15..=24` bytes for `SOS2`). Always enforces the hard 24-byte cap so the full BLE PDU never exceeds 31 bytes.
    pub fn encode(&self) -> Vec<u8> {
        if let Some(loc) = self.location.and_then(|l| SosLocation::new(l.lat, l.lon)) {
            let note_slice = truncate_utf8_to_max_bytes(&self.note, SOS2_MAX_NOTE_BYTES);
            let note_bytes = note_slice.as_bytes();
            let mut out = Vec::with_capacity(SOS2_HEADER_BYTES + note_bytes.len());
            out.extend_from_slice(SOS2_MAGIC);
            out.extend_from_slice(&self.msg_id.to_be_bytes());
            out.push(self.ttl);
            out.push(self.status_flags);
            out.push(self.battery.min(100));
            out.extend_from_slice(&loc.encode_6bytes());
            out.extend_from_slice(note_bytes);
            debug_assert!(out.len() <= SOS_MAX_PAYLOAD_BYTES);
            return out;
        }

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

    /// Decodes a BLE Manufacturer Specific Data payload into an `SosPacket` (supports both `SOS1` and `SOS2`).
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

        let is_v2 = if &bytes[0..4] == SOS2_MAGIC {
            true
        } else if &bytes[0..4] == SOS_MAGIC {
            false
        } else {
            return Err("Geçersiz SOS magic öneki (SOS1 veya SOS2 bekleniyor)".to_string());
        };

        let msg_id = u16::from_be_bytes([bytes[4], bytes[5]]);
        let ttl = bytes[6];
        let status_flags = bytes[7];
        let battery = bytes[8].min(100);

        if is_v2 {
            if bytes.len() < SOS2_HEADER_BYTES {
                return Err(format!(
                    "SOS2 GPS paketi çok kısa: {} byte (en az {} byte gerekir)",
                    bytes.len(),
                    SOS2_HEADER_BYTES
                ));
            }
            let loc = SosLocation::decode_6bytes(&bytes[SOS_HEADER_BYTES..SOS2_HEADER_BYTES])?;
            let note_str = std::str::from_utf8(&bytes[SOS2_HEADER_BYTES..])
                .map_err(|e| format!("SOS2 notu geçersiz UTF-8: {e}"))?;
            Ok(Self {
                msg_id,
                ttl,
                status_flags,
                battery,
                note: note_str.to_string(),
                location: Some(loc),
            })
        } else {
            let note_str = std::str::from_utf8(&bytes[SOS_HEADER_BYTES..])
                .map_err(|e| format!("SOS notu geçersiz UTF-8: {e}"))?;
            Ok(Self {
                msg_id,
                ttl,
                status_flags,
                battery,
                note: note_str.to_string(),
                location: None,
            })
        }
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
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SosSignalEvent {
    pub msg_id: u16,
    pub ttl: u8,
    pub status_flags: u8,
    pub status_text: String,
    pub battery: u8,
    pub note: String,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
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
            lat: pkt.location.map(|l| l.lat),
            lon: pkt.location.map(|l| l.lon),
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
            location: None,
        };
        let manual_encoded = manual.encode();
        assert_eq!(manual_encoded.len(), 9 + 12); // 3 emojis = 12 bytes <= 15
        assert!(manual_encoded.len() <= SOS_MAX_PAYLOAD_BYTES);
        let manual_decoded = SosPacket::decode(&manual_encoded).unwrap();
        assert_eq!(manual_decoded.note, "🚨🚨🚨");
        assert_eq!(manual_decoded.battery, 100);
        assert!(manual_decoded.location.is_none());
    }

    #[test]
    fn sos2_gps_encode_decode_fixed_wire_vector_and_relay() {
        let loc = SosLocation::new(41.0082, 28.9784).expect("valid Istanbul GPS");
        let pkt = SosPacket::new_with_location(
            0x5678,
            SOS_FLAG_TRAPPED | SOS_FLAG_MEDICAL_WATER,
            42,
            "Şükrü1234", // 12B UTF-8 -> must truncate cleanly to exact 9B ("Şükrü1")
            Some(loc),
        );
        let raw = pkt.encode();
        assert_eq!(raw.len(), 15 + 9); // exactly 24B hard cap!
        assert!(raw.len() <= SOS_MAX_PAYLOAD_BYTES);
        assert_eq!(&raw[0..4], b"SOS2");
        // Fixed cross-language wire vector for Istanbul (41.0082, 28.9784):
        // lat_u24 = 0xBA52A1, lon_u24 = 0x949B5B
        assert_eq!(&raw[9..15], &[0xBA, 0x52, 0xA1, 0x94, 0x9B, 0x5B]);

        let decoded = SosPacket::decode(&raw).expect("valid SOS2 packet must decode");
        assert_eq!(decoded.msg_id, 0x5678);
        assert_eq!(decoded.ttl, 3);
        assert_eq!(decoded.status_flags, SOS_FLAG_TRAPPED | SOS_FLAG_MEDICAL_WATER);
        assert_eq!(decoded.battery, 42);
        assert_eq!(decoded.note, "Şükrü1");
        assert_eq!(decoded.note.len(), 9);
        let dec_loc = decoded.location.expect("GPS coordinates decoded");
        assert!((dec_loc.lat - 41.0082).abs() < 0.00002);
        assert!((dec_loc.lon - 28.9784).abs() < 0.00003);

        // TTL decrement must preserve GPS location through mesh relay hops
        let relayed = decoded.decrement_ttl().expect("ttl 3 -> 2");
        assert_eq!(relayed.ttl, 2);
        assert_eq!(relayed.location, decoded.location);
        let relayed_raw = relayed.encode();
        assert_eq!(relayed_raw.len(), 24);
        assert_eq!(&relayed_raw[9..15], &[0xBA, 0x52, 0xA1, 0x94, 0x9B, 0x5B]);

        // Reject truncated SOS2 (< 15B) and out-of-range coordinates
        assert!(SosPacket::decode(b"SOS2\x00\x01\x03\x01\x50\x01\x02").is_err());
        assert!(SosLocation::new(91.0, 0.0).is_none());
        assert!(SosLocation::new(0.0, -181.0).is_none());
        assert!(SosLocation::new(f64::NAN, 29.0).is_none());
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
