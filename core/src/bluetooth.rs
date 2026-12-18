use std::collections::VecDeque;
use std::sync::Mutex;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

/// Manufacturer Specific Data Company ID (`0xFFFF` unassigned/testing) and 4-byte magic (`b"BCHT"`).
pub const CHAT_MANUFACTURER_ID: u16 = 0xFFFF;
pub const CHAT_MANUFACTURER_MAGIC: &[u8; 4] = b"BCHT";

/// Converts a negotiated ATT MTU (`MaxPduSize`) to the usable GATT Write/Notify
/// payload size (`ATT_MTU - 3`, clamped to `20..=244`).
pub fn att_payload_from_max_pdu(max_pdu: usize) -> usize {
    max_pdu.saturating_sub(3).clamp(20, 244)
}

/// Returns true when Manufacturer Specific Data matches `CHAT_MANUFACTURER_ID` (`0xFFFF`)
/// and starts with `CHAT_MANUFACTURER_MAGIC` (`b"BCHT"`).
pub fn has_chat_manufacturer_data(company_id: u16, payload: &[u8]) -> bool {
    company_id == CHAT_MANUFACTURER_ID && payload.starts_with(CHAT_MANUFACTURER_MAGIC)
}

/// Returns true when GATT Service Data starts with `CHAT_MANUFACTURER_MAGIC` (`b"BCHT"`).
pub fn has_chat_service_data(payload: &[u8]) -> bool {
    payload.starts_with(CHAT_MANUFACTURER_MAGIC)
}

/// Formats a display label for a discovered Bluetooth Chat device, falling back to
/// `Bluetooth Chat (<last 4 hex chars>)` when the advertising packet has no local name.
pub fn format_chat_device_label(raw_name: Option<&str>, address: &str) -> String {
    let hex_only: String = address
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_uppercase();
    let suffix = if hex_only.len() >= 4 {
        &hex_only[hex_only.len() - 4..]
    } else if hex_only.is_empty() {
        "BLE"
    } else {
        hex_only.as_str()
    };

    match raw_name.map(str::trim).filter(|s| !s.is_empty()) {
        Some(name) => {
            if name.ends_with(&format!("({suffix})")) {
                name.to_string()
            } else {
                format!("{name} ({suffix})")
            }
        }
        None => format!("Bluetooth Chat ({suffix})"),
    }
}

/// Selects whether to use `WriteWithResponse` (true) or `WriteWithoutResponse` (false).
/// Always prefers `WriteWithResponse` whenever `Write` is supported (or when neither flag is set).
pub fn select_write_with_response(
    supports_write: bool,
    supports_write_without_response: bool,
) -> bool {
    supports_write || !supports_write_without_response
}

/// Evaluates GATT notification delivery outcomes across subscribed central clients.
pub fn evaluate_notify_results(
    total: usize,
    succeeded: usize,
    last_error: Option<&str>,
) -> Result<(), String> {
    if total == 0 {
        return Err("BLE client disconnected or unsubscribed during notify".to_string());
    }
    if succeeded == 0 {
        let detail = last_error.unwrap_or("unknown status");
        return Err(format!(
            "GATT notify failed for all {total} subscribed client(s) ({detail})"
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BluetoothDevice {
    pub name: String,
    pub address: String,
}

#[async_trait]
pub trait BluetoothAdapter {
    async fn discover(&self) -> Vec<BluetoothDevice>;
    async fn connect(&self, device: &BluetoothDevice) -> Result<(), String>;
    /// Disconnects from the active device and releases adapter resources.
    async fn disconnect(&self) -> Result<(), String> {
        Ok(())
    }
    /// Returns the negotiated ATT MTU for this connection (default 20 bytes).
    fn negotiated_mtu(&self) -> usize {
        20
    }
    /// Returns whether the adapter currently has an active connection.
    fn is_connected(&self) -> bool {
        true
    }
    /// Sends a single BLE packet (one GATT write).
    async fn send(&self, data: &[u8]) -> Result<(), String>;
    /// Drains all received BLE packets, preserving per-packet boundaries.
    async fn receive(&self) -> Result<Vec<Vec<u8>>, String>;
}

/// Mock adapter used for unit tests – echoes each sent packet back as a separate packet.
pub struct MockAdapter {
    buffer: Mutex<VecDeque<Vec<u8>>>,
}

impl MockAdapter {
    pub fn new() -> Self {
        Self {
            buffer: Mutex::new(VecDeque::new()),
        }
    }
}

impl Default for MockAdapter {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl BluetoothAdapter for MockAdapter {
    async fn discover(&self) -> Vec<BluetoothDevice> {
        vec![BluetoothDevice {
            name: "MockDevice".into(),
            address: "00:11:22:33:44:55".into(),
        }]
    }

    async fn connect(&self, _device: &BluetoothDevice) -> Result<(), String> {
        self.buffer.lock().unwrap().clear();
        Ok(())
    }

    async fn disconnect(&self) -> Result<(), String> {
        self.buffer.lock().unwrap().clear();
        Ok(())
    }

    async fn send(&self, data: &[u8]) -> Result<(), String> {
        self.buffer.lock().unwrap().push_back(data.to_vec());
        Ok(())
    }

    async fn receive(&self) -> Result<Vec<Vec<u8>>, String> {
        let mut buf = self.buffer.lock().unwrap();
        Ok(std::mem::take(&mut *buf).into_iter().collect())
    }
}
