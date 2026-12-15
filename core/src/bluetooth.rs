use std::collections::VecDeque;
use std::sync::Mutex;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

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
