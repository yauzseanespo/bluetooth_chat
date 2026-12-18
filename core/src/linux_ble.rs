use std::collections::{BTreeSet, VecDeque};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use bluer::gatt::remote::{Characteristic, CharacteristicWriteRequest};
use bluer::gatt::WriteOp;
use bluer::{AdapterEvent, Address, Device, Session, Uuid};
use futures::StreamExt;
use tokio::task::JoinHandle;

use crate::bluetooth::{
    att_payload_from_max_pdu, format_chat_device_label, has_chat_manufacturer_data,
    has_chat_service_data, select_write_with_response, BluetoothAdapter, BluetoothDevice,
    CHAT_MANUFACTURER_ID,
};

/// Nordic UART-compatible GATT Service & Characteristic UUIDs for Bluetooth Chat.
pub const CHAT_SERVICE_UUID: Uuid = Uuid::from_u128(0x6E400001_B5A3_F393_E0A9_E50E24DCCA9E);
pub const CHAT_RX_CHAR_UUID: Uuid = Uuid::from_u128(0x6E400002_B5A3_F393_E0A9_E50E24DCCA9E);
pub const CHAT_TX_CHAR_UUID: Uuid = Uuid::from_u128(0x6E400003_B5A3_F393_E0A9_E50E24DCCA9E);

type RxQueue = Arc<Mutex<VecDeque<Vec<u8>>>>;

#[derive(Default)]
struct LinuxCentralState {
    _session: Option<Session>,
    device: Option<Device>,
    tx_characteristic: Option<Characteristic>,
    notify_task: Option<JoinHandle<()>>,
    monitor_task: Option<JoinHandle<()>>,
}

/// Real Linux BLE Central implementation backed by BlueZ over D-Bus (`bluer`).
pub struct LinuxBleAdapter {
    scan_duration: Duration,
    state: Mutex<LinuxCentralState>,
    write_lock: Arc<tokio::sync::Mutex<()>>,
    rx_buffer: RxQueue,
    connected: Arc<AtomicBool>,
    negotiated_mtu: Arc<AtomicUsize>,
}

impl LinuxBleAdapter {
    pub fn new() -> Self {
        Self::with_scan_duration(Duration::from_secs(5))
    }

    pub fn with_scan_duration(scan_duration: Duration) -> Self {
        Self {
            scan_duration,
            state: Mutex::new(LinuxCentralState::default()),
            write_lock: Arc::new(tokio::sync::Mutex::new(())),
            rx_buffer: Arc::new(Mutex::new(VecDeque::new())),
            connected: Arc::new(AtomicBool::new(false)),
            negotiated_mtu: Arc::new(AtomicUsize::new(20)),
        }
    }

    fn abort_and_take_device(&self) -> Option<Device> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(handle) = state.notify_task.take() {
            handle.abort();
        }
        if let Some(handle) = state.monitor_task.take() {
            handle.abort();
        }
        state.tx_characteristic = None;
        state._session = None;
        let device = state.device.take();
        self.connected.store(false, Ordering::SeqCst);
        self.negotiated_mtu.store(20, Ordering::SeqCst);
        device
    }

    async fn evaluate_device(dev: &Device, addr: Address) -> Option<(bool, BluetoothDevice)> {
        let addr_str = addr.to_string();
        let raw_name = dev.name().await.ok().flatten();
        let uuids = dev.uuids().await.ok().flatten().unwrap_or_default();
        let mfg = dev.manufacturer_data().await.ok().flatten().unwrap_or_default();
        let svc_data = dev.service_data().await.ok().flatten().unwrap_or_default();

        let matches_uuid = uuids.contains(&CHAT_SERVICE_UUID);
        let matches_mfg = mfg
            .get(&CHAT_MANUFACTURER_ID)
            .is_some_and(|payload| has_chat_manufacturer_data(CHAT_MANUFACTURER_ID, payload));
        let matches_svc_data = svc_data
            .get(&CHAT_SERVICE_UUID)
            .is_some_and(|payload| has_chat_service_data(payload));

        let is_chat = matches_uuid || matches_mfg || matches_svc_data;
        if is_chat {
            let label = format_chat_device_label(raw_name.as_deref(), &addr_str);
            return Some((
                true,
                BluetoothDevice {
                    name: label,
                    address: addr_str,
                },
            ));
        }

        // Also surface named BLE devices so peers advertising without the 128-bit UUID
        // in their primary advertising packet (e.g. Windows GattServiceProvider) remain selectable.
        let clean_name = raw_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())?;
        Some((
            false,
            BluetoothDevice {
                name: format_chat_device_label(Some(clean_name), &addr_str),
                address: addr_str,
            },
        ))
    }
}

impl Default for LinuxBleAdapter {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl BluetoothAdapter for LinuxBleAdapter {
    async fn discover(&self) -> Vec<BluetoothDevice> {
        let Ok(session) = Session::new().await else {
            return Vec::new();
        };
        let Ok(adapter) = session.default_adapter().await else {
            return Vec::new();
        };
        if adapter.set_powered(true).await.is_err() {
            return Vec::new();
        }

        let mut seen_addrs: BTreeSet<Address> = BTreeSet::new();
        if let Ok(existing) = adapter.device_addresses().await {
            seen_addrs.extend(existing);
        }

        if let Ok(events) = adapter.discover_devices().await {
            let mut events = Box::pin(events);
            let deadline = tokio::time::Instant::now() + self.scan_duration;
            loop {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    break;
                }
                match tokio::time::timeout(remaining, events.next()).await {
                    Ok(Some(AdapterEvent::DeviceAdded(addr))) => {
                        seen_addrs.insert(addr);
                    }
                    Ok(Some(_)) => {}
                    Ok(None) | Err(_) => break,
                }
            }
        }

        if let Ok(final_addrs) = adapter.device_addresses().await {
            seen_addrs.extend(final_addrs);
        }

        let mut ranked: Vec<(bool, BluetoothDevice)> = Vec::new();
        for addr in seen_addrs {
            if let Ok(dev) = adapter.device(addr) {
                if let Some(entry) = Self::evaluate_device(&dev, addr).await {
                    ranked.push(entry);
                }
            }
        }

        // Prioritize Bluetooth Chat peers first, then named devices alphabetically.
        ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.name.cmp(&b.1.name)));
        ranked.into_iter().map(|(_, dev)| dev).collect()
    }

    async fn connect(&self, device: &BluetoothDevice) -> Result<(), String> {
        if let Some(old_dev) = self.abort_and_take_device() {
            let _ = old_dev.disconnect().await;
        }
        self.rx_buffer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();

        let addr = Address::from_str(device.address.trim())
            .map_err(|e| format!("Geçersiz Bluetooth MAC adresi '{}': {e}", device.address))?;

        let session = Session::new()
            .await
            .map_err(|e| format!("BlueZ D-Bus oturumu açılamadı: {e}"))?;
        let adapter = session
            .default_adapter()
            .await
            .map_err(|e| format!("Varsayılan Linux Bluetooth adaptörü bulunamadı: {e}"))?;
        adapter
            .set_powered(true)
            .await
            .map_err(|e| format!("Bluetooth adaptörü açılamadı: {e}"))?;

        let dev = adapter
            .device(addr)
            .map_err(|e| format!("Bluetooth cihazı alınamadı ({addr}): {e}"))?;

        if !dev.is_connected().await.unwrap_or(false) {
            dev.connect()
                .await
                .map_err(|e| format!("BLE bağlantısı kurulamadı ({addr}): {e}"))?;
        }

        let services = dev
            .services()
            .await
            .map_err(|e| format!("GATT servis keşfi başarısız ({addr}): {e}"))?;

        let mut tx_char: Option<Characteristic> = None;
        let mut rx_char: Option<Characteristic> = None;
        let mut fallback_tx: Option<Characteristic> = None;
        let mut fallback_tx_no_rsp: Option<Characteristic> = None;
        let mut fallback_rx: Option<Characteristic> = None;

        for service in services {
            let is_chat_service = service.uuid().await.ok() == Some(CHAT_SERVICE_UUID);
            let Ok(chars) = service.characteristics().await else {
                continue;
            };
            for ch in chars {
                let uuid = ch.uuid().await.ok();
                if is_chat_service {
                    if uuid == Some(CHAT_RX_CHAR_UUID) {
                        tx_char = Some(ch.clone());
                    } else if uuid == Some(CHAT_TX_CHAR_UUID) {
                        rx_char = Some(ch.clone());
                    }
                }
                if let Ok(flags) = ch.flags().await {
                    if flags.write && fallback_tx.is_none() {
                        fallback_tx = Some(ch.clone());
                    } else if flags.write_without_response && fallback_tx_no_rsp.is_none() {
                        fallback_tx_no_rsp = Some(ch.clone());
                    }
                    if (flags.notify || flags.indicate) && fallback_rx.is_none() {
                        fallback_rx = Some(ch);
                    }
                }
            }
            if tx_char.is_some() && rx_char.is_some() {
                break;
            }
        }

        let Some(tx_char) = tx_char.or(fallback_tx).or(fallback_tx_no_rsp) else {
            let _ = dev.disconnect().await;
            return Err("Yazılabilir BLE GATT karakteristiği bulunamadı.".to_string());
        };
        let rx_char = rx_char.or(fallback_rx);

        // Negotiated ATT MTU (fall back to 20 bytes if BlueZ does not expose MTU yet).
        let raw_mtu = match tx_char.mtu().await.ok() {
            Some(mtu) => Some(mtu),
            None => match rx_char.as_ref() {
                Some(ch) => ch.mtu().await.ok(),
                None => None,
            },
        };
        let payload_mtu = raw_mtu.map(att_payload_from_max_pdu).unwrap_or(20);
        self.negotiated_mtu.store(payload_mtu, Ordering::SeqCst);

        let notify_task = if let Some(rx) = rx_char {
            let stream = rx
                .notify()
                .await
                .map_err(|e| format!("GATT bildirim aboneliği başlatılamadı: {e}"))?;
            let rx_queue = Arc::clone(&self.rx_buffer);
            let connected_flag = Arc::clone(&self.connected);
            Some(tokio::spawn(async move {
                let mut stream = Box::pin(stream);
                while let Some(chunk) = stream.next().await {
                    rx_queue
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push_back(chunk);
                }
                connected_flag.store(false, Ordering::SeqCst);
            }))
        } else {
            None
        };

        self.connected.store(true, Ordering::SeqCst);

        let monitor_dev = dev.clone();
        let monitor_connected = Arc::clone(&self.connected);
        let monitor_task = Some(tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                if !monitor_dev.is_connected().await.unwrap_or(false) {
                    monitor_connected.store(false, Ordering::SeqCst);
                    break;
                }
            }
        }));

        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state._session = Some(session);
        state.device = Some(dev);
        state.tx_characteristic = Some(tx_char);
        state.notify_task = notify_task;
        state.monitor_task = monitor_task;

        Ok(())
    }

    async fn disconnect(&self) -> Result<(), String> {
        if let Some(dev) = self.abort_and_take_device() {
            let _ = dev.disconnect().await;
        }
        self.rx_buffer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        Ok(())
    }

    fn negotiated_mtu(&self) -> usize {
        self.negotiated_mtu.load(Ordering::SeqCst)
    }

    fn is_connected(&self) -> bool {
        self.connected.load(Ordering::SeqCst)
    }

    async fn send(&self, data: &[u8]) -> Result<(), String> {
        let _write_guard = self.write_lock.lock().await;
        let tx = {
            let state = self
                .state
                .lock()
                .map_err(|_| "BLE state lock poisoned".to_string())?;
            state
                .tx_characteristic
                .clone()
                .ok_or_else(|| "Not connected to a writable BLE characteristic".to_string())?
        };

        let (supports_write, supports_write_without_response) = tx
            .flags()
            .await
            .map(|f| (f.write, f.write_without_response))
            .unwrap_or((true, false));

        let op_type = if select_write_with_response(supports_write, supports_write_without_response) {
            WriteOp::Request
        } else {
            WriteOp::Command
        };

        let req = CharacteristicWriteRequest {
            offset: 0,
            op_type,
            prepare_authorize: false,
            ..Default::default()
        };

        tx.write_ext(data, &req)
            .await
            .map_err(|e| format!("BlueZ GATT write failed: {e}"))
    }

    async fn receive(&self) -> Result<Vec<Vec<u8>>, String> {
        let mut buf = self.rx_buffer.lock().unwrap_or_else(|e| e.into_inner());
        Ok(std::mem::take(&mut *buf).into_iter().collect())
    }
}
