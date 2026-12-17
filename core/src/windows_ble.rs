use async_trait::async_trait;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use windows::core::IInspectable;
use windows::Devices::Bluetooth::Advertisement::{
    BluetoothLEAdvertisementReceivedEventArgs, BluetoothLEAdvertisementWatcher,
    BluetoothLEScanningMode,
};
use windows::Devices::Bluetooth::{
    BluetoothCacheMode, BluetoothConnectionStatus, BluetoothLEDevice,
};
use windows::Devices::Bluetooth::GenericAttributeProfile::{
    GattCharacteristic, GattCharacteristicProperties,
    GattClientCharacteristicConfigurationDescriptorValue, GattCommunicationStatus, GattSession,
    GattValueChangedEventArgs, GattWriteOption,
};
use windows::Foundation::{EventRegistrationToken, TypedEventHandler};
use windows::Storage::Streams::{DataReader, DataWriter};

use crate::bluetooth::{BluetoothAdapter, BluetoothDevice};
use crate::windows_ble_peripheral::{
    att_payload_from_max_pdu, CHAT_MANUFACTURER_ID, CHAT_MANUFACTURER_MAGIC, CHAT_RX_CHAR_UUID,
    CHAT_SERVICE_UUID, CHAT_TX_CHAR_UUID,
};

type RxQueue = Arc<Mutex<VecDeque<Vec<u8>>>>;

pub(crate) struct DiscoveredEntry {
    pub(crate) name: Option<String>,
    pub(crate) has_chat_service: bool,
}

/// Returns true when Manufacturer Specific Data matches `CHAT_MANUFACTURER_ID` (`0xFFFF`)
/// and starts with `CHAT_MANUFACTURER_MAGIC` (`b"BCHT"`).
pub(crate) fn has_chat_manufacturer_data(company_id: u16, payload: &[u8]) -> bool {
    company_id == CHAT_MANUFACTURER_ID && payload.starts_with(CHAT_MANUFACTURER_MAGIC)
}

/// Formats a discovered Bluetooth Chat device name using the last 4 hex digits of `address`
/// as a stable suffix, falling back to `"Bluetooth Chat (<last4>)"` when `local_name` is empty.
pub(crate) fn format_chat_device_name(local_name: Option<&str>, address: &str) -> String {
    let hex: String = address
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let last4 = if hex.is_empty() {
        "BLE"
    } else {
        let start = hex.len().saturating_sub(4);
        &hex[start..]
    };

    match local_name.map(str::trim).filter(|s| !s.is_empty()) {
        Some(trimmed) => {
            if trimmed.contains(&format!("({last4})")) {
                trimmed.to_string()
            } else {
                format!("{trimmed} ({last4})")
            }
        }
        None => format!("Bluetooth Chat ({last4})"),
    }
}

/// Selects `WriteWithResponse` (`true`) whenever `Write` is supported (or neither flag is set),
/// falling back to `WriteWithoutResponse` (`false`) only when `Write` is unsupported and
/// `WriteWithoutResponse` is supported.
pub(crate) fn select_write_with_response(
    supports_write: bool,
    supports_write_without_response: bool,
) -> bool {
    supports_write || !supports_write_without_response
}

/// Filters merged BLE advertisement entries to only devices advertising `CHAT_SERVICE_UUID`
/// and formats their display names cleanly.
pub(crate) fn filter_and_format_discovered(
    discovered: &HashMap<u64, DiscoveredEntry>,
) -> Vec<BluetoothDevice> {
    let mut devices: Vec<BluetoothDevice> = discovered
        .iter()
        .filter(|(_, entry)| entry.has_chat_service)
        .map(|(&addr, entry)| {
            let address = WindowsBleAdapter::format_address(addr);
            let name = format_chat_device_name(entry.name.as_deref(), &address);
            BluetoothDevice { name, address }
        })
        .collect();
    devices.sort_by(|a, b| a.address.cmp(&b.address));
    devices
}

struct ConnectionState {
    device: Option<BluetoothLEDevice>,
    tx_characteristic: Option<GattCharacteristic>,
    rx_characteristic: Option<GattCharacteristic>,
    rx_token: Option<EventRegistrationToken>,
    gatt_session: Option<GattSession>,
    conn_token: Option<EventRegistrationToken>,
    mtu_token: Option<EventRegistrationToken>,
    connected: Arc<AtomicBool>,
    negotiated_mtu: Arc<AtomicUsize>,
}

/// Real Windows BLE adapter powered by WinRT (`windows` crate).
pub struct WindowsBleAdapter {
    scan_duration: Duration,
    state: Mutex<ConnectionState>,
    rx_buffer: RxQueue,
    connected: Arc<AtomicBool>,
    negotiated_mtu: Arc<AtomicUsize>,
    write_lock: Arc<tokio::sync::Mutex<()>>,
}

impl WindowsBleAdapter {
    pub fn new() -> Self {
        Self::with_scan_duration(Duration::from_secs(4))
    }

    pub fn with_scan_duration(scan_duration: Duration) -> Self {
        let connected = Arc::new(AtomicBool::new(false));
        let negotiated_mtu = Arc::new(AtomicUsize::new(20));
        Self {
            scan_duration,
            state: Mutex::new(ConnectionState {
                device: None,
                tx_characteristic: None,
                rx_characteristic: None,
                rx_token: None,
                gatt_session: None,
                conn_token: None,
                mtu_token: None,
                connected: Arc::clone(&connected),
                negotiated_mtu: Arc::clone(&negotiated_mtu),
            }),
            rx_buffer: Arc::new(Mutex::new(VecDeque::new())),
            connected,
            negotiated_mtu,
            write_lock: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    fn format_address(addr: u64) -> String {
        format!(
            "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
            (addr >> 40) & 0xFF,
            (addr >> 32) & 0xFF,
            (addr >> 24) & 0xFF,
            (addr >> 16) & 0xFF,
            (addr >> 8) & 0xFF,
            addr & 0xFF
        )
    }

    fn parse_address(address: &str) -> Result<u64, String> {
        let hex: String = address.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        if hex.len() != 12 {
            return Err(format!("Invalid Bluetooth address: {address}"));
        }
        u64::from_str_radix(&hex, 16)
            .map_err(|e| format!("Failed to parse Bluetooth address '{address}': {e}"))
    }
    fn discover_blocking(scan_duration: Duration) -> Vec<BluetoothDevice> {
        let discovered: Arc<Mutex<HashMap<u64, DiscoveredEntry>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let discovered_clone = Arc::clone(&discovered);

        let watcher = match BluetoothLEAdvertisementWatcher::new() {
            Ok(w) => w,
            Err(_) => return Vec::new(),
        };

        let _ = watcher.SetScanningMode(BluetoothLEScanningMode::Active);

        let handler = TypedEventHandler::new(
            move |_watcher: &Option<BluetoothLEAdvertisementWatcher>,
                  args: &Option<BluetoothLEAdvertisementReceivedEventArgs>| {
                if let Some(args) = args {
                    if let Ok(addr) = args.BluetoothAddress() {
                        let adv = args.Advertisement().ok();
                        let local_name = adv
                            .as_ref()
                            .and_then(|a| a.LocalName().ok())
                            .map(|s| s.to_string())
                            .filter(|s| !s.is_empty());
                        let has_chat_service = adv
                            .as_ref()
                            .and_then(|a| a.ServiceUuids().ok())
                            .is_some_and(|uuids| {
                                uuids.into_iter().any(|uuid| uuid == CHAT_SERVICE_UUID)
                            });
                        let has_chat_mfg = adv
                            .as_ref()
                            .and_then(|a| a.ManufacturerData().ok())
                            .is_some_and(|mfg_list| {
                                mfg_list.into_iter().any(|item| {
                                    let Ok(company_id) = item.CompanyId() else {
                                        return false;
                                    };
                                    let Ok(buf) = item.Data() else {
                                        return false;
                                    };
                                    let Ok(reader) = DataReader::FromBuffer(&buf) else {
                                        return false;
                                    };
                                    let len = reader.UnconsumedBufferLength().unwrap_or(0) as usize;
                                    let mut bytes = vec![0u8; len];
                                    reader.ReadBytes(&mut bytes).is_ok()
                                        && has_chat_manufacturer_data(company_id, &bytes)
                                })
                            });
                        let is_chat_peer = has_chat_service || has_chat_mfg;

                        if let Ok(mut map) = discovered_clone.lock() {
                            map.entry(addr)
                                .and_modify(|existing| {
                                    existing.has_chat_service |= is_chat_peer;
                                    if existing.name.is_none() && local_name.is_some() {
                                        existing.name = local_name.clone();
                                    }
                                })
                                .or_insert(DiscoveredEntry {
                                    name: local_name,
                                    has_chat_service: is_chat_peer,
                                });
                        }
                    }
                }
                Ok(())
            },
        );

        let token = match watcher.Received(&handler) {
            Ok(t) => t,
            Err(_) => return Vec::new(),
        };

        if watcher.Start().is_err() {
            let _ = watcher.RemoveReceived(token);
            return Vec::new();
        }

        std::thread::sleep(scan_duration);

        let _ = watcher.Stop();
        let _ = watcher.RemoveReceived(token);

        let map = discovered.lock().unwrap_or_else(|e| e.into_inner());
        filter_and_format_discovered(&map)
    }

    fn cleanup_state(state: &mut ConnectionState) {
        if let (Some(ref rx), Some(token)) = (&state.rx_characteristic, state.rx_token.take()) {
            let _ = rx.RemoveValueChanged(token);
        }
        if let (Some(ref session), Some(token)) = (&state.gatt_session, state.mtu_token.take()) {
            let _ = session.RemoveMaxPduSizeChanged(token);
        }
        if let (Some(ref dev), Some(token)) = (&state.device, state.conn_token.take()) {
            let _ = dev.RemoveConnectionStatusChanged(token);
        }
        state.tx_characteristic = None;
        state.rx_characteristic = None;
        if let Some(session) = state.gatt_session.take() {
            let _ = session.Close();
        }
        if let Some(dev) = state.device.take() {
            let _ = dev.Close();
        }
        state.connected.store(false, Ordering::SeqCst);
        state.negotiated_mtu.store(20, Ordering::SeqCst);
    }
}

impl Default for WindowsBleAdapter {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl BluetoothAdapter for WindowsBleAdapter {
    async fn discover(&self) -> Vec<BluetoothDevice> {
        let scan_duration = self.scan_duration;
        let (tx, rx) = tokio::sync::oneshot::channel();

        std::thread::spawn(move || {
            let devices = Self::discover_blocking(scan_duration);
            let _ = tx.send(devices);
        });

        rx.await.unwrap_or_default()
    }

    async fn connect(&self, device: &BluetoothDevice) -> Result<(), String> {
        let addr = Self::parse_address(&device.address)?;
        {
            let mut state = self
                .state
                .lock()
                .map_err(|_| "BLE state lock poisoned".to_string())?;
            Self::cleanup_state(&mut state);
            self.rx_buffer
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
        }
        let rx_queue = Arc::clone(&self.rx_buffer);
        let connected = Arc::clone(&self.connected);
        let negotiated_mtu = Arc::clone(&self.negotiated_mtu);

        // WinRT `.get()` calls block the calling thread; run them on the blocking pool.
        let handles = tokio::task::spawn_blocking(move || {
            Self::connect_blocking(addr, rx_queue, connected, negotiated_mtu)
        })
        .await
        .map_err(|e| format!("BLE connect task failed: {e}"))??;

        let mut state = self
            .state
            .lock()
            .map_err(|_| "BLE state lock poisoned".to_string())?;
        state.device = Some(handles.device);
        state.tx_characteristic = handles.tx_characteristic;
        state.rx_characteristic = handles.rx_characteristic;
        state.rx_token = handles.rx_token;
        state.gatt_session = handles.gatt_session;
        state.conn_token = handles.conn_token;
        state.mtu_token = handles.mtu_token;
        Ok(())
    }

    async fn disconnect(&self) -> Result<(), String> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Self::cleanup_state(&mut state);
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
        let payload = data.to_vec();

        tokio::task::spawn_blocking(move || Self::write_blocking(&tx, &payload))
            .await
            .map_err(|e| format!("BLE write task failed: {e}"))?
    }

    async fn receive(&self) -> Result<Vec<Vec<u8>>, String> {
        let mut buf = self.rx_buffer.lock().unwrap_or_else(|e| e.into_inner());
        Ok(std::mem::take(&mut *buf).into_iter().collect())
    }
}

struct ConnectedHandles {
    device: BluetoothLEDevice,
    tx_characteristic: Option<GattCharacteristic>,
    rx_characteristic: Option<GattCharacteristic>,
    rx_token: Option<EventRegistrationToken>,
    gatt_session: Option<GattSession>,
    conn_token: Option<EventRegistrationToken>,
    mtu_token: Option<EventRegistrationToken>,
}

impl WindowsBleAdapter {
    fn write_blocking(tx: &GattCharacteristic, data: &[u8]) -> Result<(), String> {
        let writer = DataWriter::new().map_err(|e| format!("DataWriter::new failed: {e}"))?;
        writer
            .WriteBytes(data)
            .map_err(|e| format!("DataWriter::WriteBytes failed: {e}"))?;
        let buffer = writer
            .DetachBuffer()
            .map_err(|e| format!("DataWriter::DetachBuffer failed: {e}"))?;

        let (supports_write, supports_write_without_response) = tx
            .CharacteristicProperties()
            .ok()
            .map(|props| {
                (
                    (props & GattCharacteristicProperties::Write)
                        == GattCharacteristicProperties::Write,
                    (props & GattCharacteristicProperties::WriteWithoutResponse)
                        == GattCharacteristicProperties::WriteWithoutResponse,
                )
            })
            .unwrap_or((false, false));

        let write_option =
            if select_write_with_response(supports_write, supports_write_without_response) {
                GattWriteOption::WriteWithResponse
            } else {
                GattWriteOption::WriteWithoutResponse
            };

        let result = tx
            .WriteValueWithResultAndOptionAsync(&buffer, write_option)
            .map_err(|e| format!("WriteValueWithResultAndOptionAsync failed: {e}"))?
            .get()
            .map_err(|e| format!("GATT write failed: {e}"))?;

        let status = result
            .Status()
            .map_err(|e| format!("Failed to read GATT write status: {e}"))?;
        if status != GattCommunicationStatus::Success {
            let protocol_error = result.ProtocolError().ok().and_then(|r| r.Value().ok());
            return Err(format!(
                "GATT write returned non-success status: {status:?} (protocol_error: {protocol_error:?})"
            ));
        }
        Ok(())
    }

    fn connect_blocking(
        addr: u64,
        rx_queue: RxQueue,
        connected: Arc<AtomicBool>,
        negotiated_mtu: Arc<AtomicUsize>,
    ) -> Result<ConnectedHandles, String> {
        let ble_device = BluetoothLEDevice::FromBluetoothAddressAsync(addr)
            .map_err(|e| format!("FromBluetoothAddressAsync failed: {e}"))?
            .get()
            .map_err(|e| format!("Failed to connect to BLE device: {e}"))?;

        let services_result = match ble_device
            .GetGattServicesWithCacheModeAsync(BluetoothCacheMode::Uncached)
            .and_then(|op| op.get())
        {
            Ok(res) if res.Status().ok() == Some(GattCommunicationStatus::Success) => res,
            _ => ble_device
                .GetGattServicesAsync()
                .map_err(|e| format!("GetGattServicesAsync failed: {e}"))?
                .get()
                .map_err(|e| format!("Failed to query GATT services: {e}"))?,
        };

        if services_result.Status().map_err(|e| e.to_string())? != GattCommunicationStatus::Success {
            return Err("GATT service discovery did not succeed".to_string());
        }

        let services = services_result.Services().map_err(|e| e.to_string())?;
        let mut tx_char: Option<GattCharacteristic> = None;
        let mut rx_char: Option<GattCharacteristic> = None;
        let mut fallback_tx: Option<GattCharacteristic> = None;
        let mut fallback_tx_no_rsp: Option<GattCharacteristic> = None;
        let mut fallback_rx: Option<GattCharacteristic> = None;

        for service in services {
            let is_chat_service = service.Uuid().ok() == Some(CHAT_SERVICE_UUID);
            let chars_result = match service
                .GetCharacteristicsWithCacheModeAsync(BluetoothCacheMode::Uncached)
                .and_then(|op| op.get())
            {
                Ok(res) if res.Status().ok() == Some(GattCommunicationStatus::Success) => res,
                _ => match service.GetCharacteristicsAsync() {
                    Ok(op) => match op.get() {
                        Ok(res) => res,
                        Err(_) => continue,
                    },
                    Err(_) => continue,
                },
            };

            if chars_result.Status().ok() != Some(GattCommunicationStatus::Success) {
                continue;
            }

            let Ok(characteristics) = chars_result.Characteristics() else {
                continue;
            };

            for ch in characteristics {
                let uuid = ch.Uuid().ok();
                if is_chat_service {
                    // Central writes to Peripheral's RX char (`6E400002`) and listens to TX char (`6E400003`).
                    if uuid == Some(CHAT_RX_CHAR_UUID) {
                        tx_char = Some(ch.clone());
                    } else if uuid == Some(CHAT_TX_CHAR_UUID) {
                        rx_char = Some(ch.clone());
                    }
                }

                let Ok(props) = ch.CharacteristicProperties() else {
                    continue;
                };

                let has_write = (props & GattCharacteristicProperties::Write)
                    == GattCharacteristicProperties::Write;
                let has_write_no_rsp = (props & GattCharacteristicProperties::WriteWithoutResponse)
                    == GattCharacteristicProperties::WriteWithoutResponse;
                let can_notify = (props & GattCharacteristicProperties::Notify)
                    == GattCharacteristicProperties::Notify
                    || (props & GattCharacteristicProperties::Indicate)
                        == GattCharacteristicProperties::Indicate;

                if fallback_tx.is_none() && has_write {
                    fallback_tx = Some(ch.clone());
                } else if fallback_tx_no_rsp.is_none() && has_write_no_rsp {
                    fallback_tx_no_rsp = Some(ch.clone());
                }
                if fallback_rx.is_none() && can_notify {
                    fallback_rx = Some(ch);
                }
            }

            if tx_char.is_some() && rx_char.is_some() {
                break;
            }
        }

        if tx_char.is_none() {
            tx_char = fallback_tx.or(fallback_tx_no_rsp);
        }
        if rx_char.is_none() {
            rx_char = fallback_rx;
        }

        let mut rx_token: Option<EventRegistrationToken> = None;
        if let Some(ref rx) = rx_char {
            let buffer_clone = Arc::clone(&rx_queue);
            let value_handler = TypedEventHandler::new(
                move |_ch: &Option<GattCharacteristic>, args: &Option<GattValueChangedEventArgs>| {
                    if let Some(args) = args {
                        if let Ok(buf) = args.CharacteristicValue() {
                            if let Ok(len) = buf.Length() {
                                if let Ok(reader) = DataReader::FromBuffer(&buf) {
                                    let mut bytes = vec![0u8; len as usize];
                                    if reader.ReadBytes(&mut bytes).is_ok() {
                                        if let Ok(mut rx_buf) = buffer_clone.lock() {
                                            rx_buf.push_back(bytes);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Ok(())
                },
            );

            let token = rx
                .ValueChanged(&value_handler)
                .map_err(|e| format!("Failed to attach ValueChanged handler: {e}"))?;
            rx_token = Some(token);

            if let Err(e) = rx
                .WriteClientCharacteristicConfigurationDescriptorAsync(
                    GattClientCharacteristicConfigurationDescriptorValue::Notify,
                )
                .map_err(|e| format!("Failed to enable GATT notifications: {e}"))
                .and_then(|op| op.get().map_err(|e| format!("Failed to enable GATT notifications: {e}")))
            {
                if let Some(tok) = rx_token.take() {
                    let _ = rx.RemoveValueChanged(tok);
                }
                let _ = ble_device.Close();
                return Err(e);
            }
        }

        let conn_flag = Arc::clone(&connected);
        let conn_token = ble_device
            .ConnectionStatusChanged(&TypedEventHandler::new(
                move |sender: &Option<BluetoothLEDevice>, _args: &Option<IInspectable>| {
                    if let Some(dev) = sender {
                        if let Ok(status) = dev.ConnectionStatus() {
                            conn_flag.store(
                                status == BluetoothConnectionStatus::Connected,
                                Ordering::SeqCst,
                            );
                        }
                    }
                    Ok(())
                },
            ))
            .ok();

        if let Ok(status) = ble_device.ConnectionStatus() {
            connected.store(
                status == BluetoothConnectionStatus::Connected,
                Ordering::SeqCst,
            );
        }

        let mut gatt_session: Option<GattSession> = None;
        let mut mtu_token: Option<EventRegistrationToken> = None;
        if let Ok(device_id) = ble_device.BluetoothDeviceId() {
            if let Ok(op) = GattSession::FromDeviceIdAsync(&device_id) {
                if let Ok(session) = op.get() {
                    if let Ok(pdu) = session.MaxPduSize() {
                        negotiated_mtu
                            .store(att_payload_from_max_pdu(pdu as usize), Ordering::SeqCst);
                    }
                    let mtu_flag = Arc::clone(&negotiated_mtu);
                    mtu_token = session
                        .MaxPduSizeChanged(&TypedEventHandler::new(
                            move |sender: &Option<GattSession>, _args: &Option<IInspectable>| {
                                if let Some(sess) = sender {
                                    if let Ok(pdu) = sess.MaxPduSize() {
                                        mtu_flag.store(
                                            att_payload_from_max_pdu(pdu as usize),
                                            Ordering::SeqCst,
                                        );
                                    }
                                }
                                Ok(())
                            },
                        ))
                        .ok();
                    gatt_session = Some(session);
                }
            }
        }

        Ok(ConnectedHandles {
            device: ble_device,
            tx_characteristic: tx_char,
            rx_characteristic: rx_char,
            rx_token,
            gatt_session,
            conn_token,
            mtu_token,
        })
    }
}

