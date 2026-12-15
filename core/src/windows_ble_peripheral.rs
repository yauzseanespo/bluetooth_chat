use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use windows::core::{IInspectable, GUID};
use windows::Devices::Bluetooth::Advertisement::{
    BluetoothLEAdvertisementPublisher, BluetoothLEManufacturerData,
};
use windows::Devices::Bluetooth::{BluetoothAdapter as WinBluetoothAdapter, BluetoothError};
use windows::Devices::Bluetooth::GenericAttributeProfile::{
    GattCharacteristicProperties, GattCommunicationStatus, GattLocalCharacteristic,
    GattLocalCharacteristicParameters, GattProtectionLevel, GattServiceProvider,
    GattServiceProviderAdvertisingParameters, GattWriteRequestedEventArgs,
};
use windows::Foundation::{Deferral, EventRegistrationToken, TypedEventHandler};
use windows::Storage::Streams::{DataReader, DataWriter};

/// Nordic UART-compatible GATT Service & Characteristic UUIDs for Bluetooth Chat.
pub const CHAT_SERVICE_UUID: GUID = GUID::from_u128(0x6E400001_B5A3_F393_E0A9_E50E24DCCA9E);
pub const CHAT_RX_CHAR_UUID: GUID = GUID::from_u128(0x6E400002_B5A3_F393_E0A9_E50E24DCCA9E);
pub const CHAT_TX_CHAR_UUID: GUID = GUID::from_u128(0x6E400003_B5A3_F393_E0A9_E50E24DCCA9E);

/// Manufacturer Specific Data Company ID (`0xFFFF` unassigned/testing) and 4-byte magic (`b"BCHT"`).
pub const CHAT_MANUFACTURER_ID: u16 = 0xFFFF;
pub const CHAT_MANUFACTURER_MAGIC: &[u8; 4] = b"BCHT";

/// Legacy BLE 4.x advertising PDU payload budget in bytes.
pub(crate) const LEGACY_BLE_ADV_MAX_BYTES: usize = 31;

/// Computes the serialized legacy BLE advertising PDU size for Manufacturer Specific Data:
/// 3B Flags AD + 2B AD length/type + 2B Company ID + 4B magic = 11 bytes.
pub(crate) fn manufacturer_adv_pdu_len() -> usize {
    3 + 2 + 2 + CHAT_MANUFACTURER_MAGIC.len()
}

type WriteQueueItem = (GattWriteRequestedEventArgs, Deferral);

#[derive(Default)]
struct PeripheralState {
    provider: Option<GattServiceProvider>,
    adv_publisher: Option<BluetoothLEAdvertisementPublisher>,
    rx_characteristic: Option<GattLocalCharacteristic>,
    tx_characteristic: Option<GattLocalCharacteristic>,
    write_token: Option<EventRegistrationToken>,
    clients_token: Option<EventRegistrationToken>,
    write_tx: Arc<Mutex<Option<Sender<WriteQueueItem>>>>,
    write_worker: Option<JoinHandle<()>>,
    advertising: bool,
}

/// Converts WinRT `GattSession::MaxPduSize` (`ATT_MTU`) to the usable GATT Write/Notify
/// payload size (`ATT_MTU - 3`, clamped to `20..=244`).
pub(crate) fn att_payload_from_max_pdu(max_pdu: usize) -> usize {
    max_pdu.saturating_sub(3).clamp(20, 244)
}

/// Windows BLE GATT Server (Peripheral) for accepting incoming connections and writes.
pub struct WindowsBlePeripheral {
    state: Mutex<PeripheralState>,
    rx_buffer: Arc<Mutex<VecDeque<Vec<u8>>>>,
    subscribed_clients: Arc<AtomicUsize>,
    negotiated_mtu: Arc<AtomicUsize>,
}

impl WindowsBlePeripheral {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(PeripheralState::default()),
            rx_buffer: Arc::new(Mutex::new(VecDeque::new())),
            subscribed_clients: Arc::new(AtomicUsize::new(0)),
            negotiated_mtu: Arc::new(AtomicUsize::new(20)),
        }
    }

    pub fn is_advertising(&self) -> bool {
        self.state.lock().map(|s| s.advertising).unwrap_or(false)
    }

    /// Returns the number of currently subscribed BLE Central clients (e.g. connected Android phones).
    pub fn subscribed_client_count(&self) -> usize {
        self.subscribed_clients.load(Ordering::SeqCst)
    }

    /// Returns the minimum negotiated ATT MTU across all subscribed central clients (clamped `20..=244`).
    pub fn negotiated_mtu(&self) -> usize {
        self.negotiated_mtu.load(Ordering::SeqCst)
    }

    /// Creates the GATT chat service, attaches the `WriteRequested` handler, and starts BLE advertising.
    pub fn start(&self) -> Result<(), String> {
        {
            let guard = self.state.lock().map_err(|_| "Peripheral lock poisoned")?;
            if guard.advertising {
                return Ok(());
            }
        }

        let adapter = WinBluetoothAdapter::GetDefaultAsync()
            .map_err(|e| format!("BluetoothAdapter::GetDefaultAsync failed: {e}"))?
            .get()
            .map_err(|e| format!("Bluetooth adaptörü alınamadı: {e}"))?;

        let peripheral_supported = adapter
            .IsPeripheralRoleSupported()
            .map_err(|e| format!("IsPeripheralRoleSupported kontrolü başarısız: {e}"))?;

        if !peripheral_supported {
            return Err(
                "Bu Bluetooth adaptörü BLE Peripheral (GATT Server) modunu desteklemiyor."
                    .to_string(),
            );
        }

        let service_result = GattServiceProvider::CreateAsync(CHAT_SERVICE_UUID)
            .map_err(|e| format!("GattServiceProvider::CreateAsync failed: {e}"))?
            .get()
            .map_err(|e| format!("Failed to create GATT service provider: {e}"))?;

        let err = service_result.Error().map_err(|e| e.to_string())?;
        if err != BluetoothError::Success {
            return Err(format!("GATT service provider error: {err:?}"));
        }

        let provider = service_result
            .ServiceProvider()
            .map_err(|e| e.to_string())?;
        let service = provider.Service().map_err(|e| e.to_string())?;

        // RX characteristic (Central writes here -> Peripheral receives)
        let rx_params = GattLocalCharacteristicParameters::new().map_err(|e| e.to_string())?;
        rx_params
            .SetCharacteristicProperties(
                GattCharacteristicProperties::Write
                    | GattCharacteristicProperties::WriteWithoutResponse,
            )
            .map_err(|e| e.to_string())?;
        rx_params
            .SetReadProtectionLevel(GattProtectionLevel::Plain)
            .map_err(|e| e.to_string())?;
        rx_params
            .SetWriteProtectionLevel(GattProtectionLevel::Plain)
            .map_err(|e| e.to_string())?;

        let rx_result = service
            .CreateCharacteristicAsync(CHAT_RX_CHAR_UUID, &rx_params)
            .map_err(|e| format!("CreateCharacteristicAsync (RX) failed: {e}"))?
            .get()
            .map_err(|e| format!("Failed to create RX characteristic: {e}"))?;

        if rx_result.Error().map_err(|e| e.to_string())? != BluetoothError::Success {
            return Err("Failed to initialize RX GATT characteristic".to_string());
        }
        let rx_char = rx_result.Characteristic().map_err(|e| e.to_string())?;

        let (tx, rx) = mpsc::channel::<WriteQueueItem>();
        let shared_write_tx = Arc::new(Mutex::new(Some(tx)));
        let buf_ref = Arc::clone(&self.rx_buffer);
        let write_worker = std::thread::Builder::new()
            .name("ble-peripheral-write-worker".to_string())
            .spawn(move || {
                while let Ok((args_clone, deferral)) = rx.recv() {
                    if let Ok(op) = args_clone.GetRequestAsync() {
                        if let Ok(request) = op.get() {
                            if let Ok(value) = request.Value() {
                                if let Ok(reader) = DataReader::FromBuffer(&value) {
                                    let len =
                                        reader.UnconsumedBufferLength().unwrap_or(0) as usize;
                                    let mut bytes = vec![0u8; len];
                                    if reader.ReadBytes(&mut bytes).is_ok() {
                                        if let Ok(mut rx_buf) = buf_ref.lock() {
                                            rx_buf.push_back(bytes);
                                        }
                                    }
                                }
                            }
                            let _ = request.Respond();
                        }
                    }
                    let _ = deferral.Complete();
                }
            })
            .map_err(|e| format!("Failed to spawn peripheral write worker: {e}"))?;

        let write_tx_ref = Arc::clone(&shared_write_tx);
        let write_token = match rx_char.WriteRequested(&TypedEventHandler::new(
            move |_sender: &Option<GattLocalCharacteristic>,
                  args: &Option<GattWriteRequestedEventArgs>| {
                if let Some(args) = args {
                    if let Ok(deferral) = args.GetDeferral() {
                        let send_res = write_tx_ref
                            .lock()
                            .ok()
                            .and_then(|guard| guard.as_ref().map(|tx| tx.send((args.clone(), deferral.clone()))));
                        match send_res {
                            Some(Ok(())) => {}
                            _ => {
                                let _ = deferral.Complete();
                            }
                        }
                    }
                }
                Ok(())
            },
        )) {
            Ok(tok) => tok,
            Err(e) => {
                if let Ok(mut guard) = shared_write_tx.lock() {
                    guard.take();
                }
                let _ = write_worker.join();
                return Err(format!("Failed to attach WriteRequested handler: {e}"));
            }
        };

        // TX characteristic (Peripheral notifies connected Central devices)
        let tx_params = GattLocalCharacteristicParameters::new().map_err(|e| e.to_string())?;
        tx_params
            .SetCharacteristicProperties(
                GattCharacteristicProperties::Notify | GattCharacteristicProperties::Read,
            )
            .map_err(|e| e.to_string())?;
        tx_params
            .SetReadProtectionLevel(GattProtectionLevel::Plain)
            .map_err(|e| e.to_string())?;
        tx_params
            .SetWriteProtectionLevel(GattProtectionLevel::Plain)
            .map_err(|e| e.to_string())?;

        let tx_result = service
            .CreateCharacteristicAsync(CHAT_TX_CHAR_UUID, &tx_params)
            .map_err(|e| format!("CreateCharacteristicAsync (TX) failed: {e}"))?
            .get()
            .map_err(|e| format!("Failed to create TX characteristic: {e}"))?;

        if tx_result.Error().map_err(|e| e.to_string())? != BluetoothError::Success {
            let _ = rx_char.RemoveWriteRequested(write_token);
            if let Ok(mut guard) = shared_write_tx.lock() {
                guard.take();
            }
            let _ = write_worker.join();
            return Err("Failed to initialize TX GATT characteristic".to_string());
        }
        let tx_char = tx_result.Characteristic().map_err(|e| e.to_string())?;

        let clients_counter = Arc::clone(&self.subscribed_clients);
        let mtu_counter = Arc::clone(&self.negotiated_mtu);
        let clients_token = tx_char
            .SubscribedClientsChanged(&TypedEventHandler::new(
                move |sender: &Option<GattLocalCharacteristic>, _args: &Option<IInspectable>| {
                    if let Some(ch) = sender {
                        if let Ok(clients) = ch.SubscribedClients() {
                            if let Ok(size) = clients.Size() {
                                clients_counter.store(size as usize, Ordering::SeqCst);
                            }
                            let mut min_mtu: Option<usize> = None;
                            for client in clients {
                                if let Ok(session) = client.Session() {
                                    if let Ok(pdu) = session.MaxPduSize() {
                                        let clamped = att_payload_from_max_pdu(pdu as usize);
                                        min_mtu = Some(match min_mtu {
                                            Some(cur) => cur.min(clamped),
                                            None => clamped,
                                        });
                                    }
                                }
                            }
                            mtu_counter.store(min_mtu.unwrap_or(20), Ordering::SeqCst);
                        }
                    }
                    Ok(())
                },
            ))
            .ok();

        // IsConnectable(true) + IsDiscoverable(true) instructs WinRT GattServiceProvider
        // to advertise CHAT_SERVICE_UUID (6E400001-B5A3-F393-E0A9-E50E24DCCA9E) in the BLE
        // advertising PDU without suppressing the service UUID with custom overrides.
        let adv_params =
            GattServiceProviderAdvertisingParameters::new().map_err(|e| e.to_string())?;
        adv_params.SetIsConnectable(true).map_err(|e| e.to_string())?;
        adv_params
            .SetIsDiscoverable(true)
            .map_err(|e| e.to_string())?;

        if let Err(e) = provider.StartAdvertisingWithParameters(&adv_params) {
            let _ = rx_char.RemoveWriteRequested(write_token);
            if let Some(tok) = clients_token {
                let _ = tx_char.RemoveSubscribedClientsChanged(tok);
            }
            if let Ok(mut guard) = shared_write_tx.lock() {
                guard.take();
            }
            let _ = write_worker.join();
            return Err(format!("StartAdvertisingWithParameters failed: {e}"));
        }

        let adv_publisher = match Self::start_manufacturer_publisher() {
            Ok(pub_inst) => Some(pub_inst),
            Err(err) => {
                println!(
                    "[BLE Peripheral] Manufacturer Specific Data (0xFFFF/BCHT) yayını başlatılamadı (devam ediliyor): {err}"
                );
                None
            }
        };

        let mut guard = self.state.lock().map_err(|_| "Peripheral lock poisoned")?;
        guard.provider = Some(provider);
        guard.adv_publisher = adv_publisher;
        guard.rx_characteristic = Some(rx_char);
        guard.tx_characteristic = Some(tx_char);
        guard.write_token = Some(write_token);
        guard.clients_token = clients_token;
        guard.write_tx = shared_write_tx;
        guard.write_worker = Some(write_worker);
        guard.advertising = true;

        println!(
            "[BLE Peripheral] GATT Server aktif (IsConnectable=true, IsDiscoverable=true, Protection=Plain, Mfg=0xFFFF/BCHT {}/{}B)",
            manufacturer_adv_pdu_len(),
            LEGACY_BLE_ADV_MAX_BYTES
        );

        Ok(())
    }

    fn start_manufacturer_publisher() -> Result<BluetoothLEAdvertisementPublisher, String> {
        let pdu_len = manufacturer_adv_pdu_len();
        if pdu_len > LEGACY_BLE_ADV_MAX_BYTES {
            return Err(format!(
                "Manufacturer advertising PDU ({pdu_len}B) exceeds legacy BLE limit ({LEGACY_BLE_ADV_MAX_BYTES}B)"
            ));
        }

        let writer = DataWriter::new().map_err(|e| format!("DataWriter::new failed: {e}"))?;
        writer
            .WriteBytes(CHAT_MANUFACTURER_MAGIC)
            .map_err(|e| format!("DataWriter::WriteBytes failed: {e}"))?;
        let buffer = writer
            .DetachBuffer()
            .map_err(|e| format!("DataWriter::DetachBuffer failed: {e}"))?;

        let mfg_data = BluetoothLEManufacturerData::new()
            .map_err(|e| format!("BluetoothLEManufacturerData::new failed: {e}"))?;
        mfg_data
            .SetCompanyId(CHAT_MANUFACTURER_ID)
            .map_err(|e| format!("SetCompanyId failed: {e}"))?;
        mfg_data
            .SetData(&buffer)
            .map_err(|e| format!("SetData failed: {e}"))?;

        let publisher = BluetoothLEAdvertisementPublisher::new()
            .map_err(|e| format!("BluetoothLEAdvertisementPublisher::new failed: {e}"))?;
        let _ = publisher.SetIsAnonymous(false);
        let _ = publisher.SetUseExtendedAdvertisement(false);
        publisher
            .Advertisement()
            .map_err(|e| format!("Advertisement() failed: {e}"))?
            .ManufacturerData()
            .map_err(|e| format!("ManufacturerData() failed: {e}"))?
            .Append(&mfg_data)
            .map_err(|e| format!("ManufacturerData::Append failed: {e}"))?;
        publisher
            .Start()
            .map_err(|e| format!("BluetoothLEAdvertisementPublisher::Start failed: {e}"))?;

        Ok(publisher)
    }

    /// Stops BLE peripheral advertising and clears active GATT provider handles.
    pub fn stop(&self) -> Result<(), String> {
        let worker = {
            let mut guard = self.state.lock().map_err(|_| "Peripheral lock poisoned")?;
            let write_token = guard.write_token.take();
            if let (Some(ref rx_char), Some(token)) = (&guard.rx_characteristic, write_token) {
                let _ = rx_char.RemoveWriteRequested(token);
            }
            let clients_token = guard.clients_token.take();
            if let (Some(ref tx_char), Some(token)) = (&guard.tx_characteristic, clients_token) {
                let _ = tx_char.RemoveSubscribedClientsChanged(token);
            }
            if let Some(pub_inst) = guard.adv_publisher.take() {
                let _ = pub_inst.Stop();
            }
            if let Some(ref provider) = guard.provider {
                let _ = provider.StopAdvertising();
            }
            guard.provider = None;
            guard.rx_characteristic = None;
            guard.tx_characteristic = None;
            guard.advertising = false;
            if let Ok(mut tx_guard) = guard.write_tx.lock() {
                tx_guard.take();
            }
            guard.write_worker.take()
        };

        if let Some(handle) = worker {
            let _ = handle.join();
        }

        self.subscribed_clients.store(0, Ordering::SeqCst);
        self.negotiated_mtu.store(20, Ordering::SeqCst);
        if let Ok(mut rx) = self.rx_buffer.lock() {
            rx.clear();
        }
        Ok(())
    }

    /// Sends a notification payload to subscribed central clients via the TX characteristic.
    pub fn notify(&self, data: &[u8]) -> Result<(), String> {
        let tx = {
            let guard = self.state.lock().map_err(|_| "Peripheral lock poisoned")?;
            guard
                .tx_characteristic
                .clone()
                .ok_or_else(|| "Peripheral GATT server is not started".to_string())?
        };

        let writer = DataWriter::new().map_err(|e| e.to_string())?;
        writer.WriteBytes(data).map_err(|e| e.to_string())?;
        let buffer = writer.DetachBuffer().map_err(|e| e.to_string())?;

        let results = tx
            .NotifyValueAsync(&buffer)
            .map_err(|e| format!("NotifyValueAsync failed: {e}"))?
            .get()
            .map_err(|e| format!("GATT notify failed: {e}"))?;

        let count = results
            .Size()
            .map_err(|e| format!("Failed to read GATT notify results: {e}"))?;
        if count == 0 {
            return Err("No subscribed BLE central clients to notify".to_string());
        }

        let mut any_success = false;
        let mut last_status = None;
        for res in results {
            if let Ok(status) = res.Status() {
                if status == GattCommunicationStatus::Success {
                    any_success = true;
                } else {
                    last_status = Some(status);
                }
            }
        }

        if !any_success {
            return Err(format!(
                "GATT notify failed for all {count} subscribed client(s) (last status: {last_status:?})"
            ));
        }

        Ok(())
    }

    /// Drains and returns all packets written to the RX characteristic, preserving packet boundaries.
    pub fn take_received(&self) -> Vec<Vec<u8>> {
        let mut buf = self.rx_buffer.lock().unwrap();
        std::mem::take(&mut *buf).into_iter().collect()
    }
}

impl Default for WindowsBlePeripheral {
    fn default() -> Self {
        Self::new()
    }
}
