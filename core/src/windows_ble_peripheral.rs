use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use windows::core::{IInspectable, GUID};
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
/// Kept for the Windows scanner to detect Android peripherals and used as best-effort `ServiceData` payload.
pub const CHAT_MANUFACTURER_ID: u16 = 0xFFFF;
pub const CHAT_MANUFACTURER_MAGIC: &[u8; 4] = b"BCHT";

type WriteQueueItem = (GattWriteRequestedEventArgs, Deferral);

#[derive(Default)]
struct PeripheralState {
    provider: Option<GattServiceProvider>,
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

/// Evaluates GATT notification delivery results, returning `Err` if no clients are subscribed
/// or if zero clients succeeded (preserving status/protocol-error diagnostics).
pub(crate) fn evaluate_notify_results(
    total: usize,
    succeeded: usize,
    last_error: Option<&str>,
) -> Result<(), String> {
    if total == 0 {
        return Err("No subscribed BLE central clients to notify".to_string());
    }
    if succeeded == 0 {
        let detail = last_error.unwrap_or("unknown status");
        return Err(format!(
            "GATT notify failed for all {total} subscribed client(s) ({detail})"
        ));
    }
    Ok(())
}

/// Windows BLE GATT Server (Peripheral) for accepting incoming connections and writes.
pub struct WindowsBlePeripheral {
    state: Mutex<PeripheralState>,
    notify_lock: Mutex<()>,
    rx_buffer: Arc<Mutex<VecDeque<Vec<u8>>>>,
    subscribed_clients: Arc<AtomicUsize>,
    negotiated_mtu: Arc<AtomicUsize>,
}

impl WindowsBlePeripheral {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(PeripheralState::default()),
            notify_lock: Mutex::new(()),
            rx_buffer: Arc::new(Mutex::new(VecDeque::new())),
            subscribed_clients: Arc::new(AtomicUsize::new(0)),
            negotiated_mtu: Arc::new(AtomicUsize::new(20)),
        }
    }

    fn resync_subscribed_clients(
        ch: &GattLocalCharacteristic,
        clients_counter: &AtomicUsize,
        mtu_counter: &AtomicUsize,
    ) {
        match ch.SubscribedClients() {
            Ok(clients) => {
                let size = clients.Size().unwrap_or(0) as usize;
                clients_counter.store(size, Ordering::SeqCst);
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
            Err(_) => {
                clients_counter.store(0, Ordering::SeqCst);
                mtu_counter.store(20, Ordering::SeqCst);
            }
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
                        Self::resync_subscribed_clients(ch, &clients_counter, &mtu_counter);
                    }
                    Ok(())
                },
            ))
            .ok();

        // Advertise ONLY via GattServiceProvider with IsConnectable(true) + IsDiscoverable(true)
        // so clients see our connectable GATT address (never open a separate advertisement publisher,
        // which Windows emits from a non-connectable NRPA). Attach ServiceData = b"BCHT" best-effort
        // and retry once without ServiceData if the BLE driver rejects it.
        let build_adv_params = |with_service_data: bool| -> Result<(GattServiceProviderAdvertisingParameters, bool), String> {
            let params =
                GattServiceProviderAdvertisingParameters::new().map_err(|e| e.to_string())?;
            params.SetIsConnectable(true).map_err(|e| e.to_string())?;
            params.SetIsDiscoverable(true).map_err(|e| e.to_string())?;

            let mut service_data_set = false;
            if with_service_data {
                if let Ok(writer) = DataWriter::new() {
                    if writer.WriteBytes(CHAT_MANUFACTURER_MAGIC).is_ok() {
                        if let Ok(buffer) = writer.DetachBuffer() {
                            if params.SetServiceData(&buffer).is_ok() {
                                service_data_set = true;
                            }
                        }
                    }
                }
            }
            Ok((params, service_data_set))
        };

        let (adv_params, mut service_data_active) = build_adv_params(true)?;
        let start_res = match provider.StartAdvertisingWithParameters(&adv_params) {
            Ok(()) => Ok(()),
            Err(first_err) if service_data_active => {
                println!(
                    "[BLE Peripheral] ServiceData=BCHT ile reklam başarısız ({first_err}); ServiceData olmadan yeniden deneniyor."
                );
                service_data_active = false;
                let (fallback_params, _) = build_adv_params(false)?;
                provider.StartAdvertisingWithParameters(&fallback_params)
            }
            Err(e) => Err(e),
        };

        if let Err(e) = start_res {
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

        let mut guard = self.state.lock().map_err(|_| "Peripheral lock poisoned")?;
        guard.provider = Some(provider);
        guard.rx_characteristic = Some(rx_char);
        guard.tx_characteristic = Some(tx_char);
        guard.write_token = Some(write_token);
        guard.clients_token = clients_token;
        guard.write_tx = shared_write_tx;
        guard.write_worker = Some(write_worker);
        guard.advertising = true;

        let service_data_label = if service_data_active { "BCHT" } else { "yok" };
        println!(
            "[BLE Peripheral] GATT Server aktif (IsConnectable=true, IsDiscoverable=true, Protection=Plain, ServiceData={service_data_label}, ayrı publisher yok)"
        );

        Ok(())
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
    /// Serialized via `notify_lock` so multi-frame transfers await each notification before the next.
    pub fn notify(&self, data: &[u8]) -> Result<(), String> {
        let _notify_guard = self
            .notify_lock
            .lock()
            .map_err(|_| "Peripheral notify lock poisoned".to_string())?;

        let tx = {
            let guard = self.state.lock().map_err(|_| "Peripheral lock poisoned")?;
            if !guard.advertising {
                return Err("Peripheral GATT server is not started".to_string());
            }
            guard
                .tx_characteristic
                .clone()
                .ok_or_else(|| "Peripheral GATT server is not started".to_string())?
        };

        if self.subscribed_clients.load(Ordering::SeqCst) == 0 {
            return Err("No subscribed BLE central clients to notify".to_string());
        }

        let writer = DataWriter::new().map_err(|e| e.to_string())?;
        writer.WriteBytes(data).map_err(|e| e.to_string())?;
        let buffer = writer.DetachBuffer().map_err(|e| e.to_string())?;

        let results = match tx
            .NotifyValueAsync(&buffer)
            .map_err(|e| format!("NotifyValueAsync failed: {e}"))
            .and_then(|op| op.get().map_err(|e| format!("GATT notify failed: {e}")))
        {
            Ok(res) => res,
            Err(err) => {
                Self::resync_subscribed_clients(
                    &tx,
                    &self.subscribed_clients,
                    &self.negotiated_mtu,
                );
                return Err(err);
            }
        };

        let count = match results.Size() {
            Ok(c) => c as usize,
            Err(e) => {
                Self::resync_subscribed_clients(
                    &tx,
                    &self.subscribed_clients,
                    &self.negotiated_mtu,
                );
                return Err(format!("Failed to read GATT notify results: {e}"));
            }
        };

        let mut succeeded = 0usize;
        let mut last_error: Option<String> = None;
        for res in results {
            match res.Status() {
                Ok(GattCommunicationStatus::Success) => {
                    succeeded += 1;
                }
                Ok(status) => {
                    let protocol_error = res.ProtocolError().ok().and_then(|r| r.Value().ok());
                    last_error = Some(format!(
                        "status={status:?}, protocol_error={protocol_error:?}"
                    ));
                }
                Err(e) => {
                    last_error = Some(format!("status_read_error={e}"));
                }
            }
        }

        if count == 0 || succeeded == 0 {
            Self::resync_subscribed_clients(&tx, &self.subscribed_clients, &self.negotiated_mtu);
        }

        evaluate_notify_results(count, succeeded, last_error.as_deref())
    }

    /// Drains and returns all packets written to the RX characteristic, preserving packet boundaries.
    pub fn take_received(&self) -> Vec<Vec<u8>> {
        let mut buf = self.rx_buffer.lock().unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut *buf).into_iter().collect()
    }
}

impl Default for WindowsBlePeripheral {
    fn default() -> Self {
        Self::new()
    }
}
