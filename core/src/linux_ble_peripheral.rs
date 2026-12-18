use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc as std_mpsc, Arc, Mutex};
use std::thread::JoinHandle;

use bluer::adv::{Advertisement, Type as AdvType};
use bluer::gatt::local::{
    Application, Characteristic, CharacteristicNotify, CharacteristicNotifyMethod,
    CharacteristicNotifier, CharacteristicRead, CharacteristicWrite, CharacteristicWriteMethod,
    Service,
};
use bluer::Session;
use futures::FutureExt;
use tokio::sync::{mpsc as tokio_mpsc, oneshot};

use crate::bluetooth::{
    att_payload_from_max_pdu, evaluate_notify_results, CHAT_MANUFACTURER_ID,
    CHAT_MANUFACTURER_MAGIC,
};
use crate::linux_ble::{CHAT_RX_CHAR_UUID, CHAT_SERVICE_UUID, CHAT_TX_CHAR_UUID};

type NotifyCmd = (Vec<u8>, std_mpsc::Sender<Result<(), String>>);

struct PeripheralShared {
    rx_buffer: Arc<Mutex<VecDeque<Vec<u8>>>>,
    advertising: Arc<AtomicBool>,
    subscribed_clients: Arc<AtomicUsize>,
    negotiated_mtu: Arc<AtomicUsize>,
}

struct PeripheralRuntimeHandle {
    shutdown_tx: Option<oneshot::Sender<()>>,
    notify_tx: tokio_mpsc::UnboundedSender<NotifyCmd>,
    worker: Option<JoinHandle<()>>,
}

/// Linux BLE GATT Server (Peripheral) backed by BlueZ over D-Bus (`bluer`).
pub struct LinuxBlePeripheral {
    state: Mutex<Option<PeripheralRuntimeHandle>>,
    notify_lock: Mutex<()>,
    rx_buffer: Arc<Mutex<VecDeque<Vec<u8>>>>,
    advertising: Arc<AtomicBool>,
    subscribed_clients: Arc<AtomicUsize>,
    negotiated_mtu: Arc<AtomicUsize>,
}

impl LinuxBlePeripheral {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(None),
            notify_lock: Mutex::new(()),
            rx_buffer: Arc::new(Mutex::new(VecDeque::new())),
            advertising: Arc::new(AtomicBool::new(false)),
            subscribed_clients: Arc::new(AtomicUsize::new(0)),
            negotiated_mtu: Arc::new(AtomicUsize::new(20)),
        }
    }

    pub fn is_advertising(&self) -> bool {
        self.advertising.load(Ordering::SeqCst)
    }

    pub fn subscribed_client_count(&self) -> usize {
        self.subscribed_clients.load(Ordering::SeqCst)
    }

    pub fn negotiated_mtu(&self) -> usize {
        self.negotiated_mtu.load(Ordering::SeqCst)
    }

    /// Starts the BlueZ GATT Server and BLE Peripheral advertisement on an isolated runtime thread.
    pub fn start(&self) -> Result<(), String> {
        {
            let guard = self
                .state
                .lock()
                .map_err(|_| "Peripheral lock poisoned".to_string())?;
            if guard.is_some() && self.is_advertising() {
                return Ok(());
            }
        }

        let (ready_tx, ready_rx) = std_mpsc::channel::<Result<(), String>>();
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let (notify_tx, notify_rx) = tokio_mpsc::unbounded_channel::<NotifyCmd>();

        let shared = PeripheralShared {
            rx_buffer: Arc::clone(&self.rx_buffer),
            advertising: Arc::clone(&self.advertising),
            subscribed_clients: Arc::clone(&self.subscribed_clients),
            negotiated_mtu: Arc::clone(&self.negotiated_mtu),
        };

        let worker = std::thread::Builder::new()
            .name("bluez-peripheral".to_string())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        let _ = ready_tx.send(Err(format!("Tokio runtime error: {e}")));
                        return;
                    }
                };

                rt.block_on(Self::run_peripheral_loop(
                    ready_tx,
                    shutdown_rx,
                    notify_rx,
                    shared,
                ));
            })
            .map_err(|e| format!("Failed to spawn BlueZ peripheral thread: {e}"))?;

        match ready_rx.recv() {
            Ok(Ok(())) => {
                let mut guard = self
                    .state
                    .lock()
                    .map_err(|_| "Peripheral lock poisoned".to_string())?;
                *guard = Some(PeripheralRuntimeHandle {
                    shutdown_tx: Some(shutdown_tx),
                    notify_tx,
                    worker: Some(worker),
                });
                Ok(())
            }
            Ok(Err(err)) => {
                let _ = worker.join();
                Err(err)
            }
            Err(_) => {
                let _ = worker.join();
                Err("BlueZ peripheral thread terminated before startup completed".to_string())
            }
        }
    }

    async fn run_peripheral_loop(
        ready_tx: std_mpsc::Sender<Result<(), String>>,
        mut shutdown_rx: oneshot::Receiver<()>,
        mut notify_rx: tokio_mpsc::UnboundedReceiver<NotifyCmd>,
        shared: PeripheralShared,
    ) {
        let PeripheralShared {
            rx_buffer,
            advertising,
            subscribed_clients,
            negotiated_mtu,
        } = shared;
        let session = match Session::new().await {
            Ok(s) => s,
            Err(e) => {
                let _ = ready_tx.send(Err(format!("BlueZ D-Bus oturumu açılamadı: {e}")));
                return;
            }
        };
        let adapter = match session.default_adapter().await {
            Ok(a) => a,
            Err(e) => {
                let _ = ready_tx.send(Err(format!(
                    "Varsayılan Linux Bluetooth adaptörü bulunamadı: {e}"
                )));
                return;
            }
        };
        if let Err(e) = adapter.set_powered(true).await {
            let _ = ready_tx.send(Err(format!("Bluetooth adaptörü açılamadı: {e}")));
            return;
        }

        let notifiers: Arc<tokio::sync::Mutex<Vec<CharacteristicNotifier>>> =
            Arc::new(tokio::sync::Mutex::new(Vec::new()));

        let rx_buf_cb = Arc::clone(&rx_buffer);
        let mtu_write_cb = Arc::clone(&negotiated_mtu);
        let rx_char = Characteristic {
            uuid: CHAT_RX_CHAR_UUID,
            write: Some(CharacteristicWrite {
                write: true,
                write_without_response: true,
                method: CharacteristicWriteMethod::Fun(Box::new(move |value, req| {
                    let rx_buf = Arc::clone(&rx_buf_cb);
                    let mtu_ref = Arc::clone(&mtu_write_cb);
                    async move {
                        if req.mtu > 0 {
                            mtu_ref.store(
                                att_payload_from_max_pdu(req.mtu as usize),
                                Ordering::SeqCst,
                            );
                        }
                        if !value.is_empty() {
                            rx_buf
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .push_back(value);
                        }
                        Ok(())
                    }
                    .boxed()
                })),
                ..Default::default()
            }),
            ..Default::default()
        };

        let notifiers_cb = Arc::clone(&notifiers);
        let clients_cb = Arc::clone(&subscribed_clients);
        let mtu_notify_cb = Arc::clone(&negotiated_mtu);
        let tx_char = Characteristic {
            uuid: CHAT_TX_CHAR_UUID,
            read: Some(CharacteristicRead {
                read: true,
                fun: Box::new(|_req| async move { Ok(Vec::new()) }.boxed()),
                ..Default::default()
            }),
            notify: Some(CharacteristicNotify {
                notify: true,
                indicate: false,
                method: CharacteristicNotifyMethod::Fun(Box::new(move |notifier| {
                    let list = Arc::clone(&notifiers_cb);
                    let counter = Arc::clone(&clients_cb);
                    let mtu_ref = Arc::clone(&mtu_notify_cb);
                    async move {
                        let stopped = notifier.stopped();
                        {
                            let mut guard = list.lock().await;
                            guard.retain(|n| !n.is_stopped());
                            guard.push(notifier);
                            counter.store(guard.len(), Ordering::SeqCst);
                        }
                        let list_cleanup = Arc::clone(&list);
                        let counter_cleanup = Arc::clone(&counter);
                        let mtu_cleanup = Arc::clone(&mtu_ref);
                        tokio::spawn(async move {
                            stopped.await;
                            let mut guard = list_cleanup.lock().await;
                            guard.retain(|n| !n.is_stopped());
                            let remaining = guard.len();
                            counter_cleanup.store(remaining, Ordering::SeqCst);
                            if remaining == 0 {
                                mtu_cleanup.store(20, Ordering::SeqCst);
                            }
                        });
                    }
                    .boxed()
                })),
                ..Default::default()
            }),
            ..Default::default()
        };

        let app = Application {
            services: vec![Service {
                uuid: CHAT_SERVICE_UUID,
                primary: true,
                characteristics: vec![rx_char, tx_char],
                ..Default::default()
            }],
            ..Default::default()
        };

        let app_handle = match adapter.serve_gatt_application(app).await {
            Ok(h) => h,
            Err(e) => {
                let _ = ready_tx.send(Err(format!("BlueZ GATT sunucusu başlatılamadı: {e}")));
                return;
            }
        };

        // Advertise CHAT_SERVICE_UUID + ManufacturerData (0xFFFF/BCHT) + ServiceData.
        // Fall back to Service UUID only if the adapter enforces a tight 31B legacy PDU budget.
        let mut service_uuids = BTreeSet::new();
        service_uuids.insert(CHAT_SERVICE_UUID);

        let mut manufacturer_data = BTreeMap::new();
        manufacturer_data.insert(CHAT_MANUFACTURER_ID, CHAT_MANUFACTURER_MAGIC.to_vec());

        let rich_adv = Advertisement {
            advertisement_type: AdvType::Peripheral,
            service_uuids: service_uuids.clone(),
            manufacturer_data,
            discoverable: Some(true),
            ..Default::default()
        };

        let adv_handle = match adapter.advertise(rich_adv).await {
            Ok(h) => h,
            Err(first_err) => {
                println!(
                    "[BLE Peripheral/Linux] Zengin reklam başarısız ({first_err}); yalnızca Service UUID ile yeniden deneniyor."
                );
                let minimal_adv = Advertisement {
                    advertisement_type: AdvType::Peripheral,
                    service_uuids,
                    discoverable: Some(true),
                    ..Default::default()
                };
                match adapter.advertise(minimal_adv).await {
                    Ok(h) => h,
                    Err(e) => {
                        drop(app_handle);
                        let _ = ready_tx.send(Err(format!(
                            "BlueZ LE Peripheral yayını başlatılamadı: {e}"
                        )));
                        return;
                    }
                }
            }
        };

        advertising.store(true, Ordering::SeqCst);
        println!("[BLE Peripheral/Linux] BlueZ GATT Server aktif (Peripheral, Discoverable=true)");
        let _ = ready_tx.send(Ok(()));

        loop {
            tokio::select! {
                _ = &mut shutdown_rx => {
                    break;
                }
                cmd = notify_rx.recv() => {
                    let Some((payload, reply_tx)) = cmd else {
                        break;
                    };
                    let result = Self::dispatch_notify(
                        &notifiers,
                        &subscribed_clients,
                        &negotiated_mtu,
                        payload,
                    ).await;
                    let _ = reply_tx.send(result);
                }
            }
        }

        drop(adv_handle);
        drop(app_handle);
        advertising.store(false, Ordering::SeqCst);
        subscribed_clients.store(0, Ordering::SeqCst);
        negotiated_mtu.store(20, Ordering::SeqCst);
    }

    async fn dispatch_notify(
        notifiers: &Arc<tokio::sync::Mutex<Vec<CharacteristicNotifier>>>,
        subscribed_clients: &Arc<AtomicUsize>,
        negotiated_mtu: &Arc<AtomicUsize>,
        payload: Vec<u8>,
    ) -> Result<(), String> {
        let mut guard = notifiers.lock().await;
        guard.retain(|n| !n.is_stopped());

        let total = guard.len();
        if total == 0 {
            subscribed_clients.store(0, Ordering::SeqCst);
            negotiated_mtu.store(20, Ordering::SeqCst);
            return evaluate_notify_results(0, 0, None);
        }

        let mut succeeded = 0usize;
        let mut last_error: Option<String> = None;
        let mut keep_flags: Vec<bool> = Vec::with_capacity(total);

        for notifier in guard.iter_mut() {
            match notifier.notify(payload.clone()).await {
                Ok(()) => {
                    succeeded += 1;
                    keep_flags.push(!notifier.is_stopped());
                }
                Err(e) => {
                    last_error = Some(e.to_string());
                    keep_flags.push(false);
                }
            }
        }

        let mut idx = 0usize;
        guard.retain(|_| {
            let keep = keep_flags.get(idx).copied().unwrap_or(false);
            idx += 1;
            keep
        });

        let remaining = guard.len();
        subscribed_clients.store(remaining, Ordering::SeqCst);
        if remaining == 0 {
            negotiated_mtu.store(20, Ordering::SeqCst);
        }

        evaluate_notify_results(total, succeeded, last_error.as_deref())
    }

    /// Stops BLE peripheral advertising and shuts down the BlueZ GATT server cleanly.
    pub fn stop(&self) -> Result<(), String> {
        let handle = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| "Peripheral lock poisoned".to_string())?;
            guard.take()
        };

        if let Some(mut runtime) = handle {
            if let Some(tx) = runtime.shutdown_tx.take() {
                let _ = tx.send(());
            }
            if let Some(worker) = runtime.worker.take() {
                let _ = worker.join();
            }
        }

        self.advertising.store(false, Ordering::SeqCst);
        self.subscribed_clients.store(0, Ordering::SeqCst);
        self.negotiated_mtu.store(20, Ordering::SeqCst);
        self.rx_buffer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        Ok(())
    }

    /// Sends a notification payload sequentially to all subscribed central clients.
    pub fn notify(&self, data: &[u8]) -> Result<(), String> {
        let _notify_guard = self
            .notify_lock
            .lock()
            .map_err(|_| "Peripheral notify lock poisoned".to_string())?;

        if !self.is_advertising() {
            return Err("Peripheral GATT server is not started".to_string());
        }
        if self.subscribed_client_count() == 0 {
            return Err("No subscribed BLE central clients to notify".to_string());
        }

        let notify_tx = {
            let guard = self
                .state
                .lock()
                .map_err(|_| "Peripheral lock poisoned".to_string())?;
            guard
                .as_ref()
                .map(|h| h.notify_tx.clone())
                .ok_or_else(|| "Peripheral GATT server is not started".to_string())?
        };

        let (reply_tx, reply_rx) = std_mpsc::channel::<Result<(), String>>();
        notify_tx
            .send((data.to_vec(), reply_tx))
            .map_err(|_| "BlueZ peripheral runtime is no longer running".to_string())?;

        reply_rx
            .recv()
            .map_err(|_| "BlueZ peripheral notify response channel closed".to_string())?
    }

    /// Drains and returns all packets written to the RX characteristic, preserving packet boundaries.
    pub fn take_received(&self) -> Vec<Vec<u8>> {
        let mut buf = self.rx_buffer.lock().unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut *buf).into_iter().collect()
    }
}

impl Default for LinuxBlePeripheral {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for LinuxBlePeripheral {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}
