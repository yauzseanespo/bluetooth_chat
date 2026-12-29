use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc as std_mpsc, Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use bluer::{AdapterEvent, Session};
use futures::StreamExt;
use tokio::sync::oneshot;

use crate::history::now_unix_ms;
use crate::sos::{SosPacket, SosSignalEvent, SOS_MANUFACTURER_ID};

struct SosRuntimeHandle {
    shutdown_tx: Option<oneshot::Sender<()>>,
    worker: Option<JoinHandle<()>>,
}

/// Passive Linux BLE SOS beacon listener backed by BlueZ (`bluer`).
pub struct LinuxSosListener {
    handle: Mutex<Option<SosRuntimeHandle>>,
    listening: Arc<AtomicBool>,
    signals: Arc<Mutex<HashMap<u16, SosSignalEvent>>>,
}

impl LinuxSosListener {
    pub fn new() -> Self {
        Self {
            handle: Mutex::new(None),
            listening: Arc::new(AtomicBool::new(false)),
            signals: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn is_listening(&self) -> bool {
        self.listening.load(Ordering::SeqCst)
    }

    pub fn start(&self) -> Result<(), String> {
        {
            let guard = self
                .handle
                .lock()
                .map_err(|_| "SOS listener lock poisoned".to_string())?;
            if guard.is_some() && self.is_listening() {
                return Ok(());
            }
        }

        let (ready_tx, ready_rx) = std_mpsc::channel::<Result<(), String>>();
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let listening = Arc::clone(&self.listening);
        let signals = Arc::clone(&self.signals);

        let worker = std::thread::Builder::new()
            .name("bluez-sos-listener".to_string())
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
                rt.block_on(Self::run_loop(ready_tx, shutdown_rx, listening, signals));
            })
            .map_err(|e| format!("Failed to spawn Linux SOS listener thread: {e}"))?;

        match ready_rx.recv() {
            Ok(Ok(())) => {
                let mut guard = self
                    .handle
                    .lock()
                    .map_err(|_| "SOS listener lock poisoned".to_string())?;
                *guard = Some(SosRuntimeHandle {
                    shutdown_tx: Some(shutdown_tx),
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
                Err("Linux SOS listener thread terminated during startup".to_string())
            }
        }
    }

    async fn run_loop(
        ready_tx: std_mpsc::Sender<Result<(), String>>,
        mut shutdown_rx: oneshot::Receiver<()>,
        listening: Arc<AtomicBool>,
        signals: Arc<Mutex<HashMap<u16, SosSignalEvent>>>,
    ) {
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
        let events = match adapter.discover_devices().await {
            Ok(ev) => ev,
            Err(e) => {
                let _ = ready_tx.send(Err(format!("BlueZ SOS taraması başlatılamadı: {e}")));
                return;
            }
        };

        listening.store(true, Ordering::SeqCst);
        let _ = ready_tx.send(Ok(()));

        let mut events = Box::pin(events);
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                evt = events.next() => {
                    if let Some(AdapterEvent::DeviceAdded(addr)) = evt {
                        Self::inspect_device(&adapter, addr, &signals).await;
                    }
                }
                _ = tick.tick() => {
                    if let Ok(addrs) = adapter.device_addresses().await {
                        for addr in addrs {
                            Self::inspect_device(&adapter, addr, &signals).await;
                        }
                    }
                }
            }
        }
        listening.store(false, Ordering::SeqCst);
    }

    async fn inspect_device(
        adapter: &bluer::Adapter,
        addr: bluer::Address,
        signals: &Arc<Mutex<HashMap<u16, SosSignalEvent>>>,
    ) {
        let Ok(dev) = adapter.device(addr) else {
            return;
        };
        let Ok(Some(mfg)) = dev.manufacturer_data().await else {
            return;
        };
        let Some(payload) = mfg.get(&SOS_MANUFACTURER_ID) else {
            return;
        };
        if let Ok(pkt) = SosPacket::decode(payload) {
            let rssi = dev.rssi().await.ok().flatten().unwrap_or(-127);
            let event = SosSignalEvent::from_packet(&pkt, rssi, addr.to_string(), now_unix_ms());
            if let Ok(mut map) = signals.lock() {
                map.insert(pkt.msg_id, event);
            }
        }
    }

    pub fn stop(&self) -> Result<(), String> {
        let handle = {
            let mut guard = self
                .handle
                .lock()
                .map_err(|_| "SOS listener lock poisoned".to_string())?;
            guard.take()
        };
        if let Some(mut rt) = handle {
            if let Some(tx) = rt.shutdown_tx.take() {
                let _ = tx.send(());
            }
            if let Some(worker) = rt.worker.take() {
                let _ = worker.join();
            }
        }
        self.listening.store(false, Ordering::SeqCst);
        Ok(())
    }

    pub fn signals(&self) -> Vec<SosSignalEvent> {
        let map = self.signals.lock().unwrap_or_else(|e| e.into_inner());
        let mut list: Vec<SosSignalEvent> = map.values().cloned().collect();
        list.sort_by_key(|a| std::cmp::Reverse(a.last_seen_ms));
        list
    }

    pub fn clear(&self) {
        self.signals
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }
}

impl Default for LinuxSosListener {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for LinuxSosListener {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}
