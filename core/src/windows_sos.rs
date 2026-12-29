use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use windows::Devices::Bluetooth::Advertisement::{
    BluetoothLEAdvertisementReceivedEventArgs, BluetoothLEAdvertisementWatcher,
    BluetoothLEScanningMode,
};
use windows::Foundation::{EventRegistrationToken, TypedEventHandler};
use windows::Storage::Streams::DataReader;

use crate::history::now_unix_ms;
use crate::sos::{SosPacket, SosSignalEvent, SOS_MANUFACTURER_ID};

struct WatcherHandle {
    watcher: BluetoothLEAdvertisementWatcher,
    token: EventRegistrationToken,
}

/// Passive Windows BLE SOS beacon listener using `BluetoothLEAdvertisementWatcher`
/// (connectionless, captures `0xFFFF` + `SOS1` Manufacturer Specific Data).
pub struct WindowsSosListener {
    handle: Mutex<Option<WatcherHandle>>,
    listening: Arc<AtomicBool>,
    signals: Arc<Mutex<HashMap<u16, SosSignalEvent>>>,
}

impl WindowsSosListener {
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

    /// Starts passive BLE advertisement watching for `0xFFFF` + `SOS1` beacons.
    pub fn start(&self) -> Result<(), String> {
        let mut guard = self
            .handle
            .lock()
            .map_err(|_| "SOS listener lock poisoned".to_string())?;
        if guard.is_some() && self.is_listening() {
            return Ok(());
        }

        let watcher = BluetoothLEAdvertisementWatcher::new()
            .map_err(|e| format!("BluetoothLEAdvertisementWatcher::new failed: {e}"))?;
        watcher
            .SetScanningMode(BluetoothLEScanningMode::Passive)
            .map_err(|e| format!("SetScanningMode(Passive) failed: {e}"))?;

        let signals_ref = Arc::clone(&self.signals);
        let handler = TypedEventHandler::new(
            move |_w: &Option<BluetoothLEAdvertisementWatcher>,
                  args: &Option<BluetoothLEAdvertisementReceivedEventArgs>| {
                if let Some(args) = args {
                    let rssi = args.RawSignalStrengthInDBm().unwrap_or(-127);
                    let addr = args.BluetoothAddress().unwrap_or(0);
                    let source_address = Self::format_address(addr);
                    if let Ok(adv) = args.Advertisement() {
                        if let Ok(mfg_list) = adv.ManufacturerData() {
                            for item in mfg_list {
                                if item.CompanyId().ok() != Some(SOS_MANUFACTURER_ID) {
                                    continue;
                                }
                                let Ok(buf) = item.Data() else {
                                    continue;
                                };
                                let Ok(reader) = DataReader::FromBuffer(&buf) else {
                                    continue;
                                };
                                let len = reader.UnconsumedBufferLength().unwrap_or(0) as usize;
                                if len == 0 || len > 31 {
                                    continue;
                                }
                                let mut bytes = vec![0u8; len];
                                if reader.ReadBytes(&mut bytes).is_err() {
                                    continue;
                                }
                                if let Ok(pkt) = SosPacket::decode(&bytes) {
                                    let event = SosSignalEvent::from_packet(
                                        &pkt,
                                        rssi,
                                        source_address.clone(),
                                        now_unix_ms(),
                                    );
                                    if let Ok(mut map) = signals_ref.lock() {
                                        map.insert(pkt.msg_id, event);
                                    }
                                }
                            }
                        }
                    }
                }
                Ok(())
            },
        );

        let token = watcher
            .Received(&handler)
            .map_err(|e| format!("Watcher::Received failed: {e}"))?;
        if let Err(e) = watcher.Start() {
            let _ = watcher.RemoveReceived(token);
            return Err(format!("SOS watcher start failed: {e}"));
        }

        *guard = Some(WatcherHandle { watcher, token });
        self.listening.store(true, Ordering::SeqCst);
        Ok(())
    }

    /// Stops passive SOS listening cleanly.
    pub fn stop(&self) -> Result<(), String> {
        let mut guard = self
            .handle
            .lock()
            .map_err(|_| "SOS listener lock poisoned".to_string())?;
        if let Some(h) = guard.take() {
            let _ = h.watcher.Stop();
            let _ = h.watcher.RemoveReceived(h.token);
        }
        self.listening.store(false, Ordering::SeqCst);
        Ok(())
    }

    /// Returns all captured SOS signals ordered most-recent first.
    pub fn signals(&self) -> Vec<SosSignalEvent> {
        let map = self.signals.lock().unwrap_or_else(|e| e.into_inner());
        let mut list: Vec<SosSignalEvent> = map.values().cloned().collect();
        list.sort_by_key(|a| std::cmp::Reverse(a.last_seen_ms));
        list
    }

    /// Clears captured SOS signals.
    pub fn clear(&self) {
        self.signals
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }
}

impl Default for WindowsSosListener {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for WindowsSosListener {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}
