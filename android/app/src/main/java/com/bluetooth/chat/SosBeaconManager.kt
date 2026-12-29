package com.bluetooth.chat

import android.Manifest
import android.annotation.SuppressLint
import android.bluetooth.BluetoothManager
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.bluetooth.le.BluetoothLeAdvertiser
import android.bluetooth.le.BluetoothLeScanner
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.location.Location
import android.location.LocationManager
import android.media.AudioManager
import android.media.ToneGenerator
import android.os.BatteryManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.VibrationEffect
import android.os.Vibrator
import android.os.VibratorManager
import android.util.Log
import androidx.core.content.ContextCompat
import java.security.SecureRandom

data class SosSignalItem(
    val packet: SosProtocol.SosPacket,
    val rssi: Int,
    val sourceAddress: String,
    val lastSeenMs: Long,
    val isOwn: Boolean
)

data class SosUiState(
    val isBroadcasting: Boolean,
    val isRadarActive: Boolean,
    val isRelaying: Boolean,
    val activeRelayMsgId: Int?,
    val ownPacket: SosProtocol.SosPacket?,
    val relayedCount: Int,
    val batteryPercent: Int,
    val alarmEnabled: Boolean,
    val statusBanner: String,
    val signals: List<SosSignalItem>
)

/**
 * Connectionless BLE SOS Beacon broadcaster, passive radar, and cellular mesh relay.
 * Uses zero GATT connections and zero encryption handshakes for maximum range and battery life.
 */
object SosBeaconManager {

    interface Listener {
        fun onSosStateChanged(state: SosUiState)
    }

    private const val LOG_TAG = "BtChatSos"
    private const val RELAY_DURATION_MS = 5_000L
    private const val MAX_PENDING_RELAYS = 8

    private lateinit var appContext: Context
    @Volatile
    private var initialized = false
    private val mainHandler = Handler(Looper.getMainLooper())
    private val rng = SecureRandom()
    private val lock = Any()

    @Volatile
    private var listener: Listener? = null

    private var advertiser: BluetoothLeAdvertiser? = null
    private var activeAdvCallback: AdvertiseCallback? = null
    private var scanner: BluetoothLeScanner? = null
    private var activeScanCallback: ScanCallback? = null

    private var isBroadcastingOwn = false
    private var ownActivePacket: SosProtocol.SosPacket? = null
    private var isRadarActive = false
    private var activeRelayPacket: SosProtocol.SosPacket? = null
    private var relayFinishRunnable: Runnable? = null
    private val relayQueue = ArrayDeque<SosProtocol.SosPacket>()
    private var relayedCount = 0
    @Volatile
    private var alarmEnabled = true
    private var statusBanner: String = "SOS modu kapalı"

    private val seenCache = SosProtocol.SosSeenCache(SosProtocol.SOS_SEEN_CAPACITY)
    private val alertedSignalIds = HashSet<Int>()
    private val receivedSignals = LinkedHashMap<Int, SosSignalItem>()

    @Synchronized
    fun init(context: Context) {
        if (initialized) return
        appContext = context.applicationContext
        initialized = true
    }

    fun attachListener(l: Listener) {
        listener = l
        notifyUi()
    }

    fun detachListener(l: Listener) {
        if (listener === l) {
            listener = null
        }
    }

    fun readBatteryPercent(): Int {
        if (!initialized) return 0
        try {
            val bm = appContext.getSystemService(Context.BATTERY_SERVICE) as? BatteryManager
            val prop = bm?.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY) ?: -1
            if (prop in 0..100) return prop
        } catch (_: Exception) {
        }
        try {
            val intent = appContext.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
            if (intent != null) {
                val level = intent.getIntExtra(BatteryManager.EXTRA_LEVEL, -1)
                val scale = intent.getIntExtra(BatteryManager.EXTRA_SCALE, -1)
                if (level >= 0 && scale > 0) {
                    return ((level * 100) / scale).coerceIn(0, 100)
                }
            }
        } catch (_: Exception) {
        }
        return 0
    }

    fun setAlarmEnabled(enabled: Boolean) {
        alarmEnabled = enabled
        notifyUi()
    }

    @SuppressLint("MissingPermission")
    fun readBestLastKnownLocation(): SosProtocol.SosLocation? {
        if (!initialized) return null
        val hasFine = ContextCompat.checkSelfPermission(
            appContext,
            Manifest.permission.ACCESS_FINE_LOCATION
        ) == PackageManager.PERMISSION_GRANTED
        val hasCoarse = ContextCompat.checkSelfPermission(
            appContext,
            Manifest.permission.ACCESS_COARSE_LOCATION
        ) == PackageManager.PERMISSION_GRANTED
        if (!hasFine && !hasCoarse) return null

        val lm = appContext.getSystemService(Context.LOCATION_SERVICE) as? LocationManager
            ?: return null
        val providers = listOf(
            LocationManager.GPS_PROVIDER,
            LocationManager.NETWORK_PROVIDER,
            LocationManager.PASSIVE_PROVIDER
        )
        var best: Location? = null
        for (provider in providers) {
            try {
                val loc = lm.getLastKnownLocation(provider) ?: continue
                if (best == null || loc.time > best.time) {
                    best = loc
                }
            } catch (_: Exception) {
            }
        }
        val chosen = best ?: return null
        val sosLoc = SosProtocol.SosLocation(chosen.latitude, chosen.longitude)
        return sosLoc.takeIf { it.isValid() }
    }

    @SuppressLint("MissingPermission")
    private fun triggerEmergencyAlert() {
        if (!initialized || !alarmEnabled) return
        try {
            val vibrator: Vibrator? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                val vm = appContext.getSystemService(Context.VIBRATOR_MANAGER_SERVICE) as? VibratorManager
                vm?.defaultVibrator
            } else {
                @Suppress("DEPRECATION")
                appContext.getSystemService(Context.VIBRATOR_SERVICE) as? Vibrator
            }
            val pattern = longArrayOf(0L, 180L, 120L, 180L, 120L, 260L)
            vibrator?.vibrate(VibrationEffect.createWaveform(pattern, -1))
        } catch (e: Exception) {
            Log.w(LOG_TAG, "[SOS-ALERT] vibrate failed: ${e.message}")
        }
        try {
            val tg = ToneGenerator(AudioManager.STREAM_ALARM, 90)
            tg.startTone(ToneGenerator.TONE_CDMA_EMERGENCY_RINGBACK, 450)
            mainHandler.postDelayed({
                try {
                    tg.release()
                } catch (_: Exception) {
                }
            }, 600L)
        } catch (e: Exception) {
            Log.w(LOG_TAG, "[SOS-ALERT] tone failed: ${e.message}")
        }
    }

    fun snapshotState(): SosUiState {
        val battery = readBatteryPercent()
        return synchronized(lock) {
            val sorted = receivedSignals.values
                .sortedByDescending { it.lastSeenMs }
                .toList()
            SosUiState(
                isBroadcasting = isBroadcastingOwn,
                isRadarActive = isRadarActive,
                isRelaying = activeRelayPacket != null,
                activeRelayMsgId = activeRelayPacket?.msgId,
                ownPacket = ownActivePacket,
                relayedCount = relayedCount,
                batteryPercent = battery,
                alarmEnabled = alarmEnabled,
                statusBanner = statusBanner,
                signals = sorted
            )
        }
    }

    private fun notifyUi() {
        val snap = snapshotState()
        if (initialized) {
            BleForegroundService.sync(appContext)
        }
        mainHandler.post {
            listener?.onSosStateChanged(snap)
        }
    }

    @SuppressLint("MissingPermission")
    private fun stopCurrentAdvertisingLocked() {
        val cb = activeAdvCallback
        if (cb != null) {
            try {
                advertiser?.stopAdvertising(cb)
            } catch (_: Exception) {
            }
        }
        activeAdvCallback = null
        advertiser = null
    }

    @SuppressLint("MissingPermission")
    private fun startRawAdvertiseLocked(packet: SosProtocol.SosPacket, isRelay: Boolean): Boolean {
        val manager = appContext.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
        val bleAdv = manager?.adapter?.bluetoothLeAdvertiser
        if (bleAdv == null) {
            statusBanner = "Hata: Bu cihaz BLE SOS yayınını desteklemiyor veya Bluetooth kapalı."
            return false
        }

        stopCurrentAdvertisingLocked()

        val payload = SosProtocol.encode(packet)
        val settings = AdvertiseSettings.Builder()
            .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_LOW_POWER)
            .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_HIGH)
            .setConnectable(false)
            .setTimeout(0)
            .build()
        val data = AdvertiseData.Builder()
            .setIncludeDeviceName(false)
            .setIncludeTxPowerLevel(false)
            .addManufacturerData(SosProtocol.SOS_MANUFACTURER_ID, payload)
            .build()

        val cb = object : AdvertiseCallback() {
            override fun onStartSuccess(settingsInEffect: AdvertiseSettings?) {
                Log.d(
                    LOG_TAG,
                    "[SOS-ADV] started (relay=$isRelay, msgId=${packet.msgId}, ttl=${packet.ttl}, bytes=${payload.size})"
                )
            }

            override fun onStartFailure(errorCode: Int) {
                Log.w(LOG_TAG, "[SOS-ADV] failed code=$errorCode (relay=$isRelay, bytes=${payload.size})")
                synchronized(lock) {
                    if (activeAdvCallback === this) {
                        activeAdvCallback = null
                        advertiser = null
                        if (!isRelay) {
                            isBroadcastingOwn = false
                            ownActivePacket = null
                        } else {
                            activeRelayPacket = null
                        }
                        statusBanner = "SOS yayını başlatılamadı (hata kodu=$errorCode)"
                    }
                }
                notifyUi()
            }
        }

        advertiser = bleAdv
        activeAdvCallback = cb
        return try {
            bleAdv.startAdvertising(settings, data, cb)
            true
        } catch (e: Exception) {
            Log.w(LOG_TAG, "[SOS-ADV] startAdvertising threw: ${e.message}")
            activeAdvCallback = null
            advertiser = null
            statusBanner = "SOS yayını başlatılamadı: ${e.message}"
            false
        }
    }

    /**
     * Stops active GATT operations and starts a connectionless low-power high-TX SOS beacon.
     * When `includeGps` is true and a valid offline GPS fix is available, emits `SOS2` (6B GPS + 9B note);
     * otherwise falls back cleanly to `SOS1` (15B note).
     */
    @SuppressLint("MissingPermission")
    fun startSosBroadcast(statusFlags: Int, rawNote: String, includeGps: Boolean = false) {
        // Halt active GATT chat/peripheral operations so the radio is dedicated to emergency SOS.
        BleSessionManager.stopPeripheral(silent = true)
        BleSessionManager.disconnect(silent = true)

        val battery = readBatteryPercent()
        val gpsLoc = if (includeGps) readBestLastKnownLocation() else null
        val maxNoteBytes = if (gpsLoc != null) {
            SosProtocol.SOS2_MAX_NOTE_BYTES
        } else {
            SosProtocol.SOS_MAX_NOTE_BYTES
        }
        val msgId = 1 + rng.nextInt(65534)
        val packet = SosProtocol.SosPacket(
            msgId = msgId,
            ttl = SosProtocol.SOS_DEFAULT_TTL,
            statusFlags = if (statusFlags == 0) SosProtocol.FLAG_TRAPPED else statusFlags,
            battery = battery,
            note = SosProtocol.truncateUtf8String(rawNote, maxNoteBytes),
            location = gpsLoc
        )
        seenCache.registerOwn(msgId)

        val protoTag = if (gpsLoc != null) "SOS2 GPS (${gpsLoc.formatCoords()})" else if (includeGps) "SOS1 (GPS yok)" else "SOS1"
        val lowBatTag = if (battery in 1..15) " • Düşük pil modu" else ""

        synchronized(lock) {
            ownActivePacket = packet
            isBroadcastingOwn = true
            // Only start broadcasting immediately if not mid-relay; otherwise relay restores it on completion.
            if (activeRelayPacket == null) {
                val started = startRawAdvertiseLocked(packet, isRelay = false)
                if (started) {
                    statusBanner = "🆘 $protoTag YAYINI AKTİF (ID=#$msgId, Pil=%$battery, TTL=${packet.ttl})$lowBatTag"
                } else {
                    isBroadcastingOwn = false
                    ownActivePacket = null
                }
            } else {
                statusBanner = "🆘 $protoTag aktif — mevcut mesh aktarımı bitince yayına geçecek"
            }
        }
        BleSessionManager.appendDebugLog(
            "[SOS] Yayın başlatıldı: $protoTag id=#$msgId flags=0x${packet.statusFlags.toString(16)} bat=%$battery note='${packet.note}'"
        )
        notifyUi()
    }

    @SuppressLint("MissingPermission")
    fun stopSosBroadcast() {
        synchronized(lock) {
            isBroadcastingOwn = false
            ownActivePacket = null
            if (activeRelayPacket == null) {
                stopCurrentAdvertisingLocked()
                statusBanner = if (isRadarActive) {
                    "📡 SOS Radarı aktif (pasif dinleme + mesh relay)"
                } else {
                    "SOS modu kapalı"
                }
            }
        }
        BleSessionManager.appendDebugLog("[SOS] Kişisel SOS yayını durduruldu")
        notifyUi()
    }

    @SuppressLint("MissingPermission")
    fun startRadar() {
        val manager = appContext.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
        val bleScanner = manager?.adapter?.bluetoothLeScanner
        if (bleScanner == null) {
            synchronized(lock) {
                statusBanner = "Hata: Bluetooth kapalı veya BLE tarama desteklenmiyor."
            }
            notifyUi()
            return
        }

        synchronized(lock) {
            if (isRadarActive && activeScanCallback != null) return
        }

        val settings = ScanSettings.Builder()
            .setScanMode(ScanSettings.SCAN_MODE_LOW_POWER)
            .build()

        val cb = object : ScanCallback() {
            override fun onScanResult(callbackType: Int, result: ScanResult) {
                val mfg = result.scanRecord?.getManufacturerSpecificData(SosProtocol.SOS_MANUFACTURER_ID)
                    ?: return
                val pkt = SosProtocol.decode(mfg) ?: return
                val addr = result.device?.address ?: "??:??:??:??:??:??"
                val rssi = result.rssi
                val now = System.currentTimeMillis()
                val isOwn = seenCache.isOwn(pkt.msgId)

                val shouldAlert: Boolean
                synchronized(lock) {
                    receivedSignals[pkt.msgId] = SosSignalItem(
                        packet = pkt,
                        rssi = rssi,
                        sourceAddress = addr,
                        lastSeenMs = now,
                        isOwn = isOwn
                    )
                    shouldAlert = !isOwn &&
                        SosProtocol.isEmergencyFlags(pkt.statusFlags) &&
                        alertedSignalIds.add(pkt.msgId)
                }

                if (shouldAlert) {
                    triggerEmergencyAlert()
                }

                if (seenCache.shouldRelay(pkt.msgId, pkt.ttl)) {
                    val relayed = SosProtocol.decrementTtl(pkt)
                    if (relayed != null) {
                        enqueueRelay(relayed)
                    }
                }
                notifyUi()
            }

            override fun onScanFailed(errorCode: Int) {
                Log.w(LOG_TAG, "[SOS-SCAN] failed code=$errorCode")
                synchronized(lock) {
                    isRadarActive = false
                    activeScanCallback = null
                    scanner = null
                    statusBanner = "SOS radarı başlatılamadı (kod=$errorCode)"
                }
                notifyUi()
            }
        }

        synchronized(lock) {
            scanner = bleScanner
            activeScanCallback = cb
            isRadarActive = true
            if (!isBroadcastingOwn && activeRelayPacket == null) {
                statusBanner = "📡 SOS Radarı aktif (pasif dinleme + mesh relay)"
            }
        }
        try {
            bleScanner.startScan(emptyList<ScanFilter>(), settings, cb)
            BleSessionManager.appendDebugLog("[SOS] Pasif SOS radarı + mesh relay başlatıldı")
        } catch (e: Exception) {
            synchronized(lock) {
                isRadarActive = false
                activeScanCallback = null
                scanner = null
                statusBanner = "SOS radarı başlatılamadı: ${e.message}"
            }
        }
        notifyUi()
    }

    @SuppressLint("MissingPermission")
    fun stopRadar() {
        synchronized(lock) {
            val cb = activeScanCallback
            if (cb != null) {
                try {
                    scanner?.stopScan(cb)
                } catch (_: Exception) {
                }
            }
            activeScanCallback = null
            scanner = null
            isRadarActive = false
            if (!isBroadcastingOwn && activeRelayPacket == null) {
                statusBanner = "SOS modu kapalı"
            }
        }
        BleSessionManager.appendDebugLog("[SOS] Pasif SOS radarı durduruldu")
        notifyUi()
    }

    private fun enqueueRelay(relayedPacket: SosProtocol.SosPacket) {
        var shouldStart = false
        synchronized(lock) {
            if (relayQueue.size >= MAX_PENDING_RELAYS) {
                relayQueue.removeFirst()
            }
            relayQueue.addLast(relayedPacket)
            if (activeRelayPacket == null) {
                shouldStart = true
            }
        }
        if (shouldStart) {
            drainNextRelay()
        }
    }

    @SuppressLint("MissingPermission")
    private fun drainNextRelay() {
        var startedPacket: SosProtocol.SosPacket? = null
        synchronized(lock) {
            relayFinishRunnable?.let { mainHandler.removeCallbacks(it) }
            relayFinishRunnable = null

            val next = relayQueue.removeFirstOrNull()
            if (next != null) {
                activeRelayPacket = next
                val ok = startRawAdvertiseLocked(next, isRelay = true)
                if (ok) {
                    relayedCount += 1
                    startedPacket = next
                    statusBanner = "🔁 Mesh Relay (#${next.msgId}, TTL=${next.ttl}) — 5 sn aktarılıyor..."
                    val finishTask = Runnable {
                        synchronized(lock) {
                            activeRelayPacket = null
                            relayFinishRunnable = null
                            stopCurrentAdvertisingLocked()
                        }
                        drainNextRelay()
                    }
                    relayFinishRunnable = finishTask
                    mainHandler.postDelayed(finishTask, RELAY_DURATION_MS)
                } else {
                    activeRelayPacket = null
                }
            } else {
                activeRelayPacket = null
                val own = ownActivePacket
                if (isBroadcastingOwn && own != null) {
                    val refreshed = own.copy(battery = readBatteryPercent())
                    ownActivePacket = refreshed
                    if (startRawAdvertiseLocked(refreshed, isRelay = false)) {
                        statusBanner =
                            "🆘 SOS YAYINI AKTİF (ID=#${refreshed.msgId}, Pil=%${refreshed.battery}, TTL=${refreshed.ttl})"
                    }
                } else {
                    stopCurrentAdvertisingLocked()
                    statusBanner = if (isRadarActive) {
                        "📡 SOS Radarı aktif (pasif dinleme + mesh relay)"
                    } else {
                        "SOS modu kapalı"
                    }
                }
            }
            Unit
        }
        startedPacket?.let { p ->
            BleSessionManager.appendDebugLog(
                "[SOS-RELAY] Paket #${p.msgId} (TTL=${p.ttl}, '${p.note}') 5 sn aktarılıyor"
            )
        }
        notifyUi()
    }

    fun clearSignals() {
        synchronized(lock) {
            receivedSignals.clear()
            alertedSignalIds.clear()
        }
        notifyUi()
    }

    @SuppressLint("MissingPermission")
    fun stopAll() {
        synchronized(lock) {
            relayFinishRunnable?.let { mainHandler.removeCallbacks(it) }
            relayFinishRunnable = null
            relayQueue.clear()
            activeRelayPacket = null
            isBroadcastingOwn = false
            ownActivePacket = null
            stopCurrentAdvertisingLocked()
            val cb = activeScanCallback
            if (cb != null) {
                try {
                    scanner?.stopScan(cb)
                } catch (_: Exception) {
                }
            }
            activeScanCallback = null
            scanner = null
            isRadarActive = false
            statusBanner = "SOS modu kapalı"
        }
        notifyUi()
    }
}
