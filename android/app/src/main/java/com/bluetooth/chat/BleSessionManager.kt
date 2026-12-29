package com.bluetooth.chat

import android.annotation.SuppressLint
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothGattServer
import android.bluetooth.BluetoothGattServerCallback
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothStatusCodes
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.bluetooth.le.BluetoothLeAdvertiser
import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelUuid
import android.provider.OpenableColumns
import android.util.Log
import java.io.ByteArrayOutputStream
import java.io.File
import java.time.LocalTime
import java.time.format.DateTimeFormatter
import java.util.Locale
import java.util.UUID
import java.util.concurrent.atomic.AtomicLong

enum class BubbleType {
    SENT,
    RECV,
    SYS
}

data class ChatBubbleItem(
    val timeStr: String,
    val type: BubbleType,
    val text: String,
    val imagePath: String? = null,
    val audioPath: String? = null
)

enum class UiConnectionState {
    DISCONNECTED,
    CONNECTING,
    HANDSHAKING,
    CONNECTED,
    MITM_BLOCKED
}

data class UiStateSnapshot(
    val connectionState: UiConnectionState,
    val topBarTitle: String,
    val statusText: String,
    val localFingerprint: String,
    val peerFingerprint: String,
    val sasCode: String?,
    val securityStatusText: String,
    val securityStatusColorHex: String,
    val approveBtnVisible: Boolean,
    val approveBtnText: String,
    val isBusyConnecting: Boolean,
    val sendEnabled: Boolean,
    val fileEnabled: Boolean,
    val disconnectEnabled: Boolean,
    val isAdvertising: Boolean
)

object BleSessionManager {

    interface Listener {
        fun onUiStateChanged(state: UiStateSnapshot)
        fun onChatItemAdded(item: ChatBubbleItem)
        fun onChatCleared()
        fun onTransferProgress(percent: Int, label: String?)
        fun onDebugLogsChanged(logs: List<GroupedDebugLogEntry>)
    }

    val CHAT_SERVICE_UUID: UUID = UUID.fromString("6E400001-B5A3-F393-E0A9-E50E24DCCA9E")
    val CHAT_RX_CHAR_UUID: UUID = UUID.fromString("6E400002-B5A3-F393-E0A9-E50E24DCCA9E")
    val CHAT_TX_CHAR_UUID: UUID = UUID.fromString("6E400003-B5A3-F393-E0A9-E50E24DCCA9E")
    val CCCD_UUID: UUID = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")
    private const val DEFAULT_MTU_PACKET_SIZE = 20
    private const val REQUESTED_BLE_MTU = 512
    private const val CONNECT_GATT_DELAY_MS = 200L
    private const val RPA_FALLBACK_CHECK_MS = 1_500L
    private const val CONNECT_TIMEOUT_MS = 8_000L
    private const val DISCOVER_SERVICES_DELAY_MS = 300L
    private const val WRITE_CALLBACK_TIMEOUT_MS = 3_000L
    private const val LOG_TAG = "BtChatCrypto"
    private val TIME_FMT: DateTimeFormatter = DateTimeFormatter.ofPattern("HH:mm:ss")

    private enum class ConnectionPhase {
        IDLE,
        CONNECTING,
        DISCOVERING_SERVICES,
        MTU_REQUESTING,
        ENABLING_NOTIFICATIONS,
        HANDSHAKE_SENT,
        HANDSHAKE_COMPLETE
    }

    private lateinit var appContext: Context
    @Volatile
    private var initialized = false
    private val mainHandler = Handler(Looper.getMainLooper())
    @Volatile
    private var listener: Listener? = null

    private val stateLock = Any()
    @Volatile
    private var phase: ConnectionPhase = ConnectionPhase.IDLE
    private var mtuFallbackRunnable: Runnable? = null
    private var pendingConnectRunnable: Runnable? = null
    private var rpaFallbackRunnable: Runnable? = null
    private var connectWatchdogRunnable: Runnable? = null
    private var discoverServicesRunnable: Runnable? = null
    private var connectAttemptSeq: Long = 0L
    private var restorePeripheralOnConnectFail: Boolean = false

    private var gatt: BluetoothGatt? = null
    private val resolvedIdentityByRpa = HashMap<String, String>()
    private var rxChar: BluetoothGattCharacteristic? = null
    private var txChar: BluetoothGattCharacteristic? = null
    private var gattServer: BluetoothGattServer? = null
    private var serverTxChar: BluetoothGattCharacteristic? = null
    private var advertiser: BluetoothLeAdvertiser? = null
    private var advertiseCallback: AdvertiseCallback? = null
    @Volatile
    private var subscribedPeripheralDevice: BluetoothDevice? = null
    @Volatile
    private var isPeripheralAdvertising: Boolean = false
    @Volatile
    private var negotiatedPacketSize: Int = DEFAULT_MTU_PACKET_SIZE

    private lateinit var localIdentity: CryptoAndFraming.Ed25519IdentityKeyPair
    private lateinit var trustedPeers: TrustedPeersStore
    @Volatile
    private var connectedDeviceAddress: String? = null
    @Volatile
    private var connectedDeviceLabel: String? = null
    @Volatile
    private var pendingPeerIdentityPub: ByteArray? = null
    @Volatile
    private var lastSasCode: String? = null
    @Volatile
    private var trustStatus: PeerTrustStatus = PeerTrustStatus.UNVERIFIED
    @Volatile
    private var isMitmBlocked: Boolean = false

    private var localKx: CryptoAndFraming.X25519KeyPair? = null
    @Volatile
    private var sessionKey: ByteArray? = null
    private val txSeq = AtomicLong(0L)
    private val replayGuard = CryptoAndFraming.ReplayGuard()
    private val assembler = FrameAssembler()

    private val writeLock = Any()
    private val writeQueue = ArrayDeque<ByteArray>()
    private var isWriting = false
    private var writeGeneration: Long = 0L
    private var writeTimeoutRunnable: Runnable? = null
    private var activeTransferLabel: String? = null
    private var transferTotalFrames: Int = 0
    private var transferCompletedFrames: Int = 0

    private const val ENCRYPT_ENABLED: Boolean = true
    @Volatile
    private var statusText: String = "Bağlı cihaz yok"
    @Volatile
    private var peerFingerprint: String = "Karşı Parmak İzi: -"
    @Volatile
    private var securityStatusText: String = "⏳ Otomatik X25519 el sıkışması bekleniyor"
    @Volatile
    private var securityStatusColorHex: String = "#F59E0B"
    @Volatile
    private var approveBtnVisible: Boolean = false
    @Volatile
    private var approveBtnText: String = "SAS Onayla"

    private val historyLock = Any()
    private val historyLines = ArrayList<String>()
    private val chatItems = ArrayList<ChatBubbleItem>()

    private val debugLogLock = Any()
    private val debugLogs = ArrayList<GroupedDebugLogEntry>()

    @Synchronized
    fun init(context: Context) {
        if (initialized) return
        appContext = context.applicationContext
        localIdentity = loadOrCreateLocalIdentity()
        trustedPeers = TrustedPeersStore(File(appContext.filesDir, "trusted_peers.txt"))
        loadEncryptedHistory()
        appendDebugLog("BleSessionManager başlatıldı.")
        initialized = true
    }

    fun attachListener(l: Listener) {
        listener = l
        val snapshot = buildUiSnapshot()
        val itemsCopy: List<ChatBubbleItem> = synchronized(historyLock) {
            ArrayList(chatItems)
        }
        val debugCopy: List<GroupedDebugLogEntry> = synchronized(debugLogLock) {
            ArrayList(debugLogs)
        }
        val transferPair: Pair<Int, String?> = synchronized(writeLock) {
            val pct = CryptoAndFraming.computeTransferPercent(
                transferCompletedFrames,
                transferTotalFrames
            )
            pct to activeTransferLabel
        }
        mainHandler.post {
            if (listener !== l) return@post
            l.onChatCleared()
            for (item in itemsCopy) {
                l.onChatItemAdded(item)
            }
            l.onDebugLogsChanged(debugCopy)
            l.onUiStateChanged(snapshot)
            l.onTransferProgress(transferPair.first, transferPair.second)
        }
    }

    fun detachListener(l: Listener) {
        if (listener === l) {
            listener = null
        }
    }

    fun appendSystemMessage(line: String) {
        appendBubble(BubbleType.SYS, line, persist = false)
    }

    fun appendDebugLog(msg: String) {
        val ts = LocalTime.now().format(TIME_FMT)
        val snapshot: List<GroupedDebugLogEntry> = synchronized(debugLogLock) {
            CryptoAndFraming.appendGroupedDebugLog(debugLogs, ts, msg)
            ArrayList(debugLogs)
        }
        mainHandler.post {
            listener?.onDebugLogsChanged(snapshot)
        }
    }

    fun clearDebugLogs() {
        val snapshot: List<GroupedDebugLogEntry> = synchronized(debugLogLock) {
            debugLogs.clear()
            ArrayList(debugLogs)
        }
        mainHandler.post {
            listener?.onDebugLogsChanged(snapshot)
        }
    }

    fun getDebugLogsSnapshot(): List<GroupedDebugLogEntry> = synchronized(debugLogLock) {
        ArrayList(debugLogs)
    }

    private fun hasActiveTransport(): Boolean {
        val peripheralReady = isPeripheralAdvertising &&
            gattServer != null &&
            subscribedPeripheralDevice != null &&
            serverTxChar != null
        val centralReady = gatt != null && rxChar != null
        return peripheralReady || centralReady
    }

    private fun buildUiSnapshot(): UiStateSnapshot {
        val currentPhase = phase
        val isBusyConnecting = currentPhase == ConnectionPhase.CONNECTING ||
            currentPhase == ConnectionPhase.DISCOVERING_SERVICES ||
            currentPhase == ConnectionPhase.MTU_REQUESTING ||
            currentPhase == ConnectionPhase.ENABLING_NOTIFICATIONS ||
            currentPhase == ConnectionPhase.HANDSHAKE_SENT
        val hasTransport = hasActiveTransport()
        val hasConnectedPeer = sessionKey != null && hasTransport
        val isHandshaking = currentPhase == ConnectionPhase.HANDSHAKE_SENT ||
            (isPeripheralAdvertising && subscribedPeripheralDevice != null && sessionKey == null)
        val connectionState = when {
            isMitmBlocked -> UiConnectionState.MITM_BLOCKED
            hasConnectedPeer -> UiConnectionState.CONNECTED
            isHandshaking -> UiConnectionState.HANDSHAKING
            isBusyConnecting -> UiConnectionState.CONNECTING
            else -> UiConnectionState.DISCONNECTED
        }
        val topBarTitle = when (connectionState) {
            UiConnectionState.CONNECTED, UiConnectionState.MITM_BLOCKED ->
                connectedDeviceLabel ?: connectedDeviceAddress ?: "Bağlı cihaz"
            UiConnectionState.HANDSHAKING -> "El sıkışıyor..."
            UiConnectionState.CONNECTING -> "Bağlanıyor..."
            UiConnectionState.DISCONNECTED ->
                if (isPeripheralAdvertising) "Yayın aktif (Peripheral)" else "Bağlı değil"
        }
        val disconnectEnabled = isBusyConnecting || gatt != null || subscribedPeripheralDevice != null
        val sendEnabled = !isMitmBlocked && hasTransport && sessionKey != null
        val fileEnabled = !isMitmBlocked && hasTransport && ENCRYPT_ENABLED && sessionKey != null
        val localFp = if (::localIdentity.isInitialized) {
            "🔑 Kimlik Parmak İzi: ${CryptoAndFraming.identityFingerprint(localIdentity.publicBytes)}"
        } else {
            "🔑 Kimlik Parmak İzi: -"
        }
        return UiStateSnapshot(
            connectionState = connectionState,
            topBarTitle = topBarTitle,
            statusText = statusText,
            localFingerprint = localFp,
            peerFingerprint = peerFingerprint,
            sasCode = lastSasCode,
            securityStatusText = securityStatusText,
            securityStatusColorHex = securityStatusColorHex,
            approveBtnVisible = approveBtnVisible,
            approveBtnText = approveBtnText,
            isBusyConnecting = isBusyConnecting,
            sendEnabled = sendEnabled,
            fileEnabled = fileEnabled,
            disconnectEnabled = disconnectEnabled,
            isAdvertising = isPeripheralAdvertising
        )
    }

    fun foregroundServiceSummary(): String? {
        if (!initialized) return null
        val peerLabel = connectedDeviceLabel ?: connectedDeviceAddress ?: "Bağlı cihaz"
        return when {
            isPeripheralAdvertising && sessionKey != null && subscribedPeripheralDevice != null ->
                "🔒 Şifreli oturum (Peripheral): $peerLabel"
            isPeripheralAdvertising && subscribedPeripheralDevice != null ->
                "🔑 El sıkışıyor (Peripheral): $peerLabel"
            isPeripheralAdvertising ->
                "📡 Yayın aktif (Peripheral) — bağlantı bekleniyor"
            sessionKey != null && gatt != null ->
                "🔒 Şifreli oturum: $peerLabel"
            phase != ConnectionPhase.IDLE || gatt != null ->
                "🔄 BLE bağlantısı sürdürülüyor..."
            else -> null
        }
    }

    fun stopAllFromService() {
        if (!initialized) return
        if (isPeripheralAdvertising) {
            stopPeripheral(silent = false)
        }
        if (gatt != null || phase != ConnectionPhase.IDLE || subscribedPeripheralDevice != null) {
            disconnect(silent = false)
        }
    }

    private fun notifyUiState() {
        val snapshot = buildUiSnapshot()
        if (initialized) {
            BleForegroundService.sync(appContext)
        }
        mainHandler.post {
            listener?.onUiStateChanged(snapshot)
        }
    }

    private fun notifyTransferProgress(percent: Int, label: String?) {
        mainHandler.post {
            listener?.onTransferProgress(percent, label)
        }
    }

    private fun appendBubble(
        type: BubbleType,
        text: String,
        persist: Boolean,
        imagePath: String? = null,
        audioPath: String? = null,
        historyPrefix: String? = null
    ) {
        val ts = LocalTime.now().format(TIME_FMT)
        val item = ChatBubbleItem(
            timeStr = ts,
            type = type,
            text = text,
            imagePath = imagePath,
            audioPath = audioPath
        )
        synchronized(historyLock) {
            chatItems.add(item)
            while (chatItems.size > 300) {
                chatItems.removeAt(0)
            }
        }
        if (persist) {
            val formatted = if (historyPrefix != null) {
                "[$ts] $historyPrefix$text"
            } else {
                "[$ts] $text"
            }
            persistHistoryLine(formatted)
        }
        mainHandler.post {
            listener?.onChatItemAdded(item)
        }
    }

    private fun logBleStep(msg: String) {
        Log.d(LOG_TAG, msg)
        appendDebugLog(msg)
    }

    private fun cancelMtuFallbackLocked() {
        mtuFallbackRunnable?.let { mainHandler.removeCallbacks(it) }
        mtuFallbackRunnable = null
    }

    private fun cancelPendingConnectLocked() {
        pendingConnectRunnable?.let { mainHandler.removeCallbacks(it) }
        pendingConnectRunnable = null
    }

    private fun cancelRpaFallbackLocked() {
        rpaFallbackRunnable?.let { mainHandler.removeCallbacks(it) }
        rpaFallbackRunnable = null
    }

    private fun cancelConnectWatchdogLocked() {
        connectWatchdogRunnable?.let { mainHandler.removeCallbacks(it) }
        connectWatchdogRunnable = null
    }

    private fun cancelDiscoverServicesLocked() {
        discoverServicesRunnable?.let { mainHandler.removeCallbacks(it) }
        discoverServicesRunnable = null
    }

    private fun cancelAllCentralTimersLocked() {
        cancelPendingConnectLocked()
        cancelRpaFallbackLocked()
        cancelConnectWatchdogLocked()
        cancelDiscoverServicesLocked()
        cancelMtuFallbackLocked()
    }

    @SuppressLint("MissingPermission")
    fun disconnect(silent: Boolean) {
        val hadEstablishedSession = sessionKey != null
        synchronized(stateLock) {
            cancelAllCentralTimersLocked()
            restorePeripheralOnConnectFail = false
            phase = ConnectionPhase.IDLE
        }
        resetWriteQueueAndProgress()
        assembler.reset()
        txSeq.set(0L)
        replayGuard.reset()
        sessionKey = null
        localKx = null
        connectedDeviceAddress = null
        connectedDeviceLabel = null
        pendingPeerIdentityPub = null
        lastSasCode = null
        trustStatus = PeerTrustStatus.UNVERIFIED
        isMitmBlocked = false
        rxChar = null
        txChar = null
        negotiatedPacketSize = DEFAULT_MTU_PACKET_SIZE
        try {
            gatt?.disconnect()
            gatt?.close()
        } catch (_: Exception) {
        }
        gatt = null
        val subDev = subscribedPeripheralDevice
        if (subDev != null) {
            subscribedPeripheralDevice = null
            try {
                gattServer?.cancelConnection(subDev)
            } catch (_: Exception) {
            }
        }
        if (!silent) {
            statusText = if (isPeripheralAdvertising) {
                "📡 Yayın aktif (Peripheral) — karşı cihaz bağlantısı bekleniyor..."
            } else {
                "Bağlı cihaz yok"
            }
            peerFingerprint = "Karşı Parmak İzi: -"
            securityStatusText = "⏳ Otomatik X25519 el sıkışması bekleniyor"
            securityStatusColorHex = "#F59E0B"
            approveBtnVisible = false
            notifyUiState()
            appendDebugLog("Kullanıcı bağlantıyı kesti.")
            if (hadEstablishedSession) {
                appendBubble(BubbleType.SYS, "Bağlantı kesildi", persist = false)
            }
        } else if (initialized) {
            BleForegroundService.sync(appContext)
        }
    }

    private fun cancelWriteTimeoutLocked() {
        writeTimeoutRunnable?.let { mainHandler.removeCallbacks(it) }
        writeTimeoutRunnable = null
    }

    private fun scheduleWriteTimeoutLocked(expectedGeneration: Long) {
        cancelWriteTimeoutLocked()
        val runnable = Runnable {
            val stalled = synchronized(writeLock) {
                isWriting && writeGeneration == expectedGeneration
            }
            if (stalled) {
                Log.w(
                    LOG_TAG,
                    "[BLE-TX] GATT write/notify callback timed out after ${WRITE_CALLBACK_TIMEOUT_MS}ms (gen=$expectedGeneration); advancing queue"
                )
                completeCurrentTransferFrameAndDrain(expectedGen = expectedGeneration)
            }
        }
        writeTimeoutRunnable = runnable
        mainHandler.postDelayed(runnable, WRITE_CALLBACK_TIMEOUT_MS)
    }

    private fun resetWriteQueueAndProgress() {
        val hadTransfer: Boolean
        synchronized(writeLock) {
            cancelWriteTimeoutLocked()
            writeGeneration++
            writeQueue.clear()
            isWriting = false
            hadTransfer = activeTransferLabel != null || transferTotalFrames > 0
            activeTransferLabel = null
            transferTotalFrames = 0
            transferCompletedFrames = 0
        }
        if (hadTransfer) {
            notifyTransferProgress(0, null)
        }
    }

    @SuppressLint("MissingPermission")
    private fun writeGattCharacteristicCompat(
        g: BluetoothGatt,
        ch: BluetoothGattCharacteristic,
        data: ByteArray
    ): Boolean {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                g.writeCharacteristic(
                    ch,
                    data,
                    BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT
                ) == BluetoothStatusCodes.SUCCESS
            } else {
                @Suppress("DEPRECATION")
                run {
                    ch.writeType = BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT
                    ch.value = data
                    g.writeCharacteristic(ch)
                }
            }
        } catch (e: Exception) {
            Log.w(LOG_TAG, "[BLE-TX] writeCharacteristic threw: ${e.message}")
            false
        }
    }

    @SuppressLint("MissingPermission")
    private fun writeGattDescriptorCompat(
        g: BluetoothGatt,
        desc: BluetoothGattDescriptor,
        value: ByteArray
    ): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            g.writeDescriptor(desc, value) == BluetoothStatusCodes.SUCCESS
        } else {
            @Suppress("DEPRECATION")
            run {
                desc.value = value
                g.writeDescriptor(desc)
            }
        }
    }

    @SuppressLint("MissingPermission")
    private fun notifyGattServerCompat(
        server: BluetoothGattServer,
        device: BluetoothDevice,
        ch: BluetoothGattCharacteristic,
        data: ByteArray
    ): Boolean {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                server.notifyCharacteristicChanged(device, ch, false, data) == BluetoothStatusCodes.SUCCESS
            } else {
                @Suppress("DEPRECATION")
                run {
                    ch.value = data
                    server.notifyCharacteristicChanged(device, ch, false)
                }
            }
        } catch (e: Exception) {
            Log.w(LOG_TAG, "[BLE-TX] notifyCharacteristicChanged threw: ${e.message}")
            false
        }
    }

    private fun sendOutgoingPacket(pkt: ByteArray): Boolean {
        if (isPeripheralAdvertising) {
            val server = gattServer ?: return false
            val dev = subscribedPeripheralDevice ?: return false
            val tx = serverTxChar ?: return false
            return notifyGattServerCompat(server, dev, tx, pkt)
        }
        val g = gatt ?: return false
        val target = rxChar ?: return false
        return writeGattCharacteristicCompat(g, target, pkt)
    }

    private fun enqueueFrames(frames: List<ByteArray>, transferLabel: String? = null) {
        if (frames.isEmpty() || !hasActiveTransport()) return
        var firstPacket: ByteArray? = null
        var startedTransferLabel: String? = null
        synchronized(writeLock) {
            if (transferLabel != null) {
                activeTransferLabel = transferLabel
                transferTotalFrames = frames.size
                transferCompletedFrames = 0
                startedTransferLabel = transferLabel
            }
            for (frame in frames) {
                writeQueue.addLast(frame)
            }
            if (!isWriting && writeQueue.isNotEmpty()) {
                isWriting = true
                writeGeneration++
                val gen = writeGeneration
                firstPacket = writeQueue.removeFirst()
                scheduleWriteTimeoutLocked(gen)
            }
        }
        startedTransferLabel?.let { lbl ->
            notifyTransferProgress(0, lbl)
        }
        firstPacket?.let { pkt ->
            if (!sendOutgoingPacket(pkt)) {
                resetWriteQueueAndProgress()
                appendDebugLog("Gönderme hatası: GATT yazma başlatılamadı.")
            }
        }
    }

    private fun completeCurrentTransferFrameAndDrain(expectedGen: Long? = null) {
        var progressUpdate: Pair<Int, String?>? = null
        val nextPacket: ByteArray? = synchronized(writeLock) {
            if (!isWriting) return
            if (expectedGen != null && writeGeneration != expectedGen) return
            cancelWriteTimeoutLocked()
            val lbl = activeTransferLabel
            if (lbl != null && transferTotalFrames > 0) {
                transferCompletedFrames++
                if (transferCompletedFrames >= transferTotalFrames) {
                    activeTransferLabel = null
                    transferTotalFrames = 0
                    transferCompletedFrames = 0
                    progressUpdate = 0 to null
                } else {
                    val pct = CryptoAndFraming.computeTransferPercent(
                        transferCompletedFrames,
                        transferTotalFrames
                    )
                    progressUpdate = pct to lbl
                }
            }
            if (writeQueue.isNotEmpty()) {
                writeGeneration++
                val gen = writeGeneration
                val pkt = writeQueue.removeFirst()
                scheduleWriteTimeoutLocked(gen)
                pkt
            } else {
                isWriting = false
                writeGeneration++
                null
            }
        }
        progressUpdate?.let { (pct, lbl) ->
            notifyTransferProgress(pct, lbl)
        }
        nextPacket?.let { pkt ->
            if (!sendOutgoingPacket(pkt)) {
                resetWriteQueueAndProgress()
                appendDebugLog("Gönderme hatası: Sıradaki GATT paketi yazılamadı.")
            }
        }
    }

    @SuppressLint("MissingPermission")
    fun startPeripheral() {
        val manager = appContext.getSystemService(Context.BLUETOOTH_SERVICE) as BluetoothManager
        val bleAdvertiser = manager.adapter?.bluetoothLeAdvertiser
        if (bleAdvertiser == null) {
            appendBubble(
                BubbleType.SYS,
                "Hata: Bu cihaz BLE Peripheral (Yayın) modunu desteklemiyor veya Bluetooth kapalı.",
                persist = false
            )
            return
        }

        stopPeripheral(silent = true)
        disconnect(silent = true)

        synchronized(stateLock) {
            cancelAllCentralTimersLocked()
            restorePeripheralOnConnectFail = false
            phase = ConnectionPhase.IDLE
        }
        localKx = CryptoAndFraming.X25519KeyPair()
        sessionKey = null
        pendingPeerIdentityPub = null
        lastSasCode = null
        trustStatus = PeerTrustStatus.UNVERIFIED
        isMitmBlocked = false
        connectedDeviceAddress = null
        connectedDeviceLabel = null
        subscribedPeripheralDevice = null
        txSeq.set(0L)
        replayGuard.reset()
        assembler.reset()
        negotiatedPacketSize = DEFAULT_MTU_PACKET_SIZE

        val server = manager.openGattServer(appContext, object : BluetoothGattServerCallback() {
            override fun onConnectionStateChange(device: BluetoothDevice, status: Int, newState: Int) {
                if (newState == BluetoothProfile.STATE_DISCONNECTED &&
                    (subscribedPeripheralDevice == null || device.address == subscribedPeripheralDevice?.address)
                ) {
                    val hadSession = sessionKey != null
                    resetWriteQueueAndProgress()
                    assembler.reset()
                    txSeq.set(0L)
                    replayGuard.reset()
                    localKx = CryptoAndFraming.X25519KeyPair()
                    sessionKey = null
                    pendingPeerIdentityPub = null
                    lastSasCode = null
                    trustStatus = PeerTrustStatus.UNVERIFIED
                    isMitmBlocked = false
                    subscribedPeripheralDevice = null
                    connectedDeviceAddress = null
                    connectedDeviceLabel = null
                    negotiatedPacketSize = DEFAULT_MTU_PACKET_SIZE
                    synchronized(stateLock) {
                        phase = ConnectionPhase.IDLE
                    }
                    if (isPeripheralAdvertising) {
                        statusText = "📡 Yayın aktif (Peripheral) — karşı cihaz bağlantısı bekleniyor..."
                        peerFingerprint = "Karşı Parmak İzi: -"
                        securityStatusText = "⏳ Otomatik X25519 el sıkışması bekleniyor"
                        securityStatusColorHex = "#F59E0B"
                        approveBtnVisible = false
                        notifyUiState()
                        appendDebugLog("İstemci bağlantısı kesildi, yeni el sıkışma bekleniyor.")
                        if (hadSession) {
                            appendBubble(BubbleType.SYS, "Bağlantı kesildi", persist = false)
                        }
                    }
                }
            }

            override fun onMtuChanged(device: BluetoothDevice, mtu: Int) {
                negotiatedPacketSize = (mtu - 3).coerceIn(DEFAULT_MTU_PACKET_SIZE, 244)
                appendDebugLog("[BLE-PERIPH] onMtuChanged: mtu=$mtu (pkt=${negotiatedPacketSize}B)")
            }

            override fun onDescriptorWriteRequest(
                device: BluetoothDevice,
                requestId: Int,
                descriptor: BluetoothGattDescriptor,
                preparedWrite: Boolean,
                responseNeeded: Boolean,
                offset: Int,
                value: ByteArray?
            ) {
                if (responseNeeded) {
                    gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, 0, null)
                }
                if (descriptor.uuid == CCCD_UUID && value != null) {
                    if (value.contentEquals(BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE) ||
                        value.contentEquals(BluetoothGattDescriptor.ENABLE_INDICATION_VALUE)
                    ) {
                        subscribedPeripheralDevice = device
                        connectedDeviceAddress = device.address
                        val devName = try { device.name } catch (_: Exception) { null }
                        connectedDeviceLabel = CryptoAndFraming.formatChatDeviceLabel(devName, device.address)
                        statusText = "Karşı cihaz bağlandı (${device.address}) — el sıkışma bekleniyor..."
                        appendDebugLog("[BLE-PERIPH] CCCD bildirimleri etkinleştirildi (${device.address})")
                        notifyUiState()
                    } else if (value.contentEquals(BluetoothGattDescriptor.DISABLE_NOTIFICATION_VALUE)) {
                        resetWriteQueueAndProgress()
                        assembler.reset()
                        txSeq.set(0L)
                        replayGuard.reset()
                        localKx = CryptoAndFraming.X25519KeyPair()
                        sessionKey = null
                        pendingPeerIdentityPub = null
                        lastSasCode = null
                        trustStatus = PeerTrustStatus.UNVERIFIED
                        isMitmBlocked = false
                        subscribedPeripheralDevice = null
                        connectedDeviceAddress = null
                        connectedDeviceLabel = null
                        synchronized(stateLock) {
                            phase = ConnectionPhase.IDLE
                        }
                        statusText = "📡 Yayın aktif (Peripheral) — karşı cihaz bağlantısı bekleniyor..."
                        peerFingerprint = "Karşı Parmak İzi: -"
                        securityStatusText = "⏳ Otomatik X25519 el sıkışması bekleniyor"
                        securityStatusColorHex = "#F59E0B"
                        approveBtnVisible = false
                        appendDebugLog("[BLE-PERIPH] CCCD bildirimleri kapatıldı (${device.address})")
                        notifyUiState()
                    }
                }
            }

            override fun onCharacteristicWriteRequest(
                device: BluetoothDevice,
                requestId: Int,
                characteristic: BluetoothGattCharacteristic,
                preparedWrite: Boolean,
                responseNeeded: Boolean,
                offset: Int,
                value: ByteArray?
            ) {
                if (responseNeeded) {
                    gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, 0, null)
                }
                if (characteristic.uuid == CHAT_RX_CHAR_UUID && value != null) {
                    if (subscribedPeripheralDevice == null) {
                        subscribedPeripheralDevice = device
                    }
                    if (connectedDeviceAddress == null) {
                        connectedDeviceAddress = device.address
                    }
                    if (connectedDeviceLabel == null) {
                        val devName = try { device.name } catch (_: Exception) { null }
                        connectedDeviceLabel = CryptoAndFraming.formatChatDeviceLabel(devName, device.address)
                    }
                    handleIncomingChunk(value)
                }
            }

            override fun onNotificationSent(device: BluetoothDevice, status: Int) {
                if (gattServer == null) return
                if (status != BluetoothGatt.GATT_SUCCESS) {
                    resetWriteQueueAndProgress()
                    appendDebugLog("GATT bildirim hatası (status=$status)")
                    return
                }
                completeCurrentTransferFrameAndDrain()
            }
        })

        if (server == null) {
            appendDebugLog("Hata: BLE GATT Server başlatılamadı.")
            return
        }

        val service = BluetoothGattService(
            CHAT_SERVICE_UUID,
            BluetoothGattService.SERVICE_TYPE_PRIMARY
        )
        val rxCharDef = BluetoothGattCharacteristic(
            CHAT_RX_CHAR_UUID,
            BluetoothGattCharacteristic.PROPERTY_WRITE or BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE,
            BluetoothGattCharacteristic.PERMISSION_WRITE
        )
        val txCharDef = BluetoothGattCharacteristic(
            CHAT_TX_CHAR_UUID,
            BluetoothGattCharacteristic.PROPERTY_NOTIFY or BluetoothGattCharacteristic.PROPERTY_READ,
            BluetoothGattCharacteristic.PERMISSION_READ
        )
        val cccd = BluetoothGattDescriptor(
            CCCD_UUID,
            BluetoothGattDescriptor.PERMISSION_READ or BluetoothGattDescriptor.PERMISSION_WRITE
        )
        txCharDef.addDescriptor(cccd)
        service.addCharacteristic(rxCharDef)
        service.addCharacteristic(txCharDef)
        server.addService(service)

        gattServer = server
        serverTxChar = txCharDef
        advertiser = bleAdvertiser

        val advSettings = AdvertiseSettings.Builder()
            .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_LOW_LATENCY)
            .setConnectable(true)
            .setTimeout(0)
            .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_HIGH)
            .build()
        val advData = AdvertiseData.Builder()
            .setIncludeDeviceName(false)
            .addManufacturerData(
                CryptoAndFraming.CHAT_MANUFACTURER_ID,
                CryptoAndFraming.CHAT_MANUFACTURER_MAGIC
            )
            .build()
        val scanResponse = AdvertiseData.Builder()
            .setIncludeDeviceName(false)
            .addServiceUuid(ParcelUuid(CHAT_SERVICE_UUID))
            .build()
        val advCb = object : AdvertiseCallback() {
            override fun onStartFailure(errorCode: Int) {
                appendDebugLog("Hata: BLE yayını başlatılamadı (kod=$errorCode).")
                stopPeripheral(silent = false)
            }
        }
        advertiseCallback = advCb
        isPeripheralAdvertising = true
        bleAdvertiser.startAdvertising(advSettings, advData, scanResponse, advCb)

        statusText = "📡 Yayın aktif (Peripheral) — karşı cihaz bağlantısı bekleniyor..."
        peerFingerprint = "Karşı Parmak İzi: -"
        securityStatusText = "⏳ Otomatik X25519 el sıkışması bekleniyor"
        securityStatusColorHex = "#F59E0B"
        approveBtnVisible = false
        notifyUiState()
        appendDebugLog("BLE GATT Server yayını başlatıldı (0xFFFF/BCHT + Service UUID).")
    }

    @SuppressLint("MissingPermission")
    fun stopPeripheral(silent: Boolean = false) {
        val cb = advertiseCallback
        if (cb != null) {
            try {
                advertiser?.stopAdvertising(cb)
            } catch (_: Exception) {
            }
        }
        advertiseCallback = null
        advertiser = null
        try {
            gattServer?.close()
        } catch (_: Exception) {
        }
        gattServer = null
        serverTxChar = null
        subscribedPeripheralDevice = null
        isPeripheralAdvertising = false

        resetWriteQueueAndProgress()
        assembler.reset()
        txSeq.set(0L)
        replayGuard.reset()
        sessionKey = null
        localKx = null
        connectedDeviceAddress = null
        connectedDeviceLabel = null
        pendingPeerIdentityPub = null
        lastSasCode = null
        trustStatus = PeerTrustStatus.UNVERIFIED
        isMitmBlocked = false
        negotiatedPacketSize = DEFAULT_MTU_PACKET_SIZE
        synchronized(stateLock) {
            cancelAllCentralTimersLocked()
            restorePeripheralOnConnectFail = false
            phase = ConnectionPhase.IDLE
        }

        if (!silent) {
            statusText = "Bağlı cihaz yok"
            peerFingerprint = "Karşı Parmak İzi: -"
            securityStatusText = "⏳ Otomatik X25519 el sıkışması bekleniyor"
            securityStatusColorHex = "#F59E0B"
            approveBtnVisible = false
            notifyUiState()
            appendDebugLog("BLE yayını durduruldu.")
        } else if (initialized) {
            BleForegroundService.sync(appContext)
        }
    }

    private fun sendAutomaticHandshake() {
        val allowed = synchronized(stateLock) {
            if (phase == ConnectionPhase.HANDSHAKE_SENT ||
                phase == ConnectionPhase.HANDSHAKE_COMPLETE ||
                sessionKey != null
            ) {
                false
            } else {
                phase = ConnectionPhase.HANDSHAKE_SENT
                true
            }
        }
        if (!allowed) return
        logBleStep("[BLE] X25519 el sıkışması başlatıldı")

        val kx = CryptoAndFraming.X25519KeyPair()
        localKx = kx
        sessionKey = null
        pendingPeerIdentityPub = null
        lastSasCode = null
        trustStatus = PeerTrustStatus.UNVERIFIED
        isMitmBlocked = false
        txSeq.set(0L)
        replayGuard.reset()
        val hsPacket = CryptoAndFraming.encodeSignedHandshakePacket(localIdentity, kx)
        val frames = CryptoAndFraming.chunkMessage(hsPacket, negotiatedPacketSize)
        peerFingerprint = "Karşı Parmak İzi: Bekleniyor..."
        securityStatusText = "🔑 İmzalı X25519/Ed25519 el sıkışması gönderildi, karşı cihaz yanıtı bekleniyor..."
        securityStatusColorHex = "#F59E0B"
        approveBtnVisible = false
        notifyUiState()
        enqueueFrames(frames)
    }

    fun approveCurrentPeer() {
        val addr = connectedDeviceAddress ?: gatt?.device?.address ?: return
        val peerPub = pendingPeerIdentityPub ?: return
        trustedPeers.approve(addr, peerPub)
        trustStatus = PeerTrustStatus.TRUSTED
        isMitmBlocked = false
        val fp = CryptoAndFraming.identityFingerprint(peerPub)
        val sas = lastSasCode ?: "-"
        peerFingerprint = "Karşı Parmak İzi: $fp"
        securityStatusText = "🔒 Doğrulanmış Cihaz (Ed25519) | SAS: $sas"
        securityStatusColorHex = "#22C55E"
        approveBtnVisible = false
        notifyUiState()
        appendDebugLog("Cihaz onaylandı ve güvenilir listeye eklendi ($addr | $fp).")
        appendBubble(BubbleType.SYS, "✅ Cihaz doğrulandı", persist = false)
    }

    private fun handleIncomingChunk(chunk: ByteArray) {
        val full = assembler.pushChunk(chunk) ?: return
        if (full.isEmpty()) return

        when (full[0]) {
            CryptoAndFraming.PACKET_TYPE_SIGNED_HANDSHAKE -> {
                val hello = try {
                    CryptoAndFraming.decodeAndVerifySignedHandshake(full)
                } catch (_: SecurityException) {
                    appendBubble(
                        BubbleType.SYS,
                        "[Güvenlik: Ed25519 el sıkışma imzası geçersiz (olası MITM)!]",
                        persist = false
                    )
                    return
                } catch (e: Exception) {
                    appendDebugLog("İmzalı el sıkışma hatası: ${e.message}")
                    return
                }

                val alreadyActive = synchronized(stateLock) {
                    phase == ConnectionPhase.HANDSHAKE_COMPLETE && sessionKey != null
                }
                if (alreadyActive) {
                    val msg = "[DBG-HS] Tekrarlanan el sıkışma paketi yoksayıldı (oturum zaten aktif)."
                    Log.d(LOG_TAG, msg)
                    appendDebugLog(msg)
                    return
                }

                val kx = localKx ?: CryptoAndFraming.X25519KeyPair().also { localKx = it }
                try {
                    val key = kx.deriveSharedAesKey(hello.ephemeralX25519Pub)
                    val sas = CryptoAndFraming.computeSasCode(
                        localIdentity.publicBytes,
                        hello.identityPub,
                        key
                    )
                    val peerAddr = connectedDeviceAddress ?: gatt?.device?.address ?: "UNKNOWN_PEER"
                    val trust = trustedPeers.check(peerAddr, hello.identityPub)
                    val peerFp = CryptoAndFraming.identityFingerprint(hello.identityPub)

                    val accepted = synchronized(stateLock) {
                        if (phase == ConnectionPhase.HANDSHAKE_COMPLETE && sessionKey != null) {
                            false
                        } else {
                            txSeq.set(0L)
                            replayGuard.reset()
                            sessionKey = key
                            pendingPeerIdentityPub = hello.identityPub
                            lastSasCode = sas
                            trustStatus = trust
                            isMitmBlocked = (trust == PeerTrustStatus.KEY_MISMATCH)
                            peerFingerprint = "Karşı Parmak İzi: $peerFp"
                            phase = ConnectionPhase.HANDSHAKE_COMPLETE
                            restorePeripheralOnConnectFail = false
                            true
                        }
                    }
                    if (!accepted) return

                    val dbgKey = "[DBG-KEY] AES-256 key[0..8]=${CryptoAndFraming.first8Hex(key)} (proto=0x04, mtu=${negotiatedPacketSize}B)"
                    Log.d(LOG_TAG, dbgKey)
                    appendDebugLog(dbgKey)

                    if (isPeripheralAdvertising) {
                        val replyPacket = CryptoAndFraming.encodeSignedHandshakePacket(localIdentity, kx)
                        val replyFrames = CryptoAndFraming.chunkMessage(replyPacket, negotiatedPacketSize)
                        enqueueFrames(replyFrames)
                    }

                    when (trust) {
                        PeerTrustStatus.TRUSTED -> {
                            securityStatusText = "🔒 Doğrulanmış Cihaz (Ed25519) | SAS: $sas"
                            securityStatusColorHex = "#22C55E"
                            approveBtnVisible = false
                            notifyUiState()
                            appendDebugLog("Doğrulanmış Ed25519 el sıkışması tamamlandı ($peerFp, SAS=$sas, MTU=${negotiatedPacketSize}B).")
                            appendBubble(BubbleType.SYS, "🔒 Şifreli bağlantı kuruldu", persist = false)
                        }
                        PeerTrustStatus.UNVERIFIED -> {
                            securityStatusText = "⚠️ Yeni Cihaz — SAS: $sas (Onaylayın)"
                            securityStatusColorHex = "#F59E0B"
                            approveBtnText = "SAS Onayla"
                            approveBtnVisible = true
                            notifyUiState()
                            appendDebugLog("Yeni cihaz bağlandı (Ed25519 Parmak İzi: $peerFp, SAS=$sas, MTU=${negotiatedPacketSize}B).")
                            appendBubble(
                                BubbleType.SYS,
                                "🔒 Şifreli bağlantı kuruldu — Yeni cihaz (SAS: $sas)",
                                persist = false
                            )
                        }
                        PeerTrustStatus.KEY_MISMATCH -> {
                            securityStatusText = "🚨 KİMLİK ANAHTARI DEĞİŞTİ (MITM UYARISI!) | SAS: $sas"
                            securityStatusColorHex = "#EF4444"
                            approveBtnText = "Yine de Onayla"
                            approveBtnVisible = true
                            notifyUiState()
                            appendDebugLog("MITM ŞÜPHESİ: $peerAddr için Ed25519 kimlik anahtarı değişti ($peerFp, SAS=$sas).")
                            appendBubble(
                                BubbleType.SYS,
                                "🚨 GÜVENLİK UYARISI (MITM ŞÜPHESİ): Kimlik anahtarı değişti! Gönderim engellendi (SAS: $sas).",
                                persist = false
                            )
                        }
                    }
                } catch (e: Exception) {
                    appendDebugLog("Anahtar türetme hatası: ${e.message}")
                }
            }

            CryptoAndFraming.PACKET_TYPE_HANDSHAKE -> {
                if (full.size != 33) {
                    appendDebugLog("El sıkışma hatası: Geçersiz paket uzunluğu (${full.size})")
                    return
                }
                val alreadyActive = synchronized(stateLock) {
                    phase == ConnectionPhase.HANDSHAKE_COMPLETE && sessionKey != null
                }
                if (alreadyActive) {
                    val msg = "[DBG-HS] Tekrarlanan el sıkışma paketi yoksayıldı (oturum zaten aktif)."
                    Log.d(LOG_TAG, msg)
                    appendDebugLog(msg)
                    return
                }
                val pcPubKey = full.copyOfRange(1, 33)
                val kx = localKx ?: CryptoAndFraming.X25519KeyPair().also { localKx = it }
                try {
                    val key = kx.deriveSharedAesKey(pcPubKey)
                    val sas = CryptoAndFraming.computeSasCode(kx.publicBytes, pcPubKey, key)
                    val accepted = synchronized(stateLock) {
                        if (phase == ConnectionPhase.HANDSHAKE_COMPLETE && sessionKey != null) {
                            false
                        } else {
                            txSeq.set(0L)
                            replayGuard.reset()
                            sessionKey = key
                            pendingPeerIdentityPub = null
                            lastSasCode = sas
                            trustStatus = PeerTrustStatus.UNVERIFIED
                            isMitmBlocked = false
                            peerFingerprint = "Karşı Parmak İzi: İmzasız (0x01)"
                            phase = ConnectionPhase.HANDSHAKE_COMPLETE
                            restorePeripheralOnConnectFail = false
                            true
                        }
                    }
                    if (!accepted) return
                    val dbgKey = "[DBG-KEY] AES-256 key[0..8]=${CryptoAndFraming.first8Hex(key)} (proto=0x01, mtu=${negotiatedPacketSize}B)"
                    Log.d(LOG_TAG, dbgKey)
                    appendDebugLog(dbgKey)
                    if (isPeripheralAdvertising) {
                        val replyPacket = CryptoAndFraming.encodeHandshakePacket(kx.publicBytes)
                        val replyFrames = CryptoAndFraming.chunkMessage(replyPacket, negotiatedPacketSize)
                        enqueueFrames(replyFrames)
                    }
                    securityStatusText = "⚠️ İmzasız 0x01 El Sıkışma | SAS: $sas"
                    securityStatusColorHex = "#F59E0B"
                    approveBtnVisible = false
                    notifyUiState()
                    appendDebugLog("İmzasız 0x01 el sıkışma tamamlandı (SAS=$sas, MTU=${negotiatedPacketSize}B).")
                    appendBubble(
                        BubbleType.SYS,
                        "⚠️ İmzasız şifreli bağlantı kuruldu (SAS: $sas)",
                        persist = false
                    )
                } catch (e: Exception) {
                    appendDebugLog("Anahtar türetme hatası: ${e.message}")
                }
            }

            CryptoAndFraming.PACKET_TYPE_ENCRYPTED_MSG -> {
                if (isMitmBlocked) {
                    appendBubble(
                        BubbleType.SYS,
                        "[Güvenlik: MITM (KeyMismatch) nedeniyle gelen mesaj engellendi]",
                        persist = false
                    )
                    return
                }
                val key = sessionKey
                if (key == null) {
                    appendDebugLog("[Şifreli mesaj alındı ama X25519 henüz tamamlanmadı]")
                    return
                }
                val dbgRx = "[DBG-RX] recv_len=${full.size} first8=${CryptoAndFraming.first8Hex(full)} last8=${CryptoAndFraming.last8Hex(full)}"
                Log.d(LOG_TAG, dbgRx)
                appendDebugLog(dbgRx)
                val encPayload = full.copyOfRange(1, full.size)
                try {
                    val plain = String(
                        CryptoAndFraming.decryptEncryptedPacket(key, encPayload, replayGuard),
                        Charsets.UTF_8
                    )
                    appendBubble(BubbleType.RECV, plain, persist = true, historyPrefix = "Karşı: ")
                } catch (e: SecurityException) {
                    appendDebugLog("[Güvenlik: ${e.message}]")
                } catch (e: Exception) {
                    appendDebugLog("[Çözme hatası: ${e.message}]")
                }
            }

            CryptoAndFraming.PACKET_TYPE_ENCRYPTED_FILE -> {
                if (isMitmBlocked) {
                    appendBubble(
                        BubbleType.SYS,
                        "[Güvenlik: MITM (KeyMismatch) nedeniyle gelen dosya engellendi]",
                        persist = false
                    )
                    return
                }
                val key = sessionKey
                if (key == null) {
                    appendDebugLog("[Şifreli dosya alındı ama X25519 henüz tamamlanmadı]")
                    return
                }
                val encPayload = full.copyOfRange(1, full.size)
                try {
                    val decoded =
                        CryptoAndFraming.decryptEncryptedFilePacket(key, encPayload, replayGuard)
                    val baseDir = File(appContext.getExternalFilesDir(null) ?: appContext.filesDir, "received")
                    baseDir.mkdirs()
                    val dest = File(baseDir, "${System.currentTimeMillis()}_${decoded.filename}")
                    dest.writeBytes(decoded.data)
                    val previewPath = if (CryptoAndFraming.isSupportedImageFilename(decoded.filename)) {
                        dest.absolutePath
                    } else {
                        null
                    }
                    val audioPath = if (CryptoAndFraming.isSupportedAudioFilename(decoded.filename)) {
                        dest.absolutePath
                    } else {
                        null
                    }
                    val icon = when {
                        audioPath != null -> "🎙️"
                        previewPath != null -> "📷"
                        else -> "📎"
                    }
                    val sizeLabel = CryptoAndFraming.formatByteSize(decoded.data.size)
                    appendBubble(
                        type = BubbleType.RECV,
                        text = "$icon ${decoded.filename} ($sizeLabel)",
                        persist = true,
                        imagePath = previewPath,
                        audioPath = audioPath,
                        historyPrefix = "Karşı (Dosya): "
                    )
                } catch (e: SecurityException) {
                    appendDebugLog("[Güvenlik: ${e.message}]")
                } catch (e: Exception) {
                    appendDebugLog("[Dosya çözme hatası: ${e.message}]")
                }
            }

            else -> {
                appendDebugLog("[Güvenlik: Şifreli modda şifresiz paket reddedildi (${full.size}B)]")
                appendBubble(
                    BubbleType.SYS,
                    "[Güvenlik: Şifreli modda şifresiz paket reddedildi]",
                    persist = false
                )
            }
        }
    }

    @SuppressLint("MissingPermission")
    private fun handleConnectionFailureOrTimeout(failedGatt: BluetoothGatt?, reason: String) {
        val shouldRestore = synchronized(stateLock) {
            cancelAllCentralTimersLocked()
            phase = ConnectionPhase.IDLE
            val restore = restorePeripheralOnConnectFail
            restorePeripheralOnConnectFail = false
            restore
        }
        resetWriteQueueAndProgress()
        assembler.reset()
        txSeq.set(0L)
        replayGuard.reset()
        sessionKey = null
        localKx = null
        rxChar = null
        txChar = null
        connectedDeviceAddress = null
        connectedDeviceLabel = null
        pendingPeerIdentityPub = null
        lastSasCode = null
        trustStatus = PeerTrustStatus.UNVERIFIED
        isMitmBlocked = false
        negotiatedPacketSize = DEFAULT_MTU_PACKET_SIZE

        val targetGatt = failedGatt ?: gatt
        try {
            targetGatt?.disconnect()
            targetGatt?.close()
        } catch (_: Exception) {
        }
        if (targetGatt == null || gatt === targetGatt) {
            gatt = null
        }

        statusText = "Bağlantı zaman aşımı / düştü ($reason)"
        peerFingerprint = "Karşı Parmak İzi: -"
        securityStatusText = "⏳ Otomatik X25519 el sıkışması bekleniyor"
        securityStatusColorHex = "#F59E0B"
        approveBtnVisible = false
        notifyUiState()
        logBleStep("[BLE] Bağlantı zaman aşımı / düştü ($reason)")

        if (shouldRestore) {
            logBleStep("[BLE] Duraklatılan Peripheral yayını otomatik geri başlatılıyor...")
            mainHandler.post { startPeripheral() }
        }
    }

    @SuppressLint("MissingPermission")
    private fun enableNotificationsAndHandshake(g: BluetoothGatt, peerAddr: String) {
        statusText = "Bağlı: $peerAddr (MTU=${negotiatedPacketSize + 3})"
        notifyUiState()
        appendDebugLog("GATT servisine bağlanıldı ($peerAddr, MTU=${negotiatedPacketSize + 3}).")

        val tx = txChar
        val cccd = tx?.getDescriptor(CCCD_UUID)
        if (tx != null && cccd != null) {
            g.setCharacteristicNotification(tx, true)
            val started = writeGattDescriptorCompat(
                g,
                cccd,
                BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
            )
            if (!started) {
                sendAutomaticHandshake()
            }
        } else {
            if (tx != null) {
                g.setCharacteristicNotification(tx, true)
            }
            sendAutomaticHandshake()
        }
    }

    @SuppressLint("MissingPermission")
    private fun resolvePreferredTargetDevice(
        scannedDevice: BluetoothDevice,
        advertisedName: String?
    ): BluetoothDevice {
        val manager = appContext.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
        val adapter = manager?.adapter ?: return scannedDevice
        val cachedIdentity = synchronized(stateLock) {
            resolvedIdentityByRpa[scannedDevice.address.uppercase(Locale.US)]
        }
        if (cachedIdentity != null && !cachedIdentity.equals(scannedDevice.address, ignoreCase = true)) {
            try {
                return adapter.getRemoteDevice(cachedIdentity)
            } catch (_: Exception) {
            }
        }
        val bonded = try {
            adapter.bondedDevices ?: emptySet()
        } catch (_: Exception) {
            emptySet()
        }
        if (bonded.isEmpty()) return scannedDevice
        val candidates = bonded.map { b ->
            CryptoAndFraming.BondedDeviceCandidate(
                address = b.address,
                name = try { b.name } catch (_: Exception) { null },
                isLeCapable = try {
                    b.type != BluetoothDevice.DEVICE_TYPE_CLASSIC
                } catch (_: Exception) {
                    true
                }
            )
        }
        val localName = try {
            advertisedName ?: scannedDevice.name
        } catch (_: Exception) {
            advertisedName
        }
        val preferredAddr = CryptoAndFraming.selectBondedIdentityAddress(
            scannedDevice.address,
            localName,
            candidates
        ) ?: return scannedDevice
        return bonded.firstOrNull { it.address.equals(preferredAddr, ignoreCase = true) }
            ?: scannedDevice
    }

    @SuppressLint("MissingPermission")
    private fun triggerServiceDiscovery(g: BluetoothGatt, peerAddr: String, delayMs: Long) {
        val shouldDiscover = synchronized(stateLock) {
            cancelConnectWatchdogLocked()
            cancelRpaFallbackLocked()
            if (gatt !== g || phase != ConnectionPhase.CONNECTING) {
                false
            } else {
                phase = ConnectionPhase.DISCOVERING_SERVICES
                true
            }
        }
        if (!shouldDiscover) return

        connectedDeviceAddress = peerAddr
        statusText = "Bağlı ($peerAddr), servisler keşfediliyor..."
        notifyUiState()

        val discoverTask = Runnable {
            val runNow = synchronized(stateLock) {
                if (gatt === g && phase == ConnectionPhase.DISCOVERING_SERVICES) {
                    discoverServicesRunnable = null
                    true
                } else {
                    false
                }
            }
            if (!runNow) return@Runnable
            logBleStep("[BLE] discoverServices() çağrıldı")
            val started = try {
                g.discoverServices()
            } catch (_: Exception) {
                false
            }
            if (!started) {
                handleConnectionFailureOrTimeout(g, "discoverServices() false döndü")
            }
        }
        synchronized(stateLock) {
            cancelDiscoverServicesLocked()
            if (gatt === g && phase == ConnectionPhase.DISCOVERING_SERVICES) {
                discoverServicesRunnable = discoverTask
                if (delayMs > 0L) {
                    mainHandler.postDelayed(discoverTask, delayMs)
                } else {
                    mainHandler.post(discoverTask)
                }
            }
        }
    }

    @SuppressLint("MissingPermission")
    private fun openGattWithWatchdogAndRpaFallback(
        connectDevice: BluetoothDevice,
        scannedRpaAddress: String,
        gattCallback: BluetoothGattCallback,
        allowRpaRebind: Boolean
    ) {
        val manager = appContext.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
        val preConnectAddresses = try {
            manager?.getConnectedDevices(BluetoothProfile.GATT)
                ?.map { it.address.uppercase(Locale.US) }
                ?.toSet()
                ?: emptySet()
        } catch (_: Exception) {
            emptySet()
        }

        logBleStep("[BLE] connectGatt -> ${connectDevice.address}")
        val newGatt = try {
            connectDevice.connectGatt(
                appContext,
                false,
                gattCallback,
                BluetoothDevice.TRANSPORT_LE
            )
        } catch (_: Exception) {
            null
        }
        gatt = newGatt
        if (newGatt == null) {
            handleConnectionFailureOrTimeout(null, "connectGatt null döndü")
            return
        }

        val watchdog = Runnable {
            val timedOut = synchronized(stateLock) {
                if (gatt === newGatt && phase == ConnectionPhase.CONNECTING) {
                    connectWatchdogRunnable = null
                    true
                } else {
                    false
                }
            }
            if (timedOut) {
                handleConnectionFailureOrTimeout(newGatt, "8 sn zaman aşımı")
            }
        }

        val rpaFallback = Runnable {
            val shouldCheck = synchronized(stateLock) {
                if (gatt === newGatt && phase == ConnectionPhase.CONNECTING) {
                    rpaFallbackRunnable = null
                    true
                } else {
                    false
                }
            }
            if (!shouldCheck) return@Runnable

            val connState = try {
                manager?.getConnectionState(connectDevice, BluetoothProfile.GATT)
                    ?: BluetoothProfile.STATE_DISCONNECTED
            } catch (_: Exception) {
                BluetoothProfile.STATE_DISCONNECTED
            }
            val connectedGattDevices = try {
                manager?.getConnectedDevices(BluetoothProfile.GATT) ?: emptyList()
            } catch (_: Exception) {
                emptyList()
            }
            val bondedDevices = try {
                manager?.adapter?.bondedDevices ?: emptySet()
            } catch (_: Exception) {
                emptySet()
            }
            val bondedAddresses = bondedDevices
                .map { it.address.uppercase(Locale.US) }
                .toSet()

            val activeConnectedMap = LinkedHashMap<String, BluetoothDevice>()
            for (d in connectedGattDevices) {
                activeConnectedMap[d.address.uppercase(Locale.US)] = d
            }
            for (b in bondedDevices) {
                val bNorm = b.address.uppercase(Locale.US)
                if (!activeConnectedMap.containsKey(bNorm)) {
                    val bState = try {
                        manager?.getConnectionState(b, BluetoothProfile.GATT)
                            ?: BluetoothProfile.STATE_DISCONNECTED
                    } catch (_: Exception) {
                        BluetoothProfile.STATE_DISCONNECTED
                    }
                    if (bState == BluetoothProfile.STATE_CONNECTED) {
                        activeConnectedMap[bNorm] = b
                    }
                }
            }
            val activeConnectedDevices = activeConnectedMap.values.toList()

            if (allowRpaRebind) {
                val resolvedAddr = CryptoAndFraming.selectNewlyConnectedIdentityAddress(
                    targetAddress = connectDevice.address,
                    preConnectAddresses = preConnectAddresses,
                    connectedAddresses = activeConnectedDevices.map { it.address },
                    bondedAddresses = bondedAddresses
                )
                val resolvedDev = resolvedAddr?.let { addr ->
                    activeConnectedDevices.firstOrNull { it.address.equals(addr, ignoreCase = true) }
                }
                if (resolvedDev != null) {
                    val stillConnecting = synchronized(stateLock) {
                        if (gatt === newGatt && phase == ConnectionPhase.CONNECTING) {
                            resolvedIdentityByRpa[scannedRpaAddress.uppercase(Locale.US)] = resolvedDev.address
                            cancelConnectWatchdogLocked()
                            gatt = null
                            true
                        } else {
                            false
                        }
                    }
                    if (!stillConnecting) return@Runnable
                    try {
                        newGatt.close()
                    } catch (_: Exception) {
                    }
                    connectedDeviceAddress = resolvedDev.address
                    logBleStep("[BLE] RPA yönlendirmesi -> ${resolvedDev.address}")
                    openGattWithWatchdogAndRpaFallback(
                        connectDevice = resolvedDev,
                        scannedRpaAddress = scannedRpaAddress,
                        gattCallback = gattCallback,
                        allowRpaRebind = false
                    )
                    return@Runnable
                }
            }

            if (connState == BluetoothProfile.STATE_CONNECTED ||
                activeConnectedDevices.any { it.address.equals(connectDevice.address, ignoreCase = true) }
            ) {
                logBleStep("[BLE] RPA/sessiz bağlantı tespit edildi (1.5s): ${connectDevice.address} bağlı, discoverServices() tetikleniyor")
                triggerServiceDiscovery(newGatt, connectDevice.address, delayMs = 0L)
                return@Runnable
            }

            Log.d(
                LOG_TAG,
                "[BLE] 1.5s RPA kontrolü: henüz bağlı cihaz yok (state=$connState, connected=${activeConnectedDevices.size})"
            )
        }

        synchronized(stateLock) {
            cancelConnectWatchdogLocked()
            cancelRpaFallbackLocked()
            if (gatt === newGatt && phase == ConnectionPhase.CONNECTING) {
                connectWatchdogRunnable = watchdog
                rpaFallbackRunnable = rpaFallback
                mainHandler.postDelayed(watchdog, CONNECT_TIMEOUT_MS)
                mainHandler.postDelayed(rpaFallback, RPA_FALLBACK_CHECK_MS)
            }
        }
    }

    @SuppressLint("MissingPermission")
    fun connectToDevice(device: BluetoothDevice, advertisedName: String? = null) {
        val shouldRestorePeripheral = synchronized(stateLock) {
            isPeripheralAdvertising || restorePeripheralOnConnectFail
        }
        stopPeripheral(silent = true)
        val targetDevice = resolvePreferredTargetDevice(device, advertisedName)
        resetWriteQueueAndProgress()
        assembler.reset()
        txSeq.set(0L)
        replayGuard.reset()
        sessionKey = null
        localKx = null
        rxChar = null
        txChar = null
        connectedDeviceAddress = targetDevice.address
        val friendlyName = advertisedName ?: try { targetDevice.name } catch (_: Exception) { null }
        connectedDeviceLabel = CryptoAndFraming.formatChatDeviceLabel(friendlyName, targetDevice.address)
        pendingPeerIdentityPub = null
        lastSasCode = null
        trustStatus = PeerTrustStatus.UNVERIFIED
        isMitmBlocked = false
        negotiatedPacketSize = DEFAULT_MTU_PACKET_SIZE

        statusText = "Bağlanılıyor: ${targetDevice.address}..."
        peerFingerprint = "Karşı Parmak İzi: -"
        securityStatusText = "⏳ Otomatik X25519 el sıkışması bekleniyor"
        securityStatusColorHex = "#F59E0B"
        approveBtnVisible = false

        try {
            gatt?.disconnect()
            gatt?.close()
        } catch (_: Exception) {
        }
        gatt = null
        val attemptId = synchronized(stateLock) {
            cancelAllCentralTimersLocked()
            connectAttemptSeq += 1L
            restorePeripheralOnConnectFail = shouldRestorePeripheral
            phase = ConnectionPhase.CONNECTING
            connectAttemptSeq
        }
        notifyUiState()

        if (!targetDevice.address.equals(device.address, ignoreCase = true)) {
            logBleStep("[BLE] Eşleşmiş kimlik adresi tercih edildi: ${device.address} -> ${targetDevice.address}")
        }

        val gattCallback = object : BluetoothGattCallback() {
            override fun onConnectionStateChange(g: BluetoothGatt, status: Int, newState: Int) {
                if (gatt !== g) return
                logBleStep("[BLE] onConnectionStateChange: status=$status newState=$newState")

                if (status != BluetoothGatt.GATT_SUCCESS) {
                    handleConnectionFailureOrTimeout(g, CryptoAndFraming.describeGattStatus(status))
                    return
                }

                if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                    val neverEstablished = synchronized(stateLock) { restorePeripheralOnConnectFail }
                    if (neverEstablished) {
                        handleConnectionFailureOrTimeout(g, "newState=0 (bağlantı tamamlanmadan kesildi)")
                        return
                    }
                    synchronized(stateLock) {
                        cancelAllCentralTimersLocked()
                        phase = ConnectionPhase.IDLE
                    }
                    resetWriteQueueAndProgress()
                    assembler.reset()
                    txSeq.set(0L)
                    replayGuard.reset()
                    sessionKey = null
                    localKx = null
                    rxChar = null
                    txChar = null
                    connectedDeviceAddress = null
                    connectedDeviceLabel = null
                    pendingPeerIdentityPub = null
                    lastSasCode = null
                    trustStatus = PeerTrustStatus.UNVERIFIED
                    isMitmBlocked = false
                    negotiatedPacketSize = DEFAULT_MTU_PACKET_SIZE
                    try {
                        g.disconnect()
                        g.close()
                    } catch (_: Exception) {
                    }
                    if (gatt === g) {
                        gatt = null
                    }
                    val statusLabel = CryptoAndFraming.describeGattStatus(status)
                    statusText = "Bağlantı kesildi ($statusLabel)"
                    peerFingerprint = "Karşı Parmak İzi: -"
                    securityStatusText = "⏳ Otomatik X25519 el sıkışması bekleniyor"
                    securityStatusColorHex = "#F59E0B"
                    approveBtnVisible = false
                    notifyUiState()
                    appendDebugLog("Bağlantı kesildi ($statusLabel).")
                    appendBubble(BubbleType.SYS, "Bağlantı kesildi", persist = false)
                    return
                }

                if (status == BluetoothGatt.GATT_SUCCESS && newState == BluetoothProfile.STATE_CONNECTED) {
                    val peerAddr = g.device?.address ?: connectedDeviceAddress ?: targetDevice.address
                    triggerServiceDiscovery(g, peerAddr, delayMs = DISCOVER_SERVICES_DELAY_MS)
                }
            }

            override fun onServicesDiscovered(g: BluetoothGatt, status: Int) {
                if (gatt !== g) return
                val services = g.services ?: emptyList()
                val chatService = g.getService(CHAT_SERVICE_UUID)
                val hasTarget = chatService != null
                logBleStep("[BLE] onServicesDiscovered: status=$status bulunan_servis_sayisi=${services.size} hedef_uuid_var_mi=$hasTarget")
                if (!hasTarget) {
                    logBleStep("[BLE] Bulunan servis UUID'leri: ${CryptoAndFraming.formatServiceUuids(services.map { it.uuid.toString() })}")
                }

                val shouldProceed = synchronized(stateLock) {
                    phase == ConnectionPhase.DISCOVERING_SERVICES
                }
                if (!shouldProceed) return

                if (status != BluetoothGatt.GATT_SUCCESS) {
                    handleConnectionFailureOrTimeout(g, "servis keşfi başarısız (status=$status)")
                    return
                }

                rxChar = chatService?.getCharacteristic(CHAT_RX_CHAR_UUID)
                txChar = chatService?.getCharacteristic(CHAT_TX_CHAR_UUID)

                if (rxChar == null) {
                    for (svc in services) {
                        for (ch in svc.characteristics) {
                            val props = ch.properties
                            if (rxChar == null && (props and BluetoothGattCharacteristic.PROPERTY_WRITE) != 0) {
                                rxChar = ch
                            }
                            if (txChar == null && (props and BluetoothGattCharacteristic.PROPERTY_NOTIFY) != 0) {
                                txChar = ch
                            }
                        }
                    }
                }

                if (rxChar == null) {
                    handleConnectionFailureOrTimeout(g, "yazılabilir karakteristik bulunamadı")
                    return
                }

                val mtuTransitioned = synchronized(stateLock) {
                    if (phase != ConnectionPhase.DISCOVERING_SERVICES) {
                        false
                    } else {
                        phase = ConnectionPhase.MTU_REQUESTING
                        true
                    }
                }
                if (!mtuTransitioned) return

                val peerAddr = g.device?.address ?: connectedDeviceAddress ?: targetDevice.address
                val mtuFallback = Runnable {
                    val timedOut = synchronized(stateLock) {
                        if (gatt === g && phase == ConnectionPhase.MTU_REQUESTING) {
                            phase = ConnectionPhase.ENABLING_NOTIFICATIONS
                            mtuFallbackRunnable = null
                            true
                        } else {
                            false
                        }
                    }
                    if (timedOut) {
                        logBleStep("[BLE] requestMtu(512) -> zaman aşımı (MTU=23 ile devam)")
                        enableNotificationsAndHandshake(g, peerAddr)
                    }
                }
                synchronized(stateLock) {
                    cancelMtuFallbackLocked()
                    if (gatt === g && phase == ConnectionPhase.MTU_REQUESTING) {
                        mtuFallbackRunnable = mtuFallback
                        mainHandler.postDelayed(mtuFallback, 2_000L)
                    }
                }

                val startedMtu = try {
                    g.requestMtu(REQUESTED_BLE_MTU)
                } catch (_: Exception) {
                    false
                }
                if (!startedMtu) {
                    val proceedNow = synchronized(stateLock) {
                        cancelMtuFallbackLocked()
                        if (gatt === g && phase == ConnectionPhase.MTU_REQUESTING) {
                            phase = ConnectionPhase.ENABLING_NOTIFICATIONS
                            true
                        } else {
                            false
                        }
                    }
                    if (proceedNow) {
                        enableNotificationsAndHandshake(g, peerAddr)
                    }
                }
            }

            override fun onMtuChanged(g: BluetoothGatt, mtu: Int, status: Int) {
                if (gatt !== g) return
                logBleStep("[BLE] requestMtu(512) -> onMtuChanged: mtu=$mtu status=$status")
                negotiatedPacketSize = if (status == BluetoothGatt.GATT_SUCCESS) {
                    (mtu - 3).coerceIn(DEFAULT_MTU_PACKET_SIZE, 244)
                } else {
                    DEFAULT_MTU_PACKET_SIZE
                }
                val shouldEnable = synchronized(stateLock) {
                    cancelMtuFallbackLocked()
                    if (phase == ConnectionPhase.MTU_REQUESTING) {
                        phase = ConnectionPhase.ENABLING_NOTIFICATIONS
                        true
                    } else {
                        false
                    }
                }
                if (shouldEnable) {
                    val peerAddr = g.device?.address ?: connectedDeviceAddress ?: targetDevice.address
                    enableNotificationsAndHandshake(g, peerAddr)
                }
            }

            override fun onDescriptorWrite(
                g: BluetoothGatt,
                descriptor: BluetoothGattDescriptor,
                status: Int
            ) {
                if (gatt !== g) return
                if (descriptor.uuid == CCCD_UUID) {
                    val shouldHandshake = synchronized(stateLock) {
                        phase == ConnectionPhase.ENABLING_NOTIFICATIONS
                    }
                    if (!shouldHandshake) return
                    if (status != BluetoothGatt.GATT_SUCCESS) {
                        appendDebugLog("Bildirim (CCCD) hatası (status=$status), yine de el sıkışma deneniyor...")
                    }
                    sendAutomaticHandshake()
                }
            }

            override fun onCharacteristicWrite(
                g: BluetoothGatt,
                characteristic: BluetoothGattCharacteristic,
                status: Int
            ) {
                if (gatt !== g) return
                if (status != BluetoothGatt.GATT_SUCCESS) {
                    resetWriteQueueAndProgress()
                    appendDebugLog("GATT yazma hatası (status=$status)")
                    return
                }
                completeCurrentTransferFrameAndDrain()
            }

            override fun onCharacteristicChanged(
                g: BluetoothGatt,
                ch: BluetoothGattCharacteristic,
                value: ByteArray
            ) {
                if (gatt !== g) return
                handleIncomingChunk(value)
            }

            @Deprecated("Deprecated in API 33")
            override fun onCharacteristicChanged(g: BluetoothGatt, ch: BluetoothGattCharacteristic) {
                if (gatt !== g) return
                if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
                    @Suppress("DEPRECATION")
                    val chunk = ch.value ?: return
                    handleIncomingChunk(chunk)
                }
            }
        }

        val connectTask = Runnable {
            val shouldConnect = synchronized(stateLock) {
                if (phase == ConnectionPhase.CONNECTING && connectAttemptSeq == attemptId) {
                    pendingConnectRunnable = null
                    true
                } else {
                    false
                }
            }
            if (!shouldConnect) return@Runnable

            openGattWithWatchdogAndRpaFallback(
                connectDevice = targetDevice,
                scannedRpaAddress = device.address,
                gattCallback = gattCallback,
                allowRpaRebind = true
            )
        }
        synchronized(stateLock) {
            cancelPendingConnectLocked()
            pendingConnectRunnable = connectTask
            mainHandler.postDelayed(connectTask, CONNECT_GATT_DELAY_MS)
        }
    }

    fun sendMessage(rawText: String): Boolean {
        if (isMitmBlocked) {
            appendBubble(
                BubbleType.SYS,
                "🚨 Kimlik anahtarı uyuşmazlığı (MITM uyarısı) nedeniyle gönderim engellendi.",
                persist = false
            )
            return false
        }
        val text = rawText.trim()
        if (!hasActiveTransport() || text.isEmpty()) return false

        return try {
            val seq = txSeq.incrementAndGet()
            val key = sessionKey
                ?: throw IllegalStateException("X25519 el sıkışması henüz tamamlanmadı.")
            val payload = CryptoAndFraming.encodeEncryptedPacket(
                key,
                seq,
                text.toByteArray(Charsets.UTF_8)
            )

            val dbgTx = "[DBG-TX] sent_len=${payload.size} first8=${CryptoAndFraming.first8Hex(payload)} last8=${CryptoAndFraming.last8Hex(payload)} seq=$seq mtu=$negotiatedPacketSize"
            Log.d(LOG_TAG, dbgTx)
            appendDebugLog(dbgTx)

            val frames = CryptoAndFraming.chunkMessage(payload, negotiatedPacketSize)
            enqueueFrames(frames)
            appendBubble(BubbleType.SENT, text, persist = true, historyPrefix = "Ben: ")
            true
        } catch (e: Exception) {
            appendBubble(BubbleType.SYS, "Gönderme hatası: ${e.message}", persist = false)
            false
        }
    }

    private fun queryDisplayName(uri: Uri): String {
        try {
            appContext.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
                ?.use { cursor ->
                    if (cursor.moveToFirst()) {
                        val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                        if (idx >= 0) {
                            val name = cursor.getString(idx)
                            if (!name.isNullOrBlank()) return name
                        }
                    }
                }
        } catch (_: Exception) {
        }
        return uri.lastPathSegment ?: "dosya.bin"
    }

    private fun compressImageBytesForBle(rawImageBytes: ByteArray): ByteArray? {
        val boundsOpts = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(rawImageBytes, 0, rawImageBytes.size, boundsOpts)
        val srcW = boundsOpts.outWidth
        val srcH = boundsOpts.outHeight
        if (srcW <= 0 || srcH <= 0) return null

        var sample = 1
        while (maxOf(srcW / sample, srcH / sample) > 1280) {
            sample *= 2
        }
        val decodeOpts = BitmapFactory.Options().apply { inSampleSize = sample }
        val baseBitmap = BitmapFactory.decodeByteArray(rawImageBytes, 0, rawImageBytes.size, decodeOpts)
            ?: return null

        val maxDims = intArrayOf(1024, 720, 480, 320)
        val qualities = intArrayOf(82, 68, 52, 38)
        var bestBytes: ByteArray? = null
        try {
            for (maxDim in maxDims) {
                val curMax = maxOf(baseBitmap.width, baseBitmap.height).coerceAtLeast(1)
                val scaled = if (curMax > maxDim) {
                    val ratio = maxDim.toFloat() / curMax.toFloat()
                    val w = (baseBitmap.width * ratio).toInt().coerceAtLeast(1)
                    val h = (baseBitmap.height * ratio).toInt().coerceAtLeast(1)
                    Bitmap.createScaledBitmap(baseBitmap, w, h, true)
                } else {
                    baseBitmap
                }
                try {
                    for (q in qualities) {
                        val baos = ByteArrayOutputStream()
                        scaled.compress(Bitmap.CompressFormat.JPEG, q, baos)
                        val compressed = baos.toByteArray()
                        bestBytes = compressed
                        if (compressed.size <= CryptoAndFraming.TARGET_COMPRESSED_IMAGE_BYTES) {
                            return compressed
                        }
                    }
                } finally {
                    if (scaled !== baseBitmap) {
                        scaled.recycle()
                    }
                }
            }
        } finally {
            baseBitmap.recycle()
        }
        return bestBytes?.takeIf { it.size <= CryptoAndFraming.MAX_TRANSFER_FILE_BYTES }
    }

    private fun replaceExtensionWithJpg(filename: String): String {
        val dot = filename.lastIndexOf('.')
        val stem = if (dot > 0) filename.substring(0, dot) else filename
        return "${stem.ifBlank { "foto" }}.jpg"
    }

    fun sendFileUri(uri: Uri) {
        if (isMitmBlocked) {
            appendBubble(
                BubbleType.SYS,
                "🚨 Kimlik anahtarı uyuşmazlığı (MITM uyarısı) nedeniyle dosya gönderimi engellendi.",
                persist = false
            )
            return
        }
        if (!hasActiveTransport()) {
            appendBubble(
                BubbleType.SYS,
                "Sistem: Dosya göndermek için önce bir cihaza bağlanın veya yayın başlatın.",
                persist = false
            )
            return
        }
        val key = sessionKey
        if (key == null) {
            appendBubble(
                BubbleType.SYS,
                "Sistem: X25519 el sıkışması henüz tamamlanmadı.",
                persist = false
            )
            return
        }

        Thread {
            try {
                val rawName = queryDisplayName(uri)
                var cleanName = CryptoAndFraming.sanitizeFilename(rawName)
                val mimeType = try {
                    appContext.contentResolver.getType(uri)
                } catch (_: Exception) {
                    null
                }
                val isImage = (mimeType?.startsWith("image/", ignoreCase = true) == true) ||
                    CryptoAndFraming.isSupportedImageFilename(cleanName)
                val isAudio = !isImage && (
                    (mimeType?.startsWith("audio/", ignoreCase = true) == true) ||
                        CryptoAndFraming.isSupportedAudioFilename(cleanName)
                    )

                val maxBytes = CryptoAndFraming.MAX_TRANSFER_FILE_BYTES
                val readCapBytes = if (isImage) 25 * 1024 * 1024 else maxBytes
                val out = ByteArrayOutputStream()
                appContext.contentResolver.openInputStream(uri)?.use { input ->
                    val buf = ByteArray(8192)
                    var total = 0
                    while (true) {
                        val read = input.read(buf)
                        if (read <= 0) break
                        total += read
                        if (total > readCapBytes) {
                            val limitMsg = if (isImage) {
                                "Sistem: Fotoğraf çok büyük (> 25 MB)."
                            } else {
                                "Sistem: Dosya çok büyük (> ${maxBytes / 1024} KB). BLE üzerinden tek seferde en fazla ${maxBytes / 1024} KB gönderilebilir."
                            }
                            appendBubble(BubbleType.SYS, limitMsg, persist = false)
                            return@Thread
                        }
                        out.write(buf, 0, read)
                    }
                } ?: run {
                    appendBubble(BubbleType.SYS, "Sistem: Seçilen dosya okunamadı.", persist = false)
                    return@Thread
                }

                val originalBytes = out.toByteArray()
                if (originalBytes.isEmpty()) {
                    appendBubble(BubbleType.SYS, "Sistem: Boş dosya gönderilemez.", persist = false)
                    return@Thread
                }

                var finalBytes = originalBytes
                var compressionNote = ""
                if (isImage && originalBytes.size > CryptoAndFraming.TARGET_COMPRESSED_IMAGE_BYTES) {
                    val compressed = compressImageBytesForBle(originalBytes)
                    if (compressed == null) {
                        appendBubble(
                            BubbleType.SYS,
                            "Sistem: Fotoğraf sıkıştırılamadı veya ${maxBytes / 1024} KB sınırını aşıyor.",
                            persist = false
                        )
                        return@Thread
                    }
                    finalBytes = compressed
                    cleanName = replaceExtensionWithJpg(cleanName)
                    compressionNote = " (${CryptoAndFraming.formatByteSize(originalBytes.size)} → ${CryptoAndFraming.formatByteSize(finalBytes.size)})"
                } else if (finalBytes.size > maxBytes) {
                    appendBubble(
                        BubbleType.SYS,
                        "Sistem: Dosya çok büyük (${CryptoAndFraming.formatByteSize(finalBytes.size)} > ${maxBytes / 1024} KB).",
                        persist = false
                    )
                    return@Thread
                }

                val activeKey = sessionKey
                if (isMitmBlocked || !hasActiveTransport() || activeKey == null) {
                    appendBubble(BubbleType.SYS, "Sistem: Bağlantı hazır değil, dosya gönderilemedi.", persist = false)
                    return@Thread
                }

                val pkt = CryptoAndFraming.encodeEncryptedFilePacket(
                    activeKey,
                    txSeq.incrementAndGet(),
                    cleanName,
                    finalBytes
                )
                val frames = CryptoAndFraming.chunkMessage(pkt, negotiatedPacketSize)
                val previewPath = if (isImage) {
                    try {
                        val previewDir = File(appContext.cacheDir, "sent_previews")
                        previewDir.mkdirs()
                        val previewFile = File(previewDir, "${System.currentTimeMillis()}_$cleanName")
                        previewFile.writeBytes(finalBytes)
                        previewFile.absolutePath
                    } catch (_: Exception) {
                        null
                    }
                } else {
                    null
                }
                val audioPath = if (isAudio) {
                    try {
                        val audioDir = File(appContext.cacheDir, "sent_audio")
                        audioDir.mkdirs()
                        val audioFile = File(audioDir, "${System.currentTimeMillis()}_$cleanName")
                        audioFile.writeBytes(finalBytes)
                        audioFile.absolutePath
                    } catch (_: Exception) {
                        null
                    }
                } else {
                    null
                }

                val icon = when {
                    isAudio -> "🎙️"
                    isImage -> "📷"
                    else -> "📎"
                }
                val sizeLabel = CryptoAndFraming.formatByteSize(finalBytes.size)
                enqueueFrames(frames, transferLabel = cleanName)
                appendBubble(
                    type = BubbleType.SENT,
                    text = "$icon $cleanName ($sizeLabel)$compressionNote",
                    persist = true,
                    imagePath = previewPath,
                    audioPath = audioPath,
                    historyPrefix = "Ben (Dosya): "
                )
            } catch (e: Exception) {
                appendBubble(BubbleType.SYS, "Dosya gönderme hatası: ${e.message}", persist = false)
            }
        }.start()
    }

    fun sendVoiceNote(recordedFile: File, durationSec: Int) {
        if (isMitmBlocked) {
            appendBubble(
                BubbleType.SYS,
                "🚨 Kimlik anahtarı uyuşmazlığı (MITM uyarısı) nedeniyle sesli not engellendi.",
                persist = false
            )
            return
        }
        val key = sessionKey
        if (!hasActiveTransport() || key == null) {
            appendBubble(
                BubbleType.SYS,
                "Sistem: Sesli not göndermek için şifreli bağlantı gerekir.",
                persist = false
            )
            return
        }

        try {
            if (!recordedFile.exists()) return
            val bytes = recordedFile.readBytes()
            if (bytes.isEmpty()) {
                appendBubble(BubbleType.SYS, "Sistem: Boş ses kaydı iptal edildi.", persist = false)
                return
            }
            val maxBytes = CryptoAndFraming.MAX_TRANSFER_FILE_BYTES
            if (bytes.size > maxBytes) {
                appendBubble(
                    BubbleType.SYS,
                    "Sistem: Sesli not çok büyük (${CryptoAndFraming.formatByteSize(bytes.size)} > ${maxBytes / 1024} KB). Daha kısa kaydedin.",
                    persist = false
                )
                return
            }

            val cleanName = CryptoAndFraming.sanitizeFilename(recordedFile.name)
            val pkt = CryptoAndFraming.encodeEncryptedFilePacket(
                key,
                txSeq.incrementAndGet(),
                cleanName,
                bytes
            )
            val frames = CryptoAndFraming.chunkMessage(pkt, negotiatedPacketSize)
            val savedPath = try {
                val audioDir = File(appContext.cacheDir, "sent_audio")
                audioDir.mkdirs()
                val copyFile = File(audioDir, cleanName)
                copyFile.writeBytes(bytes)
                copyFile.absolutePath
            } catch (_: Exception) {
                recordedFile.absolutePath
            }

            val secs = durationSec.coerceAtLeast(1)
            val sizeLabel = CryptoAndFraming.formatByteSize(bytes.size)
            enqueueFrames(frames, transferLabel = "Sesli not (${secs}sn)")
            appendBubble(
                type = BubbleType.SENT,
                text = "🎙️ Sesli not ($secs sn • $sizeLabel)",
                persist = true,
                audioPath = savedPath,
                historyPrefix = "Ben (Dosya): "
            )
        } catch (e: Exception) {
            appendBubble(BubbleType.SYS, "Sesli not gönderme hatası: ${e.message}", persist = false)
        }
    }

    private fun loadOrCreateLocalIdentity(): CryptoAndFraming.Ed25519IdentityKeyPair {
        val idFile = File(appContext.filesDir, "identity.key")
        if (idFile.exists()) {
            try {
                val existing = idFile.readBytes()
                if (existing.size == 32) {
                    return CryptoAndFraming.Ed25519IdentityKeyPair.fromSeed(existing)
                }
            } catch (_: Exception) {
            }
        }
        val fresh = CryptoAndFraming.Ed25519IdentityKeyPair.generate()
        try {
            idFile.writeBytes(fresh.seedBytes)
        } catch (_: Exception) {
        }
        return fresh
    }

    private fun getOrCreateLocalHistoryKey(): ByteArray {
        val keyFile = File(appContext.filesDir, "local_history.key")
        if (keyFile.exists()) {
            val existing = keyFile.readBytes()
            if (existing.size == 32) return existing
        }
        val fresh = CryptoAndFraming.generateRandomKey32()
        keyFile.writeBytes(fresh)
        return fresh
    }

    private fun parseHistoryLineToBubble(line: String): ChatBubbleItem {
        val match = Regex("^\\[(\\d{2}:\\d{2}:\\d{2})]\\s*(.*)$").find(line)
        val timeStr = match?.groupValues?.get(1) ?: ""
        val body = match?.groupValues?.get(2) ?: line
        return when {
            body.startsWith("Ben (Dosya): ") ->
                ChatBubbleItem(timeStr, BubbleType.SENT, body.removePrefix("Ben (Dosya): "))
            body.startsWith("Ben: ") ->
                ChatBubbleItem(timeStr, BubbleType.SENT, body.removePrefix("Ben: "))
            body.startsWith("Karşı (Dosya): ") ->
                ChatBubbleItem(timeStr, BubbleType.RECV, body.removePrefix("Karşı (Dosya): "))
            body.startsWith("Karşı: ") ->
                ChatBubbleItem(timeStr, BubbleType.RECV, body.removePrefix("Karşı: "))
            else ->
                ChatBubbleItem(timeStr, BubbleType.SYS, body)
        }
    }

    private fun loadEncryptedHistory() {
        val histFile = File(appContext.filesDir, "chat_history.enc")
        if (!histFile.exists()) return
        try {
            val storageKey = getOrCreateLocalHistoryKey()
            val plain = CryptoAndFraming.decryptLocalHistory(storageKey, histFile.readBytes())
            val lines = String(plain, Charsets.UTF_8)
                .lines()
                .filter { it.isNotBlank() }
                .takeLast(300)
            if (lines.isNotEmpty()) {
                synchronized(historyLock) {
                    historyLines.clear()
                    historyLines.addAll(lines)
                    chatItems.clear()
                    chatItems.add(
                        ChatBubbleItem(
                            timeStr = LocalTime.now().format(TIME_FMT),
                            type = BubbleType.SYS,
                            text = "🔒 Yerel şifreli geçmiş yüklendi (${lines.size} kayıt)"
                        )
                    )
                    for (l in lines) {
                        chatItems.add(parseHistoryLineToBubble(l))
                    }
                }
            }
        } catch (_: Exception) {
            // Corrupted or incompatible history file; ignore safely
        }
    }

    private fun persistHistoryLine(formattedLine: String) {
        try {
            val snapshot: String = synchronized(historyLock) {
                historyLines.add(formattedLine)
                while (historyLines.size > 300) {
                    historyLines.removeAt(0)
                }
                historyLines.joinToString("\n")
            }
            val storageKey = getOrCreateLocalHistoryKey()
            val enc = CryptoAndFraming.encryptLocalHistory(
                storageKey,
                snapshot.toByteArray(Charsets.UTF_8)
            )
            File(appContext.filesDir, "chat_history.enc").writeBytes(enc)
        } catch (_: Exception) {
        }
    }

    fun clearHistory() {
        synchronized(historyLock) {
            historyLines.clear()
            chatItems.clear()
        }
        try {
            val histFile = File(appContext.filesDir, "chat_history.enc")
            if (histFile.exists()) {
                histFile.delete()
            }
        } catch (_: Exception) {
        }
        mainHandler.post {
            listener?.onChatCleared()
        }
        appendBubble(
            BubbleType.SYS,
            "Sistem: Yerel şifreli sohbet geçmişi temizlendi.",
            persist = false
        )
    }
}
