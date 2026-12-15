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
    val imagePath: String? = null
)

data class UiStateSnapshot(
    val statusText: String,
    val localFingerprint: String,
    val peerFingerprint: String,
    val securityStatusText: String,
    val securityStatusColorHex: String,
    val approveBtnVisible: Boolean,
    val approveBtnText: String,
    val encryptChecked: Boolean,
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
    }

    val CHAT_SERVICE_UUID: UUID = UUID.fromString("6E400001-B5A3-F393-E0A9-E50E24DCCA9E")
    val CHAT_RX_CHAR_UUID: UUID = UUID.fromString("6E400002-B5A3-F393-E0A9-E50E24DCCA9E")
    val CHAT_TX_CHAR_UUID: UUID = UUID.fromString("6E400003-B5A3-F393-E0A9-E50E24DCCA9E")
    val CCCD_UUID: UUID = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")
    private const val DEFAULT_MTU_PACKET_SIZE = 20
    private const val REQUESTED_BLE_MTU = 512
    private const val CONNECT_GATT_DELAY_MS = 200L
    private const val LOG_TAG = "BtChatCrypto"
    private val TIME_FMT: DateTimeFormatter = DateTimeFormatter.ofPattern("HH:mm:ss")

    private enum class ConnectionPhase {
        IDLE,
        CONNECTING,
        MTU_REQUESTING,
        DISCOVERING_SERVICES,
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

    private var gatt: BluetoothGatt? = null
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
    private var activeTransferLabel: String? = null
    private var transferTotalFrames: Int = 0
    private var transferCompletedFrames: Int = 0

    @Volatile
    private var encryptEnabled: Boolean = true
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
    @Volatile
    private var disconnectEnabled: Boolean = false

    private val historyLock = Any()
    private val historyLines = ArrayList<String>()
    private val chatItems = ArrayList<ChatBubbleItem>()

    @Synchronized
    fun init(context: Context) {
        if (initialized) return
        appContext = context.applicationContext
        localIdentity = loadOrCreateLocalIdentity()
        trustedPeers = TrustedPeersStore(File(appContext.filesDir, "trusted_peers.txt"))
        loadEncryptedHistory()
        synchronized(historyLock) {
            if (chatItems.isEmpty()) {
                chatItems.add(
                    ChatBubbleItem(
                        timeStr = LocalTime.now().format(TIME_FMT),
                        type = BubbleType.SYS,
                        text = "Hazır. Karşı cihazda 'Yayın Başlat (Peripheral)' butonuna basın veya bu cihazda yayın başlatın."
                    )
                )
            }
        }
        initialized = true
    }

    fun attachListener(l: Listener) {
        listener = l
        val snapshot = buildUiSnapshot()
        val itemsCopy: List<ChatBubbleItem> = synchronized(historyLock) {
            ArrayList(chatItems)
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
            l.onUiStateChanged(snapshot)
            l.onTransferProgress(transferPair.first, transferPair.second)
        }
    }

    fun detachListener(l: Listener) {
        if (listener === l) {
            listener = null
        }
    }

    fun setEncryptEnabled(checked: Boolean) {
        encryptEnabled = checked
        notifyUiState()
    }

    fun appendSystemMessage(line: String) {
        appendBubble(BubbleType.SYS, line, persist = false)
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
        val hasTransport = hasActiveTransport()
        val sendEnabled = when {
            isMitmBlocked -> false
            !hasTransport -> false
            !encryptEnabled -> true
            else -> sessionKey != null
        }
        val fileEnabled = when {
            isMitmBlocked -> false
            !hasTransport -> false
            !encryptEnabled -> false
            else -> sessionKey != null
        }
        val localFp = if (::localIdentity.isInitialized) {
            "🔑 Kimlik Parmak İzi: ${CryptoAndFraming.identityFingerprint(localIdentity.publicBytes)}"
        } else {
            "🔑 Kimlik Parmak İzi: -"
        }
        return UiStateSnapshot(
            statusText = statusText,
            localFingerprint = localFp,
            peerFingerprint = peerFingerprint,
            securityStatusText = securityStatusText,
            securityStatusColorHex = securityStatusColorHex,
            approveBtnVisible = approveBtnVisible,
            approveBtnText = approveBtnText,
            encryptChecked = encryptEnabled,
            sendEnabled = sendEnabled,
            fileEnabled = fileEnabled,
            disconnectEnabled = disconnectEnabled,
            isAdvertising = isPeripheralAdvertising
        )
    }

    private fun notifyUiState() {
        val snapshot = buildUiSnapshot()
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
        historyPrefix: String? = null
    ) {
        val ts = LocalTime.now().format(TIME_FMT)
        val item = ChatBubbleItem(timeStr = ts, type = type, text = text, imagePath = imagePath)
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

    private fun cancelMtuFallbackLocked() {
        mtuFallbackRunnable?.let { mainHandler.removeCallbacks(it) }
        mtuFallbackRunnable = null
    }

    private fun cancelPendingConnectLocked() {
        pendingConnectRunnable?.let { mainHandler.removeCallbacks(it) }
        pendingConnectRunnable = null
    }

    @SuppressLint("MissingPermission")
    fun disconnect(silent: Boolean) {
        synchronized(stateLock) {
            cancelPendingConnectLocked()
            cancelMtuFallbackLocked()
            phase = ConnectionPhase.IDLE
        }
        resetWriteQueueAndProgress()
        assembler.reset()
        txSeq.set(0L)
        replayGuard.reset()
        sessionKey = null
        localKx = null
        connectedDeviceAddress = null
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
        if (!silent) {
            statusText = "Bağlı cihaz yok"
            peerFingerprint = "Karşı Parmak İzi: -"
            securityStatusText = "⏳ Otomatik X25519 el sıkışması bekleniyor"
            securityStatusColorHex = "#F59E0B"
            approveBtnVisible = false
            disconnectEnabled = false
            notifyUiState()
            appendBubble(BubbleType.SYS, "Sistem: Bağlantı kapatıldı.", persist = false)
        }
    }

    private fun resetWriteQueueAndProgress() {
        val hadTransfer: Boolean
        synchronized(writeLock) {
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
        val writeType = if ((ch.properties and BluetoothGattCharacteristic.PROPERTY_WRITE) != 0) {
            BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT
        } else {
            BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE
        }
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            g.writeCharacteristic(ch, data, writeType) == BluetoothStatusCodes.SUCCESS
        } else {
            @Suppress("DEPRECATION")
            run {
                ch.writeType = writeType
                ch.value = data
                g.writeCharacteristic(ch)
            }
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
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            server.notifyCharacteristicChanged(device, ch, false, data) == BluetoothStatusCodes.SUCCESS
        } else {
            @Suppress("DEPRECATION")
            run {
                ch.value = data
                server.notifyCharacteristicChanged(device, ch, false)
            }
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
        if (!hasActiveTransport()) return
        var firstPacket: ByteArray? = null
        var startedTransferLabel: String? = null
        synchronized(writeLock) {
            if (transferLabel != null && frames.isNotEmpty()) {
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
                firstPacket = writeQueue.removeFirst()
            }
        }
        startedTransferLabel?.let { lbl ->
            notifyTransferProgress(0, lbl)
        }
        firstPacket?.let { pkt ->
            if (!sendOutgoingPacket(pkt)) {
                resetWriteQueueAndProgress()
                appendBubble(
                    BubbleType.SYS,
                    "Gönderme hatası: GATT yazma başlatılamadı.",
                    persist = false
                )
            }
        }
    }

    private fun completeCurrentTransferFrameAndDrain() {
        var progressUpdate: Pair<Int, String?>? = null
        val nextPacket: ByteArray? = synchronized(writeLock) {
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
                writeQueue.removeFirst()
            } else {
                isWriting = false
                null
            }
        }
        progressUpdate?.let { (pct, lbl) ->
            notifyTransferProgress(pct, lbl)
        }
        nextPacket?.let { pkt ->
            if (!sendOutgoingPacket(pkt)) {
                resetWriteQueueAndProgress()
                appendBubble(
                    BubbleType.SYS,
                    "Gönderme hatası: Sıradaki GATT paketi yazılamadı.",
                    persist = false
                )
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
            cancelPendingConnectLocked()
            cancelMtuFallbackLocked()
            phase = ConnectionPhase.IDLE
        }
        localKx = CryptoAndFraming.X25519KeyPair()
        sessionKey = null
        pendingPeerIdentityPub = null
        lastSasCode = null
        trustStatus = PeerTrustStatus.UNVERIFIED
        isMitmBlocked = false
        connectedDeviceAddress = null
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
                        appendBubble(
                            BubbleType.SYS,
                            "İstemci bağlantısı kesildi, yeni el sıkışma bekleniyor.",
                            persist = false
                        )
                    }
                }
            }

            override fun onMtuChanged(device: BluetoothDevice, mtu: Int) {
                negotiatedPacketSize = (mtu - 3).coerceIn(DEFAULT_MTU_PACKET_SIZE, 244)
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
                        statusText = "Karşı cihaz bağlandı (${device.address}) — el sıkışma bekleniyor..."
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
                        synchronized(stateLock) {
                            phase = ConnectionPhase.IDLE
                        }
                        statusText = "📡 Yayın aktif (Peripheral) — karşı cihaz bağlantısı bekleniyor..."
                        peerFingerprint = "Karşı Parmak İzi: -"
                        securityStatusText = "⏳ Otomatik X25519 el sıkışması bekleniyor"
                        securityStatusColorHex = "#F59E0B"
                        approveBtnVisible = false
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
                    handleIncomingChunk(value)
                }
            }

            override fun onNotificationSent(device: BluetoothDevice, status: Int) {
                if (status != BluetoothGatt.GATT_SUCCESS) {
                    resetWriteQueueAndProgress()
                    appendBubble(
                        BubbleType.SYS,
                        "GATT bildirim hatası (status=$status)",
                        persist = false
                    )
                    return
                }
                completeCurrentTransferFrameAndDrain()
            }
        })

        if (server == null) {
            appendBubble(
                BubbleType.SYS,
                "Hata: BLE GATT Server başlatılamadı.",
                persist = false
            )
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
                appendBubble(
                    BubbleType.SYS,
                    "Hata: BLE yayını başlatılamadı (kod=$errorCode).",
                    persist = false
                )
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
        disconnectEnabled = false
        notifyUiState()
        appendBubble(
            BubbleType.SYS,
            "📡 BLE GATT Server yayını başlatıldı. Karşı cihazdan bağlandığınızda anahtar otomatik eşleşecek.",
            persist = false
        )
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
        pendingPeerIdentityPub = null
        lastSasCode = null
        trustStatus = PeerTrustStatus.UNVERIFIED
        isMitmBlocked = false
        negotiatedPacketSize = DEFAULT_MTU_PACKET_SIZE
        synchronized(stateLock) {
            cancelPendingConnectLocked()
            cancelMtuFallbackLocked()
            phase = ConnectionPhase.IDLE
        }

        if (!silent) {
            statusText = "Bağlı cihaz yok"
            peerFingerprint = "Karşı Parmak İzi: -"
            securityStatusText = "⏳ Otomatik X25519 el sıkışması bekleniyor"
            securityStatusColorHex = "#F59E0B"
            approveBtnVisible = false
            disconnectEnabled = false
            notifyUiState()
            appendBubble(BubbleType.SYS, "Sistem: BLE yayını durduruldu.", persist = false)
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
        appendBubble(
            BubbleType.SYS,
            "✅ Cihaz onaylandı ve güvenilir listeye eklendi ($addr | $fp).",
            persist = false
        )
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
                    appendBubble(
                        BubbleType.SYS,
                        "İmzalı el sıkışma hatası: ${e.message}",
                        persist = false
                    )
                    return
                }

                val alreadyActive = synchronized(stateLock) {
                    phase == ConnectionPhase.HANDSHAKE_COMPLETE && sessionKey != null
                }
                if (alreadyActive) {
                    val msg = "[DBG-HS] Tekrarlanan el sıkışma paketi yoksayıldı (oturum zaten aktif)."
                    Log.d(LOG_TAG, msg)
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
                            true
                        }
                    }
                    if (!accepted) return

                    val dbgKey = "[DBG-KEY] AES-256 key[0..8]=${CryptoAndFraming.first8Hex(key)} (proto=0x04, mtu=${negotiatedPacketSize}B)"
                    Log.d(LOG_TAG, dbgKey)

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
                            appendBubble(
                                BubbleType.SYS,
                                "🔒 Doğrulanmış Ed25519 el sıkışması tamamlandı ($peerFp, MTU=${negotiatedPacketSize}B).",
                                persist = false
                            )
                            appendBubble(BubbleType.SYS, "🔢 Doğrulama Kodu (SAS): $sas", persist = false)
                        }
                        PeerTrustStatus.UNVERIFIED -> {
                            securityStatusText = "⚠️ Yeni Cihaz — SAS: $sas (Onaylayın)"
                            securityStatusColorHex = "#F59E0B"
                            approveBtnText = "SAS Onayla"
                            approveBtnVisible = true
                            notifyUiState()
                            appendBubble(
                                BubbleType.SYS,
                                "⚠️ Yeni cihaz bağlandı (Ed25519 Parmak İzi: $peerFp).",
                                persist = false
                            )
                            appendBubble(
                                BubbleType.SYS,
                                "🔢 Doğrulama Kodu (SAS): $sas — Karşı cihaz ekranındaki kodla eşleşiyorsa 'SAS Onayla' butonuna basın.",
                                persist = false
                            )
                        }
                        PeerTrustStatus.KEY_MISMATCH -> {
                            securityStatusText = "🚨 KİMLİK ANAHTARI DEĞİŞTİ (MITM UYARISI!) | SAS: $sas"
                            securityStatusColorHex = "#EF4444"
                            approveBtnText = "Yine de Onayla"
                            approveBtnVisible = true
                            notifyUiState()
                            appendBubble(
                                BubbleType.SYS,
                                "🚨 GÜVENLİK UYARISI (MITM ŞÜPHESİ): $peerAddr için Ed25519 kimlik anahtarı değişti! ($peerFp). Gönderim engellendi; SAS ($sas) kodunu doğrulamadan onaylamayın veya bağlantıyı kesin.",
                                persist = false
                            )
                        }
                    }
                } catch (e: Exception) {
                    appendBubble(
                        BubbleType.SYS,
                        "Anahtar türetme hatası: ${e.message}",
                        persist = false
                    )
                }
            }

            CryptoAndFraming.PACKET_TYPE_HANDSHAKE -> {
                if (full.size != 33) {
                    appendBubble(
                        BubbleType.SYS,
                        "El sıkışma hatası: Geçersiz paket uzunluğu (${full.size})",
                        persist = false
                    )
                    return
                }
                val alreadyActive = synchronized(stateLock) {
                    phase == ConnectionPhase.HANDSHAKE_COMPLETE && sessionKey != null
                }
                if (alreadyActive) {
                    val msg = "[DBG-HS] Tekrarlanan el sıkışma paketi yoksayıldı (oturum zaten aktif)."
                    Log.d(LOG_TAG, msg)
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
                            true
                        }
                    }
                    if (!accepted) return
                    val dbgKey = "[DBG-KEY] AES-256 key[0..8]=${CryptoAndFraming.first8Hex(key)} (proto=0x01, mtu=${negotiatedPacketSize}B)"
                    Log.d(LOG_TAG, dbgKey)
                    if (isPeripheralAdvertising) {
                        val replyPacket = CryptoAndFraming.encodeHandshakePacket(kx.publicBytes)
                        val replyFrames = CryptoAndFraming.chunkMessage(replyPacket, negotiatedPacketSize)
                        enqueueFrames(replyFrames)
                    }
                    securityStatusText = "⚠️ İmzasız 0x01 El Sıkışma | SAS: $sas"
                    securityStatusColorHex = "#F59E0B"
                    approveBtnVisible = false
                    notifyUiState()
                    appendBubble(
                        BubbleType.SYS,
                        "⚠️ İmzasız 0x01 el sıkışma tamamlandı (X25519 + AES-256-GCM, MTU paket=${negotiatedPacketSize}B).",
                        persist = false
                    )
                    appendBubble(
                        BubbleType.SYS,
                        "🔢 Doğrulama Kodu (SAS): $sas — Karşı cihaz ekranındaki kodla aynı olmalı.",
                        persist = false
                    )
                } catch (e: Exception) {
                    appendBubble(
                        BubbleType.SYS,
                        "Anahtar türetme hatası: ${e.message}",
                        persist = false
                    )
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
                    appendBubble(
                        BubbleType.SYS,
                        "[Şifreli mesaj alındı ama X25519 henüz tamamlanmadı]",
                        persist = false
                    )
                    return
                }
                val dbgRx = "[DBG-RX] recv_len=${full.size} first8=${CryptoAndFraming.first8Hex(full)} last8=${CryptoAndFraming.last8Hex(full)}"
                Log.d(LOG_TAG, dbgRx)
                val encPayload = full.copyOfRange(1, full.size)
                try {
                    val plain = String(
                        CryptoAndFraming.decryptEncryptedPacket(key, encPayload, replayGuard),
                        Charsets.UTF_8
                    )
                    appendBubble(BubbleType.RECV, plain, persist = true, historyPrefix = "Karşı: ")
                } catch (e: SecurityException) {
                    appendBubble(BubbleType.SYS, "[Güvenlik: ${e.message}]", persist = false)
                } catch (e: Exception) {
                    appendBubble(BubbleType.SYS, "[Çözme hatası: ${e.message}]", persist = false)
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
                    appendBubble(
                        BubbleType.SYS,
                        "[Şifreli dosya alındı ama X25519 henüz tamamlanmadı]",
                        persist = false
                    )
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
                    appendBubble(
                        type = BubbleType.RECV,
                        text = "📎 ${decoded.filename} (${decoded.data.size} B)",
                        persist = true,
                        imagePath = previewPath,
                        historyPrefix = "Karşı (Dosya): "
                    )
                } catch (e: SecurityException) {
                    appendBubble(BubbleType.SYS, "[Güvenlik: ${e.message}]", persist = false)
                } catch (e: Exception) {
                    appendBubble(BubbleType.SYS, "[Dosya çözme hatası: ${e.message}]", persist = false)
                }
            }

            else -> {
                if (encryptEnabled) {
                    appendBubble(
                        BubbleType.SYS,
                        "[Güvenlik: Şifreli modda şifresiz paket reddedildi]",
                        persist = false
                    )
                } else {
                    val text = String(full, Charsets.UTF_8)
                    appendBubble(BubbleType.RECV, text, persist = true, historyPrefix = "Karşı: ")
                }
            }
        }
    }

    @SuppressLint("MissingPermission")
    fun connectToDevice(device: BluetoothDevice) {
        stopPeripheral(silent = true)
        resetWriteQueueAndProgress()
        assembler.reset()
        txSeq.set(0L)
        replayGuard.reset()
        sessionKey = null
        localKx = null
        rxChar = null
        txChar = null
        connectedDeviceAddress = device.address
        pendingPeerIdentityPub = null
        lastSasCode = null
        trustStatus = PeerTrustStatus.UNVERIFIED
        isMitmBlocked = false
        negotiatedPacketSize = DEFAULT_MTU_PACKET_SIZE

        statusText = "Bağlanılıyor: ${device.address}..."
        peerFingerprint = "Karşı Parmak İzi: -"
        securityStatusText = "⏳ Otomatik X25519 el sıkışması bekleniyor"
        securityStatusColorHex = "#F59E0B"
        approveBtnVisible = false
        disconnectEnabled = false
        notifyUiState()

        try {
            gatt?.disconnect()
            gatt?.close()
        } catch (_: Exception) {
        }
        gatt = null
        synchronized(stateLock) {
            cancelPendingConnectLocked()
            cancelMtuFallbackLocked()
            phase = ConnectionPhase.CONNECTING
        }

        val gattCallback = object : BluetoothGattCallback() {
            override fun onConnectionStateChange(g: BluetoothGatt, status: Int, newState: Int) {
                if (gatt !== g) return
                val statusLabel = CryptoAndFraming.describeGattStatus(status)
                val connLog = "[BLE-CONN] addr=${device.address} status=$statusLabel newState=$newState"
                if (status == BluetoothGatt.GATT_SUCCESS) {
                    Log.d(LOG_TAG, connLog)
                } else {
                    Log.w(LOG_TAG, connLog)
                }

                if (status != BluetoothGatt.GATT_SUCCESS || newState == BluetoothProfile.STATE_DISCONNECTED) {
                    synchronized(stateLock) {
                        cancelPendingConnectLocked()
                        cancelMtuFallbackLocked()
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
                    pendingPeerIdentityPub = null
                    lastSasCode = null
                    trustStatus = PeerTrustStatus.UNVERIFIED
                    isMitmBlocked = false
                    negotiatedPacketSize = DEFAULT_MTU_PACKET_SIZE
                    try {
                        g.close()
                    } catch (_: Exception) {
                    }
                    if (gatt === g) {
                        gatt = null
                    }
                    if (status != BluetoothGatt.GATT_SUCCESS) {
                        statusText = "Bağlantı düştü: $statusLabel"
                        appendBubble(
                            BubbleType.SYS,
                            "⚠️ BLE bağlantı hatası (${device.address}): $statusLabel (newState=$newState)",
                            persist = false
                        )
                    } else {
                        statusText = "Bağlantı kesildi ($statusLabel)"
                        appendBubble(
                            BubbleType.SYS,
                            "Sistem: Bağlantı kesildi ($statusLabel).",
                            persist = false
                        )
                    }
                    peerFingerprint = "Karşı Parmak İzi: -"
                    securityStatusText = "⏳ Otomatik X25519 el sıkışması bekleniyor"
                    securityStatusColorHex = "#F59E0B"
                    approveBtnVisible = false
                    disconnectEnabled = false
                    notifyUiState()
                    return
                }

                if (status == BluetoothGatt.GATT_SUCCESS && newState == BluetoothProfile.STATE_CONNECTED) {
                    val shouldRequestMtu = synchronized(stateLock) {
                        if (phase != ConnectionPhase.CONNECTING) {
                            false
                        } else {
                            phase = ConnectionPhase.MTU_REQUESTING
                            true
                        }
                    }
                    if (!shouldRequestMtu) return

                    statusText = "Bağlı (${device.address}), MTU ve servisler hazırlanıyor..."
                    disconnectEnabled = true
                    notifyUiState()

                    val fallback = Runnable {
                        val shouldDiscover = synchronized(stateLock) {
                            if (gatt === g && phase == ConnectionPhase.MTU_REQUESTING) {
                                phase = ConnectionPhase.DISCOVERING_SERVICES
                                mtuFallbackRunnable = null
                                true
                            } else {
                                false
                            }
                        }
                        if (shouldDiscover) {
                            Log.d(LOG_TAG, "[DBG-MTU] MTU 2s fallback; starting discoverServices()")
                            g.discoverServices()
                        }
                    }
                    synchronized(stateLock) {
                        cancelMtuFallbackLocked()
                        if (gatt === g && phase == ConnectionPhase.MTU_REQUESTING) {
                            mtuFallbackRunnable = fallback
                            mainHandler.postDelayed(fallback, 2_000L)
                        }
                    }

                    val requested = try {
                        g.requestMtu(REQUESTED_BLE_MTU)
                    } catch (_: Exception) {
                        false
                    }
                    if (!requested) {
                        val shouldDiscoverNow = synchronized(stateLock) {
                            cancelMtuFallbackLocked()
                            if (gatt === g && phase == ConnectionPhase.MTU_REQUESTING) {
                                phase = ConnectionPhase.DISCOVERING_SERVICES
                                true
                            } else {
                                false
                            }
                        }
                        if (shouldDiscoverNow) {
                            g.discoverServices()
                        }
                    }
                }
            }

            override fun onMtuChanged(g: BluetoothGatt, mtu: Int, status: Int) {
                if (gatt !== g) return
                negotiatedPacketSize = if (status == BluetoothGatt.GATT_SUCCESS) {
                    (mtu - 3).coerceIn(DEFAULT_MTU_PACKET_SIZE, 244)
                } else {
                    DEFAULT_MTU_PACKET_SIZE
                }
                val shouldDiscover = synchronized(stateLock) {
                    cancelMtuFallbackLocked()
                    if (phase == ConnectionPhase.MTU_REQUESTING) {
                        phase = ConnectionPhase.DISCOVERING_SERVICES
                        true
                    } else {
                        false
                    }
                }
                if (shouldDiscover) {
                    g.discoverServices()
                }
            }

            override fun onServicesDiscovered(g: BluetoothGatt, status: Int) {
                if (gatt !== g) return
                val shouldProceed = synchronized(stateLock) {
                    if (phase != ConnectionPhase.DISCOVERING_SERVICES) {
                        false
                    } else if (status == BluetoothGatt.GATT_SUCCESS) {
                        phase = ConnectionPhase.ENABLING_NOTIFICATIONS
                        true
                    } else {
                        true
                    }
                }
                if (!shouldProceed) return
                if (status != BluetoothGatt.GATT_SUCCESS) {
                    statusText = "GATT servis keşfi başarısız (status=$status)"
                    notifyUiState()
                    return
                }
                val chatService = g.getService(CHAT_SERVICE_UUID)
                rxChar = chatService?.getCharacteristic(CHAT_RX_CHAR_UUID)
                txChar = chatService?.getCharacteristic(CHAT_TX_CHAR_UUID)

                if (rxChar == null) {
                    for (svc in g.services) {
                        for (ch in svc.characteristics) {
                            val props = ch.properties
                            if (rxChar == null && (props and (BluetoothGattCharacteristic.PROPERTY_WRITE or BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE)) != 0) {
                                rxChar = ch
                            }
                            if (txChar == null && (props and BluetoothGattCharacteristic.PROPERTY_NOTIFY) != 0) {
                                txChar = ch
                            }
                        }
                    }
                }

                if (rxChar == null) {
                    statusText = "Yazılabilir karakteristik bulunamadı"
                    notifyUiState()
                    return
                }

                statusText = "Bağlı: ${device.address} (MTU=${negotiatedPacketSize + 3})"
                notifyUiState()
                appendBubble(BubbleType.SYS, "Sistem: GATT servisine bağlanıldı.", persist = false)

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
                        appendBubble(
                            BubbleType.SYS,
                            "Bildirim (CCCD) hatası (status=$status), yine de el sıkışma deneniyor...",
                            persist = false
                        )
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
                    appendBubble(
                        BubbleType.SYS,
                        "GATT yazma hatası (status=$status)",
                        persist = false
                    )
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
                if (phase == ConnectionPhase.CONNECTING && connectedDeviceAddress == device.address) {
                    pendingConnectRunnable = null
                    true
                } else {
                    false
                }
            }
            if (shouldConnect) {
                Log.d(LOG_TAG, "[BLE-CONN] connectGatt(TRANSPORT_LE) -> ${device.address}")
                gatt = device.connectGatt(
                    appContext,
                    false,
                    gattCallback,
                    BluetoothDevice.TRANSPORT_LE
                )
            }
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
            val seq = if (encryptEnabled) txSeq.incrementAndGet() else 0L
            val payload = if (encryptEnabled) {
                val key = sessionKey
                    ?: throw IllegalStateException("X25519 el sıkışması henüz tamamlanmadı.")
                CryptoAndFraming.encodeEncryptedPacket(
                    key,
                    seq,
                    text.toByteArray(Charsets.UTF_8)
                )
            } else {
                text.toByteArray(Charsets.UTF_8)
            }

            val dbgTx = "[DBG-TX] sent_len=${payload.size} first8=${CryptoAndFraming.first8Hex(payload)} last8=${CryptoAndFraming.last8Hex(payload)} seq=$seq mtu=$negotiatedPacketSize"
            Log.d(LOG_TAG, dbgTx)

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
        if (!encryptEnabled) {
            appendBubble(
                BubbleType.SYS,
                "Sistem: Dosya aktarımı (0x03) yalnızca şifreli modda desteklenir.",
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

        try {
            val rawName = queryDisplayName(uri)
            val cleanName = CryptoAndFraming.sanitizeFilename(rawName)
            val maxBytes = CryptoAndFraming.MAX_TRANSFER_FILE_BYTES
            val out = ByteArrayOutputStream()
            appContext.contentResolver.openInputStream(uri)?.use { input ->
                val buf = ByteArray(4096)
                var total = 0
                while (true) {
                    val read = input.read(buf)
                    if (read <= 0) break
                    total += read
                    if (total > maxBytes) {
                        appendBubble(
                            BubbleType.SYS,
                            "Sistem: Dosya çok büyük (> 14 KB). BLE üzerinden tek seferde en fazla 14 KB gönderilebilir.",
                            persist = false
                        )
                        return
                    }
                    out.write(buf, 0, read)
                }
            } ?: run {
                appendBubble(BubbleType.SYS, "Sistem: Seçilen dosya okunamadı.", persist = false)
                return
            }

            val bytes = out.toByteArray()
            if (bytes.isEmpty()) {
                appendBubble(BubbleType.SYS, "Sistem: Boş dosya gönderilemez.", persist = false)
                return
            }

            val pkt = CryptoAndFraming.encodeEncryptedFilePacket(
                key,
                txSeq.incrementAndGet(),
                cleanName,
                bytes
            )
            val frames = CryptoAndFraming.chunkMessage(pkt, negotiatedPacketSize)
            val previewPath = if (CryptoAndFraming.isSupportedImageFilename(cleanName)) {
                try {
                    val previewDir = File(appContext.cacheDir, "sent_previews")
                    previewDir.mkdirs()
                    val previewFile = File(previewDir, "${System.currentTimeMillis()}_$cleanName")
                    previewFile.writeBytes(bytes)
                    previewFile.absolutePath
                } catch (_: Exception) {
                    null
                }
            } else {
                null
            }
            enqueueFrames(frames, transferLabel = cleanName)
            appendBubble(
                type = BubbleType.SENT,
                text = "📎 $cleanName (${bytes.size} B)",
                persist = true,
                imagePath = previewPath,
                historyPrefix = "Ben (Dosya): "
            )
        } catch (e: Exception) {
            appendBubble(BubbleType.SYS, "Dosya gönderme hatası: ${e.message}", persist = false)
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
