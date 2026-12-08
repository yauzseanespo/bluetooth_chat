package com.bluetooth.chat

import android.Manifest
import android.annotation.SuppressLint
import android.bluetooth.*
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.content.pm.PackageManager
import android.graphics.Color
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.ParcelUuid
import android.view.ViewGroup
import android.widget.*
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import java.util.UUID

class MainActivity : AppCompatActivity() {

    companion object {
        val CHAT_SERVICE_UUID: UUID = UUID.fromString("6E400001-B5A3-F393-E0A9-E50E24DCCA9E")
        val CHAT_RX_CHAR_UUID: UUID = UUID.fromString("6E400002-B5A3-F393-E0A9-E50E24DCCA9E")
        val CHAT_TX_CHAR_UUID: UUID = UUID.fromString("6E400003-B5A3-F393-E0A9-E50E24DCCA9E")
        val CCCD_UUID: UUID = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")
        private const val SCAN_DURATION_MS = 10_000L
    }

    private var bluetoothAdapter: BluetoothAdapter? = null
    private var gatt: BluetoothGatt? = null
    private var rxChar: BluetoothGattCharacteristic? = null
    private var txChar: BluetoothGattCharacteristic? = null

    private var localKx: CryptoAndFraming.X25519KeyPair? = null
    @Volatile
    private var sessionKey: ByteArray? = null

    private val discoveredDevices = linkedMapOf<String, Boolean>() // address -> isChatPc
    private val deviceButtons = mutableMapOf<String, Button>()
    private val assembler = FrameAssembler()
    private val mainHandler = Handler(Looper.getMainLooper())

    private val writeLock = Any()
    private val writeQueue = ArrayDeque<ByteArray>()
    private var isWriting = false

    private lateinit var statusText: TextView
    private lateinit var securityStatusText: TextView
    private lateinit var encryptSwitch: CheckBox
    private lateinit var deviceListLayout: LinearLayout
    private lateinit var logView: TextView
    private lateinit var msgInput: EditText
    private lateinit var sendBtn: Button
    private lateinit var scanBtn: Button

    private val permLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { grants ->
        if (grants.values.all { it }) {
            startBleScan()
        } else {
            appendLog("Sistem: Bluetooth izinleri verilmedi.")
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val manager = getSystemService(Context.BLUETOOTH_SERVICE) as BluetoothManager
        bluetoothAdapter = manager.adapter

        buildUi()
    }

    private fun buildUi() {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(32, 48, 32, 32)
            setBackgroundColor(Color.parseColor("#0F172A"))
        }

        val title = TextView(this).apply {
            text = "Bluetooth Chat (Android)"
            textSize = 20f
            setTextColor(Color.WHITE)
        }
        statusText = TextView(this).apply {
            text = "Bağlı cihaz yok"
            textSize = 13f
            setTextColor(Color.parseColor("#94A3B8"))
        }
        securityStatusText = TextView(this).apply {
            text = "⏳ Otomatik X25519 el sıkışması bekleniyor"
            textSize = 13f
            setPadding(0, 8, 0, 8)
            setTextColor(Color.parseColor("#F59E0B"))
        }
        encryptSwitch = CheckBox(this).apply {
            text = "Otomatik X25519 + AES-256-GCM Şifreleme"
            isChecked = true
            setTextColor(Color.WHITE)
            setOnCheckedChangeListener { _, checked ->
                if (!checked && rxChar != null) {
                    sendBtn.isEnabled = true
                } else if (checked && sessionKey == null) {
                    sendBtn.isEnabled = false
                }
            }
        }
        scanBtn = Button(this).apply {
            text = "BLE Cihazlarını Tara (10s)"
            setOnClickListener { ensurePermissionsAndScan() }
        }
        deviceListLayout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }
        val deviceScroll = ScrollView(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 300
            )
            addView(deviceListLayout)
        }

        logView = TextView(this).apply {
            text = "Hazır. PC'de 'Yayın Başlat (Peripheral)' butonuna basın ve taramayı başlatın.\n"
            setTextColor(Color.parseColor("#E2E8F0"))
            textSize = 14f
        }
        val logScroll = ScrollView(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f
            )
            addView(logView)
        }

        val inputRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        msgInput = EditText(this).apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            hint = "Mesaj yazın..."
            setTextColor(Color.WHITE)
            setHintTextColor(Color.parseColor("#64748B"))
        }
        sendBtn = Button(this).apply {
            text = "Gönder"
            isEnabled = false
            setOnClickListener { sendCurrentMessage() }
        }
        inputRow.addView(msgInput)
        inputRow.addView(sendBtn)

        root.addView(title)
        root.addView(statusText)
        root.addView(securityStatusText)
        root.addView(encryptSwitch)
        root.addView(scanBtn)
        root.addView(deviceScroll)
        root.addView(logScroll)
        root.addView(inputRow)
        setContentView(root)
    }

    private fun requiredPermissions(): Array<String> {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            arrayOf(Manifest.permission.BLUETOOTH_SCAN, Manifest.permission.BLUETOOTH_CONNECT)
        } else {
            arrayOf(Manifest.permission.ACCESS_FINE_LOCATION)
        }
    }

    private fun ensurePermissionsAndScan() {
        val missing = requiredPermissions().filter {
            ContextCompat.checkSelfPermission(this, it) != PackageManager.PERMISSION_GRANTED
        }
        if (missing.isEmpty()) {
            startBleScan()
        } else {
            permLauncher.launch(missing.toTypedArray())
        }
    }

    @SuppressLint("MissingPermission")
    private fun startBleScan() {
        val scanner = bluetoothAdapter?.bluetoothLeScanner
        if (scanner == null) {
            appendLog("Hata: Bluetooth kapalı veya desteklenmiyor.")
            return
        }
        discoveredDevices.clear()
        deviceButtons.clear()
        deviceListLayout.removeAllViews()
        scanBtn.isEnabled = false
        scanBtn.text = "Taranıyor (10s)..."

        val chatParcelUuid = ParcelUuid(CHAT_SERVICE_UUID)
        val chatServiceFilter = ScanFilter.Builder()
            .setServiceUuid(chatParcelUuid)
            .build()
        val fallbackFilter = ScanFilter.Builder().build()
        val filters = listOf(chatServiceFilter, fallbackFilter)

        val settings = ScanSettings.Builder()
            .setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY)
            .build()

        val callback = object : ScanCallback() {
            override fun onScanResult(callbackType: Int, result: ScanResult) {
                val dev = result.device ?: return
                val addr = dev.address ?: return
                val hasChatService =
                    result.scanRecord?.serviceUuids?.contains(chatParcelUuid) == true
                val rawName = dev.name ?: result.scanRecord?.deviceName

                val prevIsChat = discoveredDevices[addr]
                if (prevIsChat == true) return
                if (prevIsChat != null && !hasChatService) return

                discoveredDevices[addr] = hasChatService
                val label = if (hasChatService) {
                    if (!rawName.isNullOrBlank()) {
                        "⭐ Bluetooth Chat PC - $rawName ($addr)"
                    } else {
                        "⭐ PC - Bluetooth Chat ($addr)"
                    }
                } else {
                    "${rawName ?: "İsimsiz BLE"} ($addr)"
                }

                mainHandler.post {
                    deviceButtons.remove(addr)?.let { existing ->
                        deviceListLayout.removeView(existing)
                    }
                    val btn = Button(this@MainActivity).apply {
                        text = label
                        isAllCaps = false
                        if (hasChatService) {
                            setBackgroundColor(Color.parseColor("#2563EB"))
                            setTextColor(Color.WHITE)
                        }
                        setOnClickListener {
                            try {
                                this@MainActivity.activeScanCallback?.let { cb ->
                                    scanner.stopScan(cb)
                                }
                            } catch (_: Exception) {
                            }
                            scanBtn.isEnabled = true
                            scanBtn.text = "BLE Cihazlarını Tara (10s)"
                            connectToDevice(dev)
                        }
                    }
                    deviceButtons[addr] = btn
                    if (hasChatService) {
                        deviceListLayout.addView(btn, 0)
                    } else {
                        deviceListLayout.addView(btn)
                    }
                }
            }
        }

        activeScanCallback = callback
        scanner.startScan(filters, settings, callback)
        mainHandler.postDelayed({
            try {
                scanner.stopScan(callback)
            } catch (_: Exception) {
            }
            scanBtn.isEnabled = true
            scanBtn.text = "BLE Cihazlarını Tara (10s)"
        }, SCAN_DURATION_MS)
    }

    private var activeScanCallback: ScanCallback? = null

    private fun resetWriteQueue() {
        synchronized(writeLock) {
            writeQueue.clear()
            isWriting = false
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

    private fun enqueueFrames(frames: List<ByteArray>) {
        val g = gatt ?: return
        val target = rxChar ?: return
        var firstPacket: ByteArray? = null
        synchronized(writeLock) {
            for (frame in frames) {
                writeQueue.addLast(frame)
            }
            if (!isWriting && writeQueue.isNotEmpty()) {
                isWriting = true
                firstPacket = writeQueue.removeFirst()
            }
        }
        firstPacket?.let { pkt ->
            if (!writeGattCharacteristicCompat(g, target, pkt)) {
                resetWriteQueue()
                mainHandler.post { appendLog("Gönderme hatası: GATT yazma başlatılamadı.") }
            }
        }
    }

    private fun drainNextQueuedPacket(g: BluetoothGatt, target: BluetoothGattCharacteristic) {
        val nextPacket: ByteArray? = synchronized(writeLock) {
            if (writeQueue.isNotEmpty()) {
                writeQueue.removeFirst()
            } else {
                isWriting = false
                null
            }
        }
        nextPacket?.let { pkt ->
            if (!writeGattCharacteristicCompat(g, target, pkt)) {
                resetWriteQueue()
                mainHandler.post { appendLog("Gönderme hatası: Sıradaki GATT paketi yazılamadı.") }
            }
        }
    }

    private fun sendAutomaticHandshake() {
        val kx = CryptoAndFraming.X25519KeyPair()
        localKx = kx
        sessionKey = null
        val hsPacket = CryptoAndFraming.encodeHandshakePacket(kx.publicBytes)
        val frames = CryptoAndFraming.chunkMessage(hsPacket, 20)
        mainHandler.post {
            securityStatusText.text = "🔑 X25519 açık anahtar gönderildi, PC yanıtı bekleniyor..."
            securityStatusText.setTextColor(Color.parseColor("#F59E0B"))
        }
        enqueueFrames(frames)
    }

    private fun handleIncomingChunk(chunk: ByteArray) {
        val full = assembler.pushChunk(chunk) ?: return
        if (full.isEmpty()) return

        when (full[0]) {
            CryptoAndFraming.PACKET_TYPE_HANDSHAKE -> {
                if (full.size != 33) {
                    mainHandler.post { appendLog("El sıkışma hatası: Geçersiz paket uzunluğu (${full.size})") }
                    return
                }
                val pcPubKey = full.copyOfRange(1, 33)
                val kx = localKx ?: CryptoAndFraming.X25519KeyPair().also { localKx = it }
                try {
                    sessionKey = kx.deriveSharedAesKey(pcPubKey)
                    mainHandler.post {
                        securityStatusText.text = "🔒 Şifreli bağlantı kuruldu"
                        securityStatusText.setTextColor(Color.parseColor("#22C55E"))
                        sendBtn.isEnabled = true
                        appendLog("🔒 Şifreli bağlantı kuruldu (X25519 + AES-256-GCM).")
                    }
                } catch (e: Exception) {
                    mainHandler.post { appendLog("Anahtar türetme hatası: ${e.message}") }
                }
            }

            CryptoAndFraming.PACKET_TYPE_ENCRYPTED_MSG -> {
                val key = sessionKey
                if (key == null) {
                    mainHandler.post { appendLog("[Şifreli mesaj alındı ama X25519 henüz tamamlanmadı]") }
                    return
                }
                val encPayload = full.copyOfRange(1, full.size)
                val text = try {
                    String(CryptoAndFraming.decryptAesGcm(key, encPayload), Charsets.UTF_8)
                } catch (e: Exception) {
                    "[Çözme hatası: ${e.message}]"
                }
                mainHandler.post { appendLog("Karşı: $text") }
            }

            else -> {
                val text = String(full, Charsets.UTF_8)
                mainHandler.post { appendLog("Karşı: $text") }
            }
        }
    }

    @SuppressLint("MissingPermission")
    private fun connectToDevice(device: BluetoothDevice) {
        statusText.text = "Bağlanılıyor: ${device.address}..."
        securityStatusText.text = "⏳ Otomatik X25519 el sıkışması bekleniyor"
        securityStatusText.setTextColor(Color.parseColor("#F59E0B"))
        sendBtn.isEnabled = false
        sessionKey = null
        localKx = null
        resetWriteQueue()
        assembler.reset()
        gatt?.close()
        gatt = device.connectGatt(this, false, object : BluetoothGattCallback() {
            override fun onConnectionStateChange(g: BluetoothGatt, status: Int, newState: Int) {
                if (newState == BluetoothProfile.STATE_CONNECTED) {
                    mainHandler.post { statusText.text = "Bağlı (${device.address}), servisler aranıyor..." }
                    g.discoverServices()
                } else if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                    resetWriteQueue()
                    assembler.reset()
                    sessionKey = null
                    mainHandler.post {
                        statusText.text = "Bağlantı kesildi"
                        securityStatusText.text = "⏳ Otomatik X25519 el sıkışması bekleniyor"
                        securityStatusText.setTextColor(Color.parseColor("#F59E0B"))
                        sendBtn.isEnabled = false
                    }
                }
            }

            override fun onServicesDiscovered(g: BluetoothGatt, status: Int) {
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
                    mainHandler.post { statusText.text = "Yazılabilir karakteristik bulunamadı" }
                    return
                }

                mainHandler.post {
                    statusText.text = "Bağlı: ${device.address}"
                    appendLog("Sistem: GATT servisine bağlanıldı.")
                }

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
                if (descriptor.uuid == CCCD_UUID) {
                    if (status == BluetoothGatt.GATT_SUCCESS) {
                        sendAutomaticHandshake()
                    } else {
                        mainHandler.post {
                            appendLog("Bildirim (CCCD) hatası (status=$status), yine de el sıkışma deneniyor...")
                        }
                        sendAutomaticHandshake()
                    }
                }
            }

            override fun onCharacteristicWrite(
                g: BluetoothGatt,
                characteristic: BluetoothGattCharacteristic,
                status: Int
            ) {
                if (status != BluetoothGatt.GATT_SUCCESS) {
                    resetWriteQueue()
                    mainHandler.post {
                        appendLog("GATT yazma hatası (status=$status)")
                    }
                    return
                }
                val target = rxChar ?: characteristic
                drainNextQueuedPacket(g, target)
            }

            override fun onCharacteristicChanged(
                g: BluetoothGatt,
                ch: BluetoothGattCharacteristic,
                value: ByteArray
            ) {
                handleIncomingChunk(value)
            }

            @Deprecated("Deprecated in API 33")
            override fun onCharacteristicChanged(g: BluetoothGatt, ch: BluetoothGattCharacteristic) {
                if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
                    @Suppress("DEPRECATION")
                    val chunk = ch.value ?: return
                    handleIncomingChunk(chunk)
                }
            }
        })
    }

    @SuppressLint("MissingPermission")
    private fun sendCurrentMessage() {
        val text = msgInput.text.toString().trim()
        if (rxChar == null || gatt == null) return
        if (text.isEmpty()) return

        try {
            val payload = if (encryptSwitch.isChecked) {
                val key = sessionKey
                    ?: throw IllegalStateException("X25519 el sıkışması henüz tamamlanmadı.")
                CryptoAndFraming.encodeEncryptedPacket(key, text.toByteArray(Charsets.UTF_8))
            } else {
                text.toByteArray(Charsets.UTF_8)
            }

            val frames = CryptoAndFraming.chunkMessage(payload, 20)
            enqueueFrames(frames)

            msgInput.setText("")
            appendLog("Ben: $text")
        } catch (e: Exception) {
            appendLog("Gönderme hatası: ${e.message}")
        }
    }

    private fun appendLog(line: String) {
        logView.append("$line\n")
    }
}
