package com.bluetooth.chat

import android.Manifest
import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.content.pm.PackageManager
import android.graphics.BitmapFactory
import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.util.Log
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.*
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat

class MainActivity : AppCompatActivity(), BleSessionManager.Listener {

    companion object {
        private const val SCAN_DURATION_MS = 10_000L
    }

    private enum class PendingPermAction {
        SCAN,
        ADVERTISE
    }

    private var bluetoothAdapter: BluetoothAdapter? = null
    private val discoveredDevices = linkedMapOf<String, Boolean>() // address -> isChatPeer
    private val deviceButtons = mutableMapOf<String, Button>()
    private val mainHandler = Handler(Looper.getMainLooper())
    private var activeScanCallback: ScanCallback? = null
    private var suppressSwitchListener = false
    private var isCurrentlyAdvertising = false
    private var pendingPermAction: PendingPermAction? = null

    private lateinit var statusText: TextView
    private lateinit var localFingerprintText: TextView
    private lateinit var peerFingerprintText: TextView
    private lateinit var securityStatusText: TextView
    private lateinit var approveBtn: Button
    private lateinit var encryptSwitch: CheckBox
    private lateinit var deviceListLayout: LinearLayout
    private lateinit var chatContainer: LinearLayout
    private lateinit var logScroll: ScrollView
    private lateinit var transferProgressText: TextView
    private lateinit var transferProgressBar: ProgressBar
    private lateinit var msgInput: EditText
    private lateinit var fileBtn: Button
    private lateinit var sendBtn: Button
    private lateinit var scanBtn: Button
    private lateinit var advertiseBtn: Button
    private lateinit var disconnectBtn: Button
    private lateinit var clearHistoryBtn: Button

    private val filePickerLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        if (uri != null) {
            BleSessionManager.sendFileUri(uri)
        }
    }

    private val permLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { grants ->
        val action = pendingPermAction
        pendingPermAction = null
        if (grants.values.all { it }) {
            when (action) {
                PendingPermAction.ADVERTISE -> togglePeripheralAdvertising()
                PendingPermAction.SCAN, null -> startBleScan()
            }
        } else {
            BleSessionManager.appendSystemMessage("Sistem: Bluetooth izinleri verilmedi.")
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val manager = getSystemService(Context.BLUETOOTH_SERVICE) as BluetoothManager
        bluetoothAdapter = manager.adapter

        BleSessionManager.init(this)
        buildUi()
        BleSessionManager.attachListener(this)
    }

    override fun onDestroy() {
        stopActiveScan()
        BleSessionManager.detachListener(this)
        if (isFinishing && !isChangingConfigurations) {
            BleSessionManager.stopPeripheral(silent = true)
            BleSessionManager.disconnect(silent = true)
        }
        super.onDestroy()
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
        localFingerprintText = TextView(this).apply {
            text = "🔑 Kimlik Parmak İzi: -"
            textSize = 12f
            setTextColor(Color.parseColor("#94A3B8"))
        }
        peerFingerprintText = TextView(this).apply {
            text = "Karşı Parmak İzi: -"
            textSize = 12f
            setTextColor(Color.parseColor("#94A3B8"))
        }
        securityStatusText = TextView(this).apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            text = "⏳ Otomatik X25519 el sıkışması bekleniyor"
            textSize = 13f
            setPadding(0, 8, 0, 8)
            setTextColor(Color.parseColor("#F59E0B"))
        }
        approveBtn = Button(this).apply {
            text = "SAS Onayla"
            visibility = View.GONE
            setOnClickListener { BleSessionManager.approveCurrentPeer() }
        }
        val securityRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            addView(securityStatusText)
            addView(approveBtn)
        }
        encryptSwitch = CheckBox(this).apply {
            text = "Otomatik X25519 + AES-256-GCM Şifreleme"
            isChecked = true
            setTextColor(Color.WHITE)
            setOnCheckedChangeListener { _, checked ->
                if (!suppressSwitchListener) {
                    BleSessionManager.setEncryptEnabled(checked)
                }
            }
        }
        val actionRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        scanBtn = Button(this).apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            text = "BLE Tara (10s)"
            setOnClickListener { ensurePermissionsAndScan() }
        }
        disconnectBtn = Button(this).apply {
            text = "Kes"
            isEnabled = false
            setOnClickListener { BleSessionManager.disconnect(silent = false) }
        }
        actionRow.addView(scanBtn)
        actionRow.addView(disconnectBtn)

        val actionRow2 = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        advertiseBtn = Button(this).apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            text = "Yayın Başlat (Peripheral)"
            setOnClickListener { ensurePermissionsAndToggleAdvertise() }
        }
        clearHistoryBtn = Button(this).apply {
            text = "Geçmişi Sil"
            setOnClickListener { BleSessionManager.clearHistory() }
        }
        actionRow2.addView(advertiseBtn)
        actionRow2.addView(clearHistoryBtn)

        deviceListLayout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }
        val deviceScroll = ScrollView(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 240
            )
            addView(deviceListLayout)
        }

        chatContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(8, 12, 8, 12)
        }
        logScroll = ScrollView(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f
            )
            addView(chatContainer)
        }

        transferProgressText = TextView(this).apply {
            textSize = 12f
            setTextColor(Color.parseColor("#93C5FD"))
            setPadding(0, 6, 0, 2)
            visibility = View.GONE
        }
        transferProgressBar = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                bottomMargin = 6
            }
            max = 100
            progress = 0
            visibility = View.GONE
        }

        val inputRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        fileBtn = Button(this).apply {
            text = "📎"
            isEnabled = false
            setOnClickListener { filePickerLauncher.launch(arrayOf("*/*")) }
        }
        msgInput = EditText(this).apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            hint = "Mesaj yazın..."
            setTextColor(Color.WHITE)
            setHintTextColor(Color.parseColor("#64748B"))
        }
        sendBtn = Button(this).apply {
            text = "Gönder"
            isEnabled = false
            setOnClickListener {
                if (BleSessionManager.sendMessage(msgInput.text.toString())) {
                    msgInput.setText("")
                }
            }
        }
        inputRow.addView(fileBtn)
        inputRow.addView(msgInput)
        inputRow.addView(sendBtn)

        root.addView(title)
        root.addView(statusText)
        root.addView(localFingerprintText)
        root.addView(peerFingerprintText)
        root.addView(securityRow)
        root.addView(encryptSwitch)
        root.addView(actionRow)
        root.addView(actionRow2)
        root.addView(deviceScroll)
        root.addView(logScroll)
        root.addView(transferProgressText)
        root.addView(transferProgressBar)
        root.addView(inputRow)
        setContentView(root)
    }

    override fun onUiStateChanged(state: UiStateSnapshot) {
        statusText.text = state.statusText
        localFingerprintText.text = state.localFingerprint
        peerFingerprintText.text = state.peerFingerprint
        securityStatusText.text = state.securityStatusText
        securityStatusText.setTextColor(Color.parseColor(state.securityStatusColorHex))
        approveBtn.text = state.approveBtnText
        approveBtn.visibility = if (state.approveBtnVisible) View.VISIBLE else View.GONE
        suppressSwitchListener = true
        encryptSwitch.isChecked = state.encryptChecked
        suppressSwitchListener = false
        sendBtn.isEnabled = state.sendEnabled
        fileBtn.isEnabled = state.fileEnabled
        disconnectBtn.isEnabled = state.disconnectEnabled
        isCurrentlyAdvertising = state.isAdvertising
        advertiseBtn.text = if (state.isAdvertising) {
            "Yayını Durdur"
        } else {
            "Yayın Başlat (Peripheral)"
        }
    }

    override fun onChatItemAdded(item: ChatBubbleItem) {
        addChatBubble(item)
    }

    override fun onChatCleared() {
        chatContainer.removeAllViews()
    }

    override fun onTransferProgress(percent: Int, label: String?) {
        if (label.isNullOrBlank()) {
            transferProgressBar.visibility = View.GONE
            transferProgressText.visibility = View.GONE
            transferProgressBar.progress = 0
        } else {
            val clamped = percent.coerceIn(0, 100)
            transferProgressText.text = "📤 $label gönderiliyor (%$clamped)"
            transferProgressText.visibility = View.VISIBLE
            transferProgressBar.progress = clamped
            transferProgressBar.visibility = View.VISIBLE
        }
    }

    private fun addChatBubble(item: ChatBubbleItem) {
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                bottomMargin = 10
            }
            gravity = when (item.type) {
                BubbleType.SENT -> Gravity.END
                BubbleType.RECV -> Gravity.START
                BubbleType.SYS -> Gravity.CENTER_HORIZONTAL
            }
        }

        val bubbleBg = GradientDrawable().apply {
            cornerRadius = 18f
            setColor(
                when (item.type) {
                    BubbleType.SENT -> Color.parseColor("#2563EB")
                    BubbleType.RECV -> Color.parseColor("#1E293B")
                    BubbleType.SYS -> Color.parseColor("#162032")
                }
            )
        }

        val bubbleBox = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = bubbleBg
            setPadding(22, 14, 22, 14)
        }

        val maxBubbleTextWidth = (resources.displayMetrics.widthPixels * 0.78).toInt()
        val msgView = TextView(this).apply {
            maxWidth = maxBubbleTextWidth
            if (item.type == BubbleType.SYS) {
                text = if (item.timeStr.isNotBlank()) "[${item.timeStr}] ${item.text}" else item.text
                textSize = 12f
                setTextColor(Color.parseColor("#94A3B8"))
                gravity = Gravity.CENTER
            } else {
                text = item.text
                textSize = 14f
                setTextColor(
                    if (item.type == BubbleType.SENT) Color.WHITE else Color.parseColor("#E2E8F0")
                )
            }
        }
        bubbleBox.addView(msgView)

        val imgPath = item.imagePath
        if (imgPath != null) {
            val bmp = BitmapFactory.decodeFile(imgPath)
            if (bmp != null) {
                val imgView = ImageView(this).apply {
                    setImageBitmap(bmp)
                    adjustViewBounds = true
                    maxWidth = 600
                    maxHeight = 480
                    scaleType = ImageView.ScaleType.FIT_CENTER
                    layoutParams = LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT
                    ).apply {
                        topMargin = 10
                    }
                }
                bubbleBox.addView(imgView)
            }
        }

        if (item.type != BubbleType.SYS && item.timeStr.isNotBlank()) {
            val timeView = TextView(this).apply {
                text = item.timeStr
                textSize = 10f
                setTextColor(Color.parseColor("#CBD5E1"))
                gravity = Gravity.END
                setPadding(0, 4, 0, 0)
            }
            bubbleBox.addView(timeView)
        }

        row.addView(bubbleBox)
        chatContainer.addView(row)
        logScroll.post { logScroll.fullScroll(View.FOCUS_DOWN) }
    }

    private fun requiredScanPermissions(): Array<String> {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            arrayOf(Manifest.permission.BLUETOOTH_SCAN, Manifest.permission.BLUETOOTH_CONNECT)
        } else {
            arrayOf(Manifest.permission.ACCESS_FINE_LOCATION)
        }
    }

    private fun requiredAdvertisePermissions(): Array<String> {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            arrayOf(Manifest.permission.BLUETOOTH_ADVERTISE, Manifest.permission.BLUETOOTH_CONNECT)
        } else {
            emptyArray()
        }
    }

    private fun ensurePermissionsAndScan() {
        val missing = requiredScanPermissions().filter {
            ContextCompat.checkSelfPermission(this, it) != PackageManager.PERMISSION_GRANTED
        }
        if (missing.isEmpty()) {
            startBleScan()
        } else {
            pendingPermAction = PendingPermAction.SCAN
            permLauncher.launch(missing.toTypedArray())
        }
    }

    private fun ensurePermissionsAndToggleAdvertise() {
        val missing = requiredAdvertisePermissions().filter {
            ContextCompat.checkSelfPermission(this, it) != PackageManager.PERMISSION_GRANTED
        }
        if (missing.isEmpty()) {
            togglePeripheralAdvertising()
        } else {
            pendingPermAction = PendingPermAction.ADVERTISE
            permLauncher.launch(missing.toTypedArray())
        }
    }

    private fun togglePeripheralAdvertising() {
        if (isCurrentlyAdvertising) {
            BleSessionManager.stopPeripheral(silent = false)
        } else {
            stopActiveScan()
            scanBtn.isEnabled = true
            scanBtn.text = "BLE Tara (10s)"
            BleSessionManager.startPeripheral()
        }
    }

    @SuppressLint("MissingPermission")
    private fun startBleScan() {
        val scanner = bluetoothAdapter?.bluetoothLeScanner
        if (scanner == null) {
            BleSessionManager.appendSystemMessage("Hata: Bluetooth kapalı veya desteklenmiyor.")
            return
        }
        discoveredDevices.clear()
        deviceButtons.clear()
        deviceListLayout.removeAllViews()
        scanBtn.isEnabled = false
        scanBtn.text = "Taranıyor (10s)..."

        val settings = ScanSettings.Builder()
            .setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY)
            .build()

        val callback = object : ScanCallback() {
            override fun onScanResult(callbackType: Int, result: ScanResult) {
                val dev = result.device ?: return
                val addr = dev.address ?: return
                val serviceUuids = result.scanRecord?.serviceUuids?.map { it.uuid }
                val mfgBytes = result.scanRecord?.getManufacturerSpecificData(
                    CryptoAndFraming.CHAT_MANUFACTURER_ID
                )
                if (!CryptoAndFraming.matchesChatAdvertisement(
                        serviceUuids,
                        BleSessionManager.CHAT_SERVICE_UUID,
                        mfgBytes
                    )
                ) {
                    return
                }
                val rawName = dev.name ?: result.scanRecord?.deviceName

                if (discoveredDevices.containsKey(addr)) return
                discoveredDevices[addr] = true
                val label = "⭐ ${CryptoAndFraming.formatChatDeviceLabel(rawName, addr)}"

                mainHandler.post {
                    deviceButtons.remove(addr)?.let { existing ->
                        deviceListLayout.removeView(existing)
                    }
                    val btn = Button(this@MainActivity).apply {
                        text = label
                        isAllCaps = false
                        setBackgroundColor(Color.parseColor("#2563EB"))
                        setTextColor(Color.WHITE)
                        setOnClickListener {
                            stopActiveScan()
                            scanBtn.isEnabled = true
                            scanBtn.text = "BLE Tara (10s)"
                            Log.d("BtChatScan", "Connecting to $addr (isConnectable=${result.isConnectable})")
                            BleSessionManager.connectToDevice(dev)
                        }
                    }
                    deviceButtons[addr] = btn
                    deviceListLayout.addView(btn, 0)
                }
            }
        }

        activeScanCallback = callback
        scanner.startScan(emptyList<ScanFilter>(), settings, callback)
        mainHandler.postDelayed({
            if (activeScanCallback === callback) {
                stopActiveScan()
                scanBtn.isEnabled = true
                scanBtn.text = "BLE Tara (10s)"
                if (discoveredDevices.isEmpty() && deviceListLayout.childCount == 0) {
                    val emptyHint = TextView(this@MainActivity).apply {
                        text = "Bluetooth Chat cihazı bulunamadı. Karşı cihazda Yayın (Peripheral) açık mı?"
                        textSize = 13f
                        setTextColor(Color.parseColor("#94A3B8"))
                        setPadding(8, 12, 8, 12)
                    }
                    deviceListLayout.addView(emptyHint)
                }
            }
        }, SCAN_DURATION_MS)
    }

    @SuppressLint("MissingPermission")
    private fun stopActiveScan() {
        val scanner = bluetoothAdapter?.bluetoothLeScanner
        activeScanCallback?.let { cb ->
            try {
                scanner?.stopScan(cb)
            } catch (_: Exception) {
            }
        }
        activeScanCallback = null
    }
}
