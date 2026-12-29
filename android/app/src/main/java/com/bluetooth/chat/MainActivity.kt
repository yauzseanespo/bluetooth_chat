package com.bluetooth.chat

import android.Manifest
import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothManager
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.graphics.BitmapFactory
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.media.MediaPlayer
import android.media.MediaRecorder
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.ParcelUuid
import android.text.Editable
import android.text.TextUtils
import android.text.TextWatcher
import android.util.Log
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.*
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import com.google.android.material.bottomsheet.BottomSheetBehavior
import com.google.android.material.bottomsheet.BottomSheetDialog
import java.io.File
import java.util.Locale

class MainActivity : AppCompatActivity(), BleSessionManager.Listener, SosBeaconManager.Listener {

    companion object {
        private const val SCAN_DURATION_MS = 10_000L
        private const val MAX_VOICE_RECORD_SEC = 30
        private const val COLOR_BG_ROOT = "#0F172A"
        private const val COLOR_BG_SURFACE = "#1E293B"
        private const val COLOR_BG_ELEVATED = "#334155"
        private const val COLOR_BG_TERMINAL = "#020617"
        private const val COLOR_TEXT_MUTED = "#94A3B8"
        private const val COLOR_TEXT_LIGHT = "#CBD5E1"
        private const val COLOR_DOT_IDLE = "#64748B"
        private const val COLOR_DOT_WARN = "#F59E0B"
        private const val COLOR_DOT_CONNECTED = "#22C55E"
        private const val COLOR_DOT_MITM = "#EF4444"
        private const val COLOR_BTN_PRIMARY = "#2563EB"
        private const val COLOR_BTN_TEAL = "#0D9488"
        private const val COLOR_BTN_TEAL_ACTIVE = "#0F766E"
        private const val COLOR_BTN_DISCONNECT = "#D97706"
        private const val COLOR_BTN_DESTRUCTIVE = "#991B1B"
        private const val COLOR_BTN_SOS = "#DC2626"
    }

    private enum class PendingPermAction {
        SCAN,
        ADVERTISE,
        SOS_BROADCAST,
        SOS_RADAR,
        VOICE_RECORD
    }

    private data class DiscoveredEntry(
        val device: BluetoothDevice,
        val address: String,
        val rawName: String?,
        val isChatAdvertisement: Boolean,
        val isConnectable: Boolean
    )

    private class MaxHeightScrollView(
        context: Context,
        private val maxHeightPx: Int
    ) : ScrollView(context) {
        override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
            val capped = MeasureSpec.makeMeasureSpec(maxHeightPx, MeasureSpec.AT_MOST)
            super.onMeasure(widthMeasureSpec, capped)
        }
    }

    private var bluetoothAdapter: BluetoothAdapter? = null
    private val discoveredDevices = linkedMapOf<String, DiscoveredEntry>()
    private val mainHandler = Handler(Looper.getMainLooper())
    private var activeScanCallback: ScanCallback? = null
    private var isScanning = false
    private var scanFinishedEmpty = false
    @Volatile
    private var showAllConnectable = false
    private var pendingPermAction: PendingPermAction? = null
    private var askedNotificationPermission = false

    private var latestUiState: UiStateSnapshot? = null
    private var latestDebugLogs: List<GroupedDebugLogEntry> = emptyList()
    private var latestSosState: SosUiState? = null
    private var savedSosFlags: Int = SosProtocol.FLAG_TRAPPED
    private var savedSosNote: String = ""
    private var savedSosIncludeGps: Boolean = false

    // Voice note recorder & inline playback state
    private var voiceRecorder: MediaRecorder? = null
    private var voiceOutputFile: File? = null
    private var voiceStartedAtMs: Long = 0L
    private var isRecordingVoice: Boolean = false
    private var voiceTickRunnable: Runnable? = null
    private var activeMediaPlayer: MediaPlayer? = null
    private var activeAudioPath: String? = null
    private var activeAudioButton: Button? = null

    // Main screen views
    private lateinit var statusDotView: View
    private lateinit var statusDotBg: GradientDrawable
    private lateinit var topBarTitleView: TextView
    private lateinit var sosIconBtn: TextView
    private lateinit var securityIconBtn: TextView
    private lateinit var devicesIconBtn: TextView
    private lateinit var debugIconBtn: TextView
    private lateinit var sasBannerLayout: LinearLayout
    private lateinit var sasBannerText: TextView
    private lateinit var sasBannerApproveBtn: Button
    private lateinit var chatContainer: LinearLayout
    private lateinit var logScroll: ScrollView
    private lateinit var transferProgressText: TextView
    private lateinit var transferProgressBar: ProgressBar
    private lateinit var msgInput: EditText
    private lateinit var fileBtn: Button
    private lateinit var voiceBtn: Button
    private lateinit var sendBtn: Button

    // Modals & live-synced modal views
    private var connectionSheet: BottomSheetDialog? = null
    private var sheetStatusText: TextView? = null
    private var sheetLocalFpText: TextView? = null
    private var sheetPeerFpText: TextView? = null
    private var sheetSecurityStatusText: TextView? = null
    private var sheetApproveBtn: Button? = null
    private var sheetScanBtn: Button? = null
    private var sheetAdvertiseBtn: Button? = null
    private var sheetDisconnectBtn: Button? = null
    private var sheetShowAllSwitch: CheckBox? = null
    private var sheetDeviceListLayout: LinearLayout? = null

    private var debugSheet: BottomSheetDialog? = null
    private var debugConsoleText: TextView? = null
    private var debugConsoleScroll: ScrollView? = null

    private var securityDialog: AlertDialog? = null
    private var dialogLocalFpText: TextView? = null
    private var dialogPeerFpText: TextView? = null
    private var dialogSasText: TextView? = null
    private var dialogSecurityStatusText: TextView? = null
    private var dialogApproveBtn: Button? = null

    private var clearHistoryConfirmDialog: AlertDialog? = null

    // SOS Modal & live-synced views
    private var sosSheet: BottomSheetDialog? = null
    private var sosStatusBannerView: TextView? = null
    private var sosMetaTextView: TextView? = null
    private var sosBroadcastBtn: Button? = null
    private var sosRadarBtn: Button? = null
    private var sosSignalsContainer: LinearLayout? = null
    private var sosSignalsHeaderView: TextView? = null
    private var sosTickRunnable: Runnable? = null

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
        val notifPerm = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            Manifest.permission.POST_NOTIFICATIONS
        } else {
            null
        }
        val optionalLocationInSos = action == PendingPermAction.SOS_BROADCAST &&
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.S
        val requiredGranted = grants
            .filterKeys { key ->
                key != notifPerm &&
                    !(optionalLocationInSos &&
                        (key == Manifest.permission.ACCESS_FINE_LOCATION ||
                            key == Manifest.permission.ACCESS_COARSE_LOCATION))
            }
            .values
            .all { it }
        if (requiredGranted) {
            when (action) {
                PendingPermAction.ADVERTISE -> togglePeripheralAdvertising()
                PendingPermAction.SOS_BROADCAST -> startSosBroadcastAndRadar()
                PendingPermAction.SOS_RADAR -> toggleSosRadar()
                PendingPermAction.VOICE_RECORD -> toggleVoiceRecording()
                PendingPermAction.SCAN, null -> startBleScan()
            }
        } else {
            val msg = if (action == PendingPermAction.VOICE_RECORD) {
                "Sistem: Sesli not için mikrofon izni verilmedi."
            } else {
                "Sistem: Bluetooth izinleri verilmedi."
            }
            BleSessionManager.appendSystemMessage(msg)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val manager = getSystemService(Context.BLUETOOTH_SERVICE) as BluetoothManager
        bluetoothAdapter = manager.adapter

        BleSessionManager.init(this)
        SosBeaconManager.init(this)
        buildUi()
        BleSessionManager.attachListener(this)
        SosBeaconManager.attachListener(this)
    }

    override fun onDestroy() {
        cancelVoiceRecording()
        stopAudioPlayback()
        stopSosUiTicker()
        dismissModalsSafely()
        stopActiveScan()
        BleSessionManager.detachListener(this)
        SosBeaconManager.detachListener(this)
        if (isFinishing && !isChangingConfigurations) {
            SosBeaconManager.stopAll()
            BleSessionManager.stopPeripheral(silent = true)
            BleSessionManager.disconnect(silent = true)
            BleForegroundService.stop(this)
        }
        super.onDestroy()
    }

    private fun dp(value: Int): Int = (value * resources.displayMetrics.density).toInt()

    private fun roundedBg(colorHex: String, radiusDp: Int = 8): GradientDrawable =
        GradientDrawable().apply {
            cornerRadius = dp(radiusDp).toFloat()
            setColor(Color.parseColor(colorHex))
        }

    private fun styleActionButton(
        btn: Button,
        colorHex: String,
        textColor: Int = Color.WHITE,
        radiusDp: Int = 8
    ) {
        btn.isAllCaps = false
        btn.setTextColor(textColor)
        btn.backgroundTintList = null
        btn.background = roundedBg(colorHex, radiusDp)
        btn.setPadding(dp(12), dp(8), dp(12), dp(8))
        btn.minHeight = dp(40)
        btn.minimumHeight = dp(40)
    }

    private fun setButtonEnabledState(btn: Button?, enabled: Boolean) {
        if (btn == null) return
        btn.isEnabled = enabled
        btn.alpha = if (enabled) 1.0f else 0.42f
    }

    private fun createTopBarIconButton(label: String, monospace: Boolean = false, onClick: () -> Unit): TextView =
        TextView(this).apply {
            text = label
            textSize = if (monospace) 13f else 16f
            gravity = Gravity.CENTER
            setTextColor(Color.WHITE)
            if (monospace) {
                setTypeface(Typeface.MONOSPACE, Typeface.BOLD)
            }
            background = roundedBg(COLOR_BG_ELEVATED, 8)
            layoutParams = LinearLayout.LayoutParams(dp(38), dp(36)).apply {
                marginStart = dp(6)
            }
            isClickable = true
            isFocusable = true
            setOnClickListener { onClick() }
        }

    private fun dismissModalsSafely() {
        try {
            clearHistoryConfirmDialog?.dismiss()
        } catch (_: Exception) {
        }
        clearHistoryConfirmDialog = null

        try {
            securityDialog?.dismiss()
        } catch (_: Exception) {
        }
        securityDialog = null
        clearSecurityDialogRefs()

        try {
            debugSheet?.dismiss()
        } catch (_: Exception) {
        }
        debugSheet = null
        clearDebugSheetRefs()

        try {
            connectionSheet?.dismiss()
        } catch (_: Exception) {
        }
        connectionSheet = null
        clearConnectionSheetRefs()

        try {
            sosSheet?.dismiss()
        } catch (_: Exception) {
        }
        sosSheet = null
        clearSosSheetRefs()
    }

    private fun clearSosSheetRefs() {
        stopSosUiTicker()
        sosStatusBannerView = null
        sosMetaTextView = null
        sosBroadcastBtn = null
        sosRadarBtn = null
        sosSignalsContainer = null
        sosSignalsHeaderView = null
    }

    private fun clearConnectionSheetRefs() {
        sheetStatusText = null
        sheetLocalFpText = null
        sheetPeerFpText = null
        sheetSecurityStatusText = null
        sheetApproveBtn = null
        sheetScanBtn = null
        sheetAdvertiseBtn = null
        sheetDisconnectBtn = null
        sheetShowAllSwitch = null
        sheetDeviceListLayout = null
    }

    private fun clearDebugSheetRefs() {
        debugConsoleText = null
        debugConsoleScroll = null
    }

    private fun clearSecurityDialogRefs() {
        dialogLocalFpText = null
        dialogPeerFpText = null
        dialogSasText = null
        dialogSecurityStatusText = null
        dialogApproveBtn = null
    }

    private fun buildUi() {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor(COLOR_BG_ROOT))
        }

        // 1. Compact single-line Top Bar
        val topBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setBackgroundColor(Color.parseColor(COLOR_BG_SURFACE))
            setPadding(dp(12), dp(12), dp(12), dp(10))
        }

        statusDotBg = GradientDrawable().apply {
            shape = GradientDrawable.OVAL
            setColor(Color.parseColor(COLOR_DOT_IDLE))
        }
        statusDotView = View(this).apply {
            background = statusDotBg
            layoutParams = LinearLayout.LayoutParams(dp(12), dp(12)).apply {
                marginEnd = dp(10)
            }
        }

        topBarTitleView = TextView(this).apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            text = "Bağlı değil"
            textSize = 15f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.WHITE)
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
        }

        sosIconBtn = TextView(this).apply {
            text = "SOS"
            textSize = 12f
            gravity = Gravity.CENTER
            setTextColor(Color.WHITE)
            setTypeface(null, Typeface.BOLD)
            background = roundedBg(COLOR_BTN_DESTRUCTIVE, 8)
            layoutParams = LinearLayout.LayoutParams(dp(46), dp(36)).apply {
                marginStart = dp(6)
            }
            isClickable = true
            isFocusable = true
            setOnClickListener { showSosSheet() }
        }
        securityIconBtn = createTopBarIconButton("🔒") { showSecurityDialog() }
        devicesIconBtn = createTopBarIconButton("📡") { showConnectionSheet() }
        debugIconBtn = createTopBarIconButton(">_", monospace = true) { showDebugConsoleSheet() }

        topBar.addView(statusDotView)
        topBar.addView(topBarTitleView)
        topBar.addView(sosIconBtn)
        topBar.addView(securityIconBtn)
        topBar.addView(devicesIconBtn)
        topBar.addView(debugIconBtn)

        // 2. Slim SAS / MITM Verification Banner (shown ONLY when approveBtnVisible == true)
        sasBannerText = TextView(this).apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(8)
            }
            textSize = 12f
            setTextColor(Color.parseColor(COLOR_DOT_WARN))
        }
        sasBannerApproveBtn = Button(this).apply {
            text = "SAS Onayla"
            textSize = 12f
            styleActionButton(this, COLOR_BTN_DISCONNECT, Color.WHITE, 6)
            setOnClickListener { BleSessionManager.approveCurrentPeer() }
        }
        sasBannerLayout = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setBackgroundColor(Color.parseColor("#451A03"))
            setPadding(dp(12), dp(8), dp(12), dp(8))
            visibility = View.GONE
            addView(sasBannerText)
            addView(sasBannerApproveBtn)
        }

        // 3. Clean Center Chat Feed
        chatContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(10), dp(12), dp(10), dp(12))
        }
        logScroll = ScrollView(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                0,
                1f
            )
            addView(chatContainer)
        }

        // 4. Transfer Progress (hidden when idle)
        transferProgressText = TextView(this).apply {
            textSize = 12f
            setTextColor(Color.parseColor("#93C5FD"))
            setPadding(dp(12), dp(6), dp(12), dp(2))
            visibility = View.GONE
        }
        transferProgressBar = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                marginStart = dp(12)
                marginEnd = dp(12)
                bottomMargin = dp(6)
            }
            max = 100
            progress = 0
            visibility = View.GONE
        }

        // 5. Clean Bottom Input Bar
        val inputRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setBackgroundColor(Color.parseColor(COLOR_BG_SURFACE))
            setPadding(dp(8), dp(8), dp(8), dp(10))
        }
        fileBtn = Button(this).apply {
            text = "📎"
            textSize = 16f
            layoutParams = LinearLayout.LayoutParams(dp(42), dp(42)).apply {
                marginEnd = dp(5)
            }
            styleActionButton(this, COLOR_BG_ELEVATED, Color.WHITE, 8)
            setPadding(0, 0, 0, 0)
            setButtonEnabledState(this, false)
            setOnClickListener { filePickerLauncher.launch(arrayOf("*/*")) }
        }
        voiceBtn = Button(this).apply {
            text = "🎙️"
            textSize = 15f
            layoutParams = LinearLayout.LayoutParams(dp(42), dp(42)).apply {
                marginEnd = dp(6)
            }
            styleActionButton(this, COLOR_BG_ELEVATED, Color.WHITE, 8)
            setPadding(0, 0, 0, 0)
            setButtonEnabledState(this, false)
            setOnClickListener { ensureVoicePermissionAndToggle() }
        }
        msgInput = EditText(this).apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(6)
            }
            hint = "Mesaj yazın..."
            textSize = 14f
            setTextColor(Color.WHITE)
            setHintTextColor(Color.parseColor(COLOR_DOT_IDLE))
            background = roundedBg(COLOR_BG_ROOT, 8)
            setPadding(dp(12), dp(10), dp(12), dp(10))
        }
        sendBtn = Button(this).apply {
            text = "Gönder"
            textSize = 13f
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                dp(42)
            )
            styleActionButton(this, COLOR_BTN_PRIMARY, Color.WHITE, 8)
            setButtonEnabledState(this, false)
            setOnClickListener {
                if (BleSessionManager.sendMessage(msgInput.text.toString())) {
                    msgInput.setText("")
                }
            }
        }
        inputRow.addView(fileBtn)
        inputRow.addView(voiceBtn)
        inputRow.addView(msgInput)
        inputRow.addView(sendBtn)

        root.addView(topBar)
        root.addView(sasBannerLayout)
        root.addView(logScroll)
        root.addView(transferProgressText)
        root.addView(transferProgressBar)
        root.addView(inputRow)
        setContentView(root)
    }

    private fun showSecurityDialog() {
        securityDialog?.let { existing ->
            if (existing.isShowing) {
                syncSecurityDialog()
                return
            }
        }

        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor(COLOR_BG_ROOT))
            setPadding(dp(18), dp(16), dp(18), dp(12))
        }

        val header = TextView(this).apply {
            text = "🔒 Güvenlik ve Parmak İzleri"
            textSize = 17f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.WHITE)
            setPadding(0, 0, 0, dp(10))
        }

        val encryptionNote = TextView(this).apply {
            text = "Uçtan uca X25519 + AES-256-GCM şifreleme her zaman aktiftir."
            textSize = 12f
            setTextColor(Color.parseColor("#86EFAC"))
            setPadding(0, 0, 0, dp(10))
        }

        val localFp = TextView(this).apply {
            textSize = 12f
            typeface = Typeface.MONOSPACE
            setTextColor(Color.parseColor(COLOR_TEXT_LIGHT))
            setPadding(0, dp(4), 0, dp(4))
        }
        val peerFp = TextView(this).apply {
            textSize = 12f
            typeface = Typeface.MONOSPACE
            setTextColor(Color.parseColor(COLOR_TEXT_LIGHT))
            setPadding(0, dp(4), 0, dp(8))
        }
        val sasView = TextView(this).apply {
            textSize = 14f
            setTypeface(Typeface.MONOSPACE, Typeface.BOLD)
            setTextColor(Color.WHITE)
            setPadding(0, dp(4), 0, dp(8))
        }
        val secStatus = TextView(this).apply {
            textSize = 13f
            setPadding(0, dp(4), 0, dp(10))
        }
        val approve = Button(this).apply {
            text = "SAS Onayla"
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                bottomMargin = dp(8)
            }
            styleActionButton(this, COLOR_BTN_DISCONNECT, Color.WHITE, 8)
            visibility = View.GONE
            setOnClickListener { BleSessionManager.approveCurrentPeer() }
        }
        val closeBtn = Button(this).apply {
            text = "Kapat"
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            )
            styleActionButton(this, COLOR_BG_ELEVATED, Color.WHITE, 8)
            setOnClickListener { securityDialog?.dismiss() }
        }

        content.addView(header)
        content.addView(encryptionNote)
        content.addView(localFp)
        content.addView(peerFp)
        content.addView(sasView)
        content.addView(secStatus)
        content.addView(approve)
        content.addView(closeBtn)

        dialogLocalFpText = localFp
        dialogPeerFpText = peerFp
        dialogSasText = sasView
        dialogSecurityStatusText = secStatus
        dialogApproveBtn = approve

        val dlg = AlertDialog.Builder(this)
            .setView(content)
            .create()
        dlg.setOnDismissListener {
            securityDialog = null
            clearSecurityDialogRefs()
        }
        securityDialog = dlg
        syncSecurityDialog()
        dlg.show()
    }

    private fun syncSecurityDialog() {
        val state = latestUiState ?: return
        dialogLocalFpText?.text = state.localFingerprint
        dialogPeerFpText?.text = state.peerFingerprint
        dialogSasText?.text = "SAS Doğrulama Kodu: ${state.sasCode ?: "-"}"
        dialogSecurityStatusText?.apply {
            text = state.securityStatusText
            setTextColor(Color.parseColor(state.securityStatusColorHex))
        }
        dialogApproveBtn?.apply {
            text = state.approveBtnText
            visibility = if (state.approveBtnVisible) View.VISIBLE else View.GONE
            val btnColor = if (state.connectionState == UiConnectionState.MITM_BLOCKED) {
                COLOR_BTN_DESTRUCTIVE
            } else {
                COLOR_BTN_DISCONNECT
            }
            styleActionButton(this, btnColor, Color.WHITE, 8)
        }
    }

    private fun showConnectionSheet() {
        connectionSheet?.let { existing ->
            if (existing.isShowing) {
                syncConnectionSheetControls()
                renderDiscoveredDevices()
                return
            }
        }

        val sheet = BottomSheetDialog(this)
        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor(COLOR_BG_ROOT))
            setPadding(dp(16), dp(14), dp(16), dp(18))
        }

        // Header row
        val headerRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val titleView = TextView(this).apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            text = "📡 Bağlantı ve Cihaz Yönetimi"
            textSize = 16f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.WHITE)
        }
        val closeIcon = TextView(this).apply {
            text = "✕"
            textSize = 16f
            gravity = Gravity.CENTER
            setTextColor(Color.parseColor(COLOR_TEXT_LIGHT))
            background = roundedBg(COLOR_BG_ELEVATED, 8)
            layoutParams = LinearLayout.LayoutParams(dp(34), dp(34))
            setOnClickListener { sheet.dismiss() }
        }
        headerRow.addView(titleView)
        headerRow.addView(closeIcon)

        val statusView = TextView(this).apply {
            text = "Bağlı cihaz yok"
            textSize = 13f
            setTextColor(Color.parseColor(COLOR_TEXT_MUTED))
            setPadding(0, dp(4), 0, dp(10))
        }

        // Compact Security & Fingerprint Card
        val secCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = roundedBg(COLOR_BG_SURFACE, 10)
            setPadding(dp(12), dp(10), dp(12), dp(10))
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                bottomMargin = dp(12)
            }
        }
        val localFp = TextView(this).apply {
            textSize = 11f
            typeface = Typeface.MONOSPACE
            setTextColor(Color.parseColor(COLOR_TEXT_LIGHT))
        }
        val peerFp = TextView(this).apply {
            textSize = 11f
            typeface = Typeface.MONOSPACE
            setTextColor(Color.parseColor(COLOR_TEXT_LIGHT))
            setPadding(0, dp(2), 0, dp(4))
        }
        val secRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val secStatus = TextView(this).apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(8)
            }
            textSize = 12f
            setTextColor(Color.parseColor(COLOR_DOT_WARN))
        }
        val approve = Button(this).apply {
            text = "SAS Onayla"
            textSize = 12f
            styleActionButton(this, COLOR_BTN_DISCONNECT, Color.WHITE, 6)
            visibility = View.GONE
            setOnClickListener { BleSessionManager.approveCurrentPeer() }
        }
        secRow.addView(secStatus)
        secRow.addView(approve)
        secCard.addView(localFp)
        secCard.addView(peerFp)
        secCard.addView(secRow)

        // Primary Actions Row: BLE Tara + Yayın Başlat
        val primaryRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            )
        }
        val scanButton = Button(this).apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(8)
            }
            text = "BLE Tara (10s)"
            textSize = 13f
            styleActionButton(this, COLOR_BTN_PRIMARY, Color.WHITE, 8)
            setOnClickListener { ensurePermissionsAndScan() }
        }
        val advertiseButton = Button(this).apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            text = "Yayın Başlat (Peripheral)"
            textSize = 13f
            styleActionButton(this, COLOR_BTN_TEAL, Color.WHITE, 8)
            setOnClickListener { ensurePermissionsAndToggleAdvertise() }
        }
        primaryRow.addView(scanButton)
        primaryRow.addView(advertiseButton)

        // Disconnect Button (Amber-Orange, enabled during CONNECTING / HANDSHAKING / CONNECTED)
        val disconnectButton = Button(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                topMargin = dp(8)
            }
            text = "Kes"
            textSize = 13f
            styleActionButton(this, COLOR_BTN_DISCONNECT, Color.WHITE, 8)
            setButtonEnabledState(this, false)
            setOnClickListener { BleSessionManager.disconnect(silent = false) }
        }

        // Filter Checkbox
        val showAllCheck = CheckBox(this).apply {
            text = "Tüm bağlanılabilir BLE cihazları"
            isChecked = showAllConnectable
            textSize = 13f
            setTextColor(Color.parseColor(COLOR_TEXT_LIGHT))
            buttonTintList = ColorStateList.valueOf(Color.parseColor("#60A5FA"))
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                topMargin = dp(10)
            }
            setOnCheckedChangeListener { _, checked ->
                showAllConnectable = checked
                renderDiscoveredDevices()
                BleSessionManager.appendDebugLog(
                    if (checked) {
                        "Filtre: İsimsiz bağlanılabilir BLE cihazları da gösteriliyor."
                    } else {
                        "Filtre: Yalnızca Bluetooth Chat ve isimli bağlanılabilir BLE cihazları gösteriliyor."
                    }
                )
            }
        }

        // Constrained Scanned Devices Scrollable Section
        val devicesLabel = TextView(this).apply {
            text = "Bulunan Bağlanılabilir Cihazlar"
            textSize = 12f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.parseColor(COLOR_TEXT_MUTED))
            setPadding(0, dp(6), 0, dp(6))
        }
        val devListLayout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }
        val deviceScroll = MaxHeightScrollView(this, dp(220)).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            )
            isNestedScrollingEnabled = true
            addView(devListLayout)
        }

        // Separated Destructive Zone
        val divider = View(this).apply {
            setBackgroundColor(Color.parseColor(COLOR_BG_ELEVATED))
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                dp(1)
            ).apply {
                topMargin = dp(14)
                bottomMargin = dp(12)
            }
        }
        val clearHistoryButton = Button(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            )
            text = "Geçmişi Sil"
            textSize = 13f
            styleActionButton(this, COLOR_BTN_DESTRUCTIVE, Color.WHITE, 8)
            setOnClickListener { showClearHistoryConfirmation() }
        }

        container.addView(headerRow)
        container.addView(statusView)
        container.addView(secCard)
        container.addView(primaryRow)
        container.addView(disconnectButton)
        container.addView(showAllCheck)
        container.addView(devicesLabel)
        container.addView(deviceScroll)
        container.addView(divider)
        container.addView(clearHistoryButton)

        sheetStatusText = statusView
        sheetLocalFpText = localFp
        sheetPeerFpText = peerFp
        sheetSecurityStatusText = secStatus
        sheetApproveBtn = approve
        sheetScanBtn = scanButton
        sheetAdvertiseBtn = advertiseButton
        sheetDisconnectBtn = disconnectButton
        sheetShowAllSwitch = showAllCheck
        sheetDeviceListLayout = devListLayout

        sheet.setContentView(container)
        sheet.behavior.state = BottomSheetBehavior.STATE_EXPANDED
        sheet.behavior.skipCollapsed = true
        sheet.setOnDismissListener {
            connectionSheet = null
            clearConnectionSheetRefs()
        }
        connectionSheet = sheet
        syncConnectionSheetControls()
        renderDiscoveredDevices()
        sheet.show()
    }

    private fun showClearHistoryConfirmation() {
        try {
            clearHistoryConfirmDialog?.dismiss()
        } catch (_: Exception) {
        }
        val dlg = AlertDialog.Builder(this)
            .setTitle("Sohbet Geçmişini Sil")
            .setMessage("Tüm yerel şifreli sohbet geçmişi kalıcı olarak silinecek. Devam etmek istiyor musunuz?")
            .setPositiveButton("Sil") { _, _ ->
                BleSessionManager.clearHistory()
            }
            .setNegativeButton("İptal", null)
            .create()
        dlg.setOnDismissListener {
            clearHistoryConfirmDialog = null
        }
        clearHistoryConfirmDialog = dlg
        dlg.show()
    }

    private fun syncConnectionSheetControls() {
        val state = latestUiState ?: return
        val isConnected = state.disconnectEnabled && !state.isBusyConnecting
        val controls = CryptoAndFraming.computeControlAvailability(
            isBusyConnecting = state.isBusyConnecting,
            isConnected = isConnected,
            isAdvertising = state.isAdvertising,
            isScanning = isScanning
        )

        sheetStatusText?.text = state.statusText
        sheetLocalFpText?.text = state.localFingerprint
        sheetPeerFpText?.text = state.peerFingerprint
        sheetSecurityStatusText?.apply {
            text = state.securityStatusText
            setTextColor(Color.parseColor(state.securityStatusColorHex))
        }
        sheetApproveBtn?.apply {
            text = state.approveBtnText
            visibility = if (state.approveBtnVisible) View.VISIBLE else View.GONE
            val btnColor = if (state.connectionState == UiConnectionState.MITM_BLOCKED) {
                COLOR_BTN_DESTRUCTIVE
            } else {
                COLOR_BTN_DISCONNECT
            }
            styleActionButton(this, btnColor, Color.WHITE, 6)
        }

        sheetScanBtn?.apply {
            text = if (isScanning) "Taranıyor (10s)..." else "BLE Tara (10s)"
            setButtonEnabledState(this, controls.scanEnabled)
        }
        sheetAdvertiseBtn?.apply {
            text = if (state.isAdvertising) "Yayını Durdur" else "Yayın Başlat (Peripheral)"
            val advColor = if (state.isAdvertising) COLOR_BTN_TEAL_ACTIVE else COLOR_BTN_TEAL
            styleActionButton(this, advColor, Color.WHITE, 8)
            setButtonEnabledState(this, controls.advertiseEnabled)
        }
        sheetDisconnectBtn?.apply {
            text = when {
                state.isBusyConnecting -> "Bağlantıyı İptal Et (Kes)"
                isConnected -> "Bağlantıyı Kes"
                else -> "Kes"
            }
            setButtonEnabledState(this, controls.disconnectEnabled)
        }
    }

    private fun showDebugConsoleSheet() {
        debugSheet?.let { existing ->
            if (existing.isShowing) {
                renderDebugLogs()
                return
            }
        }

        val sheet = BottomSheetDialog(this)
        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor(COLOR_BG_ROOT))
            setPadding(dp(16), dp(14), dp(16), dp(18))
        }

        val headerRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                bottomMargin = dp(10)
            }
        }
        val titleView = TextView(this).apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            text = ">_ BLE & Kripto Tanı Günlüğü"
            textSize = 15f
            setTypeface(Typeface.MONOSPACE, Typeface.BOLD)
            setTextColor(Color.WHITE)
        }
        val clearBtn = Button(this).apply {
            text = "Temizle"
            textSize = 12f
            styleActionButton(this, COLOR_BG_ELEVATED, Color.WHITE, 6)
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                dp(34)
            ).apply {
                marginEnd = dp(6)
            }
            setPadding(dp(10), 0, dp(10), 0)
            minHeight = dp(34)
            minimumHeight = dp(34)
            setOnClickListener { BleSessionManager.clearDebugLogs() }
        }
        val closeIcon = TextView(this).apply {
            text = "✕"
            textSize = 16f
            gravity = Gravity.CENTER
            setTextColor(Color.parseColor(COLOR_TEXT_LIGHT))
            background = roundedBg(COLOR_BG_ELEVATED, 8)
            layoutParams = LinearLayout.LayoutParams(dp(34), dp(34))
            setOnClickListener { sheet.dismiss() }
        }
        headerRow.addView(titleView)
        headerRow.addView(clearBtn)
        headerRow.addView(closeIcon)

        val consoleText = TextView(this).apply {
            typeface = Typeface.MONOSPACE
            textSize = 11f
            setTextColor(Color.parseColor("#86EFAC"))
            setTextIsSelectable(true)
            setPadding(dp(10), dp(10), dp(10), dp(10))
        }
        val consoleScroll = ScrollView(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                dp(340)
            )
            background = roundedBg(COLOR_BG_TERMINAL, 8)
            isNestedScrollingEnabled = true
            addView(consoleText)
        }

        container.addView(headerRow)
        container.addView(consoleScroll)

        debugConsoleText = consoleText
        debugConsoleScroll = consoleScroll

        sheet.setContentView(container)
        sheet.behavior.state = BottomSheetBehavior.STATE_EXPANDED
        sheet.behavior.skipCollapsed = true
        sheet.setOnDismissListener {
            debugSheet = null
            clearDebugSheetRefs()
        }
        debugSheet = sheet
        if (latestDebugLogs.isEmpty()) {
            latestDebugLogs = BleSessionManager.getDebugLogsSnapshot()
        }
        renderDebugLogs()
        sheet.show()
    }

    private fun renderDebugLogs() {
        val textView = debugConsoleText ?: return
        val scroll = debugConsoleScroll
        if (latestDebugLogs.isEmpty()) {
            textView.text = "(Henüz tanı kaydı yok)"
        } else {
            textView.text = latestDebugLogs.joinToString("\n") { entry ->
                CryptoAndFraming.formatGroupedDebugLog(entry)
            }
        }
        scroll?.post { scroll.fullScroll(View.FOCUS_DOWN) }
    }

    override fun onUiStateChanged(state: UiStateSnapshot) {
        latestUiState = state

        // 1. Top bar status dot & single-line title
        val dotColor = when (state.connectionState) {
            UiConnectionState.CONNECTED -> COLOR_DOT_CONNECTED
            UiConnectionState.CONNECTING,
            UiConnectionState.HANDSHAKING -> COLOR_DOT_WARN
            UiConnectionState.MITM_BLOCKED -> COLOR_DOT_MITM
            UiConnectionState.DISCONNECTED ->
                if (state.isAdvertising) COLOR_DOT_WARN else COLOR_DOT_IDLE
        }
        statusDotBg.setColor(Color.parseColor(dotColor))
        topBarTitleView.text = state.topBarTitle

        securityIconBtn.text = when {
            state.connectionState == UiConnectionState.MITM_BLOCKED -> "🚨"
            state.approveBtnVisible -> "⚠️"
            else -> "🔒"
        }

        // 2. Slim SAS / MITM banner on main screen ONLY when approval is needed
        if (state.approveBtnVisible) {
            sasBannerLayout.visibility = View.VISIBLE
            val isMitm = state.connectionState == UiConnectionState.MITM_BLOCKED
            sasBannerLayout.setBackgroundColor(Color.parseColor(if (isMitm) "#450A0A" else "#451A03"))
            sasBannerText.text = state.securityStatusText
            sasBannerText.setTextColor(Color.parseColor(state.securityStatusColorHex))
            sasBannerApproveBtn.text = state.approveBtnText
            styleActionButton(
                sasBannerApproveBtn,
                if (isMitm) COLOR_BTN_DESTRUCTIVE else COLOR_BTN_DISCONNECT,
                Color.WHITE,
                6
            )
        } else {
            sasBannerLayout.visibility = View.GONE
        }

        // 3. Input bar controls
        setButtonEnabledState(sendBtn, state.sendEnabled)
        setButtonEnabledState(fileBtn, state.fileEnabled)
        setButtonEnabledState(voiceBtn, state.fileEnabled || isRecordingVoice)

        // 4. Live-sync open modals
        syncConnectionSheetControls()
        syncSecurityDialog()
    }

    override fun onDebugLogsChanged(logs: List<GroupedDebugLogEntry>) {
        latestDebugLogs = logs
        renderDebugLogs()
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
                bottomMargin = dp(8)
            }
            gravity = when (item.type) {
                BubbleType.SENT -> Gravity.END
                BubbleType.RECV -> Gravity.START
                BubbleType.SYS -> Gravity.CENTER_HORIZONTAL
            }
        }

        val bubbleBg = GradientDrawable().apply {
            cornerRadius = dp(14).toFloat()
            setColor(
                when (item.type) {
                    BubbleType.SENT -> Color.parseColor(COLOR_BTN_PRIMARY)
                    BubbleType.RECV -> Color.parseColor(COLOR_BG_SURFACE)
                    BubbleType.SYS -> Color.parseColor("#162032")
                }
            )
        }

        val bubbleBox = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = bubbleBg
            setPadding(dp(12), dp(8), dp(12), dp(8))
        }

        val maxBubbleTextWidth = (resources.displayMetrics.widthPixels * 0.78).toInt()
        val msgView = TextView(this).apply {
            maxWidth = maxBubbleTextWidth
            if (item.type == BubbleType.SYS) {
                text = if (item.timeStr.isNotBlank()) "[${item.timeStr}] ${item.text}" else item.text
                textSize = 12f
                setTextColor(Color.parseColor(COLOR_TEXT_MUTED))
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
                        topMargin = dp(8)
                    }
                }
                bubbleBox.addView(imgView)
            }
        }

        val audioPath = item.audioPath
        if (audioPath != null && File(audioPath).exists()) {
            val playBtn = Button(this).apply {
                text = "▶ Dinle"
                textSize = 12f
                styleActionButton(this, COLOR_BG_ELEVATED, Color.WHITE, 8)
                layoutParams = LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
                ).apply {
                    topMargin = dp(6)
                }
                setOnClickListener {
                    toggleAudioPlayback(audioPath, this)
                }
            }
            bubbleBox.addView(playBtn)
        }

        if (item.type != BubbleType.SYS && item.timeStr.isNotBlank()) {
            val timeView = TextView(this).apply {
                text = item.timeStr
                textSize = 10f
                setTextColor(Color.parseColor(COLOR_TEXT_LIGHT))
                gravity = Gravity.END
                setPadding(0, dp(3), 0, 0)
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

    private fun withOptionalNotificationPermission(missingRequired: List<String>): Array<String> {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            !askedNotificationPermission &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            askedNotificationPermission = true
            return (missingRequired + Manifest.permission.POST_NOTIFICATIONS).toTypedArray()
        }
        return missingRequired.toTypedArray()
    }

    private fun ensurePermissionsAndScan() {
        val missing = requiredScanPermissions().filter {
            ContextCompat.checkSelfPermission(this, it) != PackageManager.PERMISSION_GRANTED
        }
        if (missing.isEmpty()) {
            startBleScan()
        } else {
            pendingPermAction = PendingPermAction.SCAN
            permLauncher.launch(withOptionalNotificationPermission(missing))
        }
    }

    private fun ensurePermissionsAndToggleAdvertise() {
        val missing = requiredAdvertisePermissions().filter {
            ContextCompat.checkSelfPermission(this, it) != PackageManager.PERMISSION_GRANTED
        }
        val request = withOptionalNotificationPermission(missing)
        if (request.isEmpty()) {
            togglePeripheralAdvertising()
        } else {
            pendingPermAction = PendingPermAction.ADVERTISE
            permLauncher.launch(request)
        }
    }

    private fun togglePeripheralAdvertising() {
        if (latestUiState?.isAdvertising == true) {
            BleSessionManager.stopPeripheral(silent = false)
        } else {
            stopActiveScan()
            BleSessionManager.startPeripheral()
        }
    }

    private fun renderDiscoveredDevices() {
        val container = sheetDeviceListLayout ?: return
        container.removeAllViews()
        val categorized = discoveredDevices.values.mapNotNull { entry ->
            val category = CryptoAndFraming.classifyScanResult(
                isConnectable = entry.isConnectable,
                isChatAdvertisement = entry.isChatAdvertisement,
                name = entry.rawName,
                showAllConnectable = showAllConnectable
            )
            if (category == ScanDeviceCategory.HIDDEN) null else (category to entry)
        }.sortedBy { (category, _) ->
            when (category) {
                ScanDeviceCategory.CHAT -> 0
                ScanDeviceCategory.NAMED -> 1
                ScanDeviceCategory.OTHER -> 2
                ScanDeviceCategory.HIDDEN -> 3
            }
        }

        if (categorized.isEmpty()) {
            val hintText = when {
                isScanning -> "BLE cihazları taranıyor..."
                scanFinishedEmpty ->
                    "Bağlanılabilir cihaz bulunamadı. Karşı cihazda Yayın (Peripheral) açık mı? PC kendi bilgisayar adıyla listelenebilir."
                else -> "Yakındaki cihazları görmek için 'BLE Tara (10s)' butonuna dokunun."
            }
            val emptyHint = TextView(this).apply {
                text = hintText
                textSize = 12f
                setTextColor(Color.parseColor(COLOR_TEXT_MUTED))
                setPadding(dp(6), dp(10), dp(6), dp(10))
            }
            container.addView(emptyHint)
            return
        }

        for ((category, entry) in categorized) {
            val label = CryptoAndFraming.formatConnectableDeviceLabel(
                category = category,
                rawName = entry.rawName,
                address = entry.address
            )
            val btnColor = when (category) {
                ScanDeviceCategory.CHAT -> COLOR_BTN_PRIMARY
                ScanDeviceCategory.NAMED -> COLOR_BG_ELEVATED
                ScanDeviceCategory.OTHER -> COLOR_BG_SURFACE
                ScanDeviceCategory.HIDDEN -> COLOR_BG_SURFACE
            }
            val textColor = if (category == ScanDeviceCategory.OTHER) {
                Color.parseColor(COLOR_TEXT_LIGHT)
            } else {
                Color.WHITE
            }
            val btn = Button(this@MainActivity).apply {
                text = label
                textSize = 13f
                gravity = Gravity.START or Gravity.CENTER_VERTICAL
                layoutParams = LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
                ).apply {
                    bottomMargin = dp(6)
                }
                styleActionButton(this, btnColor, textColor, 8)
                setOnClickListener {
                    stopActiveScan()
                    Log.d(
                        "BtChatScan",
                        "Connecting to ${entry.address} (category=$category, isConnectable=${entry.isConnectable})"
                    )
                    BleSessionManager.appendDebugLog(
                        "Cihaz seçildi: ${entry.address} (category=$category, connectable=${entry.isConnectable})"
                    )
                    BleSessionManager.connectToDevice(entry.device, entry.rawName)
                }
            }
            container.addView(btn)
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
        isScanning = true
        scanFinishedEmpty = false
        syncConnectionSheetControls()
        renderDiscoveredDevices()
        BleSessionManager.appendDebugLog("BLE taraması başlatıldı (10s).")

        val chatParcelUuid = ParcelUuid(BleSessionManager.CHAT_SERVICE_UUID)
        val settings = ScanSettings.Builder()
            .setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY)
            .build()

        val callback = object : ScanCallback() {
            override fun onScanResult(callbackType: Int, result: ScanResult) {
                if (!result.isConnectable) return
                val dev = result.device ?: return
                val addr = dev.address ?: return
                val serviceUuids = result.scanRecord?.serviceUuids?.map { it.uuid }
                val mfgBytes = result.scanRecord?.getManufacturerSpecificData(
                    CryptoAndFraming.CHAT_MANUFACTURER_ID
                )
                val serviceDataBytes = result.scanRecord?.getServiceData(chatParcelUuid)
                val isChatAdv = CryptoAndFraming.matchesChatAdvertisement(
                    serviceUuids,
                    BleSessionManager.CHAT_SERVICE_UUID,
                    mfgBytes,
                    serviceDataBytes
                )
                val rawName = dev.name ?: result.scanRecord?.deviceName

                mainHandler.post {
                    val existing = discoveredDevices[addr]
                    val mergedChat = (existing?.isChatAdvertisement == true) || isChatAdv
                    val mergedName = if (!rawName.isNullOrBlank()) rawName else existing?.rawName
                    val entry = DiscoveredEntry(
                        device = dev,
                        address = addr,
                        rawName = mergedName,
                        isChatAdvertisement = mergedChat,
                        isConnectable = true
                    )
                    val prevCategory = existing?.let {
                        CryptoAndFraming.classifyScanResult(
                            isConnectable = it.isConnectable,
                            isChatAdvertisement = it.isChatAdvertisement,
                            name = it.rawName,
                            showAllConnectable = showAllConnectable
                        )
                    }
                    val newCategory = CryptoAndFraming.classifyScanResult(
                        isConnectable = entry.isConnectable,
                        isChatAdvertisement = entry.isChatAdvertisement,
                        name = entry.rawName,
                        showAllConnectable = showAllConnectable
                    )
                    discoveredDevices[addr] = entry
                    val nameImproved = existing?.rawName.isNullOrBlank() && !mergedName.isNullOrBlank()
                    if (existing == null || prevCategory != newCategory || nameImproved) {
                        renderDiscoveredDevices()
                    }
                }
            }
        }

        activeScanCallback = callback
        scanner.startScan(emptyList<ScanFilter>(), settings, callback)
        mainHandler.postDelayed({
            if (activeScanCallback === callback) {
                stopActiveScan()
                scanFinishedEmpty = discoveredDevices.values.none { entry ->
                    CryptoAndFraming.classifyScanResult(
                        isConnectable = entry.isConnectable,
                        isChatAdvertisement = entry.isChatAdvertisement,
                        name = entry.rawName,
                        showAllConnectable = showAllConnectable
                    ) != ScanDeviceCategory.HIDDEN
                }
                BleSessionManager.appendDebugLog(
                    "BLE taraması tamamlandı (${discoveredDevices.size} bağlanılabilir cihaz)."
                )
                renderDiscoveredDevices()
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
        if (isScanning) {
            isScanning = false
            syncConnectionSheetControls()
        }
    }

    // --- Encrypted Voice Note Recording & Inline Playback ---

    private fun ensureVoicePermissionAndToggle() {
        if (isRecordingVoice) {
            stopVoiceRecordingAndSend()
            return
        }
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.RECORD_AUDIO) ==
            PackageManager.PERMISSION_GRANTED
        ) {
            toggleVoiceRecording()
        } else {
            pendingPermAction = PendingPermAction.VOICE_RECORD
            permLauncher.launch(arrayOf(Manifest.permission.RECORD_AUDIO))
        }
    }

    private fun toggleVoiceRecording() {
        if (isRecordingVoice) {
            stopVoiceRecordingAndSend()
            return
        }
        stopAudioPlayback()
        val voiceDir = File(cacheDir, "voice_rec").apply { mkdirs() }
        val outFile = File(voiceDir, "voice_${System.currentTimeMillis()}.m4a")
        val recorder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            MediaRecorder(this)
        } else {
            @Suppress("DEPRECATION")
            MediaRecorder()
        }
        try {
            recorder.setAudioSource(MediaRecorder.AudioSource.MIC)
            recorder.setOutputFormat(MediaRecorder.OutputFormat.MPEG_4)
            recorder.setAudioEncoder(MediaRecorder.AudioEncoder.AAC)
            recorder.setAudioSamplingRate(16_000)
            recorder.setAudioEncodingBitRate(24_000)
            recorder.setMaxDuration(MAX_VOICE_RECORD_SEC * 1_000)
            recorder.setOutputFile(outFile.absolutePath)
            recorder.setOnInfoListener { _, what, _ ->
                if (what == MediaRecorder.MEDIA_RECORDER_INFO_MAX_DURATION_REACHED && isRecordingVoice) {
                    mainHandler.post { stopVoiceRecordingAndSend() }
                }
            }
            recorder.prepare()
            recorder.start()

            voiceRecorder = recorder
            voiceOutputFile = outFile
            voiceStartedAtMs = System.currentTimeMillis()
            isRecordingVoice = true

            voiceBtn.text = "⏹️"
            styleActionButton(voiceBtn, COLOR_BTN_SOS, Color.WHITE, 8)
            setButtonEnabledState(voiceBtn, true)
            msgInput.hint = "🎙️ Kaydediliyor (0:00 / 0:30) — durdurmak için ⏹️"

            val ticker = object : Runnable {
                override fun run() {
                    if (!isRecordingVoice) return
                    val sec = ((System.currentTimeMillis() - voiceStartedAtMs) / 1000L).toInt()
                    val formatted = String.format(Locale.US, "%d:%02d", sec / 60, sec % 60)
                    msgInput.hint = "🎙️ Kaydediliyor ($formatted / 0:30) — durdurmak için ⏹️"
                    if (sec >= MAX_VOICE_RECORD_SEC) {
                        stopVoiceRecordingAndSend()
                    } else {
                        mainHandler.postDelayed(this, 300L)
                    }
                }
            }
            voiceTickRunnable = ticker
            mainHandler.postDelayed(ticker, 300L)
        } catch (e: Exception) {
            try {
                recorder.release()
            } catch (_: Exception) {
            }
            outFile.delete()
            resetVoiceRecorderUi()
            BleSessionManager.appendSystemMessage("Mikrofon kaydı başlatılamadı: ${e.message}")
        }
    }

    private fun resetVoiceRecorderUi() {
        voiceTickRunnable?.let { mainHandler.removeCallbacks(it) }
        voiceTickRunnable = null
        isRecordingVoice = false
        voiceRecorder = null
        voiceOutputFile = null
        if (::voiceBtn.isInitialized) {
            voiceBtn.text = "🎙️"
            styleActionButton(voiceBtn, COLOR_BG_ELEVATED, Color.WHITE, 8)
            setButtonEnabledState(voiceBtn, latestUiState?.fileEnabled == true)
        }
        if (::msgInput.isInitialized) {
            msgInput.hint = "Mesaj yazın..."
        }
    }

    private fun stopVoiceRecordingAndSend() {
        val recorder = voiceRecorder
        val file = voiceOutputFile
        val durationSec = (((System.currentTimeMillis() - voiceStartedAtMs) / 1000L).toInt())
            .coerceAtLeast(1)
        resetVoiceRecorderUi()
        if (recorder != null) {
            try {
                recorder.stop()
            } catch (_: Exception) {
            }
            try {
                recorder.release()
            } catch (_: Exception) {
            }
        }
        if (file != null && file.exists() && file.length() > 0L) {
            BleSessionManager.sendVoiceNote(file, durationSec)
            file.delete()
        }
    }

    private fun cancelVoiceRecording() {
        val recorder = voiceRecorder
        val file = voiceOutputFile
        resetVoiceRecorderUi()
        if (recorder != null) {
            try {
                recorder.stop()
            } catch (_: Exception) {
            }
            try {
                recorder.release()
            } catch (_: Exception) {
            }
        }
        file?.delete()
    }

    private fun stopAudioPlayback() {
        try {
            activeMediaPlayer?.stop()
        } catch (_: Exception) {
        }
        try {
            activeMediaPlayer?.release()
        } catch (_: Exception) {
        }
        activeMediaPlayer = null
        activeAudioPath = null
        activeAudioButton?.text = "▶ Dinle"
        activeAudioButton = null
    }

    private fun toggleAudioPlayback(path: String, button: Button) {
        if (activeMediaPlayer != null && activeAudioPath == path) {
            stopAudioPlayback()
            return
        }
        stopAudioPlayback()
        try {
            val mp = MediaPlayer().apply {
                setDataSource(path)
                setOnCompletionListener {
                    mainHandler.post { stopAudioPlayback() }
                }
                setOnErrorListener { _, _, _ ->
                    mainHandler.post { stopAudioPlayback() }
                    true
                }
                prepare()
                start()
            }
            activeMediaPlayer = mp
            activeAudioPath = path
            activeAudioButton = button
            button.text = "⏸ Durdur"
        } catch (e: Exception) {
            stopAudioPlayback()
            BleSessionManager.appendSystemMessage("Sesli not oynatılamadı: ${e.message}")
        }
    }

    // --- SOS Beacon & Cellular Mesh Relay UI ---

    override fun onSosStateChanged(state: SosUiState) {
        latestSosState = state
        val activeCount = state.signals.size
        sosIconBtn.text = if (activeCount > 0) "SOS($activeCount)" else "SOS"
        sosIconBtn.background = roundedBg(
            if (state.isBroadcasting || state.isRelaying) COLOR_BTN_SOS else COLOR_BTN_DESTRUCTIVE,
            8
        )
        syncSosSheetViews(state)
    }

    private fun requiredSosPermissions(): Array<String> {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            arrayOf(
                Manifest.permission.BLUETOOTH_ADVERTISE,
                Manifest.permission.BLUETOOTH_SCAN,
                Manifest.permission.BLUETOOTH_CONNECT
            )
        } else {
            arrayOf(Manifest.permission.ACCESS_FINE_LOCATION)
        }
    }

    private fun ensurePermissionsForSos(action: PendingPermAction) {
        val required = requiredSosPermissions().toMutableList()
        if (action == PendingPermAction.SOS_BROADCAST && savedSosIncludeGps) {
            if (Manifest.permission.ACCESS_FINE_LOCATION !in required) {
                required.add(Manifest.permission.ACCESS_FINE_LOCATION)
            }
            if (Manifest.permission.ACCESS_COARSE_LOCATION !in required) {
                required.add(Manifest.permission.ACCESS_COARSE_LOCATION)
            }
        }
        val missing = required.filter {
            ContextCompat.checkSelfPermission(this, it) != PackageManager.PERMISSION_GRANTED
        }
        val request = withOptionalNotificationPermission(missing)
        if (request.isEmpty()) {
            when (action) {
                PendingPermAction.SOS_BROADCAST -> startSosBroadcastAndRadar()
                PendingPermAction.SOS_RADAR -> toggleSosRadar()
                else -> Unit
            }
        } else {
            pendingPermAction = action
            permLauncher.launch(request)
        }
    }

    private fun startSosBroadcastAndRadar() {
        stopActiveScan()
        SosBeaconManager.startSosBroadcast(savedSosFlags, savedSosNote, includeGps = savedSosIncludeGps)
        SosBeaconManager.startRadar()
    }

    private fun toggleSosRadar() {
        if (latestSosState?.isRadarActive == true) {
            SosBeaconManager.stopRadar()
        } else {
            stopActiveScan()
            SosBeaconManager.startRadar()
        }
    }

    private fun startSosUiTicker() {
        stopSosUiTicker()
        val task = object : Runnable {
            override fun run() {
                if (sosSheet?.isShowing == true) {
                    latestSosState?.let { syncSosSheetViews(it) }
                    mainHandler.postDelayed(this, 1_000L)
                }
            }
        }
        sosTickRunnable = task
        mainHandler.postDelayed(task, 1_000L)
    }

    private fun stopSosUiTicker() {
        sosTickRunnable?.let { mainHandler.removeCallbacks(it) }
        sosTickRunnable = null
    }

    private fun showSosSheet() {
        if (sosSheet?.isShowing == true) return
        val dialog = BottomSheetDialog(this)
        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor("#180F14"))
            setPadding(dp(16), dp(14), dp(16), dp(20))
        }

        val title = TextView(this).apply {
            text = "🆘 ACİL DURUM (SOS) & MESH RADAR"
            textSize = 16f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.parseColor("#FECACA"))
        }
        val subtitle = TextView(this).apply {
            text = "Bağlantısız 31-byte BLE yayını (GATT / şifreleme yok, düşük pil, yüksek menzil)"
            textSize = 11f
            setTextColor(Color.parseColor(COLOR_TEXT_MUTED))
            setPadding(0, dp(2), 0, dp(8))
        }

        val banner = TextView(this).apply {
            textSize = 12f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.WHITE)
            background = roundedBg("#450A0A", 8)
            setPadding(dp(10), dp(8), dp(10), dp(8))
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                bottomMargin = dp(8)
            }
        }
        val meta = TextView(this).apply {
            textSize = 12f
            setTextColor(Color.parseColor(COLOR_TEXT_LIGHT))
            setPadding(0, 0, 0, dp(8))
        }

        // Status checkboxes (2x2)
        val cbTrapped = CheckBox(this).apply {
            text = "🏚️ Enkaz/Mahsur"
            isChecked = (savedSosFlags and SosProtocol.FLAG_TRAPPED) != 0
            setTextColor(Color.WHITE)
            buttonTintList = ColorStateList.valueOf(Color.parseColor(COLOR_BTN_SOS))
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        val cbInjured = CheckBox(this).apply {
            text = "🩹 Yaralı"
            isChecked = (savedSosFlags and SosProtocol.FLAG_INJURED) != 0
            setTextColor(Color.WHITE)
            buttonTintList = ColorStateList.valueOf(Color.parseColor(COLOR_BTN_DISCONNECT))
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        val cbMed = CheckBox(this).apply {
            text = "💧 Tıbbi/Su"
            isChecked = (savedSosFlags and SosProtocol.FLAG_MEDICAL_WATER) != 0
            setTextColor(Color.WHITE)
            buttonTintList = ColorStateList.valueOf(Color.parseColor(COLOR_BTN_PRIMARY))
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        val cbSafe = CheckBox(this).apply {
            text = "✅ Güvenli"
            isChecked = (savedSosFlags and SosProtocol.FLAG_SAFE) != 0
            setTextColor(Color.WHITE)
            buttonTintList = ColorStateList.valueOf(Color.parseColor(COLOR_DOT_CONNECTED))
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }

        fun updateSavedFlags() {
            var f = 0
            if (cbTrapped.isChecked) f = f or SosProtocol.FLAG_TRAPPED
            if (cbInjured.isChecked) f = f or SosProtocol.FLAG_INJURED
            if (cbMed.isChecked) f = f or SosProtocol.FLAG_MEDICAL_WATER
            if (cbSafe.isChecked) f = f or SosProtocol.FLAG_SAFE
            savedSosFlags = f
        }
        cbTrapped.setOnCheckedChangeListener { _, _ -> updateSavedFlags() }
        cbInjured.setOnCheckedChangeListener { _, _ -> updateSavedFlags() }
        cbMed.setOnCheckedChangeListener { _, _ -> updateSavedFlags() }
        cbSafe.setOnCheckedChangeListener { _, _ -> updateSavedFlags() }

        val flagRow1 = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            addView(cbTrapped)
            addView(cbInjured)
        }
        val flagRow2 = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            addView(cbMed)
            addView(cbSafe)
        }

        fun currentSosMaxNoteBytes(): Int =
            if (savedSosIncludeGps) SosProtocol.SOS2_MAX_NOTE_BYTES else SosProtocol.SOS_MAX_NOTE_BYTES

        val byteCounter = TextView(this).apply {
            textSize = 11f
            setTextColor(Color.parseColor(COLOR_TEXT_MUTED))
            setPadding(0, dp(4), 0, dp(4))
        }
        fun refreshNoteByteCounter() {
            val maxBytes = currentSosMaxNoteBytes()
            val rawLen = savedSosNote.trim().toByteArray(Charsets.UTF_8).size
            val clamped = SosProtocol.truncateUtf8Bytes(savedSosNote, maxBytes).size
            byteCounter.text = if (rawLen > maxBytes) {
                "Kısa Not / İsim ($clamped/$maxBytes B — $maxBytes B sınırında kesilecek)"
            } else {
                "Kısa Not / İsim ($clamped/$maxBytes B)"
            }
        }
        refreshNoteByteCounter()

        val cbGps = CheckBox(this).apply {
            text = "📍 GPS Konumu Ekle (SOS2 • ~2m hassasiyet, 9 B not)"
            isChecked = savedSosIncludeGps
            textSize = 12f
            setTextColor(Color.parseColor("#BFDBFE"))
            buttonTintList = ColorStateList.valueOf(Color.parseColor(COLOR_BTN_PRIMARY))
            setOnCheckedChangeListener { _, isChecked ->
                savedSosIncludeGps = isChecked
                refreshNoteByteCounter()
            }
        }
        val cbAlarm = CheckBox(this).apply {
            text = "🔔 Yeni SOS Sinyalinde Sesli & Titreşimli Alarm"
            isChecked = latestSosState?.alarmEnabled ?: true
            textSize = 12f
            setTextColor(Color.parseColor("#FDE68A"))
            buttonTintList = ColorStateList.valueOf(Color.parseColor(COLOR_BTN_DISCONNECT))
            setOnCheckedChangeListener { _, isChecked ->
                SosBeaconManager.setAlarmEnabled(isChecked)
            }
        }

        val noteInput = EditText(this).apply {
            setText(savedSosNote)
            hint = "Örn: Ali K. Blok B"
            textSize = 14f
            setTextColor(Color.WHITE)
            setHintTextColor(Color.parseColor(COLOR_DOT_IDLE))
            background = roundedBg(COLOR_BG_ROOT, 8)
            setPadding(dp(10), dp(8), dp(10), dp(8))
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                bottomMargin = dp(10)
            }
            addTextChangedListener(object : TextWatcher {
                override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
                override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) = Unit
                override fun afterTextChanged(s: Editable?) {
                    savedSosNote = s?.toString() ?: ""
                    refreshNoteByteCounter()
                }
            })
        }

        val broadcastBtn = Button(this).apply {
            text = "🆘 SOS YAYININI BAŞLAT"
            textSize = 14f
            setTypeface(null, Typeface.BOLD)
            styleActionButton(this, COLOR_BTN_SOS, Color.WHITE, 10)
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                bottomMargin = dp(8)
            }
            setOnClickListener {
                updateSavedFlags()
                if (latestSosState?.isBroadcasting == true) {
                    SosBeaconManager.stopSosBroadcast()
                } else {
                    ensurePermissionsForSos(PendingPermAction.SOS_BROADCAST)
                }
            }
        }

        val radarRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                bottomMargin = dp(10)
            }
        }
        val radarBtn = Button(this).apply {
            text = "📡 SOS Radarını Başlat"
            textSize = 12f
            styleActionButton(this, COLOR_BTN_TEAL, Color.WHITE, 8)
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(8)
            }
            setOnClickListener { ensurePermissionsForSos(PendingPermAction.SOS_RADAR) }
        }
        val clearSignalsBtn = Button(this).apply {
            text = "Listeyi Temizle"
            textSize = 12f
            styleActionButton(this, COLOR_BG_ELEVATED, Color.WHITE, 8)
            setOnClickListener { SosBeaconManager.clearSignals() }
        }
        radarRow.addView(radarBtn)
        radarRow.addView(clearSignalsBtn)

        val signalsHeader = TextView(this).apply {
            text = "Acil Durum Sinyalleri (0)"
            textSize = 13f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.parseColor("#FCA5A5"))
            setPadding(0, dp(2), 0, dp(6))
        }
        val signalsContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }
        val signalsScroll = MaxHeightScrollView(this, dp(230)).apply {
            background = roundedBg(COLOR_BG_ROOT, 8)
            setPadding(dp(8), dp(8), dp(8), dp(8))
            addView(signalsContainer)
        }

        container.addView(title)
        container.addView(subtitle)
        container.addView(banner)
        container.addView(meta)
        container.addView(flagRow1)
        container.addView(flagRow2)
        container.addView(cbGps)
        container.addView(cbAlarm)
        container.addView(byteCounter)
        container.addView(noteInput)
        container.addView(broadcastBtn)
        container.addView(radarRow)
        container.addView(signalsHeader)
        container.addView(signalsScroll)

        sosStatusBannerView = banner
        sosMetaTextView = meta
        sosBroadcastBtn = broadcastBtn
        sosRadarBtn = radarBtn
        sosSignalsContainer = signalsContainer
        sosSignalsHeaderView = signalsHeader

        dialog.setContentView(container)
        dialog.setOnDismissListener {
            clearSosSheetRefs()
            if (sosSheet === dialog) sosSheet = null
        }
        dialog.behavior.state = BottomSheetBehavior.STATE_EXPANDED
        sosSheet = dialog
        dialog.show()

        syncSosSheetViews(latestSosState ?: SosBeaconManager.snapshotState())
        startSosUiTicker()
    }

    private fun syncSosSheetViews(state: SosUiState) {
        sosStatusBannerView?.text = state.statusBanner
        sosMetaTextView?.text =
            "🔋 Pil: %${state.batteryPercent}  •  🔁 Aktarılan Mesh Paketi: ${state.relayedCount}"

        sosBroadcastBtn?.let { btn ->
            if (state.isBroadcasting) {
                btn.text = "⏹️ SOS YAYININI DURDUR"
                styleActionButton(btn, COLOR_BG_ELEVATED, Color.WHITE, 10)
            } else {
                btn.text = "🆘 SOS YAYININI BAŞLAT"
                styleActionButton(btn, COLOR_BTN_SOS, Color.WHITE, 10)
            }
        }
        sosRadarBtn?.let { btn ->
            if (state.isRadarActive) {
                btn.text = "⏹️ Radarı Durdur"
                styleActionButton(btn, COLOR_BTN_TEAL_ACTIVE, Color.WHITE, 8)
            } else {
                btn.text = "📡 SOS Radarını Başlat"
                styleActionButton(btn, COLOR_BTN_TEAL, Color.WHITE, 8)
            }
        }

        sosSignalsHeaderView?.text = "Acil Durum Sinyalleri (${state.signals.size})"
        val listLayout = sosSignalsContainer ?: return
        listLayout.removeAllViews()

        if (state.signals.isEmpty()) {
            val empty = TextView(this).apply {
                text = "Henüz SOS sinyali yakalanmadı (0xFFFF / SOS1)."
                textSize = 12f
                setTextColor(Color.parseColor(COLOR_TEXT_MUTED))
                setPadding(dp(4), dp(8), dp(4), dp(8))
            }
            listLayout.addView(empty)
            return
        }

        val now = System.currentTimeMillis()
        for (sig in state.signals) {
            val pkt = sig.packet
            val ageSec = ((now - sig.lastSeenMs).coerceAtLeast(0L) / 1_000L)
            val hops = (SosProtocol.SOS_DEFAULT_TTL - pkt.ttl).coerceAtLeast(0)
            val safeOnly = (pkt.statusFlags and SosProtocol.FLAG_SAFE) != 0 &&
                (pkt.statusFlags and (SosProtocol.FLAG_TRAPPED or SosProtocol.FLAG_INJURED or SosProtocol.FLAG_MEDICAL_WATER)) == 0

            val card = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                background = roundedBg(if (safeOnly) "#14532D" else "#3B0A0A", 8)
                setPadding(dp(10), dp(8), dp(10), dp(8))
                layoutParams = LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
                ).apply {
                    bottomMargin = dp(6)
                }
            }
            val header = TextView(this).apply {
                val ownTag = if (sig.isOwn) " [BENİM]" else ""
                text = "${SosProtocol.formatStatusLabels(pkt.statusFlags)}$ownTag"
                textSize = 13f
                setTypeface(null, Typeface.BOLD)
                setTextColor(Color.WHITE)
            }
            val noteLine = TextView(this).apply {
                text = if (pkt.note.isNotBlank()) "📝 ${pkt.note}" else "📝 (not yok)"
                textSize = 13f
                setTextColor(Color.parseColor("#F8FAFC"))
                setPadding(0, dp(2), 0, dp(2))
            }
            val details = TextView(this).apply {
                text = "🔋 %${pkt.battery}  •  📶 ${sig.rssi} dBm (${SosProtocol.rssiProximityLabel(sig.rssi)})  •  TTL ${pkt.ttl} ($hops hop)  •  ${ageSec} sn önce"
                textSize = 11f
                setTextColor(Color.parseColor("#CBD5E1"))
            }
            card.addView(header)
            card.addView(noteLine)
            val loc = pkt.location
            if (loc != null) {
                val coordText = loc.formatCoords()
                val gpsRow = LinearLayout(this).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    setPadding(0, dp(4), 0, dp(4))
                }
                val gpsLabel = TextView(this).apply {
                    text = "📍 $coordText"
                    textSize = 12f
                    setTypeface(Typeface.MONOSPACE, Typeface.BOLD)
                    setTextColor(Color.parseColor("#93C5FD"))
                    layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
                }
                val copyBtn = Button(this).apply {
                    text = "📋 Kopyala"
                    textSize = 11f
                    styleActionButton(this, COLOR_BG_ELEVATED, Color.WHITE, 6)
                    minHeight = dp(30)
                    minimumHeight = dp(30)
                    setPadding(dp(8), dp(4), dp(8), dp(4))
                    layoutParams = LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT
                    ).apply {
                        marginEnd = dp(6)
                    }
                    setOnClickListener {
                        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                        cm?.setPrimaryClip(ClipData.newPlainText("SOS GPS", coordText))
                        Toast.makeText(this@MainActivity, "Koordinat kopyalandı: $coordText", Toast.LENGTH_SHORT).show()
                    }
                }
                val mapBtn = Button(this).apply {
                    text = "🗺️ Harita"
                    textSize = 11f
                    styleActionButton(this, COLOR_BTN_PRIMARY, Color.WHITE, 6)
                    minHeight = dp(30)
                    minimumHeight = dp(30)
                    setPadding(dp(8), dp(4), dp(8), dp(4))
                    setOnClickListener {
                        val geoUri = Uri.parse(
                            String.format(Locale.US, "geo:%.5f,%.5f?q=%.5f,%.5f(SOS)", loc.lat, loc.lon, loc.lat, loc.lon)
                        )
                        try {
                            startActivity(Intent(Intent.ACTION_VIEW, geoUri))
                        } catch (_: Exception) {
                            Toast.makeText(this@MainActivity, "Harita uygulaması bulunamadı", Toast.LENGTH_SHORT).show()
                        }
                    }
                }
                gpsRow.addView(gpsLabel)
                gpsRow.addView(copyBtn)
                gpsRow.addView(mapBtn)
                card.addView(gpsRow)
            }
            card.addView(details)
            listLayout.addView(card)
        }
    }
}
