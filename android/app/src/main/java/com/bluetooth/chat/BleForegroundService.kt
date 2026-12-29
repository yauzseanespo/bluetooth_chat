package com.bluetooth.chat

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat

class BleForegroundService : Service() {

    companion object {
        private const val TAG = "BleForegroundService"
        private const val CHANNEL_ID = "btchat_ble_foreground"
        private const val NOTIFICATION_ID = 4101

        const val ACTION_START_OR_UPDATE = "com.bluetooth.chat.action.START_OR_UPDATE"
        const val ACTION_STOP_SERVICE = "com.bluetooth.chat.action.STOP_SERVICE"
        const val ACTION_STOP_ALL = "com.bluetooth.chat.action.STOP_ALL"
        const val EXTRA_TITLE = "extra_title"
        const val EXTRA_TEXT = "extra_text"

        private val syncLock = Any()
        @Volatile
        private var lastNotifKey: String? = null

        fun sync(context: Context) {
            val sos = SosBeaconManager.snapshotState()
            val bleSummary = BleSessionManager.foregroundServiceSummary()
            val target: Pair<String, String>? = when {
                sos.isBroadcasting ->
                    "🆘 SOS Yayını Aktif" to "Bağlantısız 31B acil durum yayını • Pil %${sos.batteryPercent}"
                sos.isRelaying ->
                    "🔁 SOS Mesh Aktarımı" to "Acil durum sinyali (#${sos.activeRelayMsgId ?: 0}) aktarılıyor..."
                sos.isRadarActive ->
                    "📡 SOS Radarı Aktif" to "Pasif acil durum dinlemesi + Mesh Relay (${sos.signals.size} sinyal)"
                bleSummary != null ->
                    "Bluetooth Chat — BLE Aktif" to bleSummary
                else -> null
            }
            if (target == null) {
                val shouldStop = synchronized(syncLock) {
                    val had = lastNotifKey != null
                    lastNotifKey = null
                    had
                }
                if (shouldStop) {
                    stop(context)
                }
                return
            }
            val key = "${target.first}|${target.second}"
            val changed = synchronized(syncLock) {
                if (lastNotifKey == key) {
                    false
                } else {
                    lastNotifKey = key
                    true
                }
            }
            if (changed) {
                startOrUpdate(context, target.first, target.second)
            }
        }

        fun startOrUpdate(context: Context, title: String, text: String) {
            synchronized(syncLock) {
                lastNotifKey = "$title|$text"
            }
            val intent = Intent(context, BleForegroundService::class.java).apply {
                action = ACTION_START_OR_UPDATE
                putExtra(EXTRA_TITLE, title)
                putExtra(EXTRA_TEXT, text)
            }
            try {
                context.startForegroundService(intent)
            } catch (e: Exception) {
                synchronized(syncLock) {
                    lastNotifKey = null
                }
                Log.w(TAG, "Failed to start/update foreground service: ${e.message}")
            }
        }

        fun stop(context: Context) {
            synchronized(syncLock) {
                lastNotifKey = null
            }
            try {
                val intent = Intent(context, BleForegroundService::class.java).apply {
                    action = ACTION_STOP_SERVICE
                }
                context.stopService(intent)
            } catch (e: Exception) {
                Log.w(TAG, "Failed to stop foreground service: ${e.message}")
            }
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        ensureNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP_ALL -> {
                SosBeaconManager.stopAll()
                BleSessionManager.stopAllFromService()
                stopForegroundCompat()
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_STOP_SERVICE -> {
                stopForegroundCompat()
                stopSelf()
                return START_NOT_STICKY
            }
            else -> {
                val title = intent?.getStringExtra(EXTRA_TITLE) ?: "Bluetooth Chat — BLE Aktif"
                val text = intent?.getStringExtra(EXTRA_TEXT) ?: "Arka plan BLE oturumu çalışıyor"
                val notification = buildNotification(title, text)
                startForegroundCompat(notification)
                return START_STICKY
            }
        }
    }

    override fun onDestroy() {
        synchronized(syncLock) {
            lastNotifKey = null
        }
        stopForegroundCompat()
        super.onDestroy()
    }

    private fun stopForegroundCompat() {
        try {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } catch (_: Exception) {
        }
    }

    private fun resolveForegroundServiceTypes(): Int {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return 0
        var mask = 0
        val hasBtPerm = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            ContextCompat.checkSelfPermission(this, Manifest.permission.BLUETOOTH_CONNECT) == PackageManager.PERMISSION_GRANTED ||
                ContextCompat.checkSelfPermission(this, Manifest.permission.BLUETOOTH_SCAN) == PackageManager.PERMISSION_GRANTED ||
                ContextCompat.checkSelfPermission(this, Manifest.permission.BLUETOOTH_ADVERTISE) == PackageManager.PERMISSION_GRANTED
        } else {
            true
        }
        if (hasBtPerm) {
            mask = mask or ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE
        }
        val hasLocationPerm =
            ContextCompat.checkSelfPermission(this, Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED ||
                ContextCompat.checkSelfPermission(this, Manifest.permission.ACCESS_COARSE_LOCATION) == PackageManager.PERMISSION_GRANTED
        if (hasLocationPerm) {
            mask = mask or ServiceInfo.FOREGROUND_SERVICE_TYPE_LOCATION
        }
        if (mask == 0) {
            mask = ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE
        }
        return mask
    }

    private fun startForegroundCompat(notification: Notification) {
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                startForeground(NOTIFICATION_ID, notification, resolveForegroundServiceTypes())
            } else {
                startForeground(NOTIFICATION_ID, notification)
            }
        } catch (e: SecurityException) {
            Log.w(TAG, "Foreground service type permission rejected: ${e.message}")
            stopSelf()
        } catch (e: Exception) {
            Log.w(TAG, "startForeground failed: ${e.message}")
            stopSelf()
        }
    }

    private fun ensureNotificationChannel() {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        val channel = NotificationChannel(
            CHANNEL_ID,
            "Bluetooth Chat Arka Plan",
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = "BLE oturumu, tarama ve SOS beacon yayını için kalıcı bildirim"
            setShowBadge(false)
        }
        nm.createNotificationChannel(channel)
    }

    private fun buildNotification(title: String, text: String): Notification {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val openPending = PendingIntent.getActivity(
            this,
            0,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val stopIntent = Intent(this, BleForegroundService::class.java).apply {
            action = ACTION_STOP_ALL
        }
        val stopPending = PendingIntent.getService(
            this,
            1,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle(title)
            .setContentText(text)
            .setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setContentIntent(openPending)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, "Durdur", stopPending)
            .build()
    }
}
