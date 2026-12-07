package com.example.firewall

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.system.OsConstants
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer

/**
 * שירות ה-VPN המקומי. כל התעבורה במכשיר מנותבת ל-TUN ועוברת בליבת ה-Rust.
 * ההחלטות (מותר/אסור/כללים/רשימות) מתבצעות בליבה. כאן רק: הקמת הטונל, זיהוי הרשת, ושאילתת uid.
 */
class FirewallVpnService : VpnService() {

    companion object {
        const val ACTION_STOP = "com.example.firewall.STOP"
        const val ACTION_RELOAD = "com.example.firewall.RELOAD"
        private const val MTU = 1500
        private const val NOTIF_ID = 1
        private const val CHANNEL = "fw"

        @Volatile
        var running = false
            private set

        /** נקרא מהמסכים אחרי כל שינוי הגדרה: דוחף את המדיניות המעודכנת לשירות שרץ. */
        fun reload(ctx: android.content.Context) {
            if (running) {
                ctx.startService(Intent(ctx, FirewallVpnService::class.java).setAction(ACTION_RELOAD))
            }
        }
    }

    private var tun: ParcelFileDescriptor? = null
    private var worker: Thread? = null
    private var watcher: NetworkWatcher? = null
    private lateinit var cm: ConnectivityManager

    override fun onCreate() {
        super.onCreate()
        cm = getSystemService(ConnectivityManager::class.java)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopTunnel()
                return START_NOT_STICKY
            }
            ACTION_RELOAD -> {
                NativeCore.setPolicy(Config.buildNative(this))
                watcher?.refresh()
                return START_STICKY
            }
        }
        val n = buildNotification()
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIF_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
        } else {
            startForeground(NOTIF_ID, n)
        }
        startTunnel()
        return START_STICKY
    }

    private fun buildNotification(): Notification {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL, getString(R.string.app_name), NotificationManager.IMPORTANCE_MIN)
        )
        val open = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE
        )
        return Notification.Builder(this, CHANNEL)
            .setContentTitle(getString(R.string.notif_title))
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentIntent(open)
            .setOngoing(true)
            .build()
    }

    private fun startTunnel() {
        if (worker?.isAlive == true) return

        // המדיניות והרשת נקבעות לפני שהליבה מתחילה, כדי שהזרם הראשון כבר יתנהג נכון
        NativeCore.setPolicy(Config.buildNative(this))
        watcher = NetworkWatcher(this) { kind, trusted -> NativeCore.setNetwork(kind, trusted) }
            .also { it.start() }

        val pfd = Builder()
            .setSession(getString(R.string.app_name))
            .setMtu(MTU)
            .addAddress("10.255.0.2", 32)
            .addAddress("fd00:255::2", 128)
            .addRoute("0.0.0.0", 0) // כל IPv4
            .addRoute("::", 0)      // כל IPv6 (אחרת תהיה דליפה)
            .addDnsServer("1.1.1.1")
            .addDnsServer("2606:4700:4700::1111")
            .setBlocking(true)
            .establish()
        if (pfd == null) {
            watcher?.stop()
            watcher = null
            stopSelf()
            return
        }
        tun = pfd
        running = true
        worker = Thread({
            try {
                NativeCore.run(this, pfd.fd, MTU)
            } finally {
                running = false
                try { pfd.close() } catch (_: Exception) {}
                tun = null
            }
        }, "fw-core").also { it.start() }
    }

    private fun stopTunnel() {
        watcher?.stop()
        watcher = null
        NativeCore.stop()
        worker?.join(2000)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onRevoke() {
        stopTunnel()
    }

    override fun onDestroy() {
        watcher?.stop()
        NativeCore.stop()
        super.onDestroy()
    }

    // נקראת מהליבה (JNI) מה-thread של fw-core, פעם אחת לכל זרם חדש.
    // השם והחתימה (IIIZJJJJ)I קבועים: ראה jni.rs. protect(int) היא מתודה קיימת של VpnService.
    // מחזירה את ה-uid של האפליקציה, או -1 אם לא ידוע.
    @Suppress("unused")
    fun uidOf(
        proto: Int, sport: Int, dport: Int, v6: Boolean,
        srcHi: Long, srcLo: Long, dstHi: Long, dstLo: Long,
    ): Int {
        return try {
            val src = toAddr(v6, srcHi, srcLo)
            val dst = toAddr(v6, dstHi, dstLo)
            val p = if (proto == 6) OsConstants.IPPROTO_TCP else OsConstants.IPPROTO_UDP
            cm.getConnectionOwnerUid(p, InetSocketAddress(src, sport), InetSocketAddress(dst, dport))
        } catch (t: Throwable) {
            -1
        }
    }

    private fun toAddr(v6: Boolean, hi: Long, lo: Long): InetAddress {
        val bytes = if (v6) {
            ByteBuffer.allocate(16).putLong(hi).putLong(lo).array()
        } else {
            ByteBuffer.allocate(4).putInt(lo.toInt()).array()
        }
        return InetAddress.getByAddress(bytes)
    }
}
