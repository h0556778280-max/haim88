package com.example.firewall

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.telephony.TelephonyManager

/**
 * עוקב אחרי הרשת הבסיסית (לא ה-VPN של עצמנו) ומדווח לליבה: סוג (ווייפי/סים/אחר) והאם היא מהימנה.
 * ללא polling: רק callback של המערכת.
 */
class NetworkWatcher(
    private val ctx: Context,
    private val onChange: (kind: Int, trusted: Boolean) -> Unit,
) {
    private val cm = ctx.getSystemService(ConnectivityManager::class.java)
    private val nets = LinkedHashMap<Network, NetworkCapabilities>()
    private var started = false

    private val request = NetworkRequest.Builder()
        .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
        .build()

    private fun update(n: Network, c: NetworkCapabilities) {
        synchronized(nets) { nets[n] = c }
        recompute()
    }

    private fun lost(n: Network) {
        synchronized(nets) { nets.remove(n) }
        recompute()
    }

    private inner class Cb : ConnectivityManager.NetworkCallback() {
        override fun onCapabilitiesChanged(n: Network, c: NetworkCapabilities) = update(n, c)
        override fun onLost(n: Network) = lost(n)
    }

    // ב-API 31+ צריך לבקש במפורש מידע מיקום כדי לקבל SSID מתוך ה-callback
    @android.annotation.SuppressLint("NewApi")
    private inner class Cb31 : ConnectivityManager.NetworkCallback(ConnectivityManager.NetworkCallback.FLAG_INCLUDE_LOCATION_INFO) {
        override fun onCapabilitiesChanged(n: Network, c: NetworkCapabilities) = update(n, c)
        override fun onLost(n: Network) = lost(n)
    }

    private val callback: ConnectivityManager.NetworkCallback =
        if (Build.VERSION.SDK_INT >= 31) Cb31() else Cb()

    fun start() {
        if (started) return
        started = true
        cm.registerNetworkCallback(request, callback)
    }

    fun stop() {
        if (!started) return
        started = false
        try { cm.unregisterNetworkCallback(callback) } catch (_: Exception) {}
    }

    /** מחשב מחדש (למשל אחרי שהמשתמש הוסיף רשת מהימנה). */
    fun refresh() = recompute()

    private fun recompute() {
        val snapshot = synchronized(nets) { nets.values.toList() }
        val wifi = snapshot.firstOrNull { it.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) }
        val cell = snapshot.firstOrNull { it.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) }
        val kind = when {
            wifi != null -> 1
            cell != null -> 2
            snapshot.isNotEmpty() -> 3
            else -> 0
        }
        val trusted = when (kind) {
            1 -> keyOfWifi(ctx, wifi)?.let { it in Config.trusted(ctx) } ?: false
            2 -> keyOfCell(ctx)?.let { it in Config.trusted(ctx) } ?: false
            else -> false
        }
        onChange(kind, trusted)
    }

    companion object {
        private fun cleanSsid(s: String?): String? {
            if (s == null) return null
            val t = s.trim('"')
            return if (t.isEmpty() || t == "<unknown ssid>") null else t
        }

        @Suppress("DEPRECATION")
        fun keyOfWifi(ctx: Context, caps: NetworkCapabilities?): String? {
            var ssid: String? = null
            val info = caps?.transportInfo
            if (info is WifiInfo) ssid = cleanSsid(info.ssid)
            if (ssid == null &&
                ctx.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED
            ) {
                val wm = ctx.applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
                ssid = cleanSsid(wm.connectionInfo?.ssid)
            }
            return ssid?.let { "w:$it" }
        }

        /** מפתח הרשת הסלולרית: קוד המפעיל (MCC+MNC). ברירת מחדל: ה-SIM של נתונים. */
        fun keyOfCell(ctx: Context): String? {
            val tm = ctx.getSystemService(TelephonyManager::class.java)
            val op = tm.networkOperator
            return if (op.isNullOrEmpty()) null else "c:$op"
        }

        /** הרשת הנוכחית כמפתח + תיאור למשתמש, או null אם לא ניתן לזהות. */
        @Suppress("DEPRECATION")
        fun current(ctx: Context): Pair<String, String>? {
            val cm = ctx.getSystemService(ConnectivityManager::class.java)
            val caps = cm.allNetworks.mapNotNull { cm.getNetworkCapabilities(it) }
                .filter { it.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
                          it.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) }
            val wifi = caps.firstOrNull { it.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) }
            if (wifi != null) {
                val k = keyOfWifi(ctx, wifi) ?: return null
                return k to k.removePrefix("w:")
            }
            if (caps.any { it.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) }) {
                val k = keyOfCell(ctx) ?: return null
                val tm = ctx.getSystemService(TelephonyManager::class.java)
                val name = tm.networkOperatorName
                return k to (if (name.isNullOrEmpty()) k.removePrefix("c:") else "$name (${k.removePrefix("c:")})")
            }
            return null
        }
    }
}
