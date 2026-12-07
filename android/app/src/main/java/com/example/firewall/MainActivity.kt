package com.example.firewall

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.view.Gravity
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.CheckBox
import android.widget.LinearLayout
import android.widget.ListView
import android.widget.TextView
import android.widget.Toast

/** שלושה מסלולים: אפליקציות מותרות, אפליקציות אסורות, ואפליקציות עם כללים. */
class MainActivity : Activity() {

    private class App(val pkg: String, val label: String)

    private val REQ_VPN = 1
    private val REQ_LOC = 3
    private val REQ_RULES = 4

    private lateinit var status: TextView
    private lateinit var list: ListView
    private val tabButtons = ArrayList<Button>()
    private var tab = Config.ALLOW
    private var apps: List<App> = emptyList()
    private var shown: List<App> = emptyList()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (Build.VERSION.SDK_INT >= 33) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 2)
        }

        val pad = (12 * resources.displayMetrics.density).toInt()
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, pad, pad, pad)
        }

        status = TextView(this).apply { textSize = 18f; gravity = Gravity.CENTER }
        root.addView(status)

        root.addView(row(
            button(R.string.start) { startFirewall() },
            button(R.string.stop) { stopFirewall() },
        ))

        // שלושת המסלולים
        val tabs = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        listOf(
            Config.ALLOW to R.string.tab_allowed,
            Config.BLOCK to R.string.tab_blocked,
            Config.RULES to R.string.tab_rules,
        ).forEach { (mode, res) ->
            val b = button(res) { tab = mode; refreshList() }
            tabButtons.add(b)
            tabs.addView(b, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        }
        root.addView(tabs)

        list = ListView(this)
        list.setOnItemClickListener { _, _, pos, _ -> chooseTrack(shown[pos]) }
        root.addView(list, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f))

        root.addView(CheckBox(this).apply {
            text = getString(R.string.default_allow)
            isChecked = Config.defaultAllow(this@MainActivity)
            setOnCheckedChangeListener { _, v ->
                Config.setDefaultAllow(this@MainActivity, v)
                FirewallVpnService.reload(this@MainActivity)
                refreshList()
            }
        })
        root.addView(row(
            button(R.string.trusted_networks) { showTrusted() },
            button(R.string.vpn_settings) { startActivity(Intent(Settings.ACTION_VPN_SETTINGS)) },
        ))
        setContentView(root)

        loadApps()
    }

    private fun button(res: Int, onClick: () -> Unit) =
        Button(this).apply { setText(res); setOnClickListener { onClick() } }

    private fun row(a: Button, b: Button) = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        addView(a, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        addView(b, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
    }

    override fun onResume() {
        super.onResume()
        refreshStatus()
        if (apps.isNotEmpty()) refreshList()
    }

    private fun refreshStatus() {
        status.text = getString(if (FirewallVpnService.running) R.string.status_on else R.string.status_off)
    }

    private fun loadApps() {
        val pm = packageManager
        val launch = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        apps = pm.queryIntentActivities(launch, 0)
            .map { App(it.activityInfo.packageName, it.loadLabel(pm).toString()) }
            .filter { it.pkg != packageName }
            .distinctBy { it.pkg }
            .sortedBy { it.label.lowercase() }
        refreshList()
    }

    private fun summary(r: Config.Rule): String {
        val parts = ArrayList<String>()
        if (r.wifi) parts.add(getString(R.string.sum_wifi))
        if (r.cell) parts.add(getString(R.string.sum_cell))
        if (r.trustedOnly) parts.add(getString(R.string.sum_trusted))
        when (r.list) {
            Config.LIST_WHITE -> parts.add(getString(R.string.sum_white))
            Config.LIST_BLACK -> parts.add(getString(R.string.sum_black))
        }
        return parts.joinToString(" · ")
    }

    private fun refreshList() {
        val cfg = apps.map { it to Config.get(this, it.pkg) }
        val counts = IntArray(3)
        cfg.forEach { counts[it.second.mode]++ }
        val names = intArrayOf(R.string.tab_allowed, R.string.tab_blocked, R.string.tab_rules)
        tabButtons.forEachIndexed { i, b ->
            b.text = getString(names[i]) + " (" + counts[i] + ")"
            b.isEnabled = i != tab
        }
        val sel = cfg.filter { it.second.mode == tab }
        shown = sel.map { it.first }
        list.adapter = ArrayAdapter(
            this, android.R.layout.simple_list_item_1,
            sel.map { (a, r) -> if (tab == Config.RULES) a.label + "\n" + summary(r) else a.label },
        )
    }

    /** לחיצה על אפליקציה: להעביר אותה למסלול אחר. */
    private fun chooseTrack(a: App) {
        val items = arrayOf(
            getString(R.string.move_allowed), getString(R.string.move_blocked), getString(R.string.move_rules),
        )
        AlertDialog.Builder(this)
            .setTitle(a.label)
            .setItems(items) { _, which ->
                when (which) {
                    0, 1 -> {
                        // שומרים את הכללים הקודמים, כדי שחזרה למסלול "כללים" לא תאבד אותם
                        val prev = Config.get(this, a.pkg)
                        Config.set(this, a.pkg, prev.copy(mode = if (which == 0) Config.ALLOW else Config.BLOCK))
                        FirewallVpnService.reload(this)
                        refreshList()
                    }
                    else -> startActivityForResult(
                        Intent(this, RulesActivity::class.java)
                            .putExtra(RulesActivity.EXTRA_PKG, a.pkg)
                            .putExtra(RulesActivity.EXTRA_LABEL, a.label),
                        REQ_RULES,
                    )
                }
            }
            .show()
    }

    // ---- רשתות מהימנות (נטפרי, אתרוג או כל רשת אחרת שהמשתמש מסמן) ----

    private fun showTrusted() {
        val keys = Config.trusted(this).sorted()
        val labels = keys.map { if (it.startsWith("w:")) getString(R.string.net_wifi, it.drop(2)) else getString(R.string.net_cell, it.drop(2)) }
        val b = AlertDialog.Builder(this)
            .setTitle(R.string.trusted_networks)
            .setPositiveButton(R.string.trusted_add_current) { _, _ -> addCurrentNetwork() }
            .setNegativeButton(android.R.string.cancel, null)
        if (keys.isEmpty()) {
            b.setMessage(R.string.trusted_none)
        } else {
            b.setItems(labels.toTypedArray()) { _, i ->
                AlertDialog.Builder(this)
                    .setMessage(getString(R.string.delete_confirm, labels[i]))
                    .setPositiveButton(android.R.string.ok) { _, _ ->
                        Config.removeTrusted(this, keys[i])
                        FirewallVpnService.reload(this)
                    }
                    .setNegativeButton(android.R.string.cancel, null)
                    .show()
            }
        }
        b.show()
    }

    private fun addCurrentNetwork() {
        if (Build.VERSION.SDK_INT >= 23 &&
            checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) != PackageManager.PERMISSION_GRANTED
        ) {
            // אנדרואיד דורש הרשאת מיקום כדי לקרוא את שם ה-Wi-Fi
            Toast.makeText(this, R.string.need_location, Toast.LENGTH_LONG).show()
            requestPermissions(arrayOf(Manifest.permission.ACCESS_FINE_LOCATION), REQ_LOC)
            return
        }
        val cur = NetworkWatcher.current(this)
        if (cur == null) {
            Toast.makeText(this, R.string.no_current_net, Toast.LENGTH_LONG).show()
            return
        }
        Config.addTrusted(this, cur.first)
        FirewallVpnService.reload(this)
        Toast.makeText(this, getString(R.string.trusted_added, cur.second), Toast.LENGTH_SHORT).show()
    }

    override fun onRequestPermissionsResult(code: Int, perms: Array<out String>, res: IntArray) {
        super.onRequestPermissionsResult(code, perms, res)
        if (code == REQ_LOC && res.firstOrNull() == PackageManager.PERMISSION_GRANTED) addCurrentNetwork()
    }

    // ---- הפעלה ועצירה ----

    private fun startFirewall() {
        val prep = VpnService.prepare(this)
        if (prep != null) startActivityForResult(prep, REQ_VPN) else launchService()
    }

    private fun launchService() {
        startForegroundService(Intent(this, FirewallVpnService::class.java))
        status.postDelayed({ refreshStatus() }, 500)
    }

    private fun stopFirewall() {
        startService(Intent(this, FirewallVpnService::class.java).setAction(FirewallVpnService.ACTION_STOP))
        status.postDelayed({ refreshStatus() }, 500)
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_VPN && resultCode == RESULT_OK) launchService()
        if (requestCode == REQ_RULES) refreshList()
    }
}
