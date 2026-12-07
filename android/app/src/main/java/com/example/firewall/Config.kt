package com.example.firewall

import android.content.Context
import org.json.JSONObject

/** הגדרות המשתמש: לכל אפליקציה אחד משלושה מסלולים, ורשימת רשתות מהימנות. */
object Config {
    const val ALLOW = 0
    const val BLOCK = 1
    const val RULES = 2

    const val LIST_NONE = 0
    const val LIST_WHITE = 1
    const val LIST_BLACK = 2

    data class Rule(
        val mode: Int = ALLOW,
        val wifi: Boolean = true,
        val cell: Boolean = true,
        val trustedOnly: Boolean = false,
        val list: Int = LIST_NONE,
        val entries: String = "",
    )

    private const val PREFS = "fw_cfg"

    private fun prefs(ctx: Context) = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    // ---- ברירת מחדל לאפליקציות שלא הוגדרו ----

    fun defaultAllow(ctx: Context): Boolean = prefs(ctx).getBoolean("default_allow", true)

    fun setDefaultAllow(ctx: Context, v: Boolean) {
        prefs(ctx).edit().putBoolean("default_allow", v).apply()
    }

    // ---- אפליקציות ----

    private fun load(ctx: Context): JSONObject =
        try { JSONObject(prefs(ctx).getString("apps", "{}") ?: "{}") } catch (_: Exception) { JSONObject() }

    private fun fromJson(o: JSONObject) = Rule(
        mode = o.optInt("m", ALLOW),
        wifi = o.optBoolean("w", true),
        cell = o.optBoolean("c", true),
        trustedOnly = o.optBoolean("t", false),
        list = o.optInt("l", LIST_NONE),
        entries = o.optString("e", ""),
    )

    /** ההגדרה של אפליקציה; אם לא הוגדרה, המסלול נקבע לפי ברירת המחדל. */
    fun get(ctx: Context, pkg: String): Rule {
        val o = load(ctx).optJSONObject(pkg)
        return if (o != null) fromJson(o) else Rule(mode = if (defaultAllow(ctx)) ALLOW else BLOCK)
    }

    fun set(ctx: Context, pkg: String, r: Rule) {
        val all = load(ctx)
        all.put(pkg, JSONObject().apply {
            put("m", r.mode); put("w", r.wifi); put("c", r.cell); put("t", r.trustedOnly)
            put("l", r.list); put("e", r.entries)
        })
        prefs(ctx).edit().putString("apps", all.toString()).apply()
    }

    // ---- רשתות מהימנות: "w:<SSID>" לווייפי, "c:<MCCMNC>" לרשת סלולרית ----

    fun trusted(ctx: Context): Set<String> =
        prefs(ctx).getStringSet("trusted", emptySet())?.toSet() ?: emptySet()

    fun addTrusted(ctx: Context, key: String) {
        prefs(ctx).edit().putStringSet("trusted", trusted(ctx) + key).apply()
    }

    fun removeTrusted(ctx: Context, key: String) {
        prefs(ctx).edit().putStringSet("trusted", trusted(ctx) - key).apply()
    }

    // ---- המרה לפורמט שהליבה מבינה (ראה core/src/policy.rs) ----

    fun buildNative(ctx: Context): String {
        val defA = defaultAllow(ctx)
        val sb = StringBuilder()
        sb.append("DEFAULT ").append(if (defA) "A" else "B").append('\n')
        val all = load(ctx)
        val pm = ctx.packageManager
        val split = Regex("[\\s,;]+")
        for (pkg in all.keys()) {
            val r = fromJson(all.getJSONObject(pkg))
            // שורה שזהה לברירת המחדל מיותרת, והשמטתה חוסכת שאילתות uid כשאין כללים אמיתיים
            if ((r.mode == ALLOW && defA) || (r.mode == BLOCK && !defA)) continue
            val uid = try { pm.getPackageUid(pkg, 0) } catch (_: Exception) { continue }
            when (r.mode) {
                ALLOW -> sb.append("APP ").append(uid).append(" A\n")
                BLOCK -> sb.append("APP ").append(uid).append(" B\n")
                else -> {
                    val flags = (if (r.wifi) 1 else 0) or (if (r.cell) 2 else 0) or (if (r.trustedOnly) 4 else 0)
                    val l = when (r.list) { LIST_WHITE -> "W"; LIST_BLACK -> "B"; else -> "N" }
                    sb.append("APP ").append(uid).append(" R ").append(flags).append(' ').append(l).append('\n')
                    if (r.list != LIST_NONE) {
                        for (tok in r.entries.split(split)) {
                            if (tok.isNotEmpty()) sb.append("ENT ").append(uid).append(' ').append(tok).append('\n')
                        }
                    }
                }
            }
        }
        return sb.toString()
    }
}
