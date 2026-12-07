package com.example.firewall

import android.app.Activity
import android.os.Bundle
import android.text.InputType
import android.view.Gravity
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.RadioButton
import android.widget.RadioGroup
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast

/** עורך הכללים של אפליקציה אחת: סוגי חיבור, רשת מהימנה, ורשימה לבנה/שחורה של כתובות ודומיינים. */
class RulesActivity : Activity() {

    companion object {
        const val EXTRA_PKG = "pkg"
        const val EXTRA_LABEL = "label"
    }

    private lateinit var pkg: String

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        pkg = intent.getStringExtra(EXTRA_PKG) ?: run { finish(); return }
        val label = intent.getStringExtra(EXTRA_LABEL) ?: pkg
        val cur = Config.get(this, pkg)

        val pad = (16 * resources.displayMetrics.density).toInt()
        val col = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, pad, pad, pad)
        }
        col.addView(TextView(this).apply {
            text = getString(R.string.rules_title, label)
            textSize = 20f
            gravity = Gravity.CENTER
        })

        val wifi = CheckBox(this).apply { text = getString(R.string.rule_wifi); isChecked = cur.wifi }
        val cell = CheckBox(this).apply { text = getString(R.string.rule_cell); isChecked = cur.cell }
        val trusted = CheckBox(this).apply { text = getString(R.string.rule_trusted); isChecked = cur.trustedOnly }
        col.addView(wifi); col.addView(cell); col.addView(trusted)

        val rg = RadioGroup(this).apply { orientation = RadioGroup.VERTICAL }
        val rNone = RadioButton(this).apply { id = 1001; text = getString(R.string.rule_list_none) }
        val rWhite = RadioButton(this).apply { id = 1002; text = getString(R.string.rule_list_white) }
        val rBlack = RadioButton(this).apply { id = 1003; text = getString(R.string.rule_list_black) }
        rg.addView(rNone); rg.addView(rWhite); rg.addView(rBlack)
        rg.check(when (cur.list) { Config.LIST_WHITE -> 1002; Config.LIST_BLACK -> 1003; else -> 1001 })
        col.addView(rg)

        col.addView(TextView(this).apply { text = getString(R.string.rule_entries_hint) })
        val entries = EditText(this).apply {
            setText(cur.entries)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or
                InputType.TYPE_TEXT_VARIATION_URI
            minLines = 6
            gravity = Gravity.TOP or Gravity.START
            textDirection = android.view.View.TEXT_DIRECTION_LTR
        }
        col.addView(entries)

        col.addView(Button(this).apply {
            text = getString(R.string.save)
            setOnClickListener {
                if (!wifi.isChecked && !cell.isChecked) {
                    Toast.makeText(this@RulesActivity, R.string.rule_no_net_warning, Toast.LENGTH_LONG).show()
                }
                val list = when (rg.checkedRadioButtonId) {
                    1002 -> Config.LIST_WHITE
                    1003 -> Config.LIST_BLACK
                    else -> Config.LIST_NONE
                }
                Config.set(
                    this@RulesActivity, pkg,
                    Config.Rule(
                        mode = Config.RULES,
                        wifi = wifi.isChecked, cell = cell.isChecked, trustedOnly = trusted.isChecked,
                        list = list, entries = entries.text.toString(),
                    ),
                )
                FirewallVpnService.reload(this@RulesActivity)
                setResult(RESULT_OK)
                finish()
            }
        })

        setContentView(ScrollView(this).apply { addView(col) })
    }
}
