package com.example.adblock

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.view.Gravity
import android.widget.Button
import android.widget.LinearLayout
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity

class MainActivity : AppCompatActivity() {

    private val vpnPermission =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
            if (it.resultCode == Activity.RESULT_OK) startVpn()
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val start = Button(this).apply { text = "تشغيل حجب الإعلانات" }
        val stop = Button(this).apply { text = "إيقاف" }

        start.setOnClickListener {
            val intent = VpnService.prepare(this)
            if (intent != null) vpnPermission.launch(intent) else startVpn()
        }
        stop.setOnClickListener {
            startService(Intent(this, AdBlockVpnService::class.java).setAction("STOP"))
        }

        setContentView(LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            addView(start)
            addView(stop)
        })
    }

    private fun startVpn() {
        startService(Intent(this, AdBlockVpnService::class.java).setAction("START"))
    }
}
