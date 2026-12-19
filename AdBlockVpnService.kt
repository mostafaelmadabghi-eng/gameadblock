package com.example.adblock

import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.Executors

/**
 * يعمل كـ VPN محلي يستقبل طلبات DNS فقط.
 * أي نطاق إعلاني يُرجع له NXDOMAIN، والباقي يُمرَّر إلى 8.8.8.8.
 */
class AdBlockVpnService : VpnService() {

    private var tun: ParcelFileDescriptor? = null
    @Volatile private var running = false
    private val pool = Executors.newFixedThreadPool(8)

    // أضف أي نطاقات أخرى هنا
    private val blocked = setOf(
        "doubleclick.net", "googleadservices.com", "googlesyndication.com",
        "admob.com", "applovin.com", "applvn.com", "unityads.unity3d.com",
        "unity3d.com", "ironsrc.com", "supersonicads.com", "vungle.com",
        "chartboost.com", "adcolony.com", "inmobi.com", "mopub.com",
        "startapp.com", "tapjoy.com", "fyber.com", "pangleglobal.com",
        "mintegral.com", "mbridge.com", "an.facebook.com", "moatads.com",
        "adnxs.com", "smaato.net", "bidmachine.io", "liftoff.io"
    )

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == "STOP") { stop(); return START_NOT_STICKY }
        if (!running) start()
        return START_STICKY
    }

    private fun start() {
        tun = Builder()
            .setSession("Game AdBlock")
            .addAddress("10.0.0.2", 32)
            .addDnsServer("10.0.0.1")
            .addRoute("10.0.0.1", 32)      // يمر عبر الـ VPN طلبات الـ DNS فقط
            .establish() ?: return
        running = true
        Thread { loop() }.start()
    }

    private fun stop() {
        running = false
        tun?.close()
        tun = null
        stopSelf()
    }

    override fun onDestroy() { stop(); super.onDestroy() }

    private fun loop() {
        val input = FileInputStream(tun!!.fileDescriptor)
        val output = FileOutputStream(tun!!.fileDescriptor)
        val buf = ByteArray(32767)

        while (running) {
            val n = try { input.read(buf) } catch (e: Exception) { break }
            if (n < 28) continue
            if ((buf[0].toInt() shr 4) != 4) continue          // IPv4 فقط
            val ihl = (buf[0].toInt() and 0x0F) * 4
            if (buf[9].toInt() != 17) continue                 // UDP فقط
            val dstPort = u16(buf, ihl + 2)
            if (dstPort != 53) continue

            val packet = buf.copyOf(n)
            pool.execute { handleDns(packet, ihl, output) }
        }
    }

    private fun handleDns(p: ByteArray, ihl: Int, out: FileOutputStream) {
        val dnsStart = ihl + 8
        val udpLen = u16(p, ihl + 4)
        val dns = p.copyOfRange(dnsStart, ihl + udpLen)
        val (name, qEnd) = parseQuestion(dns) ?: return

        val reply: ByteArray = if (isBlocked(name)) {
            val r = dns.copyOf(qEnd)
            r[2] = 0x81.toByte(); r[3] = 0x83.toByte()          // NXDOMAIN
            for (i in 6..11) r[i] = 0                            // بدون إجابات
            r
        } else {
            try {
                DatagramSocket().use { s ->
                    protect(s)                                   // لا يعود عبر الـ VPN
                    s.soTimeout = 4000
                    s.send(DatagramPacket(dns, dns.size, InetAddress.getByName("8.8.8.8"), 53))
                    val rb = ByteArray(4096)
                    val rp = DatagramPacket(rb, rb.size)
                    s.receive(rp)
                    rb.copyOf(rp.length)
                }
            } catch (e: Exception) { return }
        }

        val resp = buildResponse(p, ihl, reply)
        synchronized(out) { out.write(resp) }
    }

    private fun isBlocked(host: String): Boolean {
        var h = host.lowercase()
        while (true) {
            if (h in blocked) return true
            val i = h.indexOf('.')
            if (i < 0) return false
            h = h.substring(i + 1)
        }
    }

    private fun parseQuestion(d: ByteArray): Pair<String, Int>? {
        var i = 12
        val sb = StringBuilder()
        while (i < d.size) {
            val len = d[i].toInt() and 0xFF
            if (len == 0) { i++; break }
            if (i + 1 + len > d.size) return null
            if (sb.isNotEmpty()) sb.append('.')
            sb.append(String(d, i + 1, len))
            i += len + 1
        }
        return Pair(sb.toString(), i + 4)   // + QTYPE و QCLASS
    }

    private fun buildResponse(req: ByteArray, ihl: Int, dns: ByteArray): ByteArray {
        val total = 20 + 8 + dns.size
        val r = ByteArray(total)
        r[0] = 0x45; r[8] = 64; r[9] = 17
        r[2] = (total shr 8).toByte(); r[3] = total.toByte()
        System.arraycopy(req, 16, r, 12, 4)    // المصدر = وجهة الطلب
        System.arraycopy(req, 12, r, 16, 4)    // الوجهة = مصدر الطلب
        val c = checksum(r, 20)
        r[10] = (c shr 8).toByte(); r[11] = c.toByte()
        System.arraycopy(req, ihl + 2, r, 20, 2)   // منفذ المصدر = 53
        System.arraycopy(req, ihl, r, 22, 2)       // منفذ الوجهة = منفذ العميل
        val ul = 8 + dns.size
        r[24] = (ul shr 8).toByte(); r[25] = ul.toByte()
        System.arraycopy(dns, 0, r, 28, dns.size)
        return r
    }

    private fun checksum(b: ByteArray, len: Int): Int {
        var s = 0
        for (i in 0 until len step 2) s += u16(b, i)
        while (s shr 16 != 0) s = (s and 0xFFFF) + (s shr 16)
        return s.inv() and 0xFFFF
    }

    private fun u16(b: ByteArray, i: Int) =
        ((b[i].toInt() and 0xFF) shl 8) or (b[i + 1].toInt() and 0xFF)
}
