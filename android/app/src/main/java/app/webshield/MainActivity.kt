package app.webshield

import android.app.Activity
import android.os.Bundle
import android.graphics.Color
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.URL
import javax.net.ssl.HttpsURLConnection
import java.util.concurrent.Executors

class MainActivity : Activity() {
    private val background = Color.rgb(10, 15, 13)
    private val panel = Color.rgb(20, 29, 25)
    private val green = Color.rgb(77, 220, 135)
    private val executor = Executors.newSingleThreadExecutor()
    private lateinit var targetInput: EditText
    private lateinit var status: TextView
    private lateinit var scanButton: Button

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.statusBarColor = background
        window.navigationBarColor = background
        window.decorView.systemUiVisibility = 0

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(22, 30, 22, 20)
            setBackgroundColor(this@MainActivity.background)
        }
        val scroll = ScrollView(this)
        val content = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }

        content.addView(label("WEBSHIELD", 28, green))
        content.addView(label("Website Security Scanner", 15, Color.LTGRAY))
        content.addView(space(28))
        content.addView(label("TARGET WEBSITE", 12, green))
        targetInput = EditText(this).apply {
            hint = "https://example.com"
            setSingleLine(true)
            setTextColor(Color.WHITE)
            setHintTextColor(Color.GRAY)
            setBackgroundColor(panel)
            setPadding(16, 14, 16, 14)
            inputType = android.text.InputType.TYPE_CLASS_TEXT or android.text.InputType.TYPE_TEXT_VARIATION_URI
        }
        content.addView(targetInput, matchWrap())
        content.addView(space(20))
        scanButton = Button(this).apply {
            text = "SCAN WEBSITE"
            setTextColor(Color.BLACK)
            setBackgroundColor(green)
            isAllCaps = false
            textSize = 16f
            setOnClickListener { startScan() }
        }
        content.addView(scanButton, matchWrap())
        content.addView(space(18))
        status = label("Ready. Only scan websites you own or have permission to test.", 14, Color.LTGRAY)
        status.setPadding(16, 18, 16, 18)
        status.setBackgroundColor(panel)
        content.addView(status, matchWrap())
        content.addView(space(24))
        content.addView(label("CHECKS", 12, green))
        content.addView(label("• Public DNS destination validation\n• HTTPS and TLS certificate\n• HTTP security headers and CSP\n• Cookie security attributes\n• Redirect validation\n• Risk rating and remediation guidance", 14, Color.LTGRAY))
        content.addView(space(16))
        content.addView(label("Low-impact baseline checks only. This is not a penetration test or a guarantee of security.", 12, Color.GRAY))
        scroll.addView(content)
        root.addView(scroll, LinearLayout.LayoutParams(-1, 0, 1f))
        setContentView(root)
    }

    private fun startScan() {
        val raw = targetInput.text.toString().trim()
        if (raw.isBlank()) {
            status.text = "Enter a website URL first."
            return
        }
        scanButton.isEnabled = false
        status.text = "Scanning…"
        executor.execute {
            val result = try { scan(raw) } catch (e: Exception) {
                "Scan failed: ${e.message ?: e.javaClass.simpleName}"
            }
            runOnUiThread {
                status.text = result
                scanButton.isEnabled = true
            }
        }
    }

    private fun scan(raw: String): String {
        var current = if (raw.contains("://")) raw else "https://$raw"
        var connection: HttpURLConnection? = null
        var responseCode = 0
        var redirects = 0
        while (true) {
            val url = URL(current)
            require(url.protocol == "https" || url.protocol == "http") { "Only HTTP and HTTPS are supported." }
            require(url.userInfo == null) { "Credentials in URLs are not allowed." }
            require(url.port == -1 || url.port == 80 || url.port == 443) { "Only standard HTTP/HTTPS ports are allowed." }
            val host = url.host
            require(host.isNotBlank() && host != "localhost" && !host.endsWith(".localhost")) { "Local targets are not allowed." }
            val addresses = InetAddress.getAllByName(host)
            require(addresses.isNotEmpty() && addresses.all { it.isGlobalAddress() }) { "Target must resolve only to public IP addresses." }

            val opened = (url.openConnection() as HttpURLConnection).apply {
                connectTimeout = 8000
                readTimeout = 8000
                instanceFollowRedirects = false
                requestMethod = "GET"
                setRequestProperty("User-Agent", "WebShield/0.1 Android")
                setRequestProperty("Range", "bytes=0-1023")
            }
            connection = opened
            responseCode = opened.responseCode
            if (responseCode in listOf(301, 302, 303, 307, 308)) {
                val location = opened.getHeaderField("Location") ?: break
                opened.disconnect()
                redirects++
                require(redirects <= 5) { "Too many redirects." }
                current = URL(url, location).toString()
                continue
            }
            break
        }

        val c = connection ?: error("No HTTP response.")
        val headers = mutableMapOf<String, List<String>>().apply {
            c.headerFields.forEach { (key, value) -> if (key != null) put(key.lowercase(), value) }
        }
        val findings = mutableListOf<String>()
        fun missing(name: String, severity: String, fix: String) {
            if (headers[name] == null) findings.add("$severity • Missing $name — $fix")
        }
        missing("strict-transport-security", "HIGH", "Enable HSTS on HTTPS.")
        missing("content-security-policy", "MEDIUM", "Configure a suitable Content-Security-Policy.")
        missing("x-content-type-options", "LOW", "Set X-Content-Type-Options: nosniff.")
        missing("referrer-policy", "LOW", "Set a restrictive Referrer-Policy.")
        missing("permissions-policy", "LOW", "Restrict browser features with Permissions-Policy.")
        val csp = headers["content-security-policy"]?.joinToString(" ") ?: ""
        if (!csp.contains("frame-ancestors", true) && headers["x-frame-options"] == null) {
            findings.add("MEDIUM • No anti-framing policy — configure CSP frame-ancestors or X-Frame-Options.")
        }
        val cookies = headers["set-cookie"].orEmpty()
        cookies.forEach { cookie ->
            val lower = cookie.lowercase()
            val name = cookie.substringBefore("=")
            val issues = mutableListOf<String>()
            if (URL(current).protocol == "https" && !lower.contains("secure")) issues.add("Secure")
            if (!lower.contains("httponly")) issues.add("HttpOnly")
            if (!lower.contains("samesite")) issues.add("SameSite")
            if (issues.isNotEmpty()) findings.add("MEDIUM • Cookie $name missing ${issues.joinToString("/")}.")
        }
        if (URL(current).protocol != "https") findings.add("HIGH • HTTP used — enable HTTPS and redirect HTTP to HTTPS.")
        val server = c.getHeaderField("Server")
        if (!server.isNullOrBlank()) findings.add("INFO • Server banner disclosed: ${server.take(100)}")
        val tlsText = if (c is HttpsURLConnection) {
            val cert = c.serverCertificates.firstOrNull() as? java.security.cert.X509Certificate
            if (cert != null) {
                val days = (cert.notAfter.time - System.currentTimeMillis()) / 86400000
                if (days < 0) findings.add("CRITICAL • TLS certificate is expired.")
                else if (days < 21) findings.add("HIGH • TLS certificate expires in $days days.")
                "TLS cipher: ${c.cipherSuite} • Certificate valid until ${cert.notAfter}"
            } else "TLS: certificate details unavailable"
        } else "TLS: not used"
        c.disconnect()
        val risk = when {
            findings.any { it.startsWith("CRITICAL") } -> "CRITICAL"
            findings.any { it.startsWith("HIGH") } -> "HIGH"
            findings.any { it.startsWith("MEDIUM") } -> "MODERATE"
            findings.isNotEmpty() -> "LOW"
            else -> "GOOD"
        }
        return "SCAN COMPLETE\nTarget: $current\nHTTP: $responseCode\n$tlsText\nRisk: $risk\nFindings: ${findings.size}\n\n" +
            (if (findings.isEmpty()) "No baseline issues detected." else findings.joinToString("\n\n")) +
            "\n\nOnly baseline checks. Not a full security audit."
    }

    private fun InetAddress.isGlobalAddress(): Boolean =
        !isAnyLocalAddress && !isLoopbackAddress && !isLinkLocalAddress &&
            !isSiteLocalAddress && !isMulticastAddress

    override fun onDestroy() {
        executor.shutdownNow()
        super.onDestroy()
    }

    private fun label(text: String, size: Int, color: Int) = TextView(this).apply {
        this.text = text
        textSize = size.toFloat()
        setTextColor(color)
    }

    private fun space(height: Int) = View(this).apply { layoutParams = LinearLayout.LayoutParams(1, height) }
    private fun matchWrap() = LinearLayout.LayoutParams(-1, LinearLayout.LayoutParams.WRAP_CONTENT).apply { bottomMargin = 4 }
}
