package app.webshield

import android.app.Activity
import android.os.Bundle
import android.graphics.Color
import android.view.View
import android.view.Gravity
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.URL
import javax.net.ssl.HttpsURLConnection
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors

class MainActivity : Activity() {
    private val background = Color.rgb(9, 14, 12)
    private val panel = Color.rgb(20, 29, 25)
    private val panelAlt = Color.rgb(27, 38, 33)
    private val green = Color.rgb(77, 220, 135)
    private val muted = Color.rgb(160, 174, 166)
    private val executor = Executors.newSingleThreadExecutor()
    private lateinit var targetInput: EditText
    private lateinit var status: TextView
    private lateinit var scanButton: Button
    private lateinit var results: LinearLayout

    data class Finding(val severity: String, val title: String, val detail: String)
    data class ScanResult(
        val target: String, val httpCode: Int, val tls: String,
        val risk: String, val findings: List<Finding>
    )

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.statusBarColor = background
        window.navigationBarColor = background
        window.decorView.systemUiVisibility = 0

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(18, 22, 18, 18)
            setBackgroundColor(this@MainActivity.background)
        }
        val scroll = ScrollView(this)
        val content = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }

        content.addView(label("WEBSHIELD", 27, green))
        content.addView(label("Website security overview", 14, muted))
        content.addView(space(22))
        content.addView(sectionTitle("SCAN TARGET"))
        targetInput = EditText(this).apply {
            hint = "https://example.com"
            setSingleLine(true)
            textSize = 15f
            setTextColor(Color.WHITE)
            setHintTextColor(Color.GRAY)
            setBackgroundColor(panel)
            setPadding(15, 13, 15, 13)
            inputType = android.text.InputType.TYPE_CLASS_TEXT or android.text.InputType.TYPE_TEXT_VARIATION_URI
        }
        content.addView(targetInput, matchWrap())
        content.addView(space(12))
        scanButton = Button(this).apply {
            text = "Scan website"
            setTextColor(Color.BLACK)
            setBackgroundColor(green)
            isAllCaps = false
            textSize = 16f
            setOnClickListener { startScan() }
        }
        content.addView(scanButton, matchWrap())
        content.addView(space(12))
        status = label("Ready. Scan only websites you own or are authorized to assess.", 13, muted)
        status.setPadding(13, 14, 13, 14)
        status.setBackgroundColor(panel)
        content.addView(status, matchWrap())
        content.addView(space(18))
        results = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        content.addView(results, matchWrap())
        content.addView(space(22))
        content.addView(sectionTitle("WHAT IS CHECKED"))
        content.addView(label("DNS • HTTPS/TLS • Security headers • Cookie flags • Login form method and transport • CSRF indicators • Redirects • Risk guidance", 13, muted))
        content.addView(space(12))
        content.addView(label("Low-impact baseline checks only. Not a penetration test or a guarantee of security.", 12, Color.GRAY))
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
        scanButton.text = "Scanning…"
        status.text = "Checking DNS, HTTPS, headers and visible login form signals…"
        results.removeAllViews()
        executor.execute {
            val result = try { scan(raw) } catch (e: Exception) {
                null to (e.message ?: e.javaClass.simpleName)
            }
            runOnUiThread {
                scanButton.isEnabled = true
                scanButton.text = "Scan website"
                if (result.first == null) {
                    status.text = "Scan could not be completed: ${result.second}"
                } else {
                    status.text = "Scan finished • ${SimpleDateFormat("HH:mm:ss", Locale.getDefault()).format(Date())}"
                    renderResult(result.first!!)
                }
            }
        }
    }

    private fun scan(raw: String): Pair<ScanResult?, String> {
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
                setRequestProperty("User-Agent", "WebShield/0.2 Android")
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
        val findings = mutableListOf<Finding>()
        fun add(severity: String, title: String, detail: String) {
            findings.add(Finding(severity, title, detail))
        }
        fun missing(name: String, severity: String, detail: String) {
            if (headers[name] == null) add(severity, "Missing ${name}", detail)
        }
        missing("strict-transport-security", "HIGH", "Enable HSTS on HTTPS to help browsers enforce secure connections.")
        missing("content-security-policy", "MEDIUM", "Configure a Content-Security-Policy appropriate for the site.")
        missing("x-content-type-options", "LOW", "Set X-Content-Type-Options: nosniff.")
        missing("referrer-policy", "LOW", "Set a restrictive Referrer-Policy.")
        missing("permissions-policy", "LOW", "Restrict browser features with Permissions-Policy.")
        val csp = headers["content-security-policy"]?.joinToString(" ") ?: ""
        if (!csp.contains("frame-ancestors", true) && headers["x-frame-options"] == null) {
            add("MEDIUM", "No anti-framing policy", "Configure CSP frame-ancestors or X-Frame-Options to reduce clickjacking risk.")
        }
        headers["set-cookie"].orEmpty().forEach { cookie ->
            val lower = cookie.lowercase()
            val name = cookie.substringBefore("=").take(60)
            val issues = mutableListOf<String>()
            if (URL(current).protocol == "https" && !lower.contains("secure")) issues.add("Secure")
            if (!lower.contains("httponly")) issues.add("HttpOnly")
            if (!lower.contains("samesite")) issues.add("SameSite")
            if (issues.isNotEmpty()) add("MEDIUM", "Cookie $name needs review", "Missing attributes: ${issues.joinToString(", ")}.")
        }
        if (URL(current).protocol != "https") add("HIGH", "HTTPS is not used", "Enable HTTPS and redirect HTTP requests to HTTPS.")
        val htmlSample = try {
            val stream = if (responseCode >= 400) c.errorStream else c.inputStream
            stream?.bufferedReader()?.use { reader ->
                val chars = CharArray(2048)
                val sample = StringBuilder()
                while (sample.length < 16384) {
                    val count = reader.read(chars, 0, minOf(chars.size, 16384 - sample.length))
                    if (count <= 0) break
                    sample.append(chars, 0, count)
                }
                sample.toString()
            } ?: ""
        } catch (_: Exception) { "" }
        val formPattern = Regex("(?is)<form\\b([^>]*)>(.*?)</form\\s*>")
        val passwordPattern = Regex("""(?is)<input\b(?=[^>]*\btype\s*=\s*['"]?password)[^>]*>""")
        val hiddenPattern = Regex("""(?is)<input\b(?=[^>]*\btype\s*=\s*['"]?hidden)[^>]*>""")
        formPattern.findAll(htmlSample).forEachIndexed { index, match ->
            val attrs = match.groupValues[1]
            val body = match.groupValues[2]
            if (passwordPattern.containsMatchIn(body)) {
                val method = Regex("""(?i)\bmethod\s*=\s*['"]?([^\s'"]+)""").find(attrs)?.groupValues?.get(1)?.uppercase() ?: "GET"
                val action = Regex("""(?i)\baction\s*=\s*['"]([^'"]+)['"]""").find(attrs)?.groupValues?.get(1)
                if (method == "GET") add("HIGH", "Password form uses GET", "Login form " + (index + 1) + " appears to submit credentials using GET. Use POST over HTTPS.")
                if (action?.startsWith("http://", true) == true) add("HIGH", "Login form submits over HTTP", "Login form " + (index + 1) + " appears to send data to an unencrypted URL.")
                val hiddenNames = hiddenPattern.findAll(body).mapNotNull { field ->
                    Regex("""(?i)\bname\s*=\s*['"]?([^\s'"]+)""").find(field.value)?.groupValues?.get(1)?.lowercase()
                }.toList()
                val csrfHint = hiddenNames.any { name -> listOf("csrf", "xsrf", "authenticity", "requesttoken").any { it in name } }
                if (!csrfHint) add("INFO", "CSRF token not visible in login form", "No commonly named hidden CSRF field was detected in login form " + (index + 1) + ". This is only a heuristic; protection may be implemented elsewhere.")
                if (action.isNullOrBlank()) add("INFO", "Login form has no explicit action", "Review the server-side handling and CSRF protections for login form " + (index + 1) + ".")
            }
        }
        val server = c.getHeaderField("Server")
        if (!server.isNullOrBlank()) add("INFO", "Server header disclosed", "The response identifies the server as ${server.take(100)}.")
        val tlsText = if (c is HttpsURLConnection) {
            val cert = c.serverCertificates.firstOrNull() as? java.security.cert.X509Certificate
            if (cert != null) {
                val days = (cert.notAfter.time - System.currentTimeMillis()) / 86400000
                if (days < 0) add("CRITICAL", "TLS certificate expired", "The certificate is past its expiry date.")
                else if (days < 21) add("HIGH", "TLS certificate expires soon", "The certificate expires in $days days.")
                "TLS ${c.cipherSuite} • Expires ${SimpleDateFormat("dd MMM yyyy", Locale.getDefault()).format(cert.notAfter)}"
            } else "TLS certificate details unavailable"
        } else "HTTP only • No TLS"
        c.disconnect()
        val risk = when {
            findings.any { it.severity == "CRITICAL" } -> "CRITICAL"
            findings.any { it.severity == "HIGH" } -> "HIGH"
            findings.any { it.severity == "MEDIUM" } -> "MODERATE"
            findings.isNotEmpty() -> "LOW"
            else -> "GOOD"
        }
        return ScanResult(current, responseCode, tlsText, risk, findings) to ""
    }

    private fun renderResult(result: ScanResult) {
        results.removeAllViews()
        val riskColor = when (result.risk) {
            "CRITICAL", "HIGH" -> Color.rgb(255, 112, 105)
            "MODERATE" -> Color.rgb(255, 190, 90)
            "LOW" -> Color.rgb(120, 190, 255)
            else -> green
        }
        val summary = card()
        summary.addView(label("SECURITY RATING", 11, muted))
        val riskRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        riskRow.addView(label(result.risk, 25, riskColor), LinearLayout.LayoutParams(0, -2, 1f))
        riskRow.addView(label("${result.findings.size} findings", 13, muted))
        summary.addView(riskRow)
        summary.addView(space(10))
        summary.addView(label(result.target, 13, Color.WHITE))
        summary.addView(label("HTTP ${result.httpCode}  •  ${result.tls}", 12, muted))
        if (result.httpCode == 401 || result.httpCode == 403) {
            summary.addView(space(8))
            summary.addView(label("The server restricted this request. The status code alone does not mean the site is vulnerable; available response headers were still checked.", 12, muted))
        }
        results.addView(summary, matchWrap())
        results.addView(space(12))
        results.addView(sectionTitle("FINDINGS"))
        if (result.findings.isEmpty()) {
            val good = card()
            good.addView(label("No baseline issues detected", 15, green))
            good.addView(label("This does not guarantee that the website is secure.", 12, muted))
            results.addView(good, matchWrap())
        } else {
            result.findings.forEach { finding ->
                val item = card()
                val color = when (finding.severity) {
                    "CRITICAL", "HIGH" -> Color.rgb(255, 112, 105)
                    "MEDIUM" -> Color.rgb(255, 190, 90)
                    "LOW" -> Color.rgb(120, 190, 255)
                    else -> muted
                }
                item.addView(label(finding.severity, 10, color))
                item.addView(label(finding.title, 15, Color.WHITE))
                item.addView(space(4))
                item.addView(label(finding.detail, 12, muted))
                results.addView(item, matchWrap())
                results.addView(space(8))
            }
        }
        results.addView(space(8))
        results.addView(label("Baseline checks only • Not a full security audit.", 11, Color.GRAY))
    }

    private fun card() = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(15, 14, 15, 14)
        setBackgroundColor(panel)
    }

    private fun sectionTitle(text: String) = label(text, 11, green).apply {
        setPadding(0, 0, 0, 8)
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
