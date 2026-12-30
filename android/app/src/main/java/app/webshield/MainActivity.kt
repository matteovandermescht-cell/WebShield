package app.webshield

import android.app.Activity
import android.os.Bundle
import android.graphics.Color
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView

class MainActivity : Activity() {
    private val background = Color.rgb(10, 15, 13)
    private val panel = Color.rgb(20, 29, 25)
    private val green = Color.rgb(77, 220, 135)
    private lateinit var targetInput: EditText
    private lateinit var endpointInput: EditText
    private lateinit var status: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.statusBarColor = background
        window.navigationBarColor = background
        window.decorView.systemUiVisibility = View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR.inv() and
            View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR.inv()

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(22, 30, 22, 20)
            setBackgroundColor(background)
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
        }
        content.addView(targetInput, matchWrap())
        content.addView(space(18))
        content.addView(label("SCAN SERVER URL", 12, green))
        endpointInput = EditText(this).apply {
            hint = "https://your-webshield-server"
            setSingleLine(true)
            setTextColor(Color.WHITE)
            setHintTextColor(Color.GRAY)
            setBackgroundColor(panel)
            setPadding(16, 14, 16, 14)
        }
        content.addView(endpointInput, matchWrap())
        content.addView(space(20))
        val scan = Button(this).apply {
            text = "SCAN WEBSITE"
            setTextColor(Color.BLACK)
            setBackgroundColor(green)
            isAllCaps = false
            textSize = 16f
            setOnClickListener {
                val target = targetInput.text.toString().trim()
                val endpoint = endpointInput.text.toString().trim()
                status.text = when {
                    target.isBlank() -> "Enter a website URL first."
                    endpoint.isBlank() -> "The scan server is not configured yet. Start the backend and enter its HTTPS address."
                    !endpoint.startsWith("https://") -> "Use an HTTPS scan-server address."
                    else -> "Server connection is the next integration step. No scan has been started."
                }
            }
        }
        content.addView(scan, matchWrap())
        content.addView(space(18))
        status = label("Ready. Only scan websites you own or have permission to test.", 14, Color.LTGRAY)
        status.setPadding(16, 18, 16, 18)
        status.setBackgroundColor(panel)
        content.addView(status, matchWrap())
        content.addView(space(24))
        content.addView(label("PLANNED CHECKS", 12, green))
        content.addView(label("• DNS and public host configuration\n• TLS certificate and HTTPS\n• HTTP security headers\n• Cookie security attributes\n• Safe service reachability checks\n• Risk ratings and remediation guidance", 14, Color.LTGRAY))
        scroll.addView(content)
        root.addView(scroll, LinearLayout.LayoutParams(-1, 0, 1f))
        setContentView(root)
    }

    private fun label(text: String, size: Int, color: Int) = TextView(this).apply {
        this.text = text
        textSize = size.toFloat()
        setTextColor(color)
    }

    private fun space(height: Int) = View(this).apply {
        layoutParams = LinearLayout.LayoutParams(1, height)
    }

    private fun matchWrap() = LinearLayout.LayoutParams(-1, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
        bottomMargin = 4
    }
}
