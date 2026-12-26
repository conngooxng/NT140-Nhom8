package dev.lab.vpn

import android.app.Activity
import android.content.Intent
import android.graphics.Typeface
import android.net.VpnService
import android.os.Bundle
import android.view.View
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast

/**
 * Minimal programmatic control panel (no layout XML): pick a lab scenario,
 * enter the SOCKS5 proxy host/port, and start/stop the tunnel. Status output
 * appears in the log pane.
 */
class MainActivity : Activity() {

    companion object {
        const val DEFAULT_PROXY_HOST = "10.42.0.1"
        const val DEFAULT_PROXY_PORT = 1080
        const val DEFAULT_DNS_SERVER = "10.42.0.2"
        const val DEFAULT_BOOTSTRAP_URL = "http://config.lab.test:8080/bad.ovpn"
        const val VPN_REQUEST_CODE = 4711
        const val NOTIF_REQUEST_CODE = 4712
        const val EXTRA_AUTO_START = "dev.lab.vpn.extra.AUTO_START"
        // DNS_LEAK uses narrow lab routes and no pushed DNS; every other
        // scenario routes all victim traffic through the TUN.
        val SCENARIO_NARROW_ROUTES = setOf(Scenario.DNS_LEAK)
        const val LOG_LIMIT_CHARS = 8000
    }

    private lateinit var scenarioSpinner: Spinner
    private lateinit var proxyHostField: EditText
    private lateinit var proxyPortField: EditText
    private lateinit var bootstrapUrlField: EditText
    private lateinit var logView: TextView
    private var startButton: Button? = null
    private var pendingConfig: TunnelConfig? = null
    // Tracks the scenario position most recently logged by logScenarioSelection,
    // so the spinner's deferred onItemSelected (fired on the first layout pass
    // after a setSelection() in onCreate) can skip re-logging an unchanged
    // position instead of resetting a user/adb-supplied field value.
    private var loggedScenarioPosition: Int = -1

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val panel = buildControls()
        setContentView(ScrollView(this).apply { addView(panel) })
        logScenarioSelection()
        applyIntentExtras(intent)
    }

    /**
     * Pass-through for adb-launched intents: select the scenario by name,
     * pre-fill the bootstrap URL field, and auto-start when requested. Reads
     * are defensive — an unknown scenario name is ignored rather than crashing.
     */
    private fun applyIntentExtras(intent: Intent) {
        intent.getStringExtra(LabVpnService.EXTRA_SCENARIO)?.let { name ->
            val index = Scenario.entries.indexOfFirst { it.name == name }
            if (index >= 0) {
                scenarioSpinner.setSelection(index)
                // setSelection() updates selectedItemPosition but does NOT fire
                // onItemSelected synchronously before the first layout pass, so
                // refresh the scenario's field defaults now (e.g. TUNNEL_HIJACK's
                // bootstrap URL) before any auto-start below.
                logScenarioSelection()
            }
        }
        intent.getStringExtra(LabVpnService.EXTRA_BOOTSTRAP_URL)?.let { url ->
            if (url.isNotBlank()) bootstrapUrlField.setText(url)
        }
        if (intent.getBooleanExtra(EXTRA_AUTO_START, false)) {
            onStartClicked()
        }
    }

    private fun buildControls(): LinearLayout {
        val dp = resources.displayMetrics.density
        fun pad(view: View, l: Int, t: Int, r: Int, b: Int) {
            view.setPadding((l * dp).toInt(), (t * dp).toInt(), (r * dp).toInt(), (b * dp).toInt())
        }

        fun label(text: String) = TextView(this).apply { this.text = text; textSize = 14f }

        scenarioSpinner = Spinner(this).apply {
            id = View.generateViewId()
            adapter = ArrayAdapter(
                this@MainActivity,
                android.R.layout.simple_spinner_dropdown_item,
                Scenario.entries.map { it.name }
            )
            onItemSelectedListener = object : android.widget.AdapterView.OnItemSelectedListener {
                override fun onItemSelected(p: android.widget.AdapterView<*>?, v: View?, pos: Int, id: Long) {
                    // Skip when the position was already logged (setSelection()/
                    // applyIntentExtras handled it), so a deferred callback on
                    // the first layout pass cannot reset an explicit field value.
                    if (pos != loggedScenarioPosition) logScenarioSelection()
                }
                override fun onNothingSelected(p: android.widget.AdapterView<*>?) {}
            }
        }

        proxyHostField = EditText(this).apply { setText(DEFAULT_PROXY_HOST); hint = "proxy host"; id = View.generateViewId() }
        proxyPortField = EditText(this).apply { setText(DEFAULT_PROXY_PORT.toString()); hint = "proxy port"; id = View.generateViewId() }
        bootstrapUrlField = EditText(this).apply { setText(DEFAULT_BOOTSTRAP_URL); hint = "bootstrap URL"; id = View.generateViewId() }

        logView = TextView(this).apply {
            id = View.generateViewId()
            setTextIsSelectable(true)
            textSize = 12f
            typeface = Typeface.MONOSPACE
            text = "idle\n"
        }

        fun button(text: String, action: () -> Unit) = Button(this).apply {
            this.text = text
            setOnClickListener { action() }
        }

        startButton = button("START TUNNEL", ::onStartClicked)
        val stopButton = button("STOP TUNNEL", ::onStopClicked)

        return LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            pad(this, 16, 16, 16, 16)
            addView(label("Scenario"))
            addView(scenarioSpinner)
            addView(label("SOCKS5 proxy host"))
            addView(proxyHostField)
            addView(label("SOCKS5 proxy port"))
            addView(proxyPortField)
            addView(label("Bootstrap URL"))
            addView(bootstrapUrlField)
            addView(startButton)
            addView(stopButton)
            addView(label("Log"))
            addView(logView)
        }
    }

    private fun readConfig(scenario: Scenario): TunnelConfig? {
        val host = proxyHostField.text.toString().trim()
        val port = proxyPortField.text.toString().trim().toIntOrNull()
        if (host.isEmpty() || port == null) {
            toast("proxy host/port are invalid")
            return null
        }
        return TunnelConfig(
            scenario = scenario,
            proxyHost = host,
            proxyPort = port,
            // Narrow lab routes only in the DNS_LEAK scenario (full
            // per-scenario routing behavior arrives in Tasks 7/9).
            routeAll = scenario !in SCENARIO_NARROW_ROUTES,
            dnsServer = if (scenario == Scenario.DNS_LEAK) null else DEFAULT_DNS_SERVER,
            bootstrapUrl = bootstrapUrlField.text.toString().trim(),
            obfuscated = scenario == Scenario.OBFUSCATED,
        )
    }

    private fun onStartClicked() {
        // POST_NOTIFICATIONS on API 33+; proceed regardless of the outcome —
        // the foreground-service notification shows on the FGS UI anyway.
        if (android.os.Build.VERSION.SDK_INT >= 33) {
            requestPermissions(
                arrayOf(android.Manifest.permission.POST_NOTIFICATIONS), NOTIF_REQUEST_CODE
            )
        }
        val scenario = Scenario.entries[scenarioSpinner.selectedItemPosition]
        val config = readConfig(scenario) ?: return

        // WEAK_CONFIG: fetch the OpenVPN config, audit it, log the report, then
        // start the tunnel — but only after the fetch succeeds (no tunnel on an
        // empty/broken config).
        if (scenario == Scenario.WEAK_CONFIG) {
            val url = config.bootstrapUrl ?: Bootstrap.defaultUrl(scenario) ?: return
            Thread {
                try {
                    val text = Bootstrap.fetchText(url)
                    runOnUiThread {
                        log("config fetched\n" + OvpnAudit.format(OvpnAudit.audit(text)))
                        proceedWith(config)
                    }
                } catch (e: Exception) {
                    runOnUiThread { log("FAILED: ${e.message}") }
                }
            }.start()
            return
        }

        // TUNNEL_HIJACK: fetch the bootstrap JSON config over HTTP, parse it,
        // and use the (possibly on-path-rewritten) server address — but only
        // after the fetch succeeds. Mirrors the WEAK_CONFIG pattern.
        if (scenario == Scenario.TUNNEL_HIJACK) {
            val url = config.bootstrapUrl?.takeIf { it.isNotBlank() }
                ?: Bootstrap.defaultUrl(scenario) ?: return
            Thread {
                try {
                    // Fetch through the on-path SOCKS5 proxy (mitmproxy at
                    // 10.42.0.1:1080, started with LAB_HIJACK=1) so its addon
                    // can rewrite the server address before we parse it.
                    val text = Bootstrap.fetchTextViaSocks(DEFAULT_PROXY_HOST, DEFAULT_PROXY_PORT, url)
                    val c = Bootstrap.parse(text)
                    runOnUiThread {
                        log("config -> ${c.server}:${c.port} obfuscated=${c.obfuscated}\n")
                        proceedWith(config.copy(proxyHost = c.server, proxyPort = c.port, obfuscated = c.obfuscated))
                    }
                } catch (e: Exception) {
                    runOnUiThread { log("FAILED: ${e.message}") }
                }
            }.start()
            return
        }

        proceedWith(config)
    }

    /**
     * Shared VPN-permission gate for every start path (normal, WEAK_CONFIG and
     * TUNNEL_HIJACK fetch completion). On a fresh install (no prior grant)
     * [VpnService.prepare] returns an Intent that the system presents as the
     * "Connection request" dialog; we stash [config] and start it for
     * [VPN_REQUEST_CODE], then [onActivityResult] calls [startWith] on grant.
     */
    private fun proceedWith(config: TunnelConfig) {
        val prepare = VpnService.prepare(this)
        if (prepare != null) {
            pendingConfig = config
            startActivityForResult(prepare, VPN_REQUEST_CODE)
        } else {
            startWith(config)
        }
    }

    private fun onStopClicked() {
        val intent = Intent(this, LabVpnService::class.java).apply { action = LabVpnService.ACTION_STOP }
        startService(intent)
        log("stop requested\n")
    }

    override fun onRequestPermissionsResult(
        requestCode: Int, permissions: Array<String>, grantResults: IntArray
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == NOTIF_REQUEST_CODE) {
            if (grantResults.firstOrNull() == android.content.pm.PackageManager.PERMISSION_GRANTED) {
                log("notification permission granted\n")
            } else {
                toast("notifications denied; the FGS banner still appears")
            }
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: android.content.Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == VPN_REQUEST_CODE) {
            val config = pendingConfig
            pendingConfig = null
            if (resultCode == RESULT_OK && config != null) {
                startWith(config)
            } else {
                toast("VPN permission denied")
                log("VPN permission denied\n")
            }
        }
    }

    private fun startWith(config: TunnelConfig) {
        val intent = Intent(this, LabVpnService::class.java).apply {
            action = LabVpnService.ACTION_START
            putExtra(LabVpnService.EXTRA_SCENARIO, config.scenario.name)
            putExtra(LabVpnService.EXTRA_PROXY_HOST, config.proxyHost)
            putExtra(LabVpnService.EXTRA_PROXY_PORT, config.proxyPort)
            putExtra(LabVpnService.EXTRA_ROUTE_ALL, config.routeAll)
            putExtra(LabVpnService.EXTRA_DNS_SERVER, config.dnsServer)
            putExtra(LabVpnService.EXTRA_BOOTSTRAP_URL, config.bootstrapUrl)
            putExtra(LabVpnService.EXTRA_OBFUSCATED, config.obfuscated)
        }
        try {
            startForegroundService(intent)
            log("start requested: $config\n")
        } catch (e: Exception) {
            log("start FAILED: ${e.message}\n")
        }
    }

    private fun logScenarioSelection() {
        val scenario = Scenario.entries[scenarioSpinner.selectedItemPosition]
        if (scenario == Scenario.CLOUD) {
            // CLOUD forwards straight to the remote mitmproxy SOCKS5
            // listener on the lab server (10.42.0.1:1080, started with
            // server/run_proxy.sh) — the "untrusted cloud VPN exit".
            proxyHostField.setText(DEFAULT_PROXY_HOST)
            proxyPortField.setText(DEFAULT_PROXY_PORT.toString())
            log("CLOUD: tun2socks -> socks5://$DEFAULT_PROXY_HOST:$DEFAULT_PROXY_PORT (remote mitmproxy)\n")
        } else if (scenario == Scenario.WEAK_CONFIG) {
            proxyHostField.setText(DEFAULT_PROXY_HOST)
            proxyPortField.setText(DEFAULT_PROXY_PORT.toString())
            log("WEAK_CONFIG: fetch $DEFAULT_BOOTSTRAP_URL, audit it, then start\n")
        } else if (scenario == Scenario.UNENCRYPTED_TUNNEL) {
            proxyHostField.setText(DEFAULT_PROXY_HOST)
            proxyPortField.setText(DEFAULT_PROXY_PORT.toString())
            log("UNENCRYPTED_TUNNEL: proxy $DEFAULT_PROXY_HOST:$DEFAULT_PROXY_PORT (plain SOCKS5); evidence: payload domains visible in AP pcap\n")
        } else if (scenario == Scenario.KILL_SWITCH) {
            proxyHostField.setText(DEFAULT_PROXY_HOST)
            proxyPortField.setText(DEFAULT_PROXY_PORT.toString())
            log("KILL_SWITCH: start CLOUD tunnel, then stop the proxy mid-demo; evidence: victim traffic exits direct (AP pcap) — compare with always-on VPN in Android settings\n")
        } else if (scenario == Scenario.TRACKING) {
            proxyHostField.setText(DEFAULT_PROXY_HOST)
            proxyPortField.setText(DEFAULT_PROXY_PORT.toString())
            log("TRACKING: after pressing START, watch for POST /track in the AP pcap / labserver log\n")
        } else if (scenario == Scenario.TUNNEL_HIJACK) {
            proxyHostField.setText(DEFAULT_PROXY_HOST)
            proxyPortField.setText(DEFAULT_PROXY_PORT.toString())
            bootstrapUrlField.setText(Bootstrap.TUNNEL_HIJACK_URL)
            log("TUNNEL_HIJACK: fetch ${Bootstrap.TUNNEL_HIJACK_URL} via SOCKS5 $DEFAULT_PROXY_HOST:$DEFAULT_PROXY_PORT (LAB_HIJACK=1); attacker rewrites server -> attacker.lab.test (attacker-start)\n")
        } else if (scenario == Scenario.OBFUSCATED) {
            proxyHostField.setText(LocalSocksProxy.LOCAL_HOST)
            proxyPortField.setText(LocalSocksProxy.DEFAULT_PORT.toString())
            log("OBFUSCATED: tun2socks -> socks5://${LocalSocksProxy.LOCAL_HOST}:${LocalSocksProxy.DEFAULT_PORT} (in-app) -> TLS -> cdn.lab.test:4433 (server/run_tls.sh)\n")
        } else {
            // BASELINE / DNS_LEAK target the default mitm host.
            proxyHostField.setText(DEFAULT_PROXY_HOST)
            proxyPortField.setText(DEFAULT_PROXY_PORT.toString())
        }
        logView.text = logView.text.trimEnd().toString() + "\nscenario: " + scenario + "\n"
        loggedScenarioPosition = scenarioSpinner.selectedItemPosition
    }

    private fun log(message: String) {
        val combined = (logView.text.toString() + message).takeLast(LOG_LIMIT_CHARS)
        logView.text = combined
    }

    private fun toast(text: String) {
        Toast.makeText(this, text, Toast.LENGTH_SHORT).show()
    }
}
