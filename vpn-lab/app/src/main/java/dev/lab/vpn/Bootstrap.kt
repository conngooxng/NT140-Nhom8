package dev.lab.vpn

import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL

/**
 * Fetching the lab bootstrap config (WEAK_CONFIG pulls an OpenVPN config over
 * HTTP and audits it). Task 7 extends [defaultUrl] for TUNNEL_HIJACK and adds
 * JSON parsing; this task only fetches raw text and picks the default URL.
 */
object Bootstrap {

    /** Default bootstrap URL for the WEAK_CONFIG scenario. */
    const val WEAK_CONFIG_URL = "http://config.lab.test:8080/bad.ovpn"

    /**
     * Fetches [url] as text over HTTP. Throws [IOException] when the request
     * cannot be completed (network failure, timeout) or the server does not
     * answer 200, so callers can surface a graceful "FAILED" instead of
     * starting the tunnel with an empty config.
     */
    fun fetchText(url: String, timeoutMs: Int = 10_000): String {
        val connection = URL(url).openConnection() as HttpURLConnection
        connection.connectTimeout = timeoutMs
        connection.readTimeout = timeoutMs
        try {
            val code = connection.responseCode
            if (code != HttpURLConnection.HTTP_OK) {
                throw IOException("HTTP $code")
            }
            return connection.inputStream.bufferedReader().use { it.readText() }
        } finally {
            connection.disconnect()
        }
    }

    /** Default bootstrap URL for [scenario], or null when it has none. */
    fun defaultUrl(scenario: Scenario): String? = when (scenario) {
        Scenario.WEAK_CONFIG -> WEAK_CONFIG_URL
        else -> null
    }
}
