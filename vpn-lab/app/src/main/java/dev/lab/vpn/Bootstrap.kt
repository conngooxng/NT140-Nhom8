package dev.lab.vpn

import org.json.JSONException
import org.json.JSONObject
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL

/**
 * Fetching the lab bootstrap config (WEAK_CONFIG pulls an OpenVPN config over
 * HTTP and audits it; TUNNEL_HIJACK pulls a JSON server config that an on-path
 * attacker can rewrite). Pure logic lives here so it can be unit-tested on the
 * JVM (no Android imports — [org.json.JSONObject] is part of android.jar).
 */
object Bootstrap {

    /** Default bootstrap URL for the WEAK_CONFIG scenario. */
    const val WEAK_CONFIG_URL = "http://config.lab.test:8080/bad.ovpn"

    /** Default bootstrap URL for the TUNNEL_HIJACK scenario. */
    const val TUNNEL_HIJACK_URL = "http://config.lab.test:8080/vpn-config"

    /** Parsed bootstrap config served over the (untrusted) bootstrap channel. */
    data class VpnConfig(val server: String, val port: Int, val obfuscated: Boolean)

    /**
     * Parses a bootstrap JSON document. Keys: `server` (String, required),
     * `port` (Int, required), `obfuscated` (Bool, default false). A missing
     * key, a wrong-typed value, or malformed JSON throws [IllegalArgumentException]
     * so callers can surface a graceful "FAILED" instead of starting the tunnel
     * with a bogus config.
     */
    fun parse(text: String): VpnConfig {
        val obj = try {
            JSONObject(text)
        } catch (e: JSONException) {
            throw IllegalArgumentException("malformed bootstrap JSON", e)
        }
        return try {
            val server = obj.opt("server") ?: throw IllegalArgumentException("missing required key: server")
            if (server !is String) throw IllegalArgumentException("bootstrap 'server' must be a string")
            val port = obj.getInt("port") // throws JSONException when missing or wrong type
            val obfuscated = obj.optBoolean("obfuscated", false)
            VpnConfig(server = server, port = port, obfuscated = obfuscated)
        } catch (e: JSONException) {
            throw IllegalArgumentException("invalid bootstrap JSON: ${e.message}", e)
        }
    }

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
        Scenario.TUNNEL_HIJACK -> TUNNEL_HIJACK_URL
        else -> null
    }
}
