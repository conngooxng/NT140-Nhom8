package dev.lab.vpn

import org.json.JSONException
import org.json.JSONObject
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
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

    /**
     * Fetches [url] as text through a SOCKS5 proxy at [proxyHost]:[proxyPort],
     * speaking the wire protocol directly (pure `java.net`, JVM-testable).
     *
     * This is the TUNNEL_HIJACK bootstrap path: the config fetch must traverse
     * the on-path proxy (mitmproxy, started with `LAB_HIJACK=1`) so its `response`
     * rewrite can fire. A plain direct fetch (see [fetchText]) would bypass the
     * proxy entirely and the hijack would never happen.
     *
     * The URL host is resolved on THIS device before the CONNECT: the lab proxy
     * (mitmdump) runs on the server, whose system resolver knows nothing of the
     * `*.lab.test` zone (only dnsmasq on the AP answers it, for the phone), so a
     * hostname CONNECT made the proxy answer REP=4 "host unreachable". The
     * CONNECT therefore carries the numeric address (still in ATYP_DOMAIN form,
     * which mitmproxy and the front proxy accept and connect to without a name
     * lookup) while the HTTP `Host:` header keeps the original hostname — the
     * addon's rewrite matches on the request/response, not the SOCKS address.
     * An unresolvable host throws [java.net.UnknownHostException] (an
     * [IOException]) so callers surface a graceful "FAILED".
     *
     * @param url `http://host[:port]/path[?query]` — scheme must be `http`,
     *   port defaults to 80, path defaults to `/`. Malformed/unsupported URLs
     *   throw [IllegalArgumentException].
     * @throws IOException on any socket/timeout/HTTP/SOCKS5 failure, or when the
     *   server does not answer 200.
     */
    fun fetchTextViaSocks(
        proxyHost: String,
        proxyPort: Int,
        url: String,
        timeoutMs: Int = 10_000,
    ): String {
        val target = parseHttpUrl(url)
        // Resolve HERE (the phone): see the KDoc — the lab proxy cannot
        // resolve *.lab.test, and every other lab flow sends numeric CONNECTs.
        val connectHost = InetAddress.getByName(target.host).hostAddress
        val socket = Socket()
        try {
            socket.connect(InetSocketAddress(proxyHost, proxyPort), timeoutMs)
            socket.soTimeout = timeoutMs
            val input = socket.getInputStream()
            val output = socket.getOutputStream()

            // SOCKS5 client handshake: greet (offer no-auth) then CONNECT.
            output.write(Socks5.clientGreeting())
            output.flush()
            Socks5.readMethodReply(input)
            output.write(Socks5.connectRequest(connectHost, target.port))
            output.flush()
            val rep = Socks5.readReply(input)
            if (rep != Socks5.REP_SUCCESS) {
                throw IOException("proxy SOCKS5 connect failed (REP=$rep)")
            }

            // Plain HTTP GET over the (now established) proxied stream.
            val hostHeader = if (target.port == 80) target.host else "${target.host}:${target.port}"
            output.write(
                "GET ${target.path} HTTP/1.1\r\nHost: $hostHeader\r\nConnection: close\r\n\r\n"
                    .toByteArray(Charsets.US_ASCII)
            )
            output.flush()

            return readHttpBody(input)
        } finally {
            try {
                socket.close()
            } catch (_: Exception) {
            }
        }
    }

    /** Parsed `http://host[:port]/path[?query]` target (see [fetchTextViaSocks]). */
    private data class HttpTarget(val host: String, val port: Int, val path: String)

    /** Parses an `http://host[:port]/path[?query]` URL; throws on malformed input. */
    private fun parseHttpUrl(url: String): HttpTarget {
        val schemeEnd = url.indexOf("://")
        if (schemeEnd < 0) throw IllegalArgumentException("unsupported url: $url")
        val scheme = url.substring(0, schemeEnd).lowercase()
        if (scheme != "http") throw IllegalArgumentException("unsupported scheme: $scheme")
        val rest = url.substring(schemeEnd + 3)
        if (rest.isEmpty()) throw IllegalArgumentException("malformed url: $url")

        val slash = rest.indexOf('/')
        val authority = if (slash < 0) rest else rest.substring(0, slash)
        val path = if (slash < 0) "/" else rest.substring(slash)
        if (authority.isEmpty()) throw IllegalArgumentException("malformed url: $url")

        val colon = authority.lastIndexOf(':')
        val host: String
        val port: Int
        if (colon >= 0) {
            host = authority.substring(0, colon)
            val portText = authority.substring(colon + 1)
            if (host.isEmpty() || portText.isEmpty()) {
                throw IllegalArgumentException("malformed url: $url")
            }
            port = portText.toIntOrNull() ?: throw IllegalArgumentException("bad port: $portText")
        } else {
            host = authority
            port = 80
        }
        return HttpTarget(host, port, path)
    }

    /**
     * Reads an HTTP response body from [input]: require a 200 status line,
     * skip headers to the blank line, then return the body (honoring
     * `Content-Length` when present, else reading to EOF).
     */
    private fun readHttpBody(input: InputStream): String {
        val statusLine = readHttpLine(input) ?: throw IOException("empty HTTP response")
        val parts = statusLine.trim().split(' ')
        val code = parts.getOrNull(1)?.toIntOrNull()
            ?: throw IOException("malformed status line: $statusLine")
        if (code != 200) throw IOException("HTTP $code")

        var contentLength: Int? = null
        while (true) {
            val line = readHttpLine(input) ?: throw IOException("EOF in HTTP headers")
            if (line.isEmpty()) break
            val idx = line.indexOf(':')
            if (idx > 0 && line.substring(0, idx).trim().equals("Content-Length", ignoreCase = true)) {
                contentLength = line.substring(idx + 1).trim().toIntOrNull()
            }
        }
        val body = contentLength?.let { Socks5.readExact(input, it) } ?: input.readBytes()
        return body.toString(Charsets.UTF_8)
    }

    /** Reads one CRLF- or LF-terminated line (without the terminator). */
    private fun readHttpLine(input: InputStream): String? {
        val sb = StringBuilder()
        while (true) {
            val b = input.read()
            if (b < 0) return if (sb.isEmpty()) null else sb.toString()
            if (b == '\n'.code) {
                if (sb.isNotEmpty() && sb.last() == '\r') sb.setLength(sb.length - 1)
                return sb.toString()
            }
            sb.append(b.toChar())
        }
    }

    /** Default bootstrap URL for [scenario], or null when it has none. */
    fun defaultUrl(scenario: Scenario): String? = when (scenario) {
        Scenario.WEAK_CONFIG -> WEAK_CONFIG_URL
        Scenario.TUNNEL_HIJACK -> TUNNEL_HIJACK_URL
        else -> null
    }
}
