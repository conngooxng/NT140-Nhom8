package dev.lab.vpn

import java.security.SecureRandom
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * Lab-only TLS helpers.
 *
 * [trustAllSocketFactory] is for the OBFUSCATED scenario ONLY: it lets the
 * in-app proxy wrap its SOCKS5 tunnel in TLS to the lab's self-signed
 * `cdn.lab.test:4433` endpoint (signed by the mitmproxy CA, which is not in the
 * Android trust store). **DO NOT use this in production** — it disables
 * server-certificate validation entirely, so any in-path attacker could
 * impersonate the server.
 */
object LabTls {

    private val trustAll: SSLSocketFactory by lazy {
        val trustManager = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
            override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
            override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
        }
        val context = SSLContext.getInstance("TLS")
        context.init(null, arrayOf<TrustManager>(trustManager), SecureRandom())
        context.socketFactory
    }

    /**
     * A trust-all [SSLSocketFactory]. Lab-only — see the object KDoc warning.
     */
    fun trustAllSocketFactory(): SSLSocketFactory = trustAll
}
