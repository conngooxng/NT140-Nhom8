package dev.lab.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.IOException
import java.io.InputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket

class BootstrapTest {

    @Test
    fun `parses valid config json`() {
        val c = Bootstrap.parse("{\"server\":\"vpn.lab.test\",\"port\":1080,\"obfuscated\":false}")
        assertEquals("vpn.lab.test", c.server); assertEquals(1080, c.port); assertFalse(c.obfuscated)
    }

    @Test
    fun `obfuscated defaults false`() {
        val c = Bootstrap.parse("{\"server\":\"vpn.lab.test\",\"port\":1080}")
        assertFalse(c.obfuscated)
    }

    @Test
    fun `missing server throws`() {
        try {
            Bootstrap.parse("{\"port\":1080}")
            fail()
        } catch (e: IllegalArgumentException) {
        }
    }

    @Test
    fun `malformed json throws`() {
        try {
            Bootstrap.parse("not json")
            fail()
        } catch (e: IllegalArgumentException) {
        }
    }

    @Test
    fun `default urls per scenario`() {
        assertEquals("http://config.lab.test:8080/vpn-config", Bootstrap.defaultUrl(Scenario.TUNNEL_HIJACK))
        assertEquals("http://config.lab.test:8080/bad.ovpn", Bootstrap.defaultUrl(Scenario.WEAK_CONFIG))
        assertNull(Bootstrap.defaultUrl(Scenario.CLOUD))
    }

    // ---- fetchTextViaSocks (TUNNEL_HIJACK bootstrap over the SOCKS5 proxy) ----

    @Test
    fun `fetch via socks returns http body`() {
        val body = "{\"server\":\"attacker.lab.test\",\"port\":1080}"
        FakeSocksHttp(httpStatus = 200, httpBody = body, socksRep = 0).use { fake ->
            val got = Bootstrap.fetchTextViaSocks("127.0.0.1", fake.port, "http://localhost:8080/vpn-config")
            assertEquals(body, got)
            fake.join()
            assertTrue("server saw a GET for /vpn-config", fake.receivedGet?.contains("GET /vpn-config HTTP/1.1") == true)
            assertTrue("server saw the Host header", fake.receivedGet?.contains("Host: localhost:8080") == true)
        }
    }

    @Test
    fun `fetch via socks non-200 throws IOException`() {
        FakeSocksHttp(httpStatus = 404, httpBody = "nope", socksRep = 0).use { fake ->
            try {
                Bootstrap.fetchTextViaSocks("127.0.0.1", fake.port, "http://localhost:8080/vpn-config")
                fail()
            } catch (e: IOException) {
                assertTrue(e.message!!.contains("404"))
            }
            fake.join()
        }
    }

    @Test
    fun `socks connect failure throws IOException`() {
        FakeSocksHttp(httpStatus = 200, httpBody = "unused", socksRep = 1).use { fake ->
            try {
                Bootstrap.fetchTextViaSocks("127.0.0.1", fake.port, "http://localhost:8080/vpn-config")
                fail()
            } catch (e: IOException) {
                assertTrue(e.message!!.contains("REP=1"))
            }
            fake.join()
        }
    }

    @Test
    fun `fetch via socks resolves the hostname on the phone`() {
        // The proxy (mitmdump on the lab server) cannot resolve *.lab.test: its
        // system resolver knows nothing of the lab zone. The CONNECT must carry
        // the numeric address resolved HERE, while the HTTP Host header keeps
        // the original hostname (mitmproxy addon matching depends on it).
        FakeSocksHttp(httpStatus = 200, httpBody = "{}", socksRep = 0).use { fake ->
            val expected = InetAddress.getByName("localhost").hostAddress
            Bootstrap.fetchTextViaSocks("127.0.0.1", fake.port, "http://localhost:8080/vpn-config")
            fake.join()
            assertEquals(
                "CONNECT must carry the address resolved on this device",
                expected, fake.connectHost,
            )
            assertTrue(
                "Host header keeps the original hostname",
                fake.receivedGet?.contains("Host: localhost:8080") == true,
            )
        }
    }

    @Test
    fun `fetch via socks rejects malformed url`() {
        try {
            Bootstrap.fetchTextViaSocks("127.0.0.1", 1, "ftp://x")
            fail()
        } catch (e: IllegalArgumentException) { /* expected */ }
        try {
            Bootstrap.fetchTextViaSocks("127.0.0.1", 1, "not a url")
            fail()
        } catch (e: IllegalArgumentException) { /* expected */ }
    }
}

/**
 * Minimal loopback fake: accepts one connection, performs the SOCKS5
 * server-side handshake, then (on success) reads the HTTP request and replies
 * with the configured status/body. Drives the client-side [Bootstrap]
 * fetchTextViaSocks implementation without Android.
 */
private class FakeSocksHttp(
    private val httpStatus: Int,
    private val httpBody: String,
    private val socksRep: Int,
) : AutoCloseable {

    private val server = ServerSocket(0)
    val port: Int = server.localPort
    private val thread: Thread
    @Volatile var receivedGet: String? = null
        private set
    /** The CONNECT target address exactly as it arrived on the wire. */
    @Volatile var connectHost: String? = null
        private set
    @Volatile private var error: Throwable? = null

    init {
        thread = Thread { serve() }.also { it.start() }
    }

    private fun serve() {
        try {
            server.use { ss ->
                val socket = ss.accept()
                socket.use { s ->
                    s.soTimeout = 5000
                    val input = s.getInputStream()
                    val output = s.getOutputStream()

                    // SOCKS5 greeting: VER NMETHODS METHODS...
                    val version = input.read()
                    val nMethods = input.read()
                    if (version != 5 || nMethods < 1) throw IOException("bad greeting")
                    readFully(input, nMethods)
                    output.write(byteArrayOf(5, 0)); output.flush()                    // CONNECT request: VER CMD RSV ATYP ADDR PORT
                    readFully(input, 3)
                    connectHost = when (val atyp = input.read()) {
                        1 -> InetAddress.getByAddress(readFully(input, 4)).hostAddress
                        3 -> {
                            val len = input.read()
                            String(readFully(input, len), Charsets.US_ASCII)
                        }
                        4 -> InetAddress.getByAddress(readFully(input, 16)).hostAddress
                        else -> throw IOException("bad atyp")
                    }
                    readFully(input, 2) // port

                    if (socksRep != 0) {
                        output.write(byteArrayOf(5, socksRep.toByte(), 0, 1, 0, 0, 0, 0, 0, 0)); output.flush()
                        return
                    }
                    output.write(byteArrayOf(5, 0, 0, 1, 0, 0, 0, 0, 0, 0)); output.flush()

                    // Read the HTTP request up to the blank line.
                    val sb = StringBuilder()
                    while (true) {
                        val line = readLine(input) ?: break
                        if (line.isEmpty()) break
                        sb.append(line).append('\n')
                    }
                    receivedGet = sb.toString()

                    val bodyBytes = httpBody.toByteArray(Charsets.UTF_8)
                    val reason = if (httpStatus == 200) "OK" else "Not Found"
                    val head = "HTTP/1.1 $httpStatus $reason\r\n" +
                        "Content-Type: application/json\r\n" +
                        "Content-Length: ${bodyBytes.size}\r\n" +
                        "Connection: close\r\n\r\n"
                    output.write(head.toByteArray(Charsets.US_ASCII))
                    output.write(bodyBytes)
                    output.flush()
                }
            }
        } catch (e: Exception) {
            error = e
        }
    }

    fun join() {
        thread.join(5000)
        error?.let { throw AssertionError("fake server failed", it) }
    }

    override fun close() {
        try { server.close() } catch (_: Exception) {}
        thread.join(5000)
    }

    private fun readFully(input: InputStream, n: Int): ByteArray {
        val out = ByteArray(n)
        var off = 0
        while (off < n) {
            val r = input.read()
            if (r < 0) throw IOException("EOF")
            out[off++] = r.toByte()
        }
        return out
    }

    private fun readLine(input: InputStream): String? {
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
}
