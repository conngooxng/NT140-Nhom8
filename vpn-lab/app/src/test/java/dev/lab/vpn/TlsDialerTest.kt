package dev.lab.vpn

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.IOException
import java.io.InputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.KeyFactory
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Base64
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket

/**
 * JVM unit tests for [TlsDialer] (OBFUSCATED scenario). Verifies that a dial
 * establishes a TLS connection to the wrapper and then speaks SOCKS5 through it
 * to reach the original target: it round-trips through a minimal in-process
 * TLS+SOCKS5 echo server, surfaces a SOCKS5 failure reply as IOException, and
 * fails with IOException when the peer is not TLS (which the existing SOCKS5
 * dial-failure path turns into REP_CONNECT_FAILED).
 */
class TlsDialerTest {

    private val noopProtector = object : SocketProtector {
        override fun protect(socket: Socket): Boolean = true
    }

    /**
     * Self-signed server certificate + matching RSA key, embedded (pre-generated
     * with openssl) because the JDK has no public API for building an X.509
     * certificate in-memory. The client side uses [LabTls.trustAllSocketFactory]
     * so the certificate is never actually validated; it only needs to be a
     * structurally valid cert so the server-side [KeyManagerFactory] can load it.
     * Structure: PKCS#8 key + PEM cert -> KeyStore -> KeyManagerFactory -> SSLContext.
     */
    private fun serverContext(): SSLContext {
        val keyBase64 = SERVER_KEY_PEM.lines()
            .filterNot { it.startsWith("-----") }
            .joinToString("")
        val keySpec = PKCS8EncodedKeySpec(Base64.getDecoder().decode(keyBase64))
        val privateKey = KeyFactory.getInstance("RSA").generatePrivate(keySpec)
        val cert = CertificateFactory.getInstance("X.509")
            .generateCertificate(ByteArrayInputStream(SERVER_CERT_PEM.toByteArray(Charsets.US_ASCII))) as X509Certificate
        val keyStore = KeyStore.getInstance("PKCS12").apply {
            load(null, null)
            setKeyEntry("server", privateKey, KEYSTORE_PASSWORD, arrayOf(cert))
        }
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
        kmf.init(keyStore, KEYSTORE_PASSWORD)
        return SSLContext.getInstance("TLS").apply { init(kmf.keyManagers, null, null) }
    }

    /** Reads exactly [n] bytes from [input], throwing on EOF. */
    private fun readN(input: InputStream, n: Int): ByteArray {
        val buf = ByteArray(n)
        var off = 0
        while (off < n) {
            val r = input.read(buf, off, n - off)
            if (r < 0) throw IOException("unexpected EOF")
            off += r
        }
        return buf
    }

    /** Decodes a big-endian 2-byte port from [buf] starting at [off]. */
    private fun portAt(buf: ByteArray, off: Int): Int =
        ((buf[off].toInt() and 0xFF) shl 8) or (buf[off + 1].toInt() and 0xFF)

    @Test
    fun `dialer does socks5 over tls and roundtrips`() {
        val context = serverContext()
        val server = context.serverSocketFactory
            .createServerSocket(0, 5, InetAddress.getLoopbackAddress()) as SSLServerSocket
        val greeting = AtomicReference<ByteArray?>()
        val connectRequest = AtomicReference<ByteArray?>()
        val serverError = AtomicReference<Throwable?>()
        val thread = Thread {
            try {
                val client = server.accept() as SSLSocket
                client.startHandshake()
                val input = client.getInputStream()
                val output = client.getOutputStream()

                // Nested SOCKS5 server side: greeting -> [5,0]; CONNECT -> success; echo.
                greeting.set(readN(input, 3))
                output.write(byteArrayOf(5, 0)); output.flush()

                val header = readN(input, 4)
                val atyp = header[3].toInt()
                if (atyp != 3) throw IOException("expected domain CONNECT, got ATYP=$atyp")
                val domain = readN(input, readN(input, 1)[0].toInt() and 0xFF)
                val portBytes = readN(input, 2)
                connectRequest.set(header + byteArrayOf(3, domain.size.toByte()) + domain + portBytes)

                output.write(byteArrayOf(5, 0, 0, 1, 0, 0, 0, 0, 0, 0)); output.flush()

                // Echo one 4-byte payload.
                val data = readN(input, 4)
                output.write(data); output.flush()
                client.close()
            } catch (t: Throwable) {
                serverError.set(t)
            }
        }.also { it.start() }

        try {
            val dialer = TlsDialer(noopProtector, LabTls.trustAllSocketFactory(), "127.0.0.1", server.localPort)
            val socket = dialer.dial("somehost.example", 443)
            assertTrue("dial must return an SSLSocket", socket is SSLSocket)
            socket.soTimeout = 5_000
            socket.getOutputStream().write("ping".toByteArray())
            socket.getOutputStream().flush()
            assertEquals("ping", String(readN(socket.getInputStream(), 4)))
            socket.close()
            thread.join(5_000)

            assertNull("server-side error", serverError.get())
            assertArrayEquals(byteArrayOf(5, 1, 0), greeting.get()!!)
            val req = connectRequest.get()!!
            // The raw CONNECT bytes must carry the ORIGINAL host and big-endian port.
            assertTrue("CONNECT must carry the host", String(req, Charsets.UTF_8).contains("somehost.example"))
            assertEquals(443, portAt(req, req.size - 2))
        } finally {
            server.close()
            thread.join(5_000)
        }
    }

    @Test
    fun `socks5 failure reply throws IOException`() {
        val context = serverContext()
        val server = context.serverSocketFactory
            .createServerSocket(0, 5, InetAddress.getLoopbackAddress()) as SSLServerSocket
        val serverError = AtomicReference<Throwable?>()
        val thread = Thread {
            try {
                val client = server.accept() as SSLSocket
                client.startHandshake()
                val input = client.getInputStream()
                val output = client.getOutputStream()
                readN(input, 3) // greeting
                output.write(byteArrayOf(5, 0)); output.flush()
                readN(input, 4) // CONNECT header
                readN(input, readN(input, 1)[0].toInt() and 0xFF) // domain
                readN(input, 2) // port
                // REP = 1 (general failure)
                output.write(byteArrayOf(5, 1, 0, 1, 0, 0, 0, 0, 0, 0)); output.flush()
                client.close()
            } catch (t: Throwable) {
                serverError.set(t)
            }
        }.also { it.start() }

        try {
            val dialer = TlsDialer(noopProtector, LabTls.trustAllSocketFactory(), "127.0.0.1", server.localPort)
            try {
                dialer.dial("somehost.example", 443)
                fail("expected IOException from a SOCKS5 failure reply")
            } catch (e: IOException) {
                // expected
            }
            thread.join(5_000)
            assertNull("server-side error", serverError.get())
        } finally {
            server.close()
            thread.join(5_000)
        }
    }

    @Test
    fun `handshake against a plain server fails with IOException`() {
        val plain = ServerSocket(0, 5, InetAddress.getLoopbackAddress())
        val acceptor = Thread {
            try {
                val client = plain.accept()
                // Read a little so the client's ClientHello is consumed, then
                // close; the client's startHandshake must fail.
                client.getInputStream().read()
                client.close()
            } catch (e: Exception) {
                // best-effort; the client-side assert is authoritative
            }
        }.also { it.start() }

        try {
            val dialer = TlsDialer(noopProtector, LabTls.trustAllSocketFactory(), "127.0.0.1", plain.localPort)
            try {
                dialer.dial("somehost.example", 443)
                fail("expected IOException from a handshake against a plain (non-TLS) server")
            } catch (e: IOException) {
                // expected
            }
        } finally {
            plain.close()
            acceptor.join(5_000)
        }
    }

    companion object {
        private val KEYSTORE_PASSWORD = "changeit".toCharArray()

        // openssl req -x509 -newkey rsa:2048 -nodes -subj "/CN=localhost/O=VPNLabTest"
        private val SERVER_KEY_PEM = """
            -----BEGIN PRIVATE KEY-----
            MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCVFQg7JD1BnHaI
            wt3elIsKEeccBbKH+zeaDX5+vNgJZAiv3CJnjA+KiSaXWSHMSYeR8f/C2/S5zVkG
            ajJSpOxJdQ8INWqOhK7GlKYeo1D8yNDpSb0Zb2bRNZM1TJTS07bI/wog1oWDKJUC
            wyyIiFi6p2l1hBEUEb9ysJVg9OH6c4sEjNzFS1uVaojy2QTTRc0ROTIHOP9q598d
            hY7tUU/B6Oq/sAqiyUXiOIenNyre7TmFvVc1RaEymPQuyxFSaFlwsIDQCKA59Q+v
            1ZYV3jVtm2nqO/6ZDW6lfXSAC+g63KOi8q27csk6LbujogDy3KO742bn/9+KQrG3
            /N/deJPpAgMBAAECggEAArE0Cllfr9EjBNo8Bnp5Pk/PdB6YOENtoB8RQzmmzxia
            3Y4koukRGMfcRgxqg1VqmNSdcUfmlfpi2q5NRVfMGpF+GYBZccRsoZJqo5AAdOgt
            eaEGxLBR04Jbq7E72MjQ+rU8WhZ1p8YyVq/unHKV450FVwVxB4NAiVIuCGezswGf
            FhCK+3nkoD3n4I8UzYS9lg/HeMDJkXOnnNAPUbEBr+2l4w9yCvip8nYaSVbkCLHC
            QCvKc9eqSlQp4jAA2yJF9jvquZ1hAkzobxI5B3HcmZvJ27oxVEogzakUGqy2qil4
            JiKzY5iBhfqL4tdzIx/Kt2wUJQPfcF9MLmEeJdW2OQKBgQDPU/kyzsoft+puQQNA
            3m7x+GFPQA82epOHnJ0QTbZPWkmxgY7Lh+yzOLZckYMMnZ1kVxH03hIG9mt7TDJB
            ROYMDro3WcWGMfWNj1lBe3d46gawDr2hVRarW/wUKg+h10hb975vjCBEYSDuTSrV
            CjqTavSkv2bfYN637lbArCqs7QKBgQC4FJdUu83kjlMx2OM02O0c5bc3WOYC24QG
            Eh8VcZHVsrdhwVtNgeMwG2I1lpWlbc7RMh8U+1qCVZqNrtDTs0fg5yAmvN0xrZl3
            9wdlAZqISDqIbX18okiByqqiQUJksu9i5pzuMfDUj32HD+Bo5DbPRPjNYuOHTQe1
            gR8IKoVfbQKBgGri1Pd/qq69h4u90qqPwkzXC3vq/6zLduGUOVkdZ17zokh0DaUa
            d0pSc5m3nwNTAsCnLue50TtrsS/IsaP6nEsdEJ3Wl0G+4eRQQejDeW2J4VbE0rip
            AF3pt0TCBnseXPyk9bXWXRBDrtGMUQeyFU7I9kU1NBj3fPsAUhNU709lAoGBALN3
            597Fx0P4+uWTdlj00aAl2o4MjxvkFwCwNDv84Nj/B8k38aNMakphuEtUyAtkVoog
            mqsjMCf3+9n8wT5VAVQlInSCGAmyHfkXD8+LU7Vg7ihKz1hvA8/+3oOYqnlw9vFu
            szuL1yf1ycWfVgQN094aeZQMwJYOJODxxWZ5xlS1AoGAWZjjdB26xQIIJrNLrYlh
            u9LnE8xLU2bicRgA58vmzvQX63le8/OzIgXveFGwUKR8tCeP8L31ZWCdVNHS1hOq
            DMGTbsJ8D/Q1XzpaWoocx6A4hHOKbP06iqa4cM7a1795uvcuzJhmTmy1fXdBN31o
            ySinvPAT28Fpuzk2rGD8b9o=
            -----END PRIVATE KEY-----
        """.trimIndent()

        private val SERVER_CERT_PEM = """
            -----BEGIN CERTIFICATE-----
            MIIDLjCCAhagAwIBAgIUcgjSpD2hN9QFUF1B6Sd+nBTcdV0wDQYJKoZIhvcNAQEL
            BQAwKTESMBAGA1UEAwwJbG9jYWxob3N0MRMwEQYDVQQKDApWUE5MYWJUZXN0MB4X
            DTI2MTIyNjE4MTAzMloXDTM2MTIyMzE4MTAzMlowKTESMBAGA1UEAwwJbG9jYWxo
            b3N0MRMwEQYDVQQKDApWUE5MYWJUZXN0MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A
            MIIBCgKCAQEAlRUIOyQ9QZx2iMLd3pSLChHnHAWyh/s3mg1+frzYCWQIr9wiZ4wP
            iokml1khzEmHkfH/wtv0uc1ZBmoyUqTsSXUPCDVqjoSuxpSmHqNQ/MjQ6Um9GW9m
            0TWTNUyU0tO2yP8KINaFgyiVAsMsiIhYuqdpdYQRFBG/crCVYPTh+nOLBIzcxUtb
            lWqI8tkE00XNETkyBzj/auffHYWO7VFPwejqv7AKoslF4jiHpzcq3u05hb1XNUWh
            Mpj0LssRUmhZcLCA0AigOfUPr9WWFd41bZtp6jv+mQ1upX10gAvoOtyjovKtu3LJ
            Oi27o6IA8tyju+Nm5//fikKxt/zf3XiT6QIDAQABo04wTDAdBgNVHQ4EFgQUI6kg
            m63cgVWIqFJkD/EWeLr4OSwwDwYDVR0TAQH/BAUwAwEB/zAaBgNVHREEEzARggls
            b2NhbGhvc3SHBH8AAAEwDQYJKoZIhvcNAQELBQADggEBAHgIfNk0hRI5b060X1+f
            RJWVVkppAH6deQFz9BFo2EkSOLtD8s5VHdJBvq7XNxyDHiE16b4PQZVDzUBpv4bE
            s2t7B4mSE2NWwjlQTDT+L1XAi4rvwEYnCZQ2SNCpTHNTf2/Hovl/v1sgMmZrJSr9
            AastnBF3U1kSzQzmF0szgG+h9FpRl39zjOqpywa1WuWhnv0U22J1wXrvDHDn9X6t
            mK6oMisXYnsyMfJz9w44BFNd4LboQN7D+22S2LKkcr3hkvbz0AiXiGev22+WJp5t
            W4vLNS1H3AIDKVgXi4IS6dcOuY1DXbFXpY55tHze+wq9y9ggzpR4HuMw9zQorXTa
            irg=
            -----END CERTIFICATE-----
        """.trimIndent()
    }
}
