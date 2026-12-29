package dev.lab.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException

/**
 * Live tests for the in-app proxy's SOCKS5 UDP ASSOCIATE support (the fix for
 * tun2socks relaying the victim's DNS through the tunnel: mitmproxy rejects
 * UDP ASSOCIATE, so the in-app proxy used by OBFUSCATED must relay UDP
 * itself). Runs against real loopback sockets with a UDP echo server, like
 * [LocalSocksProxyRelayTest].
 */
class Socks5UdpRelayTest {

    private val noopProtector = object : SocketProtector {
        override fun protect(socket: Socket): Boolean = true
        override fun protect(socket: DatagramSocket): Boolean = true
    }

    private val failingUdpProtector = object : SocketProtector {
        override fun protect(socket: Socket): Boolean = true
        override fun protect(socket: DatagramSocket): Boolean = false
    }

    /** UDP echo server: replies to every datagram from its source. */
    private fun startUdpEcho(): DatagramSocket {
        val sock = DatagramSocket(InetSocketAddress(InetAddress.getLoopbackAddress(), 0))
        Thread {
            val buf = ByteArray(2048)
            val packet = DatagramPacket(buf, buf.size)
            while (!sock.isClosed) {
                try {
                    sock.receive(packet)
                } catch (_: Exception) {
                    return@Thread
                }
                sock.send(DatagramPacket(packet.data, packet.length, packet.socketAddress))
            }
        }.also { it.start() }
        return sock
    }

    /** SOCKS5 UDP ASSOCIATE handshake; returns the relay (BND) port. */
    private fun associate(client: Socket): Int {
        val input = client.getInputStream()
        val output = client.getOutputStream()
        output.write(byteArrayOf(5, 1, 0))
        output.flush()
        val method = ByteArray(2).also { readFully(input, it) }
        assertEquals(5, method[0].toInt())
        assertEquals(0, method[1].toInt())
        output.write(byteArrayOf(5, Socks5.CMD_UDP_ASSOCIATE.toByte(), 0, 1, 0, 0, 0, 0, 0, 0))
        output.flush()
        val reply = ByteArray(10).also { readFully(input, it) }
        assertEquals(5, reply[0].toInt())
        assertEquals(1, reply[3].toInt()) // ATYP_IPV4
        return ((reply[8].toInt() and 0xFF) shl 8) or (reply[9].toInt() and 0xFF)
    }

    private fun readFully(input: java.io.InputStream, buf: ByteArray) {
        var off = 0
        while (off < buf.size) {
            val n = input.read(buf, off, buf.size - off)
            if (n < 0) throw java.io.IOException("unexpected EOF in test handshake")
            off += n
        }
    }

    private fun newProxy(protector: SocketProtector = noopProtector): LocalSocksProxy =
        LocalSocksProxy(0, protector, LocalSocksProxy.Dialer { h, p -> Socket(h, p) })

    private fun connect(proxy: LocalSocksProxy): Socket =
        Socket(InetAddress.getLoopbackAddress(), proxy.actualPort).also { it.soTimeout = 5_000 }

    @Test
    fun `udp associate relays client datagram to target and replies back`() {
        val echo = startUdpEcho()
        val proxy = newProxy()
        proxy.start()
        try {
            connect(proxy).use { client ->
                val relayPort = associate(client)
                assertTrue(relayPort > 0)

                val udp = DatagramSocket(InetSocketAddress(InetAddress.getLoopbackAddress(), 0))
                try {
                    udp.soTimeout = 5_000
                    val payload = "dns-query".toByteArray()
                    udp.send(DatagramPacket(
                        Socks5.udpHeader(InetSocketAddress(InetAddress.getLoopbackAddress(), echo.localPort), payload),
                        payload.size + 10,
                        InetAddress.getLoopbackAddress(), relayPort))

                    // The echo server received the bare payload...
                    val received = ByteArray(64)
                    val echoed = DatagramPacket(received, received.size)
                    udp.receive(echoed) // wrapped reply from the relay
                    val parsed = Socks5.parseUdpRelay(received, echoed.length)
                    assertEquals(echo.localPort, parsed?.port)
                    assertEquals("dns-query", parsed?.payload?.decodeToString())
                } finally {
                    udp.close()
                }
            }
        } finally {
            proxy.stop()
            echo.close()
        }
    }

    @Test
    fun `fragmented datagrams are dropped`() {
        val echo = startUdpEcho()
        val proxy = newProxy()
        proxy.start()
        try {
            connect(proxy).use { client ->
                val relayPort = associate(client)
                val udp = DatagramSocket(InetSocketAddress(InetAddress.getLoopbackAddress(), 0))
                try {
                    udp.soTimeout = 1_000
                    // FRAG=1 in the relay header must make the relay drop it.
                    val header = Socks5.udpHeader(
                        InetSocketAddress(InetAddress.getLoopbackAddress(), echo.localPort),
                        "frag".toByteArray())
                    header[2] = 1
                    udp.send(DatagramPacket(header, header.size,
                        InetAddress.getLoopbackAddress(), relayPort))
                    try {
                        val buf = ByteArray(64)
                        udp.receive(DatagramPacket(buf, buf.size))
                        throw AssertionError("fragmented datagram must not be relayed back")
                    } catch (_: SocketTimeoutException) { /* expected */ }
                } finally {
                    udp.close()
                }
            }
        } finally {
            proxy.stop()
            echo.close()
        }
    }

    @Test
    fun `protect failure on the relay socket fails the association`() {
        val proxy = newProxy(failingUdpProtector)
        proxy.start()
        try {
            connect(proxy).use { client ->
                val input = client.getInputStream()
                val output = client.getOutputStream()
                output.write(byteArrayOf(5, 1, 0))
                output.flush()
                readFully(input, ByteArray(2))
                output.write(byteArrayOf(5, Socks5.CMD_UDP_ASSOCIATE.toByte(), 0, 1, 0, 0, 0, 0, 0, 0))
                output.flush()
                val reply = ByteArray(10).also { readFully(input, it) }
                assertEquals(Socks5.REP_CONNECT_FAILED, reply[1].toInt())
                // The control socket closes after the failed association.
                assertEquals(-1, input.read())
            }
        } finally {
            proxy.stop()
        }
    }

    @Test
    fun `control socket EOF tears the udp relay down`() {
        val proxy = newProxy()
        proxy.start()
        try {
            val client = connect(proxy)
            assertEquals(0, proxy.udpRelayCount())
            associate(client)
            // Relay thread starts asynchronously; wait for it.
            val deadline = System.currentTimeMillis() + 5_000
            while (System.currentTimeMillis() < deadline && proxy.udpRelayCount() == 0) {
                Thread.sleep(20)
            }
            assertEquals(1, proxy.udpRelayCount())

            client.shutdownOutput() // tun2socks closes the control connection
            val deadline2 = System.currentTimeMillis() + 5_000
            while (System.currentTimeMillis() < deadline2 && proxy.udpRelayCount() > 0) {
                Thread.sleep(20)
            }
            assertEquals(0, proxy.udpRelayCount())
            client.close()
        } finally {
            proxy.stop()
        }
    }
}
