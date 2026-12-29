package dev.lab.vpn

import android.util.Log
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Minimal in-app SOCKS5 proxy that accepts CONNECT commands from the
 * tun2socks engine and relays target traffic through outbound sockets
 * protected by [SocketProtector].
 *
 * Why a Java-side proxy at all: the Go engine's sockets cannot call
 * VpnService.protect(), so tun2socks is pointed at this loopback listener
 * (127.0.0.1:1081) instead of the lab proxy. Outbound sockets created HERE
 * protect themselves, keeping victim traffic on the wire instead of looping
 * back into the TUN (the Java-side half of the loop-prevention design).
 *
 * Relay design: BOTH directions pump concurrently (one back-pump thread per
 * session), otherwise an HTTP client that keeps its request half open while
 * awaiting the response would deadlock. Half-close propagation: an EOF in
 * one direction shuts down the peer's output ([Socket.shutdownOutput]) so
 * pending data can drain; the final close happens in the session's finally.
 *
 * Testability: [dialer] is injectable, so JVM unit tests exercise both the
 * SOCKS5 parsing ([Socks5], pure functions) and the live concurrent relay.
 *
 * Bind configurability: [bindHost] defaults to the loopback address
 * (127.0.0.1) used by the in-app proxy.
 */
class LocalSocksProxy(
    val port: Int,
    private val protector: SocketProtector,
    private val dialer: Dialer = ProtectedDialer(protector),
    val bindHost: String = LOCAL_HOST,
) {

    /** Creates the outbound socket for a CONNECT target. */
    fun interface Dialer {
        fun dial(host: String, port: Int): Socket
    }

    /** Default dialer: fresh socket, protected before connecting. */
    class ProtectedDialer(private val protector: SocketProtector) : Dialer {
        override fun dial(host: String, port: Int): Socket {
            val socket = Socket()
            check(protector.protect(socket)) { "protect() failed for $host:$port" }
            socket.connect(InetSocketAddress(host, port), CONNECT_TIMEOUT_MS)
            return socket
        }
    }

    private var listener: ServerSocket? = null
    private var acceptThread: Thread? = null
    private val active = mutableListOf<Socket>()
    private val udpRelays = mutableListOf<DatagramSocket>()
    @Volatile private var running = false

    /** The actually bound port (port 0 supported for tests). */
    val actualPort: Int
        get() = listener?.localPort ?: port

    /** Starts listening on [bindHost]:[port]. Idempotent. */
    @Synchronized
    fun start() {
        if (running) return
        val server = ServerSocket()
        server.reuseAddress = true
        server.bind(InetSocketAddress(InetAddress.getByName(bindHost), port))
        listener = server
        running = true
        acceptThread = Thread({ acceptLoop(server) }, "local-socks-accept").also { it.start() }
        Log.i(TAG, "socks5 proxy listening on $bindHost:$port")
    }

    /** Stops listening and closes in-flight sessions. Idempotent. */
    @Synchronized
    fun stop() {
        if (!running) return
        running = false
        try {
            listener?.close()
        } catch (e: Exception) {
            Log.w(TAG, "listener close failed", e)
        } finally {
            listener = null
        }
        val toClose: List<Socket>
        synchronized(active) { toClose = active.toList(); active.clear() }
        toClose.forEach { try { it.close() } catch (_: Exception) {} }
        val udpToClose: List<DatagramSocket>
        synchronized(udpRelays) { udpToClose = udpRelays.toList(); udpRelays.clear() }
        udpToClose.forEach { try { it.close() } catch (_: Exception) {} }
        acceptThread = null
    }

    private fun acceptLoop(server: ServerSocket) {
        while (running) {
            val client = try {
                server.accept()
            } catch (e: Exception) {
                // stop() closes the listener; anything else is transient
                // (too many open files, EINTR...) — log, keep accepting.
                if (running) {
                    Log.w(TAG, "accept failed, retrying: ${e.message}")
                    continue
                }
                break
            }
            if (!running) { try { client.close() } catch (_: Exception) {} ; break }
            synchronized(active) { active.add(client) }
            Thread({ serve(client) }, "local-socks-session").start()
        }
    }

    /** Handles one client: SOCKS5 handshake, then dispatch by command. */
    internal fun serve(client: Socket) {
        var upstream: Socket? = null
        try {
            client.tcpNoDelay = true
            val input = client.getInputStream()
            val output = client.getOutputStream()

            val request = Socks5.handshakeRequest(input, output)
            when (request.cmd) {
                Socks5.CMD_CONNECT -> serveConnect(client, request.target)
                Socks5.CMD_UDP_ASSOCIATE -> serveUdp(client)
                else -> {
                    // Protocol-correct error for unsupported commands (BIND).
                    Socks5.writeReply(output, Socks5.REP_CMD_NOT_SUPPORTED)
                    Log.w(TAG, "unsupported SOCKS5 cmd ${request.cmd}")
                }
            }
        } catch (e: Exception) {
            Log.w(TAG, "session failed: ${e.message}")
        } finally {
            closeQuietly(upstream)
            closeQuietly(client)
            synchronized(active) {
                active.remove(client)
                upstream?.let { active.remove(it) }
            }
        }
    }

    /** Handles a CONNECT: protected outbound dial, success reply, relay. */
    private fun serveConnect(client: Socket, target: Socks5.Target) {
        var upstream: Socket? = null
        try {
            val output = client.getOutputStream()
            Log.i(TAG, "CONNECT -> ${target.host}:${target.port}")

            var sent = 0L
            var received = 0L
            try {
                upstream = dialer.dial(target.host, target.port).also {
                    it.tcpNoDelay = true
                    synchronized(active) { active.add(it) }
                }
            } catch (e: Exception) {
                // CONNECT failed after method selection: tell the client with
                // the protocol-correct failure reply, then close.
                Socks5.writeReply(output, Socks5.REP_CONNECT_FAILED)
                throw IllegalStateException("dial ${target.host}:${target.port} failed: ${e.message}", e)
            }
            Socks5.writeReply(output, Socks5.REP_SUCCESS)
            Log.i(TAG, "session open to ${target.host}:${target.port}, relaying")

            // Back pump (upstream -> client) runs in its own thread so a
            // client that keeps its request half open still gets responses.
            val backPump = Thread({
                received = relay("<- ${target.host}", upstream.getInputStream(), output)
                takeSafe { client.shutdownOutput() } // half-close: let pending data drain
            }, "local-socks-relay-back").also { it.start() }

            sent = relay("-> ${target.host}", client.getInputStream(), upstream.getOutputStream())
            takeSafe { upstream.shutdownOutput() } // half-close: upstream drains pending data
            backPump.join(RELAY_JOIN_TIMEOUT_MS)
            Log.i(TAG, "${target.host}:${target.port} closed (sent=$sent, received=$received bytes)")
        } catch (e: Exception) {
            Log.w(TAG, "session failed: ${e.message}")
        } finally {
            closeQuietly(upstream)
            closeQuietly(client)
            synchronized(active) {
                active.remove(client)
                upstream?.let { active.remove(it) }
            }
        }
    }

    // ---- UDP ASSOCIATE (RFC 1928 CMD=3) ------------------------------------
    //
    // tun2socks relays the victim app's UDP traffic — in particular DNS —
    // through the proxy via UDP ASSOCIATE (mitmproxy's SOCKS5 mode rejects it,
    // which is why BASELINE's tunnel previously could not resolve names). The
    // relay socket is protected so its datagrams leave via the default
    // interface instead of looping back into the TUN. Lab simplification: in
    // the OBFUSCATED scenario these datagrams leave OUTSIDE the TLS wrapper
    // (the wrapper only carries TCP).

    /** Handles a UDP ASSOCIATE: protected relay socket + datagram loop. */
    internal fun serveUdp(client: Socket) {
        val output = client.getOutputStream()
        val relay = try {
            DatagramSocket(InetSocketAddress(InetAddress.getByName(bindHost), 0))
        } catch (e: Exception) {
            Socks5.writeReply(output, Socks5.REP_CONNECT_FAILED)
            Log.w(TAG, "udp associate failed: relay socket bind: ${e.message}")
            return
        }
        // An unprotected relay would loop its datagrams back into the TUN.
        if (!protector.protect(relay)) {
            relay.close()
            Socks5.writeReply(output, Socks5.REP_CONNECT_FAILED)
            Log.w(TAG, "udp associate failed: protect() refused the relay socket")
            return
        }
        val bnd = InetAddress.getByName(bindHost)
        Socks5.writeReply(output, Socks5.REP_SUCCESS, bnd, relay.localPort)
        Log.i(TAG, "UDP ASSOCIATE on ${bnd.hostAddress}:${relay.localPort}")
        synchronized(udpRelays) { udpRelays.add(relay) }
        val loopThread = Thread({ udpRelayLoop(relay) }, "local-socks-udp").also { it.start() }
        try {
            // The control socket stays open while the client uses the relay;
            // its EOF (or stop() closing it) tears the relay down.
            val input = client.getInputStream()
            val buf = ByteArray(256)
            while (input.read(buf) >= 0) { /* tun2socks sends nothing here */ }
        } catch (_: Exception) {
            // treated like EOF
        } finally {
            relay.close()
            loopThread.join(RELAY_JOIN_TIMEOUT_MS)
            synchronized(udpRelays) { udpRelays.remove(relay) }
            Log.i(TAG, "udp association closed")
        }
    }

    /** Relay loop: client datagrams out, target replies back (one socket). */
    private fun udpRelayLoop(relay: DatagramSocket) {
        var clientAddr: InetSocketAddress? = null
        val targets = mutableSetOf<InetSocketAddress>()
        val buf = ByteArray(UDP_BUFFER_SIZE)
        val packet = DatagramPacket(buf, buf.size)
        while (running) {
            try {
                relay.receive(packet)
            } catch (_: Exception) {
                return // relay closed (control EOF or stop())
            }
            val src = packet.socketAddress as? InetSocketAddress ?: continue
            if (src in targets) {
                // Reply from a destination: wrap with the relay header and
                // forward to the associating client.
                clientAddr?.let { ca ->
                    val wrapped = Socks5.udpHeader(src, buf.copyOf(packet.length))
                    relay.send(DatagramPacket(wrapped, wrapped.size, ca))
                }
                continue
            }
            if (clientAddr == null) {
                clientAddr = src
            } else if (src != clientAddr) {
                continue // neither the client nor a known target: drop
            }
            val parsed = Socks5.parseUdpRelay(buf, packet.length)
            if (parsed == null || parsed.frag != 0 || parsed.address == null) {
                Log.w(TAG, "dropped datagram from ${src.hostString}:${src.port} (malformed/fragmented/domain)")
                continue
            }
            val dst = InetSocketAddress(parsed.address, parsed.port)
            targets.add(dst)
            relay.send(DatagramPacket(parsed.payload, parsed.payload.size, dst))
        }
    }

    /** Runs [block], swallowing its exceptions (best-effort socket ops). */
    private inline fun takeSafe(block: () -> Unit) {
        try { block() } catch (_: Exception) {}
    }

    /** Copies [from] into [to], returning the byte count. */
    private fun relay(tag: String, from: InputStream, to: OutputStream): Long {
        val buf = ByteArray(RELAY_BUFFER_SIZE)
        var total = 0L
        while (true) {
            val n = try { from.read(buf) } catch (_: Exception) { break }
            if (n < 0) break
            try {
                to.write(buf, 0, n)
                to.flush()
            } catch (_: Exception) {
                break
            }
            total += n
            if (total / LOG_BYTES_EVERY != (total - n) / LOG_BYTES_EVERY) {
                Log.d(TAG, "$tag $total bytes")
            }
        }
        return total
    }

    private fun closeQuietly(socket: Socket?) {
        try {
            socket?.close()
        } catch (_: Exception) {}
    }

    /** Test hook: number of currently tracked in-flight session sockets. */
    internal fun activeListSize(): Int {
        var n: Int
        synchronized(active) { n = active.size }
        return n
    }

    /** Test hook: number of live UDP ASSOCIATE relay sockets. */
    internal fun udpRelayCount(): Int {
        var n: Int
        synchronized(udpRelays) { n = udpRelays.size }
        return n
    }

    companion object {
        private const val TAG = "LocalSocksProxy"
        const val DEFAULT_PORT = 1081
        const val LOCAL_HOST = "127.0.0.1"
        private const val CONNECT_TIMEOUT_MS = 10_000
        private const val RELAY_BUFFER_SIZE = 8 * 1024
        private const val LOG_BYTES_EVERY = 64 * 1024
        /** Bound on how long serve() waits for the back pump after half-close. */
        private const val RELAY_JOIN_TIMEOUT_MS = 5_000L
        /** Max UDP datagram size the relay handles (payload + 10-byte header). */
        private const val UDP_BUFFER_SIZE = 65535
    }
}

/**
 * SOCKS5 wire-format helpers. The request parsing is a pure byte-array
 * function ([parseTarget]) so the handshake is unit-testable on the JVM.
 */
object Socks5 {

    /** Parsed CONNECT target. */
    data class Target(val host: String, val port: Int)

    /** Parsed request: command (see CMD_* constants) + target. */
    data class Request(val cmd: Int, val target: Target)

    /** Parsed RFC 1928 UDP relay header. [address] is null for domain names. */
    data class UdpRelay(val address: InetAddress?, val port: Int, val payload: ByteArray, val frag: Int)

    /**
     * Runs greeting + CONNECT request exchange over [input]/[output] and
     * returns the target. Throws IOException on malformed/unsupported input.
     */
    fun handshake(input: InputStream, output: OutputStream): Target =
        handshakeRequest(input, output).let { request ->
            require(request.cmd == CMD_CONNECT) { "only CONNECT supported (cmd=${request.cmd})" }
            request.target
        }

    /**
     * Runs the greeting + request exchange and returns the full [Request]
     * (command + target), so callers can dispatch CONNECT and UDP ASSOCIATE.
     * Throws IOException on malformed/unsupported input.
     */
    fun handshakeRequest(input: InputStream, output: OutputStream): Request {
        val greeting = readExact(input, 2)
        if (greeting[0] != VERSION) throw IOException("not socks5 (ver=${greeting[0]})")
        val methods = readExact(input, greeting[1].toInt())
        if (!methods.contains(NO_AUTH)) throw IOException("no-auth method not offered")
        output.write(byteArrayOf(VERSION, NO_AUTH))
        output.flush()

        val request = readExact(input, 4)
        val addr = when (val atyp = request[3].toInt()) {
            ATYP_IPV4 -> readExact(input, 4)
            ATYP_IPV6 -> readExact(input, 16)
            ATYP_DOMAIN -> {
                val len = readExact(input, 1)
                len + readExact(input, len[0].toInt())
            }
            else -> throw IOException("unsupported address type $atyp")
        }
        return parseRequest(request + addr + readExact(input, 2))
    }

    /** Writes a reply with REP [rep] (bound 0.0.0.0:0; client ignores it). */
    fun writeReply(output: OutputStream, rep: Int = REP_SUCCESS) =
        writeReply(output, rep, InetAddress.getByName("0.0.0.0"), 0)

    /**
     * Writes a reply with REP [rep], bound to [bndAddr]:[bndPort]. The UDP
     * ASSOCIATE reply carries the relay endpoint the client must send
     * datagrams to, so the BND fields are mandatory there.
     */
    fun writeReply(output: OutputStream, rep: Int, bndAddr: InetAddress, bndPort: Int) {
        val addrBytes = bndAddr.address
        val atyp = when (addrBytes.size) {
            4 -> ATYP_IPV4
            16 -> ATYP_IPV6
            else -> throw IllegalArgumentException("bad BND address length ${addrBytes.size}")
        }
        val reply = byteArrayOf(VERSION, rep.toByte(), 0, atyp.toByte()) + addrBytes +
            byteArrayOf((bndPort shr 8).toByte(), (bndPort and 0xFF).toByte())
        output.write(reply)
        output.flush()
    }

    // ---- SOCKS5 client-side wire helpers (used by TlsDialer's nested handshake) ----

    /** Client greeting offering exactly the no-auth method: `[5,1,0]`. */
    fun clientGreeting(): ByteArray = byteArrayOf(VERSION, 0x01, NO_AUTH)

    /**
     * Reads the 2-byte method-selection reply (VER METHOD) and requires
     * `[5,0]` (no-auth accepted). Throws [IOException] on a short read, a bad
     * version, or a rejected method. Shared by the client-side handshakes.
     */
    fun readMethodReply(input: InputStream) {
        val reply = readExact(input, 2)
        if (reply[0] != VERSION || reply[1] != NO_AUTH) {
            throw IOException("proxy rejected no-auth method (${reply[0]},${reply[1]})")
        }
    }

    /**
     * Builds a SOCKS5 CONNECT request for [host]:[port] with a domain address
     * (ATYP_DOMAIN): VER CMD RSV ATYP LEN HOST(UTF-8) PORT(big-endian).
     */
    fun connectRequest(host: String, port: Int): ByteArray {
        val hostBytes = host.toByteArray(Charsets.UTF_8)
        require(hostBytes.size <= 255) { "host too long" }
        val out = ByteArray(4 + 1 + hostBytes.size + 2)
        out[0] = VERSION
        out[1] = CMD_CONNECT.toByte()
        out[2] = 0
        out[3] = ATYP_DOMAIN.toByte()
        out[4] = hostBytes.size.toByte()
        hostBytes.copyInto(out, destinationOffset = 5)
        out[5 + hostBytes.size] = (port shr 8).toByte()
        out[6 + hostBytes.size] = (port and 0xFF).toByte()
        return out
    }

    /**
     * Reads a SOCKS5 reply (VER REP RSV ATYP ADDR PORT) and returns the REP
     * code. Throws [IOException] on a short read or an unexpected version.
     */
    fun readReply(input: InputStream): Int {
        val header = readExact(input, 4)
        if (header[0] != VERSION) throw IOException("bad reply version ${header[0]}")
        when (val atyp = header[3].toInt()) {
            ATYP_IPV4 -> readExact(input, 4)
            ATYP_DOMAIN -> {
                val len = readExact(input, 1)[0].toInt() and 0xFF
                readExact(input, len)
            }
            ATYP_IPV6 -> readExact(input, 16)
            else -> throw IOException("unsupported reply address type $atyp")
        }
        readExact(input, 2) // bound port (ignored)
        return header[1].toInt() and 0xFF
    }

    /**
     * Parses a CONNECT request: VER(1) CMD(1) RSV(1) ATYP(1) ADDR[-len] PORT(2).
     * [buf] may contain trailing bytes (streamed reads over-read).
     */
    fun parseTarget(buf: ByteArray): Target {
        if (buf.size >= REQ_MIN_LEN && buf[0] == VERSION && buf[1] != CMD_CONNECT.toByte()) {
            throw IOException("only CONNECT supported (cmd=${buf[1]})")
        }
        return parseRequest(buf).target
    }

    /**
     * Parses a request: VER(1) CMD(1) RSV(1) ATYP(1) ADDR[-len] PORT(2).
     * Accepts every command (CONNECT, BIND, UDP ASSOCIATE); callers dispatch.
     * [buf] may contain trailing bytes (streamed reads over-read).
     */
    fun parseRequest(buf: ByteArray): Request {
        require(buf.size >= REQ_MIN_LEN) { "short request (${buf.size} bytes)" }
        if (buf[0] != VERSION) throw IOException("bad request version ${buf[0]}")
        var i = REQ_MIN_LEN
        val host: String = when (val atyp = buf[3].toInt()) {
            ATYP_IPV4 -> {
                if (i + 4 + 2 > buf.size) throw IOException("short IPv4 address")
                parseIpv4(buf, i).also { i += 4 }
            }
            ATYP_DOMAIN -> {
                val n = buf[i++].toInt()
                if (i + n + 2 > buf.size) throw IOException("short domain")
                String(buf, i, n, Charsets.US_ASCII).also { i += n }
            }
            ATYP_IPV6 -> {
                if (i + 16 + 2 > buf.size) throw IOException("short IPv6 address")
                parseIpv6(buf, i).also { i += 16 }
            }
            else -> throw IOException("unsupported address type $atyp")
        }
        if (i + 2 > buf.size) throw IOException("short port")
        val port = ((buf[i].toInt() and 0xFF) shl 8) or (buf[i + 1].toInt() and 0xFF)
        return Request(buf[1].toInt() and 0xFF, Target(host, port))
    }

    /**
     * Builds an RFC 1928 UDP relay header for [addr] followed by [payload]:
     * RSV(2) FRAG(1) ATYP(1) ADDR PORT. IPv4/IPv6 only — tun2socks always
     * sends IP addresses, and the relay must not resolve names itself.
     */
    fun udpHeader(addr: InetSocketAddress, payload: ByteArray): ByteArray {
        val address = addr.address ?: throw IOException("unresolved UDP address")
        val bytes = address.address
        val atyp = when (bytes.size) {
            4 -> ATYP_IPV4
            16 -> ATYP_IPV6
            else -> throw IOException("bad UDP address length ${bytes.size}")
        }
        return byteArrayOf(0, 0, 0, atyp.toByte()) + bytes +
            byteArrayOf((addr.port shr 8).toByte(), (addr.port and 0xFF).toByte()) + payload
    }

    /**
     * Parses an RFC 1928 UDP relay header (RSV(2) FRAG(1) ATYP(1) ADDR PORT)
     * from [data][0 until length]. Returns null for malformed input; a
     * non-zero [UdpRelay.frag] means the caller must drop the datagram, and
     * a null [UdpRelay.address] means the destination was a domain name
     * (dropped so the relay never performs DNS itself).
     */
    fun parseUdpRelay(data: ByteArray, length: Int = data.size): UdpRelay? {
        if (length < UDP_HEADER_LEN) return null
        val frag = data[2].toInt() and 0xFF
        fun portAt(off: Int) = ((data[off].toInt() and 0xFF) shl 8) or (data[off + 1].toInt() and 0xFF)
        return when (data[3].toInt() and 0xFF) {
            ATYP_IPV4 -> UdpRelay(
                InetAddress.getByAddress(data.copyOfRange(4, 8)), portAt(8),
                data.copyOfRange(10, length), frag)
            ATYP_IPV6 -> if (length < 4 + 16 + 2) null else UdpRelay(
                InetAddress.getByAddress(data.copyOfRange(4, 20)), portAt(20),
                data.copyOfRange(22, length), frag)
            ATYP_DOMAIN -> {
                val n = data[4].toInt() and 0xFF
                if (length < 5 + n + 2) null
                else UdpRelay(null, portAt(5 + n), data.copyOfRange(5 + n + 2, length), frag)
            }
            else -> null
        }
    }

    private fun parseIpv4(buf: ByteArray, off: Int): String =
        (0 until 4).joinToString(".") { (buf[off + it].toInt() and 0xFF).toString() }

    /** Formats IPv6 without a java.net dependency (max 8 groups, "x:x:...:x"). */
    private fun parseIpv6(buf: ByteArray, off: Int): String =
        (0 until 8).joinToString(":") {
            "%x".format(((buf[off + it * 2].toInt() and 0xFF) shl 8) or (buf[off + it * 2 + 1].toInt() and 0xFF))
        }

    internal fun readExact(input: InputStream, n: Int): ByteArray {
        require(n >= 0)
        val out = ByteArray(n)
        var off = 0
        while (off < n) {
            val r = input.read(out, off, n - off)
            if (r < 0) throw IOException("stream closed mid-handshake")
            off += r
        }
        return out
    }

    internal const val VERSION: Byte = 0x05
    internal const val NO_AUTH: Byte = 0x00
    internal const val CMD_CONNECT: Int = 1
    internal const val CMD_UDP_ASSOCIATE: Int = 3
    internal const val ATYP_IPV4: Int = 1
    internal const val ATYP_DOMAIN: Int = 3
    internal const val ATYP_IPV6: Int = 4
    /** REP codes (RFC 1928). */
    internal const val REP_SUCCESS: Int = 0x00
    internal const val REP_CONNECT_FAILED: Int = 0x01
    internal const val REP_CMD_NOT_SUPPORTED: Int = 0x07
    private const val REQ_MIN_LEN = 4
    /** RFC 1928 UDP relay header length: RSV(2) FRAG(1) ATYP(1) ADDR PORT(2). */
    internal const val UDP_HEADER_LEN = 10
}

/**
 * [LocalSocksProxy.Dialer] that reaches `host:port` THROUGH a TLS-wrapped
 * SOCKS5 upstream. Used by the OBFUSCATED scenario: the in-app proxy dials the
 * lab TLS wrapper ([tlsHost]:[tlsPort], default `cdn.lab.test:4433`) over TLS
 * (trust-all, SNI = [tlsHost]), then issues a nested SOCKS5 CONNECT for the
 * ORIGINAL target, so the SOCKS5 stream is not visible on the wire — an
 * observer sees only a TLS session.
 *
 * The socket is protected ([SocketProtector]) before connecting, mirroring
 * [LocalSocksProxy.ProtectedDialer]. A failed protect/TLS/SOCKS5 step throws
 * ([IOException] for the wire steps, [IllegalStateException] for protect()), and
 * the existing dial-failure path in [LocalSocksProxy.serve] turns it into a
 * SOCKS5 REP_CONNECT_FAILED reply.
 *
 * @param tlsHost TLS wrapper host (overridable so JVM tests can use loopback)
 * @param tlsPort TLS wrapper port (overridable so JVM tests can use an ephemeral port)
 */
class TlsDialer(
    private val protector: SocketProtector,
    private val sslFactory: SSLSocketFactory,
    private val tlsHost: String = TLS_HOST,
    private val tlsPort: Int = TLS_PORT,
) : LocalSocksProxy.Dialer {

    override fun dial(host: String, port: Int): Socket {
        val raw = Socket()
        try {
            check(protector.protect(raw)) { "protect() failed for $host:$port" }
            raw.connect(InetSocketAddress(tlsHost, tlsPort), CONNECT_TIMEOUT_MS)
            val tls = sslFactory.createSocket(raw, tlsHost, tlsPort, true) as SSLSocket
            tls.startHandshake()

            // Nested SOCKS5 client handshake through the TLS stream to the
            // upstream (mitmproxy behind tls_wrap.py): greet + no-auth, CONNECT
            // the ORIGINAL target, then require a success reply.
            val input = tls.getInputStream()
            val output = tls.getOutputStream()
            output.write(Socks5.clientGreeting())
            output.flush()
            Socks5.readMethodReply(input)
            output.write(Socks5.connectRequest(host, port))
            output.flush()
            val rep = Socks5.readReply(input)
            if (rep != Socks5.REP_SUCCESS) {
                throw IOException("upstream SOCKS5 connect failed (REP=$rep)")
            }
            return tls
        } catch (e: Exception) {
            // On any failure the layered SSLSocket (autoClose = true) owns `raw`,
            // but when createSocket itself throws only `raw` exists. Closing the
            // underlying socket in both cases is safe and prevents a leak.
            try {
                raw.close()
            } catch (_: Exception) {
            }
            throw e
        }
    }

    companion object {
        /** OBFUSCATED endpoint: the lab TLS wrapper (server/tls_wrap.py). */
        const val TLS_HOST = "cdn.lab.test"
        const val TLS_PORT = 4433

        private const val CONNECT_TIMEOUT_MS = 10_000
    }
}
