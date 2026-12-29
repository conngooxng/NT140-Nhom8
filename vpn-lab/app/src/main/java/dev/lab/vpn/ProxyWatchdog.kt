package dev.lab.vpn

import java.io.IOException
import java.net.InetSocketAddress
import java.net.Socket

/**
 * KILL_SWITCH watchdog support (Task: proxy-death detection).
 *
 * The demo story needs the phone to remove its own TUN when the lab proxy
 * dies: Android only tears a TUN down when the VPN app stops itself, so a
 * dead server-side proxy otherwise blackholes the victim's traffic instead
 * of leaking it. The pure decision logic lives here so it can be unit-tested
 * on the JVM; the socket probing and teardown wiring live in
 * [LabVpnService.startProxyWatchdog].
 */
object ProxyWatchdog {

    /**
     * The watchdog only guards the KILL_SWITCH scenario: its whole point is
     * "remove the TUN when the proxy dies mid-demo". Other scenarios keep
     * their previous behavior (stuck sessions against a hung proxy are then
     * only unwound by an explicit STOP).
     */
    fun shouldStart(scenario: Scenario): Boolean = scenario == Scenario.KILL_SWITCH

    /**
     * Runs one TCP probe against [host]:[port] on [socket], marking it
     * [protect]-ed first (VPN-bypassing, as every engine-facing socket must
     * be). Returns true when the connect succeeded, false on any IOException.
     */
    fun probe(
        socket: Socket,
        host: String,
        port: Int,
        timeoutMs: Int,
        protect: (Socket) -> Boolean,
    ): Boolean = try {
        // Never connect unprotected: an unprotected probe enters the TUN and
        // piles sessions onto tun2socks (the stuck-teardown state). A failed
        // protect counts as a failed probe instead.
        if (!protect(socket)) false
        else {
            socket.connect(InetSocketAddress(host, port), timeoutMs)
            true
        }
    } catch (_: IOException) {
        false
    }
}

/**
 * Consecutive-failure counter for the watchdog probe. A single failed probe
 * (brief Wi-Fi hiccup) must NOT tear the tunnel down; only
 * [failureThreshold] consecutive failures trip it. Any successful probe
 * resets the count.
 */
class WatchdogPolicy(private val failureThreshold: Int) {

    private var consecutiveFailures = 0

    /** Records a successful probe; the failure count resets. */
    fun onSuccess() {
        consecutiveFailures = 0
    }

    /**
     * Records a failed probe. Returns true exactly when the consecutive
     * failure count reaches [failureThreshold] (the caller tears the tunnel
     * down and stops probing).
     */
    fun onFailure(): Boolean {
        consecutiveFailures += 1
        return consecutiveFailures >= failureThreshold
    }
}
