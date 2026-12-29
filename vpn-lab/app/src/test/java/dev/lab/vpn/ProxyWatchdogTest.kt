package dev.lab.vpn

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.ServerSocket
import java.net.Socket

class ProxyWatchdogTest {

    @Test
    fun `triggers exactly at the failure threshold`() {
        val policy = WatchdogPolicy(failureThreshold = 3)
        assertFalse(policy.onFailure())
        assertFalse(policy.onFailure())
        assertTrue(policy.onFailure())
    }

    @Test
    fun `success resets the failure count`() {
        val policy = WatchdogPolicy(failureThreshold = 3)
        assertFalse(policy.onFailure())
        assertFalse(policy.onFailure())
        policy.onSuccess()
        assertFalse(policy.onFailure())
        assertFalse(policy.onFailure())
    }

    @Test
    fun `watchdog starts only for KILL_SWITCH`() {
        assertTrue(ProxyWatchdog.shouldStart(Scenario.KILL_SWITCH))
        assertFalse(ProxyWatchdog.shouldStart(Scenario.CLOUD))
        assertFalse(ProxyWatchdog.shouldStart(Scenario.BASELINE))
    }

    @Test
    fun `probe succeeds against a live target`() {
        ServerSocket(0).use { server ->
            val accepter = Thread { server.accept().close() }.also { it.start() }
            Socket().use { socket ->
                assertTrue(ProxyWatchdog.probe(socket, "127.0.0.1", server.localPort, 500) { true })
            }
            accepter.join(1000)
        }
    }

    @Test
    fun `probe counts a refused target as failure`() {
        val server = ServerSocket(0)
        val port = server.localPort
        server.close()
        Socket().use { socket ->
            assertFalse(ProxyWatchdog.probe(socket, "127.0.0.1", port, 500) { true })
        }
    }

    @Test
    fun `probe never connects when protect fails`() {
        // An unprotected probe would enter the TUN and pile sessions onto
        // tun2socks — protect() refusing must abort the probe BEFORE connect.
        ServerSocket(0).use { server ->
            Socket().use { socket ->
                assertFalse(ProxyWatchdog.probe(socket, "127.0.0.1", server.localPort, 500) { false })
                assertFalse("probe connected despite failed protect", socket.isConnected)
            }
        }
    }
}
