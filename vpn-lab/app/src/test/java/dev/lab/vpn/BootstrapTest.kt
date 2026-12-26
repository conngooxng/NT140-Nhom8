package dev.lab.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.fail
import org.junit.Test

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
}
