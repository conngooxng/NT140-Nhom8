package dev.lab.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class OvpnAuditTest {

    private val BAD_OVPN = """client
dev tun
remote vpn.lab.test 1194 udp
cipher none
auth-user-pass
comp-lzo
ns-cert-type server
"""

    private val GOOD_OVPN = """client
dev tun
remote vpn.lab.test 1194 udp
data-ciphers AES-256-GCM
auth-user-pass
cert client.crt
key client.key
tls-crypt-v2 client.tls
verify-x509-name 'CN=vpn.lab.test' name
remote-cert-tls server
"""

    @Test fun `bad config flags every category`() {
        val r = OvpnAudit.audit(BAD_OVPN)
        assertTrue(r.insecureCipher.contains("cipher none (no encryption)"))
        assertTrue(r.weakAuth)
        assertTrue(r.deprecated.containsAll(listOf("comp-lzo", "ns-cert-type")))
        assertTrue(r.missingHardening.size == 2)
    }

    @Test fun `good config flags nothing`() {
        val r = OvpnAudit.audit(GOOD_OVPN)
        assertTrue(r.insecureCipher.isEmpty())
        assertFalse(r.weakAuth)
        assertTrue(r.deprecated.isEmpty())
        assertTrue(r.missingHardening.isEmpty())
    }

    @Test fun `empty input produces empty report`() {
        val r = OvpnAudit.audit("")
        assertEquals(0, r.unknownLines)
        assertTrue(r.insecureCipher.size == 1) // missing cipher rule fires
    }

    @Test fun `unknown directives are counted not crashed`() {
        val r = OvpnAudit.audit("client\nfrobnicate 42\n")
        assertEquals(1, r.unknownLines)
    }
}
