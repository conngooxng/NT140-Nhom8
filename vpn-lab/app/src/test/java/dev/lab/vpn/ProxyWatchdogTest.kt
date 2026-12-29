package dev.lab.vpn

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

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
}
