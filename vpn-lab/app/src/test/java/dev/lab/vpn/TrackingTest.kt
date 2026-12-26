package dev.lab.vpn

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TrackingTest {

    private fun attrs() = Tracking.DeviceAttrs(
        manufacturer = "OnePlus",
        model = "CPH2513",
        osVersion = "14",
        apiLevel = 34,
        language = "en-US",
        timezone = "Asia/Ho_Chi_Minh",
        screen = "1080x2400",
    )

    @Test fun `report includes attributes and adid`() {
        val j = Tracking.buildReportJson("abc", attrs())
        assertTrue(j.contains("\"adid\":\"abc\""))
        assertTrue(j.contains("\"make\":\"OnePlus\""))
        assertTrue(j.contains("\"osv\":\"14\""))
    }

    @Test fun `report omits adid when null`() {
        val j = Tracking.buildReportJson(null, attrs())
        assertFalse(j.contains("adid"))
        assertTrue(j.contains("\"model\":\"CPH2513\""))
    }

    @Test fun `report includes all attribute keys`() {
        val j = Tracking.buildReportJson(null, attrs())
        assertTrue(j.contains("\"make\":\"OnePlus\""))
        assertTrue(j.contains("\"model\":\"CPH2513\""))
        assertTrue(j.contains("\"osv\":\"14\""))
        assertTrue(j.contains("\"api\":34"))
        assertTrue(j.contains("\"lang\":\"en-US\""))
        assertTrue(j.contains("\"tz\":\"Asia/Ho_Chi_Minh\""))
        assertTrue(j.contains("\"screen\":\"1080x2400\""))
    }

    @Test fun `report escapes quotes and backslashes in values`() {
        val a = attrs().copy(manufacturer = "A\"B\\C")
        val j = Tracking.buildReportJson(null, a)
        assertTrue(j.contains("\"make\":\"A\\\"B\\\\C\""))
    }
}
