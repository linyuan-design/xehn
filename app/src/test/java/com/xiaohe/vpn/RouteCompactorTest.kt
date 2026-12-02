package com.xiaohe.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RouteCompactorTest {

    private fun ip(s: String): Int {
        val p = s.split('.').map { it.toInt() }
        return (p[0] shl 24) or (p[1] shl 16) or (p[2] shl 8) or p[3]
    }

    private fun containsIp(cidrs: List<Pair<Int, Int>>, target: Int): Boolean {
        val t = target.toLong() and 0xFFFFFFFFL
        for ((net, len) in cidrs) {
            val mask = if (len == 0) 0L else (0xFFFFFFFFL shl (32 - len)) and 0xFFFFFFFFL
            val start = (net.toLong() and 0xFFFFFFFFL) and mask
            val size = if (len == 0) 0x100000000L else 1L shl (32 - len)
            if (t in start until (start + size)) return true
        }
        return false
    }

    @Test
    fun smallExclusionListIsExactComplement() {
        // 10.0.0.0/8 excluded; 10.1.2.3 should NOT be in complement, 8.8.8.8 MUST be in complement
        val cn = listOf(ip("10.0.0.0") to 8)
        val res = RouteCompactor.complementV4Capped(cn, maxRoutes = 100)
        assertFalse(res.trimmed)
        assertEquals(1.0, res.coveredIpRatio, 1e-9)
        assertFalse(containsIp(res.routes, ip("10.1.2.3")))
        assertTrue(containsIp(res.routes, ip("8.8.8.8")))
        assertTrue(containsIp(res.routes, ip("1.1.1.1")))
    }

    @Test
    fun hugeFragmentedExclusionListRespectsCapAndNeverDropsForeignIps() {
        // Build a large CN block (/10) plus 6000 tiny fragmented /24 blocks across 100.x.x.0/24
        val list = mutableListOf<Pair<Int, Int>>()
        list.add(ip("114.0.0.0") to 10) // 4,194,304 IPs (huge CN block)
        for (i in 0 until 6000) {
            // Spaced by 2 /24s so they don't merge, generating >12000 complement CIDRs if uncapped
            val idx = i * 2
            val b2 = (idx shr 8) and 0xFF
            val b3 = idx and 0xFF
            val addr = (40 shl 24) or (b2 shl 16) or (b3 shl 8)
            list.add(addr to 24)
        }

        val cap = 500
        val res = RouteCompactor.complementV4Capped(list, maxRoutes = cap)
        assertTrue("Expected trimming when uncapped complement exceeds $cap", res.trimmed)
        assertTrue("Complement route count ${res.routes.size} must be <= $cap", res.routes.size <= cap)
        assertTrue("Huge /10 CN block must be kept direct", !containsIp(res.routes, ip("114.10.20.30")))
        assertTrue("High CN IP coverage expected (>70%)", res.coveredIpRatio > 0.70)

        // Foreign IPs (including gaps between fragmented /24s) MUST ALWAYS stay inside tunnel complement
        assertTrue(containsIp(res.routes, ip("8.8.8.8")))
        assertTrue(containsIp(res.routes, ip("1.1.1.1")))
        assertTrue(containsIp(res.routes, ip("40.0.1.5")))
        assertTrue(containsIp(res.routes, ip("40.5.3.9")))
    }

    @Test
    fun excludeCapRespectsMaxRoutes() {
        val list = mutableListOf<Pair<Int, Int>>()
        list.add(ip("114.0.0.0") to 10)
        for (i in 0 until 8000) {
            val idx = i * 2
            val addr = (40 shl 24) or (((idx shr 8) and 0xFF) shl 16) or ((idx and 0xFF) shl 8)
            list.add(addr to 24)
        }
        val res = RouteCompactor.capExcludedV4(list, maxRoutes = 1000)
        assertTrue(res.trimmed)
        assertTrue(res.routes.size <= 1000)
        assertTrue(containsIp(res.routes, ip("114.10.20.30")))
    }
}
