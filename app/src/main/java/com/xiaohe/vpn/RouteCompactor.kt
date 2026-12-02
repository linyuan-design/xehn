package com.xiaohe.vpn

/**
 * IPv4 路由区间合并与 Binder 大小安全收敛器。
 *
 * 根因（2026-12-02 华为 P50 Pro / Android 12 真机日志）：
 * - API < 33 没有 `VpnService.Builder.excludeRoute`，实现「绕过大陆」只能把
 *   `cn-cidrs.txt`（~8000 条细碎 CIDR）取补集后全部塞进 `addRoute`。
 * - 完整补集可达 14,643 条路由，单条 RouteInfo 在 Binder Parcel 中约占 84 字节，
 *   总 Parcel 达 1,230,396 字节（1.17 MB），直接撞破 Android Binder 单次事务 1 MB 硬上限，
 *   导致 `VpnService.Builder.establish()` 抛出 `TransactionTooLargeException` 全部失败。
 *
 * 解决思路（绝对不误杀海外 IP）：
 * 1. 先规范掩码并合并重叠/相邻的 CN 区间；
 * 2. 若完整补集未超过 [MAX_COMPLEMENT_ROUTES]（4000 条 ≈ 336 KB），原样无损返回；
 * 3. 若超限，则只从已合并的 CN 区间里按覆盖 IP 数量从大到小**保留前 k 个最大块**，
 *    通过二分查找找到满足 `complement(topK).size <= maxRoutes` 的最大 k。
 *    因为保留集 ⊆ 原 CN 集，补集 ⊇ 原补集：所有海外 IP 100% 仍走隧道，绝无误放直连；
 *    而被舍弃的仅是占总地址空间 ~2% 的极细碎 /23–/24 大陆网段（它们只是改走隧道）。
 */
internal object RouteCompactor {

    /**
     * API < 33 `addRoute` 补集路由上限。
     * 4000 条 × ~84 B ≈ 336 KB，远低于 Android Binder 1 MB（1,048,576 B）上限，
     * 为 DNS 主机路由、IPv6、分应用列表及其他并发 Binder 事务留足 >65% 安全裕度。
     */
    const val MAX_COMPLEMENT_ROUTES = 4000

    /**
     * API >= 33 `excludeRoute` 安全上限，防止未来大陆路由表膨胀后同样撞破 Binder 1 MB 上限。
     */
    const val MAX_EXCLUDE_ROUTES = 6000

    data class ComplementResult(
        val routes: List<Pair<Int, Int>>,
        val totalExcludedRanges: Int,
        val keptExcludedRanges: Int,
        val coveredIpRatio: Double,
        val trimmed: Boolean,
    )

    data class ExcludeCapResult(
        val routes: List<Pair<Int, Int>>,
        val totalRanges: Int,
        val keptRanges: Int,
        val coveredIpRatio: Double,
        val trimmed: Boolean,
    )

    /** 规范掩码并合并重叠或首尾相邻的 IPv4 闭区间。 */
    fun mergeV4Ranges(cidrs: List<Pair<Int, Int>>): List<Pair<Long, Long>> {
        if (cidrs.isEmpty()) return emptyList()
        val ranges = ArrayList<Pair<Long, Long>>(cidrs.size)
        for ((net, rawLen) in cidrs) {
            val len = rawLen.coerceIn(0, 32)
            val mask = if (len == 0) 0L else (0xFFFFFFFFL shl (32 - len)) and 0xFFFFFFFFL
            val start = (net.toLong() and 0xFFFFFFFFL) and mask
            val size = if (len == 0) 0x100000000L else 1L shl (32 - len)
            ranges.add(start to (start + size - 1L))
        }
        ranges.sortBy { it.first }

        val merged = ArrayList<Pair<Long, Long>>(ranges.size)
        for (r in ranges) {
            val last = merged.lastOrNull()
            if (last != null && r.first <= last.second + 1L) {
                if (r.second > last.second) {
                    merged[merged.size - 1] = last.first to r.second
                }
            } else {
                merged.add(r)
            }
        }
        return merged
    }

    /** 计算已合并且有序不重叠的排除区间的 IPv4 补集（拆成最少 CIDR）。 */
    fun rangesComplementToCidrs(merged: List<Pair<Long, Long>>): List<Pair<Int, Int>> {
        val out = ArrayList<Pair<Int, Int>>()
        var cursor = 0L
        val end = 0xFFFFFFFFL
        for (r in merged) {
            if (r.first > cursor) {
                appendRangeAsCidrs(cursor, r.first - 1L, out)
            }
            if (r.second + 1L > cursor) {
                cursor = r.second + 1L
            }
            if (cursor > end) return out
        }
        if (cursor <= end) {
            appendRangeAsCidrs(cursor, end, out)
        }
        return out
    }

    /**
     * 计算补集路由并保证输出条数严格 <= [maxRoutes]。
     */
    fun complementV4Capped(
        excluded: List<Pair<Int, Int>>,
        maxRoutes: Int = MAX_COMPLEMENT_ROUTES,
    ): ComplementResult {
        if (excluded.isEmpty() || maxRoutes <= 0) {
            return ComplementResult(
                routes = listOf(0 to 0),
                totalExcludedRanges = 0,
                keptExcludedRanges = 0,
                coveredIpRatio = 1.0,
                trimmed = false,
            )
        }

        val merged = mergeV4Ranges(excluded)
        val full = rangesComplementToCidrs(merged)
        if (full.size <= maxRoutes) {
            return ComplementResult(
                routes = full,
                totalExcludedRanges = merged.size,
                keptExcludedRanges = merged.size,
                coveredIpRatio = 1.0,
                trimmed = false,
            )
        }

        // 按区间覆盖 IP 数量从大到小排序（同大小按起点升序，结果完全确定）。
        val bySizeDesc = merged.sortedWith(
            compareByDescending<Pair<Long, Long>> { it.second - it.first + 1L }
                .thenBy { it.first }
        )

        var totalIps = 0L
        for (r in bySizeDesc) totalIps += (r.second - r.first + 1L)

        var lo = 0
        var hi = bySizeDesc.size
        var bestK = 0
        var bestRoutes: List<Pair<Int, Int>> = listOf(0 to 0)

        while (lo <= hi) {
            val mid = (lo + hi) ushr 1
            val cand = bySizeDesc.subList(0, mid).sortedBy { it.first }
            val gaps = rangesComplementToCidrs(cand)
            if (gaps.size <= maxRoutes) {
                bestK = mid
                bestRoutes = gaps
                lo = mid + 1
            } else {
                hi = mid - 1
            }
        }

        var keptIps = 0L
        for (i in 0 until bestK) {
            val r = bySizeDesc[i]
            keptIps += (r.second - r.first + 1L)
        }
        val ratio = if (totalIps > 0L) keptIps.toDouble() / totalIps.toDouble() else 1.0

        return ComplementResult(
            routes = bestRoutes,
            totalExcludedRanges = merged.size,
            keptExcludedRanges = bestK,
            coveredIpRatio = ratio,
            trimmed = true,
        )
    }

    /**
     * API >= 33 `excludeRoute` 列表合并与上限保护：
     * 先合并相邻网段并重拆为最少 CIDR；若仍超过 [maxRoutes]，则按覆盖 IP 数量优先保留最大块。
     */
    fun capExcludedV4(
        excluded: List<Pair<Int, Int>>,
        maxRoutes: Int = MAX_EXCLUDE_ROUTES,
    ): ExcludeCapResult {
        if (excluded.isEmpty() || maxRoutes <= 0) {
            return ExcludeCapResult(emptyList(), 0, 0, 1.0, false)
        }
        val merged = mergeV4Ranges(excluded)
        val full = rangesToCidrs(merged)
        if (full.size <= maxRoutes) {
            return ExcludeCapResult(full, merged.size, merged.size, 1.0, false)
        }

        val bySizeDesc = merged.sortedWith(
            compareByDescending<Pair<Long, Long>> { it.second - it.first + 1L }
                .thenBy { it.first }
        )
        var totalIps = 0L
        for (r in bySizeDesc) totalIps += (r.second - r.first + 1L)

        val kept = ArrayList<Pair<Int, Int>>(maxRoutes)
        var keptRanges = 0
        var keptIps = 0L
        val scratch = ArrayList<Pair<Int, Int>>(16)
        for (r in bySizeDesc) {
            scratch.clear()
            appendRangeAsCidrs(r.first, r.second, scratch)
            if (kept.size + scratch.size > maxRoutes) continue
            kept.addAll(scratch)
            keptRanges++
            keptIps += (r.second - r.first + 1L)
            if (kept.size >= maxRoutes) break
        }
        val ratio = if (totalIps > 0L) keptIps.toDouble() / totalIps.toDouble() else 1.0
        return ExcludeCapResult(kept, merged.size, keptRanges, ratio, true)
    }

    private fun rangesToCidrs(ranges: List<Pair<Long, Long>>): List<Pair<Int, Int>> {
        val out = ArrayList<Pair<Int, Int>>(ranges.size)
        for (r in ranges) {
            appendRangeAsCidrs(r.first, r.second, out)
        }
        return out
    }

    /** 把闭区间拆成最少 CIDR：每次取「起点对齐且不越过终点」的最大块。 */
    private fun appendRangeAsCidrs(
        startIn: Long,
        endIn: Long,
        out: MutableList<Pair<Int, Int>>,
    ) {
        var start = startIn
        while (start <= endIn) {
            var alignBits = 0
            while (alignBits < 32 && (start and (1L shl alignBits)) == 0L) alignBits++
            var size = 1L shl alignBits
            while (size > endIn - start + 1L) size = size shr 1
            var prefix = 32
            var sz = size
            while (sz > 1L) {
                sz = sz shr 1
                prefix--
            }
            out.add(start.toInt() to prefix)
            start += size
        }
    }
}
