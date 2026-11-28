// SPDX-License-Identifier: GPL-3.0-or-later
package dev.flicker.vpn.scan

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Регрессия 4.12.2: порядок скана, фильтр/сортировка списка и честный итог —
 * то, что в 4.12.1 ломалось только на телефоне и никем не проверялось.
 * Чистые функции ScanPlanner, без Android-зависимостей.
 */
class ScanPlannerTest {

    // ---- plan: порядок проверки --------------------------------------

    @Test
    fun plan_bootstrap_first_then_alive_then_unknown_then_dead() {
        val nodes = listOf(
            ScanPlanner.Node("dead", alive = 0, ping = 50),
            ScanPlanner.Node("unknown", alive = -1),
            ScanPlanner.Node("alive-slow", alive = 1, ping = 900),
            ScanPlanner.Node("boot", bootstrapRank = 0, alive = -1),
            ScanPlanner.Node("alive-fast", alive = 1, ping = 80),
            ScanPlanner.Node("boot2", bootstrapRank = 1, alive = 0),
        )
        val ids = ScanPlanner.plan(nodes).map { it.id }
        assertEquals(
            listOf("boot", "boot2", "alive-fast", "alive-slow", "unknown", "dead"),
            ids,
        )
    }

    @Test
    fun plan_cap_keeps_priority_order() {
        val nodes = (0 until 10).map {
            ScanPlanner.Node("n$it", alive = 1, ping = 100 + it)
        } + listOf(ScanPlanner.Node("boot", bootstrapRank = 0))
        val ids = ScanPlanner.plan(nodes, maxNodes = 3).map { it.id }
        assertEquals(listOf("boot", "n0", "n1"), ids)
    }

    @Test
    fun plan_empty_is_empty() {
        assertTrue(ScanPlanner.plan(emptyList()).isEmpty())
    }

    @Test
    fun plan_default_cap_is_300() {
        assertEquals(300, ScanPlanner.MAX_NODES_PER_RUN)
        val nodes = (0 until 400).map { ScanPlanner.Node("n$it", alive = -1) }
        assertEquals(300, ScanPlanner.plan(nodes).size)
    }

    // ---- filterSort ----------------------------------------------------

    private fun rows() = listOf(
        ScanPlanner.ListRow("a", "Alpha", "1.1.1.1", "vless", 1, 120),
        ScanPlanner.ListRow("b", "Beta", "2.2.2.2", "hy2", 0, null),
        ScanPlanner.ListRow("c", "Gamma", "3.3.3.3", "trojan", -1, null),
        ScanPlanner.ListRow("d", "Delta", "4.4.4.4", "vless", 1, 80),
        ScanPlanner.ListRow("e", "Epsilon", "5.5.5.5", "hy2", 1, null),
    )

    @Test
    fun filter_aliveOnly_keeps_only_alive() {
        val ids = ScanPlanner.filterSort(rows(), "", aliveOnly = true, sortByLatency = false)
            .map { it.id }
        assertEquals(listOf("a", "d", "e"), ids)
    }

    @Test
    fun filter_query_matches_name_host_protocol() {
        assertEquals(
            listOf("a", "d"),
            ScanPlanner.filterSort(rows(), "vless", false, false).map { it.id },
        )
        assertEquals(
            listOf("b"),
            ScanPlanner.filterSort(rows(), "2.2.2", false, false).map { it.id },
        )
        assertEquals(
            listOf("c"),
            ScanPlanner.filterSort(rows(), "GAMMA", false, false).map { it.id },
        )
    }

    @Test
    fun filter_aliveOnly_and_query_combine() {
        assertEquals(
            listOf("a", "d"),
            ScanPlanner.filterSort(rows(), "vless", aliveOnly = true, sortByLatency = false)
                .map { it.id },
        )
    }

    @Test
    fun sort_by_latency_alive_with_ping_first() {
        val ids = ScanPlanner.filterSort(rows(), "", aliveOnly = false, sortByLatency = true)
            .map { it.id }
        // живые с пингом по возрастанию, живые без пинга, непроверенные, мёртвые
        assertEquals(listOf("d", "a", "e", "c", "b"), ids)
    }

    @Test
    fun sort_by_latency_combines_with_aliveOnly() {
        val ids = ScanPlanner.filterSort(rows(), "", aliveOnly = true, sortByLatency = true)
            .map { it.id }
        assertEquals(listOf("d", "a", "e"), ids)
    }

    @Test
    fun filter_no_match_is_empty_not_crash() {
        assertTrue(
            ScanPlanner.filterSort(rows(), "zzz-no-such", false, false).isEmpty(),
        )
    }

    // ---- formatSummary: честный итог -----------------------------------

    @Test
    fun summary_complete_with_alive() {
        val text = ScanPlanner.formatSummary(
            ScanPlanner.ScanSummary(checked = 200, alive = 12, dead = 188, total = 200, elapsedMs = 45_000),
        )
        assertEquals("Готово: живых 12 из 200 (за 45 с).", text)
    }

    @Test
    fun summary_complete_no_alive_is_honest_empty_state() {
        val text = ScanPlanner.formatSummary(
            ScanPlanner.ScanSummary(checked = 200, alive = 0, dead = 200, total = 200, elapsedMs = 30_000),
        )
        assertTrue(text.startsWith("Живых узлов не найдено"))
        assertTrue(text.contains("обновите подписки"))
    }

    @Test
    fun summary_partial_keeps_results() {
        val text = ScanPlanner.formatSummary(
            ScanPlanner.ScanSummary(
                checked = 87, alive = 5, dead = 82, total = 200,
                elapsedMs = 600_000, partial = true, timedOut = true,
            ),
        )
        assertTrue(text.contains("87 из 200"))
        assertTrue(text.contains("живых 5"))
        assertTrue(text.contains("результаты сохранены"))
    }

    @Test
    fun summary_error_reports_partial_counts() {
        val text = ScanPlanner.formatSummary(
            ScanPlanner.ScanSummary(
                checked = 10, alive = 2, dead = 8, total = 50,
                elapsedMs = 5_000, error = "ядро не ответило",
            ),
        )
        assertTrue(text.contains("ядро не ответило"))
        assertTrue(text.contains("Проверено 10 из 50"))
        assertTrue(text.contains("живых 2"))
    }
}
