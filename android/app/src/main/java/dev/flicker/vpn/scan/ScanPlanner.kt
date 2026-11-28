// SPDX-License-Identifier: GPL-3.0-or-later
package dev.flicker.vpn.scan

/**
 * Чистая (без Android-зависимостей) логика скана серверов.
 *
 * ЗАЧЕМ ОТДЕЛЬНЫЙ МОДУЛЬ: в 4.12.1 порядок проверки, фильтры и итоги были
 * размазаны по MainActivity/Repository и не покрывались тестами — поэтому
 * «скан 120 секунд и слетел» никто не поймал до телефона. Здесь — только
 * детерминированные чистые функции, которые гоняются обычными JUnit-тестами
 * в CI (см. ScanPlannerTest).
 *
 * Порядок проверки (plan): встроенные узлы первыми (bootstrapRank),
 * затем живые по возрастанию пинга, затем непроверенные, затем мёртвые.
 * Мёртвые проверяются тоже — узел мог ожить, — но последними, чтобы
 * рабочий список не ждал их таймаутов.
 */
object ScanPlanner {

    /** Сколько узлов проверяем за один запуск скана. Остальные — честно вне скана. */
    const val MAX_NODES_PER_RUN = 300

    /** Сколько verdict-результатов копим перед записью в хранилище (см. Repository). */
    const val APPLY_BATCH_SIZE = 16

    /** Пауза между записями, даже если батч не набрался. */
    const val APPLY_FLUSH_MS = 750L

    /** Жёсткая страховка от вечного скана: останавливает старт новых узлов,
     *  но НЕ выбрасывает уже проверенные результаты (см. Repository). */
    const val SCAN_GUARD_TIMEOUT_MS = 600_000L

    data class Node(
        val id: String,
        val bootstrapRank: Int? = null,
        /** 1 — живой, 0 — мёртвый, -1 — не проверялся. */
        val alive: Int = -1,
        /** Задержка в мс; null — неизвестна. */
        val ping: Int? = null,
    )

    /**
     * Упорядочить узлы для проверки и обрезать до [MAX_NODES_PER_RUN].
     * Сортировка устойчивая: внутри одной группы сохраняется исходный порядок.
     */
    fun plan(nodes: List<Node>, maxNodes: Int = MAX_NODES_PER_RUN): List<Node> {
        val ordered = nodes.sortedWith(
            compareBy<Node> { n ->
                when {
                    n.bootstrapRank != null -> 0
                    n.alive == 1 -> 1
                    n.alive == -1 -> 2
                    else -> 3
                }
            }.thenBy { it.bootstrapRank ?: Int.MAX_VALUE }
                .thenBy { it.ping ?: Int.MAX_VALUE },
        )
        return ordered.take(maxNodes)
    }

    // ------------------------------------------------------------------
    // Фильтр и сортировка списка (использует ServerAdapter и тесты).
    // ------------------------------------------------------------------

    data class ListRow(
        val id: String,
        val name: String,
        val host: String,
        val protocolLabel: String,
        /** 1 — живой, 0 — мёртвый, -1 — не проверялся. */
        val alive: Int,
        /** Задержка в мс; null — неизвестна. */
        val ping: Int?,
    )

    /**
     * Текст + «только живые» + сортировка по задержке.
     * Сортировка по задержке: живые с пингом по возрастанию, затем живые
     * без пинга, затем непроверенные, затем мёртвые. Без сортировки —
     * исходный порядок списка.
     */
    fun filterSort(
        rows: List<ListRow>,
        query: String,
        aliveOnly: Boolean,
        sortByLatency: Boolean,
    ): List<ListRow> {
        val q = query.trim().lowercase()
        var out = rows
        if (aliveOnly) out = out.filter { it.alive == 1 }
        if (q.isNotEmpty()) {
            out = out.filter {
                it.name.lowercase().contains(q) ||
                    it.host.lowercase().contains(q) ||
                    it.protocolLabel.lowercase().contains(q)
            }
        }
        if (sortByLatency) {
            out = out.sortedWith(
                compareBy<ListRow> { r ->
                    when {
                        r.alive == 1 && r.ping != null -> 0
                        r.alive == 1 -> 1
                        r.alive == -1 -> 2
                        else -> 3
                    }
                }.thenBy { it.ping ?: Int.MAX_VALUE },
            )
        }
        return out
    }

    // ------------------------------------------------------------------
    // Итог скана — честный текст вместо молчаливого «слетел».
    // ------------------------------------------------------------------

    data class ScanSummary(
        val checked: Int,
        val alive: Int,
        val dead: Int,
        val total: Int,
        val elapsedMs: Long,
        /** true — скан остановлен досрочно (отмена / страховка по времени). */
        val partial: Boolean = false,
        /** true — остановка по страховке SCAN_GUARD_TIMEOUT_MS. */
        val timedOut: Boolean = false,
        /** Текст ошибки движка, если прогон прервался с ошибкой. */
        val error: String? = null,
    )

    fun formatSummary(s: ScanSummary): String {
        val seconds = (s.elapsedMs + 500L) / 1000L
        if (s.error != null) {
            return "Проверка прервана: ${s.error}. Проверено ${s.checked} из ${s.total}, " +
                "живых ${s.alive} — результаты сохранены."
        }
        if (s.alive == 0 && s.checked > 0 && !s.partial) {
            return "Живых узлов не найдено (проверено ${s.checked} за ${seconds} с) — " +
                "обновите подписки или добавьте свой сервер."
        }
        val base = if (s.partial) {
            val why = if (s.timedOut) "остановлено по таймауту" else "остановлено"
            "Проверка $why: проверено ${s.checked} из ${s.total}, живых ${s.alive}"
        } else {
            "Готово: живых ${s.alive} из ${s.checked} (за ${seconds} с)"
        }
        return if (s.checked < s.total) "$base — результаты сохранены." else "$base."
    }
}
