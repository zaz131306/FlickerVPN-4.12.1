// SPDX-License-Identifier: GPL-3.0-or-later
package dev.flicker.vpn

import androidx.test.core.app.ActivityScenario
import androidx.test.espresso.Espresso.onView
import androidx.test.espresso.action.ViewActions.click
import androidx.test.espresso.assertion.ViewAssertions.matches
import androidx.test.espresso.matcher.ViewMatchers.hasDescendant
import androidx.test.espresso.matcher.ViewMatchers.isDisplayed
import androidx.test.espresso.matcher.ViewMatchers.isRoot
import androidx.test.espresso.matcher.ViewMatchers.withId
import androidx.test.espresso.matcher.ViewMatchers.withText
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.hamcrest.Matchers.not
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * UI-тесты переработанного скана (4.12.2) на эмуляторе x86_64.
 *
 * Реальный туннель здесь НЕ проверяется (ядро arm64-only) — только
 * скан и список через подставной ProbeRunner: зелёный/мёртвый статус,
 * фильтр «только живые», сортировка по задержке, отмена с сохранением
 * частичных результатов.
 */
@RunWith(AndroidJUnit4::class)
class ScanUiTest {

    private val verdicts = mapOf(
        "s1" to FakeProbeRunner.Verdict(tcpAlive = true, finalAlive = true, latencyMs = 120),
        "s2" to FakeProbeRunner.Verdict(tcpAlive = true, finalAlive = true, latencyMs = 80),
        "s3" to FakeProbeRunner.Verdict(tcpAlive = false, finalAlive = false, errClass = "timeout", error = "TCP timeout"),
        "s4" to FakeProbeRunner.Verdict(tcpAlive = false, finalAlive = false, errClass = "refused", error = "connection refused"),
        "s5" to FakeProbeRunner.Verdict(tcpAlive = true, finalAlive = true, latencyMs = 300),
        // TCP живой, но трафик не идёт — умирает только во второй фазе.
        "s6" to FakeProbeRunner.Verdict(tcpAlive = true, finalAlive = false, errClass = "no-egress", error = "no egress"),
    )

    @Before
    fun setUp() {
        seedServers(
            serverJson("s1", "Alpha", "1.1.1.1", "vless"),
            serverJson("s2", "Beta", "2.2.2.2", "vless"),
            serverJson("s3", "Gamma", "3.3.3.3", "trojan"),
            serverJson("s4", "Delta", "4.4.4.4", "vmess"),
            serverJson("s5", "Epsilon", "5.5.5.5", "hysteria2"),
            serverJson("s6", "Zeta", "6.6.6.6", "vless"),
        )
        Repository.probeRunnerOverride = FakeProbeRunner(verdicts)
    }

    @After
    fun tearDown() {
        Repository.probeRunnerOverride = null
        Repository.setUi { it.copy(probing = false, connecting = false, statusText = "") }
    }

    @Test
    fun scan_shows_green_dead_filters_and_sorts() {
        ActivityScenario.launch(MainActivity::class.java).use {
            dismissStartupDialogs()

            onView(withId(R.id.btnProbe)).perform(click())
            onView(isRoot()).perform(waitFor(15_000) { !Repository.ui.value.probing })

            // Зелёные — с задержкой, мёртвые — с пометкой.
            onView(withId(R.id.serverList)).check(matches(hasDescendant(withText("120 ms"))))
            onView(withId(R.id.serverList)).check(matches(hasDescendant(withText("80 ms"))))
            onView(withId(R.id.serverList)).check(matches(hasDescendant(withText("мёртв"))))

            // Фильтр «только живые»: мёртвые исчезают, живые остаются.
            onView(withId(R.id.cbAliveOnly)).perform(click())
            onView(withId(R.id.serverList)).check(matches(not(hasDescendant(withText("мёртв")))))
            onView(withId(R.id.serverList)).check(matches(hasDescendant(withText("80 ms"))))

            // Сортировка по задержке: первая строка — самый быстрый узел.
            onView(withId(R.id.btnSortLatency)).perform(click())
            onView(isRoot()).perform(
                waitFor(5_000) {
                    try {
                        onView(withId(R.id.serverList)).check(
                            matches(atPosition(0, hasDescendant(withText("80 ms")))),
                        )
                        true
                    } catch (_: Throwable) {
                        false
                    }
                },
            )

            // Снять фильтр — мёртвые вернулись.
            onView(withId(R.id.cbAliveOnly)).perform(click())
            onView(withId(R.id.serverList)).check(matches(hasDescendant(withText("мёртв"))))
        }
    }

    @Test
    fun cancel_keeps_partial_results() {
        Repository.probeRunnerOverride = FakeProbeRunner(verdicts, blockUntilCancel = true)
        ActivityScenario.launch(MainActivity::class.java).use {
            dismissStartupDialogs()

            onView(withId(R.id.btnProbe)).perform(click())

            // Кнопка стала «Отмена» — скан реально идёт.
            onView(isRoot()).perform(
                waitFor(10_000) {
                    try {
                        onView(withText("Отмена")).check(matches(isDisplayed()))
                        true
                    } catch (_: Throwable) {
                        false
                    }
                },
            )

            // Отмена — и кнопка вернулась в «Проверить».
            onView(withId(R.id.btnProbe)).perform(click())
            onView(isRoot()).perform(waitFor(10_000) { !Repository.ui.value.probing })
            onView(withId(R.id.btnProbe)).check(matches(withText("Проверить")))

            // Частичный результат сохранён: первый узел помечен мёртвым
            // (вердикт фазы 1 применился сразу, а не выброшен при отмене).
            onView(withId(R.id.serverList)).check(matches(hasDescendant(withText("мёртв"))))
        }
    }

    @Test
    fun empty_state_is_honest_when_no_live_nodes() {
        // Все узлы мёртвые — список не «слетает», а показывает честный итог.
        val allDead = verdicts.mapValues {
            FakeProbeRunner.Verdict(tcpAlive = false, finalAlive = false, errClass = "timeout", error = "TCP timeout")
        }
        Repository.probeRunnerOverride = FakeProbeRunner(allDead)
        ActivityScenario.launch(MainActivity::class.java).use {
            dismissStartupDialogs()
            onView(withId(R.id.btnProbe)).perform(click())
            onView(isRoot()).perform(waitFor(15_000) { !Repository.ui.value.probing })
            // Все шесть помечены мёртвыми — ни один не потерялся.
            val rows = Repository.servers.value
            assertEquals(6, rows.size)
            assertTrue("не все узлы помечены мёртвыми: $rows", rows.all { it.alive == 0 })
            // Фильтр «только живые» даёт честную пустоту, а не падение.
            onView(withId(R.id.cbAliveOnly)).perform(click())
            onView(withId(R.id.emptyHint)).check(matches(isDisplayed()))
        }
    }
}
