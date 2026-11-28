// SPDX-License-Identifier: GPL-3.0-or-later
package dev.flicker.vpn

import androidx.test.core.app.ActivityScenario
import androidx.test.espresso.Espresso
import androidx.test.espresso.Espresso.onView
import androidx.test.espresso.Espresso.openActionBarOverflowOrOptionsMenu
import androidx.test.espresso.action.ViewActions.click
import androidx.test.espresso.assertion.ViewAssertions.matches
import androidx.test.espresso.matcher.RootMatchers.isDialog
import androidx.test.espresso.matcher.ViewMatchers.isEnabled
import androidx.test.espresso.matcher.ViewMatchers.isDisplayed
import androidx.test.espresso.matcher.ViewMatchers.isRoot
import androidx.test.espresso.matcher.ViewMatchers.withId
import androidx.test.espresso.matcher.ViewMatchers.withText
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.hamcrest.Matchers.not
import org.junit.After
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * UI-тесты основных сценариев (4.12.2) на эмуляторе x86_64:
 * меню (пункты на месте, диалоги открываются), состояние «Подключение…»
 * (кнопка блокируется — защита от двойного тапа).
 *
 * Реальный туннель здесь НЕ проверяется (ядро arm64-only).
 */
@RunWith(AndroidJUnit4::class)
class MainFlowsTest {

    @Before
    fun setUp() {
        seedServers(serverJson("s1", "Alpha", "1.1.1.1", "vless"))
    }

    @After
    fun tearDown() {
        Repository.setUi { it.copy(probing = false, connecting = false, statusText = "") }
    }

    @Test
    fun menu_items_present_and_settings_opens() {
        ActivityScenario.launch(MainActivity::class.java).use {
            dismissStartupDialogs()
            openActionBarOverflowOrOptionsMenu(
                InstrumentationRegistry.getInstrumentation().targetContext,
            )
            onView(withText("Настройки")).check(matches(isDisplayed()))
            onView(withText("Обновить подписки")).check(matches(isDisplayed()))
            onView(withText("Подобрать обход DPI")).check(matches(isDisplayed()))
            onView(withText("Экстренно выключить VPN")).check(matches(isDisplayed()))
            onView(withText("Настройки")).perform(click())
            // Диалог настроек открылся (тот же заголовок, но уже в диалоге).
            onView(withText("Настройки")).inRoot(isDialog()).check(matches(isDisplayed()))
            Espresso.pressBack()
        }
    }

    @Test
    fun connecting_state_disables_connect_button() {
        ActivityScenario.launch(MainActivity::class.java).use {
            dismissStartupDialogs()
            Repository.setUi { it.copy(connecting = true) }
            // Кнопка заблокирована и показывает «Подключение…».
            onView(isRoot()).perform(
                waitFor(5_000) {
                    try {
                        onView(withId(R.id.btnConnect)).check(matches(not(isEnabled())))
                        true
                    } catch (_: Throwable) {
                        false
                    }
                },
            )
            onView(withId(R.id.btnConnect)).check(matches(withText("Подключение…")))
            Repository.setUi { it.copy(connecting = false) }
            onView(withId(R.id.btnConnect)).check(matches(isEnabled()))
            onView(withId(R.id.btnConnect)).check(matches(withText("Подключить")))
        }
    }

    @Test
    fun hard_stop_dialog_opens_and_cancels() {
        ActivityScenario.launch(MainActivity::class.java).use {
            dismissStartupDialogs()
            openActionBarOverflowOrOptionsMenu(
                InstrumentationRegistry.getInstrumentation().targetContext,
            )
            onView(withText("Экстренно выключить VPN")).perform(click())
            onView(withText("Экстренно выключить VPN")).inRoot(isDialog())
                .check(matches(isDisplayed()))
            onView(withText(android.R.string.cancel)).inRoot(isDialog()).perform(click())
        }
    }
}
