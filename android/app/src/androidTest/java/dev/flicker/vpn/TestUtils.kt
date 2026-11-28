// SPDX-License-Identifier: GPL-3.0-or-later
package dev.flicker.vpn

import android.view.View
import androidx.recyclerview.widget.RecyclerView
import androidx.test.espresso.NoMatchingViewException
import androidx.test.espresso.UiController
import androidx.test.espresso.ViewAction
import androidx.test.espresso.matcher.BoundedMatcher
import org.hamcrest.Description
import org.hamcrest.Matcher
import org.json.JSONArray
import org.json.JSONObject

/** Общие помощники instrumented-тестов (эмулятор x86_64, без нативного ядра). */

/** Ждать, пока [condition] станет true (опрос каждые 100 мс, не дольше timeout). */
fun waitFor(timeoutMs: Long, condition: () -> Boolean): ViewAction = object : ViewAction {
    override fun getConstraints(): Matcher<View> = org.hamcrest.Matchers.isA(View::class.java)
    override fun getDescription(): String = "wait up to ${timeoutMs}ms for condition"
    override fun perform(uiController: UiController, view: View) {
        val end = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < end) {
            try {
                if (condition()) return
            } catch (_: Throwable) {
                // условие ещё не выполнилось (вьюхи нет и т.п.) — продолжаем ждать
            }
            uiController.loopMainThreadForAtLeast(100)
        }
        throw AssertionError("condition not met within ${timeoutMs}ms")
    }
}

/** Матчер: элемент RecyclerView на позиции [position] удовлетворяет [itemMatcher]. */
fun atPosition(position: Int, itemMatcher: Matcher<View>): Matcher<View> =
    object : BoundedMatcher<View, RecyclerView>(RecyclerView::class.java) {
        override fun describeTo(description: Description) {
            description.appendText("at position $position: ")
            itemMatcher.describeTo(description)
        }

        override fun matchesSafely(rv: RecyclerView): Boolean {
            val vh = rv.findViewHolderForAdapterPosition(position) ?: return false
            return itemMatcher.matches(vh.itemView)
        }
    }

/** На эмуляторе без ядра MainActivity показывает диалог «ядро не загружено». */
fun dismissStartupDialogs() {
    try {
        androidx.test.espresso.Espresso.onView(
            androidx.test.espresso.matcher.ViewMatchers.withText(android.R.string.ok),
        ).perform(androidx.test.espresso.action.ViewActions.click())
    } catch (_: NoMatchingViewException) {
        // диалога нет — нормально
    } catch (_: RuntimeException) {
        // диалог есть, но клик не прошёл (например, поверх — системный
        // диалог разрешения; в CI он заранее выдан через pm grant)
    }
}

/** Минимальный JSON сервера для Repository.saveServers. */
fun serverJson(id: String, name: String, host: String, protocol: String): String =
    JSONObject().apply {
        put("id", id)
        put("name", name)
        put("host", host)
        put("port", 443)
        put("protocol", protocol)
        put("flag", "🌍")
        put("country", "")
        put("sub", true)
        put("demo", false)
    }.toString()

fun seedServers(vararg servers: String) {
    Repository.saveServers(JSONArray(servers.toList()).toString())
}
