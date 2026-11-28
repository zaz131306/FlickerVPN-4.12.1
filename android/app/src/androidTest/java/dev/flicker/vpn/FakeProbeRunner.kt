// SPDX-License-Identifier: GPL-3.0-or-later
package dev.flicker.vpn

import org.json.JSONArray
import org.json.JSONObject

/**
 * Подставной раннер проб для instrumented-тестов на эмуляторе x86_64,
 * где libflickerbox.so нет (ядро только arm64).
 *
 * Имитирует двухфазный протокол Repository.probeAll:
 *  - фаза 1 (в opts есть skipHttp): вердикт по TCP-доступности;
 *  - фаза 2: итоговый вердикт (живой + latencyMs, или мёртвый + причина).
 *
 * Вердикты задаются заранее по id узла — детерминированно, без сети.
 */
class FakeProbeRunner(
    private val verdicts: Map<String, Verdict>,
    /** Если true — эмитит один вердикт фазы 1 и ждёт cancel() (тест отмены). */
    private val blockUntilCancel: Boolean = false,
) : Repository.ProbeRunner {

    data class Verdict(
        val tcpAlive: Boolean,
        val finalAlive: Boolean,
        val latencyMs: Int = -1,
        val errClass: String = "",
        val error: String = "",
    )

    @Volatile
    private var cancelled = false

    override fun run(
        specsJson: String,
        optsJson: String,
        onStage: (String) -> Unit,
        onDone: (String) -> Unit,
    ): Boolean {
        val phase1 = optsJson.contains("skipHttp")
        val ids = try {
            val arr = JSONArray(specsJson)
            (0 until arr.length()).mapNotNull {
                arr.optJSONObject(it)?.optString("id")?.takeIf { s -> s.isNotEmpty() }
            }
        } catch (e: Exception) {
            emptyList()
        }
        if (blockUntilCancel) {
            // Один вердикт фазы 1 (мёртвый узел — он применяется сразу),
            // затем ждём отмены: onDone придёт только после cancel().
            val first = ids.firstOrNull()
            if (first != null) {
                onStage(doneJson(first, ok = false, latencyMs = -1, errClass = "timeout", error = "TCP timeout"))
            }
            Thread {
                val deadline = System.currentTimeMillis() + 30_000
                while (!cancelled && System.currentTimeMillis() < deadline) {
                    Thread.sleep(50)
                }
                onDone(JSONObject().apply { put("cancelled", cancelled) }.toString())
            }.start()
            return true
        }
        for (id in ids) {
            val v = verdicts[id] ?: continue
            if (phase1) {
                onStage(
                    doneJson(
                        id, ok = v.tcpAlive, latencyMs = -1,
                        errClass = if (v.tcpAlive) "" else "timeout",
                        error = if (v.tcpAlive) "" else "TCP timeout",
                    ),
                )
            } else {
                onStage(doneJson(id, ok = v.finalAlive, latencyMs = v.latencyMs, errClass = v.errClass, error = v.error))
            }
        }
        onDone(
            JSONObject().apply {
                put("total", ids.size)
                put("cancelled", false)
                put("elapsedMs", 0)
            }.toString(),
        )
        return true
    }

    override fun cancel() {
        cancelled = true
    }

    private fun doneJson(
        id: String,
        ok: Boolean,
        latencyMs: Int,
        errClass: String,
        error: String,
    ): String = JSONObject().apply {
        put("id", id)
        put("stage", "done")
        put("ok", ok)
        put("fatal", !ok)
        put("latencyMs", latencyMs)
        put("tcpMs", if (ok) 42 else -1)
        put("errClass", errClass)
        put("error", error)
    }.toString()
}
