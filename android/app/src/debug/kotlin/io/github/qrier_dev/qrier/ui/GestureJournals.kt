package io.github.qrier_dev.qrier.ui

import android.os.SystemClock

/**
 * Скільки записів тримає журнал жесту. Система дає до ~120 подій прогресу на секунду жесту; 20 000 записів —
 * кілька хвилин повторних спроб разом із тим, що було перед ними (до ~8 МБ у пам'яті debug-збірки).
 */
private const val GESTURE_RING = 20_000

/**
 * Debug-збірка: журнал жесту «назад» у пам'яті процесу ([GestureJournal]). Час — мілісекунди від запуску
 * процесу (`SystemClock.uptimeMillis`), щоб було видно проміжки між подіями.
 */
val gestureJournal: GestureJournal? = object : GestureJournal {
    private val ring = ArrayDeque<String>()

    override fun note(line: () -> String) {
        val entry = "${SystemClock.uptimeMillis()}\t${line()}"
        synchronized(ring) {
            if (ring.size == GESTURE_RING) ring.removeFirst()
            ring.addLast(entry)
        }
    }

    override fun lines(): List<String> = synchronized(ring) { ring.toList() }

    override fun clear() = synchronized(ring) { ring.clear() }
}
