package io.github.qrier_dev.qrier.ui

import android.os.SystemClock

/** Скільки записів тримає журнал жесту. */
private const val GESTURE_RING = 600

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
