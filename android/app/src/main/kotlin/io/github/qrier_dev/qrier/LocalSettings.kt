package io.github.qrier_dev.qrier

import java.io.File

/**
 * Налаштування поза профілем: лише вимикачі блокування (відповідь власника 6). Файл у `noBackupFilesDir`, два
 * числа; `SharedPreferences` застосунок не використовує (docs/plan-android-app.md, п. 9). Ні даних профілю, ні
 * сліду, чи профіль існує.
 */
class LocalSettings(private val file: File) {
    var lockOnScreenOff: Boolean = false
        private set
    var autolockMinutes: Int = 0
        private set

    init {
        val values = runCatching { file.readText().trim().split(" ") }.getOrNull()
        if (values != null && values.size == 2) {
            lockOnScreenOff = values[0] == "1"
            autolockMinutes = values[1].toIntOrNull()?.takeIf { it in ALLOWED } ?: 0
        }
    }

    fun setLockOnScreenOff(enabled: Boolean) {
        lockOnScreenOff = enabled
        save()
    }

    fun setAutolockMinutes(minutes: Int) {
        require(minutes in ALLOWED)
        autolockMinutes = minutes
        save()
    }

    private fun save() {
        file.writeText("${if (lockOnScreenOff) 1 else 0} $autolockMinutes")
    }

    companion object {
        val ALLOWED = setOf(0, 5, 15, 60)
    }
}
