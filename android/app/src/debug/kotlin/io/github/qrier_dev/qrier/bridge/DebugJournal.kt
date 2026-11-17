package io.github.qrier_dev.qrier.bridge

import io.github.qrier_dev.qrier.ffi.QrierNode

/**
 * Вимикач «Зберігати журнал діагностики між запусками» — лише debug-збірка (відповідь власника 7 до плану `ffi`).
 * Прив'язки debug генеруються з бібліотеки з фічею `debug-diagnostics`; у release ні цього файла, ні методів
 * містка немає (`src/release/.../DebugJournal.kt` повертає `null`).
 */
fun persistentJournal(node: QrierNode): PersistentJournal = object : PersistentJournal {
    override fun enabled(): Boolean = node.diagnosticsPersistent()

    override fun setEnabled(enabled: Boolean) = node.setDiagnosticsPersistent(enabled)
}
