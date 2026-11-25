package io.github.qrier_dev.qrier.ui

/**
 * Журнал жесту «назад» — лише debug-збірка (завдання власника 2026-11-19, знахідка №14): що бачив `ScreenHost`
 * на кожній події жесту. Власник відтворює ваду на телефоні й надсилає файл діагностики, де цей журнал іде
 * окремим розділом.
 *
 * Вміст — лише назви видів екранів (`Settings`, `Conversation`), числа й прапорці: ні `node_id`, ні текстів,
 * ні PIN. Журнал живе в пам'яті процесу, очищається на блокуванні й знищенні профілю.
 *
 * Реалізація — у `src/debug/.../ui/GestureJournals.kt`; у release [gestureJournal] — `null`, і рядки навіть
 * не складаються ([GestureJournal.note] бере лямбду).
 */
interface GestureJournal {
    /** Додає запис; [line] викликається лише тут, тож у release рядок не будується. */
    fun note(line: () -> String)

    /** Записи від найстаршого. */
    fun lines(): List<String>

    fun clear()
}
