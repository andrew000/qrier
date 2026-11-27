package io.github.qrier_dev.qrier.ui

import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter

/** Час і дата за поясом телефона (docs/plan-android-app.md, п. 1). Підставний пояс — для знімків екранів. */
object Clock {
    @Volatile
    var zone: ZoneId = ZoneId.systemDefault()

    private val TIME = DateTimeFormatter.ofPattern("dd.MM.yyyy HH:mm")
    private val SECONDS = DateTimeFormatter.ofPattern("dd.MM.yyyy HH:mm:ss")
    private val DATE = DateTimeFormatter.ofPattern("dd.MM.yyyy")
    private val HM = DateTimeFormatter.ofPattern("HH:mm")
    private val DM = DateTimeFormatter.ofPattern("dd.MM")

    /** Поточний час, секунди Unix; підставний — для знімків екранів. */
    @Volatile
    var now: () -> Long = { Instant.now().epochSecond }

    fun time(unix: ULong): String = TIME.format(Instant.ofEpochSecond(unix.toLong()).atZone(zone))

    /** З секундами — журнал діагностики (знахідка №26): події однієї хвилини мають іти в порядку. */
    fun seconds(unix: ULong): String = SECONDS.format(Instant.ofEpochSecond(unix.toLong()).atZone(zone))

    fun date(unix: ULong): String = DATE.format(Instant.ofEpochSecond(unix.toLong()).atZone(zone))

    /** Лише години й хвилини — у бульбашці повідомлення. */
    fun hm(unix: ULong): String = HM.format(Instant.ofEpochSecond(unix.toLong()).atZone(zone))

    /** Коротко для переліку: сьогодні — `HH:mm`, цього року — `dd.MM`, інакше — `dd.MM.yyyy`. */
    fun short(unix: ULong): String {
        val at = Instant.ofEpochSecond(unix.toLong()).atZone(zone)
        val today = Instant.ofEpochSecond(now()).atZone(zone)
        return when {
            at.toLocalDate() == today.toLocalDate() -> HM.format(at)
            at.year == today.year -> DM.format(at)
            else -> DATE.format(at)
        }
    }
}
