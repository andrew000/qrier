package io.github.qrier_dev.qrier.ui

import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter

/** Час і дата за поясом телефона (docs/plan-android-app.md, п. 1). Підставний пояс — для знімків екранів. */
object Clock {
    @Volatile
    var zone: ZoneId = ZoneId.systemDefault()

    private val TIME = DateTimeFormatter.ofPattern("dd.MM.yyyy HH:mm")
    private val DATE = DateTimeFormatter.ofPattern("dd.MM.yyyy")

    fun time(unix: ULong): String = TIME.format(Instant.ofEpochSecond(unix.toLong()).atZone(zone))

    fun date(unix: ULong): String = DATE.format(Instant.ofEpochSecond(unix.toLong()).atZone(zone))
}
