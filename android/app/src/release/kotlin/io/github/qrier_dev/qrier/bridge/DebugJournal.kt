package io.github.qrier_dev.qrier.bridge

import io.github.qrier_dev.qrier.ffi.QrierNode

/** Release-збірка: журналу між запусками немає ні тут, ні в бібліотеці (ADR-0090). */
@Suppress("UNUSED_PARAMETER")
fun persistentJournal(node: QrierNode): PersistentJournal? = null
