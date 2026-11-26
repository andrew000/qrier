package io.github.qrier_dev.qrier.ui

import io.github.qrier_dev.qrier.ffi.ProfileSizeChoice

/** Те, що робить лише активність: файли через SAF, локальні вимикачі, вихід із застосунку. */
interface Platform {
    fun finish() {}
    fun saveCard(days: UInt) {}
    fun pickCard() {}
    fun saveDiagnostics() {}
    fun setLockOnScreenOff(enabled: Boolean) {}
    fun setAutolockMinutes(minutes: Int) {}
    fun setPersistentJournal(enabled: Boolean) {}
    fun requestPermission(kind: PermissionKind) {}
    fun openSystemSettings() {}
}

/**
 * Дії екранів над [AppModel]: те саме з'єднання в активності й у тестах взаємодії (`InputRaceTest`), тож
 * тести натискають ті самі кнопки, що й людина.
 */
class ModelActions(private val model: AppModel, private val platform: Platform = object : Platform {}) : Actions {
    override fun open(screen: Screen) = model.open(screen)
    override fun back() {
        if (!model.back()) platform.finish()
    }
    override fun arrived(screen: Screen) = model.arrived(screen)
    override fun startCreatePin(size: ProfileSizeChoice) = model.startCreatePin(size)
    override fun submitPin(pin: ByteArray) = model.submitPin(pin)
    override fun confirmPin() = model.confirmPin()
    override fun unlock(pin: ByteArray) {
        model.unlock(pin)
    }
    override fun lock() {
        model.lock()
    }
    override fun nuke() {
        model.nuke()
    }
    override fun saveCard(days: UInt) = platform.saveCard(days)
    override fun pickCard() = platform.pickCard()
    override fun addContact(mutual: Boolean, label: String) {
        model.addContact(mutual, label)
    }
    override fun setLabel(node: String, label: String) {
        model.setLabel(node, label)
    }
    override fun deleteContact(node: String) {
        model.deleteContact(node)
    }
    override fun verify(node: String) {
        model.verify(node)
    }
    override fun send(node: String, text: String) {
        model.send(node, text)
    }
    override fun accept(node: String) {
        model.accept(node)
    }
    override fun decline(node: String) {
        model.decline(node)
    }
    override fun benchFingerprint() = model.benchFingerprint()
    override fun setPassive(passive: Boolean) {
        model.setPassive(passive)
    }
    override fun saveDiagnostics() = platform.saveDiagnostics()
    override fun setLockOnScreenOff(enabled: Boolean) = platform.setLockOnScreenOff(enabled)
    override fun setAutolockMinutes(minutes: Int) = platform.setAutolockMinutes(minutes)
    override fun setPersistentJournal(enabled: Boolean) = platform.setPersistentJournal(enabled)
    override fun dismissMessage() = model.dismissMessage()
    override fun refresh() {
        model.refresh()
    }
    override fun requestPermission(kind: PermissionKind) = platform.requestPermission(kind)
    override fun permissionDone(kind: PermissionKind) = model.permissionDone(kind)
    override fun openSystemSettings() = platform.openSystemSettings()
}
