package io.github.qrier_dev.qrier.ui

/**
 * Екрани застосунку (docs/plan-android-app.md, п. 1). Навігація — власний стек у [AppModel], без
 * navigation-compose (відповідь власника 2): на блокуванні стек стає одним екраном розблокування, і стан
 * навігації не потрапляє в системний `Bundle`.
 *
 * `node` у параметрах — `node_id` hex: лише в пам'яті процесу, ніколи не зберігається.
 */
sealed interface Screen {
    data object Intro : Screen
    data object Create : Screen
    data object Unlock : Screen
    data object Conversations : Screen
    data class Conversation(val node: String) : Screen
    data object MyCard : Screen
    data object AddContact : Screen
    data object Requests : Screen
    data class Request(val node: String) : Screen
    data class Label(val node: String) : Screen

    /** Підтвердження видалення контакта утриманням (ADR-0105). */
    data class DeleteContact(val node: String) : Screen
    data object Settings : Screen
    data class ExtraPin(val nuke: Boolean) : Screen

    /** «Змінити PIN» відкритого профілю (ADR-0101): поточний PIN, новий двічі. */
    data object ChangePin : Screen

    /** Довідка «Відповідальність людини» (ADR-0098): однакова в обох профілях. */
    data object Responsibility : Screen
    data object Diagnostics : Screen
    data object Nearby : Screen

    /** Пояснення перед системним запитом дозволу (ADR-0097). */
    data class Permission(val kind: PermissionKind) : Screen
    data object Licenses : Screen
    data object About : Screen
}

/** Стек екранів: чисті переходи, як `state.rs` десктопа. Корінь не знімається. */
data class ScreenStack(val screens: List<Screen>) {
    init {
        require(screens.isNotEmpty())
    }

    val top: Screen get() = screens.last()

    fun push(screen: Screen): ScreenStack =
        if (top == screen) this else ScreenStack(screens + screen)

    /** Назад; `null` — уже корінь (системна дія «Назад» тоді закриває активність). */
    fun pop(): ScreenStack? = if (screens.size > 1) ScreenStack(screens.dropLast(1)) else null

    /** Замінює верхній екран. */
    fun replace(screen: Screen): ScreenStack = ScreenStack(screens.dropLast(1) + screen)

    companion object {
        fun of(screen: Screen) = ScreenStack(listOf(screen))
    }
}
