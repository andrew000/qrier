package io.github.qrier_dev.qrier.lint

import com.android.tools.lint.detector.api.Category
import com.android.tools.lint.detector.api.Detector
import com.android.tools.lint.detector.api.Implementation
import com.android.tools.lint.detector.api.Issue
import com.android.tools.lint.detector.api.JavaContext
import com.android.tools.lint.detector.api.Scope
import com.android.tools.lint.detector.api.Severity
import com.android.tools.lint.detector.api.SourceCodeScanner
import com.intellij.psi.PsiMethod
import org.jetbrains.uast.UCallExpression
import org.jetbrains.uast.UElement
import org.jetbrains.uast.UParameter
import org.jetbrains.uast.UReferenceExpression
import org.jetbrains.uast.UVariable

/**
 * Власні правила lint (docs/plan-android-app.md, п. 11):
 * - `QrierLogging` — у коді застосунку немає `android.util.Log`, `println`, `printStackTrace`, `System.out`/`err`:
 *   у logcat не має потрапляти нічого (тексти, `node_id`, адреси, PIN; розділ 14);
 * - `QrierSaveable` — немає `rememberSaveable` і `SavedStateHandle`: системний `Bundle` переживає процес (п. 7);
 * - `QrierSecureDialog` — кожен `Dialog`, `AlertDialog`, `Popup` має `SecureFlagPolicy.SecureOn` (п. 8);
 * - `QrierPinString` — PIN ніколи не `String`: змінна чи параметр типу `String`, у назві якого `pin`, — помилка (п. 3).
 */
class QrierDetectors : Detector(), SourceCodeScanner {
    override fun getApplicableMethodNames(): List<String> =
        (listOf("println", "print", "printStackTrace", "rememberSaveable", "Dialog", "AlertDialog", "Popup", "BasicAlertDialog") +
            LOG_METHODS).distinct()

    override fun getApplicableReferenceNames(): List<String> = listOf("out", "err", "SavedStateHandle")

    override fun getApplicableUastTypes(): List<Class<out UElement>> = listOf(UVariable::class.java, UParameter::class.java)

    override fun visitMethodCall(context: JavaContext, node: UCallExpression, method: PsiMethod) {
        val owner = method.containingClass?.qualifiedName ?: ""
        val name = method.name
        when {
            owner == "android.util.Log" && name in LOG_METHODS ->
                context.report(LOGGING, node, context.getLocation(node), "Журнал Android заборонено: у logcat не має потрапляти нічого")
            name in setOf("println", "print") && (owner.startsWith("kotlin.io") || owner == "java.io.PrintStream") ->
                context.report(LOGGING, node, context.getLocation(node), "Вивід у консоль заборонено")
            name == "printStackTrace" ->
                context.report(LOGGING, node, context.getLocation(node), "printStackTrace заборонено: стек іде в logcat")
            name == "rememberSaveable" ->
                context.report(SAVEABLE, node, context.getLocation(node), "rememberSaveable зберігає стан у системний Bundle; лише remember")
            name in setOf("Dialog", "AlertDialog", "Popup", "BasicAlertDialog") && isComposeWindow(owner) -> {
                val secure = node.valueArguments.any { it.sourcePsi?.text?.contains("SecureFlagPolicy.SecureOn") == true }
                if (!secure) {
                    context.report(SECURE_DIALOG, node, context.getLocation(node), "$name без SecureFlagPolicy.SecureOn: вікно діалогу без FLAG_SECURE")
                }
            }
        }
    }

    override fun visitReference(context: JavaContext, reference: UReferenceExpression, referenced: com.intellij.psi.PsiElement) {
        val qualified = (referenced as? com.intellij.psi.PsiField)?.containingClass?.qualifiedName
            ?: (referenced as? com.intellij.psi.PsiClass)?.qualifiedName
        when {
            qualified == "java.lang.System" && reference.resolvedName in setOf("out", "err") ->
                context.report(LOGGING, reference, context.getLocation(reference), "System.out і System.err заборонено")
            qualified == "androidx.lifecycle.SavedStateHandle" ->
                context.report(SAVEABLE, reference, context.getLocation(reference), "SavedStateHandle зберігає стан у системний Bundle")
        }
    }

    override fun createUastHandler(context: JavaContext) = object : com.android.tools.lint.client.api.UElementHandler() {
        // Параметр — теж UVariable: перевіряється лише в visitParameter, щоб не позначити двічі.
        override fun visitVariable(node: UVariable) {
            if (node !is UParameter) check(node)
        }
        override fun visitParameter(node: UParameter) = check(node)

        private fun check(node: UVariable) {
            val name = node.name ?: return
            if (PIN_NAME.containsMatchIn(name) && node.type.canonicalText == "java.lang.String") {
                val element: UElement = node
                context.report(PIN_STRING, element, context.getLocation(element), "PIN у String: лише ByteArray з панелі цифр, що затирається")
            }
        }
    }

    private fun isComposeWindow(owner: String): Boolean =
        owner.startsWith("androidx.compose.ui.window") || owner.startsWith("androidx.compose.material3")

    companion object {
        private val LOG_METHODS = listOf("v", "d", "i", "w", "e", "wtf", "println")
        private val PIN_NAME = Regex("(?i)(^pin|pin$|Pin[A-Z]|pin[A-Z_])")
        private val IMPLEMENTATION = Implementation(QrierDetectors::class.java, Scope.JAVA_FILE_SCOPE)

        val LOGGING: Issue = Issue.create(
            "QrierLogging", "Журнал і консоль заборонені",
            "У logcat не має потрапляти нічого: ні текстів, ні node_id, ні адрес, ні PIN (docs/plan-android-app.md, розділ 14).",
            Category.SECURITY, 10, Severity.ERROR, IMPLEMENTATION,
        )
        val SAVEABLE: Issue = Issue.create(
            "QrierSaveable", "Стан у системному Bundle",
            "rememberSaveable і SavedStateHandle кладуть стан у Bundle, який система може тримати після смерті процесу (п. 7).",
            Category.SECURITY, 10, Severity.ERROR, IMPLEMENTATION,
        )
        val SECURE_DIALOG: Issue = Issue.create(
            "QrierSecureDialog", "Діалог без FLAG_SECURE",
            "Кожен Dialog, AlertDialog і Popup має SecureFlagPolicy.SecureOn (п. 8).",
            Category.SECURITY, 10, Severity.ERROR, IMPLEMENTATION,
        )
        val PIN_STRING: Issue = Issue.create(
            "QrierPinString", "PIN у String",
            "PIN — лише ByteArray з панелі цифр: String не затирається й живе в купі JVM (п. 3).",
            Category.SECURITY, 10, Severity.ERROR, IMPLEMENTATION,
        )
    }
}
