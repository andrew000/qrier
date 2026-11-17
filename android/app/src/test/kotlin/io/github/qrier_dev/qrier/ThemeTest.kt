package io.github.qrier_dev.qrier

import androidx.compose.ui.graphics.Color
import io.github.qrier_dev.qrier.ui.avatarColor
import io.github.qrier_dev.qrier.ui.initials
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * Той самий контакт — той самий колір і ті самі ініціали, що на десктопі (`crates/qrier-desktop/src/ui/theme.rs`,
 * `avatar_color`: сума байтів рядка hex за модулем 7; `format.rs`, `initials`).
 */
class ThemeTest {
    @Test
    fun `avatar colour follows the desktop formula`() {
        // 'a' = 97; 64 × 97 = 6208; 6208 mod 7 = 6 → сьомий колір набору.
        assertEquals(Color(0xFFE07AB4), avatarColor("aa".repeat(32)))
        // '0' = 48; 64 × 48 = 3072; 3072 mod 7 = 6.
        assertEquals(Color(0xFFE07AB4), avatarColor("00".repeat(32)))
        // "b" = 98; 64 × 98 = 6272; 6272 mod 7 = 0 → перший колір.
        assertEquals(Color(0xFFE17176), avatarColor("bb".repeat(32)))
    }

    @Test
    fun `initials take the first character of the first two words`() {
        assertEquals("О", initials("Оля"))
        assertEquals("CM", initials("cobalt meadow"))
        assertEquals("ОП", initials("  оля   петренко  третє"))
        // Символ поза базовою площиною — цілий, не половина сурогатної пари.
        assertEquals("😀Б", initials("😀 брат"))
        assertEquals("", initials(""))
    }
}
