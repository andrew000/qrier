package io.github.qrier_dev.qrier.ui

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.PathBuilder
import androidx.compose.ui.graphics.vector.path
import androidx.compose.ui.unit.dp

/**
 * Власні значки лінією 2 dp у полі 24 × 24 — без бібліотеки значків (нових залежностей немає). Колір задає
 * `Icon(tint = …)`.
 */
object QIcons {
    private fun icon(name: String, fill: Boolean = false, block: PathBuilder.() -> Unit): ImageVector =
        ImageVector.Builder(name, 24.dp, 24.dp, 24f, 24f).apply {
            if (fill) {
                path(fill = SolidColor(Color.Black), pathBuilder = block)
            } else {
                path(
                    stroke = SolidColor(Color.Black),
                    strokeLineWidth = 2f,
                    strokeLineCap = StrokeCap.Round,
                    strokeLineJoin = StrokeJoin.Round,
                    pathBuilder = block,
                )
            }
        }.build()

    val Back = icon("back") {
        moveTo(19f, 12f); lineTo(5f, 12f)
        moveTo(11f, 6f); lineTo(5f, 12f); lineTo(11f, 18f)
    }

    val More = icon("more", fill = true) {
        for (y in listOf(5f, 12f, 19f)) {
            moveTo(12f, y - 2f)
            arcToRelative(2f, 2f, 0f, true, true, 0f, 4f)
            arcToRelative(2f, 2f, 0f, true, true, 0f, -4f)
            close()
        }
    }

    val Add = icon("add") {
        moveTo(12f, 5f); lineTo(12f, 19f)
        moveTo(5f, 12f); lineTo(19f, 12f)
    }

    val Send = icon("send", fill = true) {
        moveTo(3.4f, 20.4f); lineTo(20.9f, 12.9f)
        curveTo(21.7f, 12.5f, 21.7f, 11.5f, 20.9f, 11.1f)
        lineTo(3.4f, 3.6f)
        curveTo(2.7f, 3.3f, 2f, 3.8f, 2f, 4.5f)
        lineTo(2f, 9.1f)
        curveTo(2f, 9.6f, 2.4f, 10f, 2.9f, 10.1f)
        lineTo(14f, 12f)
        lineTo(2.9f, 13.9f)
        curveTo(2.4f, 14f, 2f, 14.4f, 2f, 14.9f)
        lineTo(2f, 19.5f)
        curveTo(2f, 20.2f, 2.7f, 20.7f, 3.4f, 20.4f)
        close()
    }

    val Lock = icon("lock") {
        moveTo(6f, 11f); lineTo(18f, 11f); lineTo(18f, 20f); lineTo(6f, 20f); close()
        moveTo(8f, 11f); lineTo(8f, 8f)
        arcToRelative(4f, 4f, 0f, false, true, 8f, 0f)
        lineTo(16f, 11f)
    }

    val Card = icon("card") {
        moveTo(3f, 6f); lineTo(21f, 6f); lineTo(21f, 18f); lineTo(3f, 18f); close()
        moveTo(7f, 10f); lineTo(11f, 10f)
        moveTo(7f, 14f); lineTo(15f, 14f)
    }

    val Settings = icon("settings") {
        moveTo(12f, 9f)
        arcToRelative(3f, 3f, 0f, true, true, 0f, 6f)
        arcToRelative(3f, 3f, 0f, true, true, 0f, -6f)
        close()
        for (step in 0 until 8) {
            val angle = Math.toRadians(step * 45.0)
            val x1 = 12f + 6f * kotlin.math.cos(angle).toFloat()
            val y1 = 12f + 6f * kotlin.math.sin(angle).toFloat()
            val x2 = 12f + 9f * kotlin.math.cos(angle).toFloat()
            val y2 = 12f + 9f * kotlin.math.sin(angle).toFloat()
            moveTo(x1, y1); lineTo(x2, y2)
        }
    }

    val Person = icon("person") {
        moveTo(12f, 4f)
        arcToRelative(4f, 4f, 0f, true, true, 0f, 8f)
        arcToRelative(4f, 4f, 0f, true, true, 0f, -8f)
        close()
        moveTo(4f, 20f)
        curveTo(4f, 16f, 8f, 14f, 12f, 14f)
        curveTo(16f, 14f, 20f, 16f, 20f, 20f)
    }

    val Inbox = icon("inbox") {
        moveTo(4f, 13f); lineTo(4f, 19f); lineTo(20f, 19f); lineTo(20f, 13f)
        lineTo(17f, 5f); lineTo(7f, 5f); close()
        moveTo(4f, 13f); lineTo(9f, 13f); lineTo(10f, 15f); lineTo(14f, 15f); lineTo(15f, 13f); lineTo(20f, 13f)
    }

    val Chat = icon("chat") {
        moveTo(4f, 5f); lineTo(20f, 5f); lineTo(20f, 16f); lineTo(9f, 16f); lineTo(5f, 20f); lineTo(5f, 16f)
        lineTo(4f, 16f); close()
    }

    val Check = icon("check") {
        moveTo(4f, 12.5f); lineTo(9f, 17.5f); lineTo(20f, 6.5f)
    }

    val DoubleCheck = icon("doubleCheck") {
        moveTo(1.5f, 12.5f); lineTo(6.5f, 17.5f); lineTo(17.5f, 6.5f)
        moveTo(11.5f, 16.5f); lineTo(12.5f, 17.5f); lineTo(23f, 6.5f)
    }

    val Clock = icon("clock") {
        moveTo(12f, 3.5f)
        arcToRelative(8.5f, 8.5f, 0f, true, true, 0f, 17f)
        arcToRelative(8.5f, 8.5f, 0f, true, true, 0f, -17f)
        close()
        moveTo(12f, 7.5f); lineTo(12f, 12f); lineTo(15f, 14f)
    }

    val Expired = icon("expired") {
        moveTo(12f, 3.5f)
        arcToRelative(8.5f, 8.5f, 0f, true, true, 0f, 17f)
        arcToRelative(8.5f, 8.5f, 0f, true, true, 0f, -17f)
        close()
        moveTo(6f, 18f); lineTo(18f, 6f)
    }

    val Shield = icon("shield") {
        moveTo(12f, 3f); lineTo(19f, 6f); lineTo(19f, 11f)
        curveTo(19f, 15.5f, 16f, 19f, 12f, 21f)
        curveTo(8f, 19f, 5f, 15.5f, 5f, 11f)
        lineTo(5f, 6f); close()
        moveTo(9f, 12f); lineTo(11.2f, 14.2f); lineTo(15.5f, 9.8f)
    }

    val Document = icon("document") {
        moveTo(6f, 3f); lineTo(14f, 3f); lineTo(19f, 8f); lineTo(19f, 21f); lineTo(6f, 21f); close()
        moveTo(14f, 3f); lineTo(14f, 8f); lineTo(19f, 8f)
        moveTo(9f, 13f); lineTo(16f, 13f)
        moveTo(9f, 17f); lineTo(16f, 17f)
    }

    val Backspace = icon("backspace") {
        moveTo(8f, 5f); lineTo(21f, 5f); lineTo(21f, 19f); lineTo(8f, 19f); lineTo(2f, 12f); close()
        moveTo(11f, 9f); lineTo(17f, 15f)
        moveTo(17f, 9f); lineTo(11f, 15f)
    }

    val Done = icon("done") {
        moveTo(5f, 12.5f); lineTo(10f, 17.5f); lineTo(19f, 7.5f)
    }

    val Wifi = icon("wifi") {
        moveTo(2f, 9f); arcToRelative(14f, 14f, 0f, false, true, 20f, 0f)
        moveTo(5f, 12.5f); arcToRelative(9.5f, 9.5f, 0f, false, true, 14f, 0f)
        moveTo(8.5f, 16f); arcToRelative(5f, 5f, 0f, false, true, 7f, 0f)
        moveTo(12f, 20f); lineTo(12.01f, 20f)
    }

    val Bell = icon("bell") {
        moveTo(6f, 8f); arcToRelative(6f, 6f, 0f, false, true, 12f, 0f)
        curveTo(18f, 15f, 21f, 17f, 21f, 17f); lineTo(3f, 17f)
        curveTo(3f, 17f, 6f, 15f, 6f, 8f)
        moveTo(10.3f, 21f); arcToRelative(1.94f, 1.94f, 0f, false, false, 3.4f, 0f)
    }

    val Info = icon("info") {
        moveTo(12f, 2f); arcToRelative(10f, 10f, 0f, true, true, 0f, 20f); arcToRelative(10f, 10f, 0f, true, true, 0f, -20f)
        moveTo(12f, 16f); lineTo(12f, 12f)
        moveTo(12f, 8f); lineTo(12.01f, 8f)
    }
}
