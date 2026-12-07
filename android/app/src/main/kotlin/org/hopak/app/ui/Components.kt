package org.hopak.app.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import org.hopak.app.ui.theme.HopakColors
import org.hopak.app.vpn.HopakVpnService
import java.util.Locale

@Composable
fun SectionCard(
    title: String,
    modifier: Modifier = Modifier,
    subtitle: String? = null,
    trailingBadge: (@Composable () -> Unit)? = null,
    footer: String? = null,
    content: @Composable ColumnScope.() -> Unit,
) {
    Column(modifier = modifier.fillMaxWidth()) {
        Card(
            shape = RoundedCornerShape(18.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            elevation = CardDefaults.cardElevation(defaultElevation = 1.dp),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(18.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = title,
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.SemiBold,
                        )
                        if (subtitle != null) {
                            Text(
                                text = subtitle,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                    if (trailingBadge != null) {
                        Spacer(Modifier.width(8.dp))
                        trailingBadge()
                    }
                }
                HorizontalDivider(color = MaterialTheme.colorScheme.surfaceVariant)
                content()
            }
        }
        if (footer != null) {
            Spacer(Modifier.height(6.dp))
            Text(
                text = footer,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(horizontal = 6.dp),
            )
        }
    }
}

@Composable
fun KeyValueRow(
    label: String,
    value: String,
    mono: Boolean = false,
    secondary: String? = null,
    stacked: Boolean = false,
) {
    if (stacked) {
        Column(verticalArrangement = Arrangement.spacedBy(4.dp), modifier = Modifier.fillMaxWidth()) {
            Text(
                text = label,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Text(
                text = value,
                style = MaterialTheme.typography.bodyMedium,
                fontFamily = if (mono) FontFamily.Monospace else FontFamily.Default,
                fontWeight = FontWeight.Medium,
            )
            if (secondary != null) {
                Text(
                    text = secondary,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    } else {
        Column(verticalArrangement = Arrangement.spacedBy(2.dp), modifier = Modifier.fillMaxWidth()) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.Top,
            ) {
                Text(
                    text = label,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.weight(0.42f),
                )
                Spacer(Modifier.width(12.dp))
                Text(
                    text = value,
                    style = MaterialTheme.typography.bodyMedium,
                    fontFamily = if (mono) FontFamily.Monospace else FontFamily.Default,
                    fontWeight = FontWeight.Medium,
                    textAlign = TextAlign.End,
                    modifier = Modifier.weight(0.58f),
                )
            }
            if (secondary != null) {
                Text(
                    text = secondary,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    textAlign = TextAlign.End,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        }
    }
}

@Composable
fun TunnelStatusPill(phase: HopakVpnService.TunnelPhase, backend: String?) {
    val (dotColor, label) = when (phase) {
        HopakVpnService.TunnelPhase.CONNECTED -> {
            val proto = if (backend == "wireguard") "WireGuard" else "QUIC PQC"
            HopakColors.PositiveFill to "Connected · $proto"
        }
        HopakVpnService.TunnelPhase.CONNECTING -> HopakColors.CautionFill to "Connecting…"
        HopakVpnService.TunnelPhase.DISCONNECTING -> HopakColors.CautionFill to "Disconnecting…"
        HopakVpnService.TunnelPhase.DISCONNECTED -> MaterialTheme.colorScheme.outline to "Disconnected"
    }

    Surface(
        shape = RoundedCornerShape(999.dp),
        color = MaterialTheme.colorScheme.surfaceVariant,
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Box(
                modifier = Modifier
                    .size(10.dp)
                    .clip(CircleShape)
                    .background(dotColor),
            )
            Text(
                text = label,
                style = MaterialTheme.typography.labelMedium,
                fontWeight = FontWeight.SemiBold,
            )
        }
    }
}

@Composable
fun TagBadge(text: String, containerColor: Color, contentColor: Color = Color.White) {
    Surface(
        shape = RoundedCornerShape(8.dp),
        color = containerColor,
    ) {
        Text(
            text = text,
            color = contentColor,
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.SemiBold,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
        )
    }
}

object Formatters {
    fun bytesBinary(bytes: Long): String {
        if (bytes < 1024L) return "$bytes B"
        val kib = bytes / 1024.0
        if (kib < 1024.0) return String.format(Locale.US, "%.1f KiB", kib)
        val mib = kib / 1024.0
        if (mib < 1024.0) return String.format(Locale.US, "%.2f MiB", mib)
        val gib = mib / 1024.0
        return String.format(Locale.US, "%.2f GiB", gib)
    }

    fun ageShort(seconds: Long): String = when {
        seconds < 60L -> "$seconds s ago"
        seconds < 3600L -> "${seconds / 60L} min ago"
        else -> "${seconds / 3600L} h ago"
    }

    fun durationShort(seconds: Long): String {
        val s = seconds.coerceAtLeast(0L)
        return when {
            s < 60L -> "${s}s"
            s < 3600L -> "${s / 60L}m ${s % 60L}s"
            else -> "${s / 3600L}h ${(s % 3600L) / 60L}m"
        }
    }
}

@Composable
fun HopakLogoBadge(
    size: Dp = 36.dp,
    modifier: Modifier = Modifier,
) {
    Canvas(modifier = modifier.size(size)) {
        val s = this.size.minDimension / 1024f
        fun poly(vararg pts: Pair<Float, Float>): Path = Path().apply {
            pts.forEachIndexed { idx, (x, y) ->
                if (idx == 0) moveTo(x * s, y * s) else lineTo(x * s, y * s)
            }
            close()
        }

        drawRoundRect(
            brush = Brush.linearGradient(
                colors = listOf(Color(0xFF162852), Color(0xFF0B1530), Color(0xFF060B19)),
                start = Offset(160f * s, 64f * s),
                end = Offset(864f * s, 960f * s),
            ),
            cornerRadius = CornerRadius(224f * s, 224f * s),
        )
        drawRoundRect(
            color = Color(0x3D7AA2F7),
            cornerRadius = CornerRadius(216f * s, 216f * s),
            style = Stroke(width = (16f * s).coerceAtLeast(1f)),
        )

        val shieldBrush = Brush.verticalGradient(
            colors = listOf(Color(0xC293C5FD), Color(0xC21D4ED8)),
            startY = 144f * s,
            endY = 880f * s,
        )
        drawPath(
            poly(356f to 300f, 512f to 144f, 668f to 300f, 612f to 356f, 512f to 256f, 412f to 356f),
            brush = shieldBrush,
        )
        drawPath(
            poly(356f to 724f, 512f to 880f, 668f to 724f, 612f to 668f, 512f to 768f, 412f to 668f),
            brush = shieldBrush,
        )

        val wingBrush = Brush.verticalGradient(
            colors = listOf(Color(0xFFE0F2FE), Color(0xFF4CC3FA), Color(0xFF2563EB)),
            startY = 188f * s,
            endY = 836f * s,
        )
        val leftPts = arrayOf(
            192f to 298f, 302f to 188f, 302f to 366f, 391f to 455f,
            334f to 512f, 391f to 569f, 302f to 658f, 302f to 836f, 192f to 726f,
        )
        val rightPts = leftPts.map { (x, y) -> (1024f - x) to y }.toTypedArray()
        drawPath(poly(*leftPts), brush = wingBrush)
        drawPath(poly(*rightPts), brush = wingBrush)

        drawPath(
            poly(512f to 380f, 644f to 512f, 512f to 644f, 380f to 512f),
            brush = Brush.linearGradient(
                colors = listOf(Color(0xFFFFE4B5), Color(0xFFF9843B), Color(0xFFD94E14)),
                start = Offset(400f * s, 400f * s),
                end = Offset(624f * s, 624f * s),
            ),
        )
        drawPath(
            poly(512f to 466f, 558f to 512f, 512f to 558f, 466f to 512f),
            color = Color(0xFFFFF7ED),
        )
    }
}
