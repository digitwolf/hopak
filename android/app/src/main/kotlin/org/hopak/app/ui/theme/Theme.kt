package org.hopak.app.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

/**
 * Hopak Material 3 color palette matching `ios/Sources/Hopak/App/Theme.swift`:
 * WCAG AA >= 4.5:1 contrast across light and dark modes for outdoor/cockpit tablet legibility.
 */
object HopakColors {
    val AccentLight = Color(0xFF007A8A)
    val AccentDark = Color(0xFF3DD1E0)
    val AccentProminentFill = Color(0xFF007A8A)
    val PositiveFill = Color(0xFF248A3D)
    val CautionFill = Color(0xFFC93400)
    val DangerFill = Color(0xFFB3261E)
}

private val LightPalette = lightColorScheme(
    primary = HopakColors.AccentLight,
    onPrimary = Color.White,
    primaryContainer = Color(0xFFCFF4F9),
    onPrimaryContainer = Color(0xFF002025),
    secondary = Color(0xFF3F6369),
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFC2E8EE),
    onSecondaryContainer = Color(0xFF001F24),
    background = Color(0xFFF5FAFB),
    onBackground = Color(0xFF171D1E),
    surface = Color.White,
    onSurface = Color(0xFF171D1E),
    surfaceVariant = Color(0xFFE6EFF1),
    onSurfaceVariant = Color(0xFF3F484A),
    outline = Color(0xFF6F797B),
)

private val DarkPalette = darkColorScheme(
    primary = HopakColors.AccentDark,
    onPrimary = Color(0xFF00363E),
    primaryContainer = Color(0xFF004F5A),
    onPrimaryContainer = Color(0xFFA6EEFA),
    secondary = Color(0xFFA6CBD2),
    onSecondary = Color(0xFF0D343A),
    secondaryContainer = Color(0xFF274B51),
    onSecondaryContainer = Color(0xFFC2E8EE),
    background = Color(0xFF0E1416),
    onBackground = Color(0xFFDEE3E5),
    surface = Color(0xFF151D1F),
    onSurface = Color(0xFFDEE3E5),
    surfaceVariant = Color(0xFF222D30),
    onSurfaceVariant = Color(0xFFBFC8CA),
    outline = Color(0xFF899295),
)

@Composable
fun HopakTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit,
) {
    MaterialTheme(
        colorScheme = if (darkTheme) DarkPalette else LightPalette,
        content = content,
    )
}
