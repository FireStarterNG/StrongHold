package org.stronghold.vault.ui

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

private val TacticalDarkColors = darkColorScheme(
    primary = Color(0xFF2EE59D),
    onPrimary = Color(0xFF041A11),
    primaryContainer = Color(0xFF0E3B29),
    onPrimaryContainer = Color(0xFFA7F5D3),
    secondary = Color(0xFF7AA2F7),
    onSecondary = Color(0xFF081633),
    secondaryContainer = Color(0xFF1D2C4D),
    onSecondaryContainer = Color(0xFFD6E3FF),
    tertiary = Color(0xFFFFB86C),
    background = Color(0xFF0B0F14),
    onBackground = Color(0xFFE6EDF3),
    surface = Color(0xFF131922),
    onSurface = Color(0xFFE6EDF3),
    surfaceVariant = Color(0xFF1C2430),
    onSurfaceVariant = Color(0xFF9BA7B4),
    error = Color(0xFFFF6B6B),
    onError = Color(0xFF290606)
)

@Composable
fun StrongHoldTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = TacticalDarkColors,
        content = content
    )
}
