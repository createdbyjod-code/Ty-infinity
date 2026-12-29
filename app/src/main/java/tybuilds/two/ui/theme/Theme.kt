package tybuilds.two.ui.theme

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

object TyPalette {
    val CyanAccent = Color(0xFF22D3EE)
    val CyanDeep = Color(0xFF0891B2)
    val MintPass = Color(0xFF34D399)
    val MintPassDark = Color(0xFF059669)
    val AmberWarn = Color(0xFFFBBF24)
    val AmberWarnDark = Color(0xFFD97706)
    val CrimsonHit = Color(0xFFFB7185)
    val CrimsonHitDark = Color(0xFFE11D48)
    val SlateMuted = Color(0xFF64748B)
    val BorderDark = Color(0xFF1F2D3D)
    val BorderLight = Color(0xFFD7E0EA)
    val ObsidianBg = Color(0xFF070B10)
    val ObsidianCard = Color(0xFF0F1620)
    val ObsidianCardHigh = Color(0xFF16202E)
}

private val TyDarkColors = darkColorScheme(
    primary = Color(0xFF22D3EE),
    onPrimary = Color(0xFF002127),
    primaryContainer = Color(0xFF0D2E3A),
    onPrimaryContainer = Color(0xFFA5F3FC),
    secondary = Color(0xFFFBBF24),
    onSecondary = Color(0xFF2A1800),
    secondaryContainer = Color(0xFF2E2208),
    onSecondaryContainer = Color(0xFFFDE68A),
    tertiary = Color(0xFF34D399),
    onTertiary = Color(0xFF002617),
    tertiaryContainer = Color(0xFF092A1E),
    onTertiaryContainer = Color(0xFFA7F3D0),
    error = Color(0xFFFB7185),
    onError = Color(0xFF3A0010),
    errorContainer = Color(0xFF34101A),
    onErrorContainer = Color(0xFFFECDD3),
    background = Color(0xFF070B10),
    onBackground = Color(0xFFE8EEF5),
    surface = Color(0xFF070B10),
    onSurface = Color(0xFFE8EEF5),
    surfaceVariant = Color(0xFF16202E),
    onSurfaceVariant = Color(0xFF93A4B8),
    outline = Color(0xFF33475E),
    outlineVariant = Color(0xFF1F2D3D),
    surfaceContainerLowest = Color(0xFF070B10),
    surfaceContainerLow = Color(0xFF0C121A),
    surfaceContainer = Color(0xFF0F1620),
    surfaceContainerHigh = Color(0xFF16202E),
    surfaceContainerHighest = Color(0xFF1E2B3C),
)

private val TyLightColors = lightColorScheme(
    primary = Color(0xFF0284C7),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFE0F2FE),
    onPrimaryContainer = Color(0xFF0C4A6E),
    secondary = Color(0xFFD97706),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFFEF3C7),
    onSecondaryContainer = Color(0xFF78350F),
    tertiary = Color(0xFF059669),
    onTertiary = Color(0xFFFFFFFF),
    tertiaryContainer = Color(0xFFD1FAE5),
    onTertiaryContainer = Color(0xFF064E3B),
    error = Color(0xFFE11D48),
    onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFFFFE4E6),
    onErrorContainer = Color(0xFF881337),
    background = Color(0xFFF2F6FA),
    onBackground = Color(0xFF0F172A),
    surface = Color(0xFFF2F6FA),
    onSurface = Color(0xFF0F172A),
    surfaceVariant = Color(0xFFE2E8F0),
    onSurfaceVariant = Color(0xFF475569),
    outline = Color(0xFF94A3B8),
    outlineVariant = Color(0xFFD7E0EA),
    surfaceContainerLowest = Color(0xFFF2F6FA),
    surfaceContainerLow = Color(0xFFFFFFFF),
    surfaceContainer = Color(0xFFFFFFFF),
    surfaceContainerHigh = Color(0xFFEFF4F9),
    surfaceContainerHighest = Color(0xFFE2E8F0),
)

private val TyShapes = Shapes(
    extraSmall = RoundedCornerShape(6.dp),
    small = RoundedCornerShape(10.dp),
    medium = RoundedCornerShape(14.dp),
    large = RoundedCornerShape(18.dp),
    extraLarge = RoundedCornerShape(24.dp),
)

private val TyBaseTypo = Typography()

private val TyTypography = Typography(
    displaySmall = TyBaseTypo.displaySmall.copy(fontWeight = FontWeight.Bold, letterSpacing = (-0.6).sp),
    headlineMedium = TyBaseTypo.headlineMedium.copy(fontWeight = FontWeight.Bold, letterSpacing = (-0.4).sp),
    headlineSmall = TyBaseTypo.headlineSmall.copy(fontWeight = FontWeight.Bold, letterSpacing = (-0.2).sp),
    titleLarge = TyBaseTypo.titleLarge.copy(fontWeight = FontWeight.Bold, letterSpacing = (-0.2).sp),
    titleMedium = TyBaseTypo.titleMedium.copy(fontWeight = FontWeight.SemiBold),
    titleSmall = TyBaseTypo.titleSmall.copy(fontWeight = FontWeight.SemiBold),
    labelLarge = TyBaseTypo.labelLarge.copy(fontWeight = FontWeight.SemiBold, letterSpacing = 0.2.sp),
    labelMedium = TyBaseTypo.labelMedium.copy(fontWeight = FontWeight.Medium, letterSpacing = 0.2.sp),
    labelSmall = TyBaseTypo.labelSmall.copy(fontFamily = FontFamily.SansSerif, letterSpacing = 0.3.sp),
)

@Composable
fun TyInfinityTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    dynamicColor: Boolean = false,
    content: @Composable () -> Unit,
) {
    val context = LocalContext.current
    val colorScheme = when {
        dynamicColor && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> {
            if (darkTheme) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        }
        darkTheme -> TyDarkColors
        else -> TyLightColors
    }

    MaterialTheme(
        colorScheme = colorScheme,
        shapes = TyShapes,
        typography = TyTypography,
        content = content,
    )
}
