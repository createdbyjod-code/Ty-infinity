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
    // Tuned to match the electric royal-blue & plasma-cyan flame TY INFINITY logo
    val CyanAccent = Color(0xFF2EA8FF)
    val CyanDeep = Color(0xFF0066CC)
    val MintPass = Color(0xFF2EE6A6)
    val MintPassDark = Color(0xFF059669)
    val AmberWarn = Color(0xFFFFC247)
    val AmberWarnDark = Color(0xFFD97706)
    val CrimsonHit = Color(0xFFFF5C7C)
    val CrimsonHitDark = Color(0xFFE11D48)
    val SlateMuted = Color(0xFF6B7E9B)
    val BorderDark = Color(0xFF172844)
    val BorderLight = Color(0xFFCFDCEC)
    val ObsidianBg = Color(0xFF03060E)
    val ObsidianCard = Color(0xFF091120)
    val ObsidianCardHigh = Color(0xFF101C33)
}

private val TyDarkColors = darkColorScheme(
    primary = Color(0xFF2EA8FF),
    onPrimary = Color(0xFF001A33),
    primaryContainer = Color(0xFF0A2447),
    onPrimaryContainer = Color(0xFFB3E0FF),
    secondary = Color(0xFFFFC247),
    onSecondary = Color(0xFF2A1800),
    secondaryContainer = Color(0xFF2D2006),
    onSecondaryContainer = Color(0xFFFDE68A),
    tertiary = Color(0xFF2EE6A6),
    onTertiary = Color(0xFF002617),
    tertiaryContainer = Color(0xFF06291D),
    onTertiaryContainer = Color(0xFFA7F3D0),
    error = Color(0xFFFF5C7C),
    onError = Color(0xFF3A0010),
    errorContainer = Color(0xFF340D18),
    onErrorContainer = Color(0xFFFECDD3),
    background = Color(0xFF03060E),
    onBackground = Color(0xFFEAF2FF),
    surface = Color(0xFF03060E),
    onSurface = Color(0xFFEAF2FF),
    surfaceVariant = Color(0xFF101C33),
    onSurfaceVariant = Color(0xFF8CA4C4),
    outline = Color(0xFF28436E),
    outlineVariant = Color(0xFF172844),
    surfaceContainerLowest = Color(0xFF03060E),
    surfaceContainerLow = Color(0xFF060C18),
    surfaceContainer = Color(0xFF091120),
    surfaceContainerHigh = Color(0xFF101C33),
    surfaceContainerHighest = Color(0xFF172844),
)

private val TyLightColors = lightColorScheme(
    primary = Color(0xFF0066CC),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFDBEAFE),
    onPrimaryContainer = Color(0xFF003166),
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
    background = Color(0xFFF1F5FB),
    onBackground = Color(0xFF0B1426),
    surface = Color(0xFFF1F5FB),
    onSurface = Color(0xFF0B1426),
    surfaceVariant = Color(0xFFE0E8F3),
    onSurfaceVariant = Color(0xFF475A77),
    outline = Color(0xFF8DA0BC),
    outlineVariant = Color(0xFFCFDCEC),
    surfaceContainerLowest = Color(0xFFF1F5FB),
    surfaceContainerLow = Color(0xFFFFFFFF),
    surfaceContainer = Color(0xFFFFFFFF),
    surfaceContainerHigh = Color(0xFFEDF3FA),
    surfaceContainerHighest = Color(0xFFDFE8F4),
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
    labelLarge = TyBaseTypo.labelLarge.copy(fontWeight = FontWeight.SemiBold, letterSpacing = 0.25.sp),
    labelMedium = TyBaseTypo.labelMedium.copy(fontWeight = FontWeight.Medium, letterSpacing = 0.25.sp),
    labelSmall = TyBaseTypo.labelSmall.copy(fontFamily = FontFamily.SansSerif, letterSpacing = 0.35.sp),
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
