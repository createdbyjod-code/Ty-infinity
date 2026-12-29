package tybuilds.two.ui.components

import android.os.Build
import android.system.Os
import android.system.OsConstants
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.OpenInNew
import androidx.compose.material.icons.automirrored.rounded.Send
import androidx.compose.material.icons.rounded.AdminPanelSettings
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Code
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.GppBad
import androidx.compose.material.icons.rounded.Language
import androidx.compose.material.icons.rounded.Memory
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.Radar
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.SystemUpdate
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.json.JSONArray
import org.json.JSONObject
import tybuilds.two.BuildConfig
import tybuilds.two.HoneyBadgerFinding
import tybuilds.two.R
import tybuilds.two.TyBrandConfig
import tybuilds.two.TyExtraProbes
import tybuilds.two.UnifiedHoneyBadgerReport
import tybuilds.two.UpdateCheckState
import tybuilds.two.ui.i18n.ProbeLocalizer
import tybuilds.two.ui.theme.ThemeMode
import tybuilds.two.ui.theme.TyPalette
import java.util.Locale

enum class TyDomainFilter(val key: String, val label: String) {
    ALL("all", "All"),
    HARDWARE("hardware", "Trust"),
    RUNTIME("runtime", "Memory"),
    SYSTEM("system", "Kernel"),
    TY_EXTRA("ty_extra", "Deep"),
}

private fun verdictAccent(verdict: String, isDark: Boolean): Color = when (verdict) {
    "CLEAN" -> if (isDark) TyPalette.MintPass else TyPalette.MintPassDark
    "SUSPICIOUS" -> if (isDark) TyPalette.AmberWarn else TyPalette.AmberWarnDark
    "DETECTED" -> if (isDark) TyPalette.CrimsonHit else TyPalette.CrimsonHitDark
    else -> TyPalette.SlateMuted
}

private fun verdictLabel(verdict: String): String = when (verdict) {
    "CLEAN" -> "PASS"
    "SUSPICIOUS" -> "WARN"
    "DETECTED" -> "FLAG"
    else -> "SKIP"
}

private fun verdictRank(verdict: String): Int = when (verdict) {
    "DETECTED" -> 0
    "SUSPICIOUS" -> 1
    "UNAVAILABLE" -> 2
    else -> 3
}

private fun gradeForScore(score: Int, verdict: String): Pair<String, String> = when {
    verdict == "CLEAN" && score == 0 -> "A+" to "Excellent"
    score < 15 -> "A" to "Low Risk"
    score < 35 -> "B" to "Moderate"
    score < 60 -> "C" to "Elevated"
    else -> "F" to "High Risk"
}

@Composable
fun DevTycoOnFlashingTag(
    isDark: Boolean,
    modifier: Modifier = Modifier,
) {
    val inf = rememberInfiniteTransition(label = "dev_flash")
    val pulse by inf.animateFloat(
        initialValue = 0.30f,
        targetValue = 1.0f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 680, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse,
        ),
        label = "pulse",
    )
    val accent = if (isDark) TyPalette.CyanAccent else TyPalette.CyanDeep
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(50),
        color = accent.copy(alpha = if (isDark) 0.14f else 0.09f),
        border = BorderStroke(1.dp, accent.copy(alpha = 0.35f + 0.65f * pulse)),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 9.dp, vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(5.dp),
        ) {
            Box(
                modifier = Modifier
                    .size(7.dp)
                    .alpha(pulse)
                    .clip(CircleShape)
                    .background(if (isDark) TyPalette.MintPass else TyPalette.MintPassDark),
            )
            Text(
                text = TyBrandConfig.FLASH_TAG,
                style = MaterialTheme.typography.labelSmall.copy(
                    fontSize = 10.sp,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = 0.6.sp,
                ),
                color = accent.copy(alpha = 0.65f + 0.35f * pulse),
                maxLines = 1,
            )
        }
    }
}

@Composable
private fun TyPanel(
    modifier: Modifier = Modifier,
    containerColor: Color = MaterialTheme.colorScheme.surfaceContainer,
    borderColor: Color = MaterialTheme.colorScheme.outlineVariant,
    content: @Composable () -> Unit,
) {
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        color = containerColor,
        border = BorderStroke(1.dp, borderColor),
    ) { content() }
}

@Composable
private fun TyTag(
    text: String,
    color: Color,
    modifier: Modifier = Modifier,
) {
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(6.dp),
        color = color.copy(alpha = 0.15f),
        border = BorderStroke(1.dp, color.copy(alpha = 0.35f)),
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelSmall.copy(
                fontSize = 10.sp,
                fontWeight = FontWeight.Bold,
                letterSpacing = 0.5.sp,
            ),
            color = color,
            maxLines = 1,
            modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp),
        )
    }
}

// =========================================================================
// TAB 1: SCAN CONSOLE
// =========================================================================

@Composable
fun TyScanScreen(
    isRunning: Boolean,
    report: UnifiedHoneyBadgerReport?,
    elapsedMs: Long,
    errorMsg: String?,
    rootScanEnabled: Boolean,
    rootGranted: Boolean?,
    activePhaseLabel: String,
    isDark: Boolean,
    listState: LazyListState,
    onToggleRootScan: (Boolean) -> Unit,
    onStartScan: () -> Unit,
    onJumpToFindings: () -> Unit,
    onJumpToSummary: () -> Unit,
    onOpenUrl: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val cs = MaterialTheme.colorScheme
    val accent = if (isDark) TyPalette.CyanAccent else TyPalette.CyanDeep
    val inf = rememberInfiniteTransition(label = "console_anim")
    val sweep by inf.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(tween(2000, easing = LinearEasing), RepeatMode.Restart),
        label = "sweep",
    )
    val glow by inf.animateFloat(
        initialValue = 0.65f,
        targetValue = 1.0f,
        animationSpec = infiniteRepeatable(tween(1300, easing = FastOutSlowInEasing), RepeatMode.Reverse),
        label = "glow",
    )
    val abi = remember { Build.SUPPORTED_ABIS.firstOrNull() ?: "arm64-v8a" }

    LazyColumn(
        state = listState,
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // Hero Console Card
        item(key = "hero") {
            val heroBrush = if (isDark) {
                Brush.linearGradient(listOf(Color(0xFF0A1D38), Color(0xFF040A16), Color(0xFF07162C)))
            } else {
                Brush.linearGradient(listOf(Color(0xFFE3F2FF), Color(0xFFFFFFFF)))
            }
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(20.dp),
                color = Color.Transparent,
                border = BorderStroke(1.dp, accent.copy(alpha = if (isDark) 0.40f else 0.45f)),
            ) {
                Column(
                    modifier = Modifier
                        .background(heroBrush)
                        .padding(18.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(14.dp),
                ) {
                    // Glowing Logo Ring
                    Box(modifier = Modifier.size(124.dp), contentAlignment = Alignment.Center) {
                        Canvas(modifier = Modifier.fillMaxSize()) {
                            val r = size.minDimension / 2f
                            drawCircle(
                                brush = Brush.radialGradient(listOf(accent.copy(alpha = 0.25f * glow), Color.Transparent)),
                                radius = r,
                            )
                            drawCircle(
                                color = accent.copy(alpha = 0.26f),
                                radius = r * 0.86f,
                                style = Stroke(width = 2f),
                            )
                            drawArc(
                                color = accent,
                                startAngle = if (isRunning) sweep else -90f,
                                sweepAngle = if (isRunning) 95f else 360f,
                                useCenter = false,
                                topLeft = Offset(size.width * 0.05f, size.height * 0.05f),
                                size = Size(size.width * 0.90f, size.height * 0.90f),
                                style = Stroke(width = if (isRunning) 6f else 2.5f, cap = StrokeCap.Round),
                            )
                        }
                        Box(
                            modifier = Modifier
                                .size(82.dp)
                                .clip(RoundedCornerShape(22.dp))
                                .background(Color.Black)
                                .border(1.5.dp, accent.copy(alpha = 0.7f), RoundedCornerShape(22.dp)),
                            contentAlignment = Alignment.Center,
                        ) {
                            Image(
                                painter = painterResource(R.drawable.ty_logo),
                                contentDescription = TyBrandConfig.APP_NAME,
                                modifier = Modifier
                                    .size(80.dp)
                                    .clip(RoundedCornerShape(20.dp)),
                            )
                        }
                    }

                    Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(3.dp)) {
                        Text(
                            text = TyBrandConfig.APP_NAME.uppercase(Locale.US),
                            style = MaterialTheme.typography.headlineSmall.copy(letterSpacing = 1.4.sp),
                            color = cs.onSurface,
                        )
                        Text(
                            text = "${TyBrandConfig.BRAND_NAME} · Security & Root Inspector",
                            style = MaterialTheme.typography.bodySmall,
                            color = cs.onSurfaceVariant,
                        )
                    }

                    // Compact 3-pod device strip
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        SpecPod("DEVICE", Build.MODEL, accent, Modifier.weight(1.2f))
                        SpecPod("SYSTEM", "A${Build.VERSION.RELEASE} · $abi", cs.onSurface, Modifier.weight(1f))
                        SpecPod(
                            "MODE",
                            if (rootScanEnabled) "ROOT" else "STD",
                            if (rootScanEnabled) TyPalette.AmberWarn else TyPalette.MintPass,
                            Modifier.weight(0.75f),
                        )
                    }

                    // Primary Action Button
                    Button(
                        onClick = { if (!isRunning) onStartScan() },
                        enabled = !isRunning,
                        shape = RoundedCornerShape(14.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = accent,
                            contentColor = if (isDark) Color(0xFF001428) else Color.White,
                            disabledContainerColor = accent.copy(alpha = 0.5f),
                        ),
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(52.dp),
                    ) {
                        if (isRunning) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(18.dp),
                                strokeWidth = 2.dp,
                                color = if (isDark) Color(0xFF001428) else Color.White,
                            )
                            Spacer(Modifier.width(10.dp))
                            Text("Scanning System…", style = MaterialTheme.typography.labelLarge.copy(fontSize = 15.sp))
                        } else {
                            Icon(
                                imageVector = if (report == null) Icons.Rounded.PlayArrow else Icons.Rounded.Refresh,
                                contentDescription = null,
                                modifier = Modifier.size(20.dp),
                            )
                            Spacer(Modifier.width(8.dp))
                            Text(
                                text = if (report == null) "Start Security Scan" else "Run Again",
                                style = MaterialTheme.typography.labelLarge.copy(fontSize = 15.sp, letterSpacing = 0.4.sp),
                            )
                        }
                    }

                    if (isRunning) {
                        Column(modifier = Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(5.dp)) {
                            LinearProgressIndicator(
                                modifier = Modifier.fillMaxWidth().height(4.dp).clip(RoundedCornerShape(4.dp)),
                                color = accent,
                                trackColor = accent.copy(alpha = 0.16f),
                            )
                            Text(
                                text = activePhaseLabel.ifBlank { "Checking trust, memory, kernel, modules & scripts…" },
                                style = MaterialTheme.typography.labelSmall,
                                color = cs.onSurfaceVariant,
                                textAlign = TextAlign.Center,
                                modifier = Modifier.fillMaxWidth(),
                            )
                        }
                    }
                }
            }
        }

        if (errorMsg != null) {
            item(key = "err") {
                TyPanel(containerColor = cs.errorContainer.copy(alpha = 0.45f), borderColor = cs.error.copy(alpha = 0.5f)) {
                    Text(
                        text = "Scan error: $errorMsg",
                        style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                        color = cs.onErrorContainer,
                        modifier = Modifier.padding(12.dp),
                    )
                }
            }
        }

        // Quick Verdict Card
        if (report != null && !isRunning) {
            item(key = "quick") {
                val color = verdictAccent(report.overallVerdict, isDark)
                val (grade, gradeText) = gradeForScore(report.totalScore, report.overallVerdict)
                val secStr = if (elapsedMs >= 1000L) String.format(Locale.US, "%.1fs", elapsedMs / 1000.0) else "${elapsedMs}ms"
                val alerts = report.findings.count { it.verdict == "DETECTED" || it.verdict == "SUSPICIOUS" }
                TyPanel(borderColor = color.copy(alpha = 0.55f)) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                            Box(
                                modifier = Modifier
                                    .size(46.dp)
                                    .clip(RoundedCornerShape(12.dp))
                                    .background(color.copy(alpha = 0.16f))
                                    .border(1.dp, color.copy(alpha = 0.45f), RoundedCornerShape(12.dp)),
                                contentAlignment = Alignment.Center,
                            ) {
                                Text(grade, style = MaterialTheme.typography.titleLarge, color = color)
                            }
                            Column(modifier = Modifier.weight(1f)) {
                                Text("$gradeText · Risk ${report.totalScore}/100", style = MaterialTheme.typography.titleSmall, color = cs.onSurface)
                                Text(
                                    "${report.findings.size} checks in $secStr · $alerts flagged",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = cs.onSurfaceVariant,
                                )
                            }
                            TyTag(verdictLabel(report.overallVerdict), color)
                        }
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedButton(onClick = onJumpToFindings, shape = RoundedCornerShape(10.dp), modifier = Modifier.weight(1f)) {
                                Text("Open Findings")
                            }
                            OutlinedButton(onClick = onJumpToSummary, shape = RoundedCornerShape(10.dp), modifier = Modifier.weight(1f)) {
                                Text("View Summary")
                            }
                        }
                    }
                }
            }
        }

        // Root Deep-Scan Toggle
        item(key = "root") {
            TyPanel {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { onToggleRootScan(!rootScanEnabled) }
                        .padding(14.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Box(
                        modifier = Modifier
                            .size(40.dp)
                            .clip(RoundedCornerShape(11.dp))
                            .background(TyPalette.AmberWarn.copy(alpha = 0.14f)),
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(
                            Icons.Rounded.AdminPanelSettings,
                            contentDescription = null,
                            tint = if (isDark) TyPalette.AmberWarn else TyPalette.AmberWarnDark,
                            modifier = Modifier.size(22.dp),
                        )
                    }
                    Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text("Root Deep-Scan (Optional)", style = MaterialTheme.typography.titleSmall, color = cs.onSurface)
                        Text(
                            "Allows full checks on /data/adb, /data/and, /data/local/tmp, su paths, kallsyms, overlays, purge/LKM scripts & daemons.",
                            style = MaterialTheme.typography.bodySmall.copy(fontSize = 11.5.sp, lineHeight = 15.5.sp),
                            color = cs.onSurfaceVariant,
                        )
                        if (rootGranted != null) {
                            Text(
                                text = if (rootGranted) "Last scan: Root access active" else "Last scan: Standard sandbox (no su)",
                                style = MaterialTheme.typography.labelSmall,
                                color = if (rootGranted) TyPalette.MintPass else TyPalette.AmberWarn,
                            )
                        }
                    }
                    Switch(
                        checked = rootScanEnabled,
                        onCheckedChange = onToggleRootScan,
                        colors = SwitchDefaults.colors(
                            checkedThumbColor = if (isDark) Color(0xFF001428) else Color.White,
                            checkedTrackColor = accent,
                        ),
                    )
                }
            }
        }

        // Sleek 2x2 Scan Engines Grid
        item(key = "engines") {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "Scan Engines",
                    style = MaterialTheme.typography.labelLarge,
                    color = accent,
                    modifier = Modifier.padding(horizontal = 2.dp),
                )
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    EngineTile(Icons.Rounded.VerifiedUser, "Trust", "Boot lock, keys & patch checks", accent, Modifier.weight(1f))
                    EngineTile(Icons.Rounded.Memory, "Memory", "Hooks, libraries & app proxies", accent, Modifier.weight(1f))
                }
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    EngineTile(Icons.Rounded.Security, "Kernel", "Mounts, SELinux & syscall rules", accent, Modifier.weight(1f))
                    EngineTile(Icons.Rounded.Radar, "Deep", "Modules, /tmp, su, wipes & scripts", accent, Modifier.weight(1f))
                }
            }
        }

        // Developer Contact Card
        item(key = "dev") {
            TyPanel {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
                        Text(TyBrandConfig.BRAND_NAME, style = MaterialTheme.typography.titleSmall, color = cs.onSurface)
                        DevTycoOnFlashingTag(isDark = isDark)
                    }
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            onClick = { onOpenUrl(TyBrandConfig.DEV_WEB_URL) },
                            shape = RoundedCornerShape(10.dp),
                            contentPadding = PaddingValues(vertical = 8.dp),
                            modifier = Modifier.weight(1f),
                        ) {
                            Icon(Icons.Rounded.Language, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Dev Web", maxLines = 1)
                        }
                        OutlinedButton(
                            onClick = { onOpenUrl(TyBrandConfig.DEV_TELEGRAM_URL) },
                            shape = RoundedCornerShape(10.dp),
                            contentPadding = PaddingValues(vertical = 8.dp),
                            modifier = Modifier.weight(1f),
                        ) {
                            Icon(Icons.AutoMirrored.Rounded.Send, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text(TyBrandConfig.DEV_TELEGRAM_HANDLE, maxLines = 1)
                        }
                    }
                }
            }
        }

        item(key = "sp") { Spacer(Modifier.height(10.dp)) }
    }
}

@Composable
private fun SpecPod(label: String, value: String, valueColor: Color, modifier: Modifier = Modifier) {
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(10.dp),
        color = MaterialTheme.colorScheme.surfaceContainerHigh.copy(alpha = 0.72f),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Column(modifier = Modifier.padding(horizontal = 8.dp, vertical = 7.dp), horizontalAlignment = Alignment.CenterHorizontally) {
            Text(label, style = MaterialTheme.typography.labelSmall.copy(fontSize = 9.sp, letterSpacing = 0.7.sp), color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1)
            Text(value, style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.Bold, fontSize = 11.sp), color = valueColor, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
    }
}

@Composable
private fun EngineTile(icon: ImageVector, title: String, desc: String, accent: Color, modifier: Modifier = Modifier) {
    TyPanel(modifier = modifier) {
        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(5.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Icon(icon, contentDescription = null, tint = accent, modifier = Modifier.size(17.dp))
                Text(title, style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurface)
            }
            Text(desc, style = MaterialTheme.typography.bodySmall.copy(fontSize = 11.sp, lineHeight = 14.5.sp), color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

// =========================================================================
// TAB 2: FINDINGS FEED
// =========================================================================

@Composable
fun TyFindingsScreen(
    report: UnifiedHoneyBadgerReport?,
    selectedFilter: TyDomainFilter,
    anomaliesOnly: Boolean,
    searchQuery: String,
    isDark: Boolean,
    listState: LazyListState,
    onSelectFilter: (TyDomainFilter) -> Unit,
    onToggleAnomaliesOnly: (Boolean) -> Unit,
    onSearchChange: (String) -> Unit,
    onJumpToScan: () -> Unit,
    onCopyEvidence: (id: String, text: String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val cs = MaterialTheme.colorScheme
    val accent = if (isDark) TyPalette.CyanAccent else TyPalette.CyanDeep

    if (report == null) {
        Box(modifier = modifier.fillMaxSize().padding(24.dp), contentAlignment = Alignment.Center) {
            TyPanel {
                Column(modifier = Modifier.padding(22.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Icon(Icons.Rounded.Search, contentDescription = null, tint = accent, modifier = Modifier.size(34.dp))
                    Text("No Results Yet", style = MaterialTheme.typography.titleMedium, color = cs.onSurface)
                    Text("Run a scan on the Scan tab to inspect every check, module, and exposed file.", style = MaterialTheme.typography.bodySmall, color = cs.onSurfaceVariant, textAlign = TextAlign.Center)
                    Button(
                        onClick = onJumpToScan, shape = RoundedCornerShape(10.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = accent, contentColor = if (isDark) Color(0xFF001428) else Color.White),
                    ) { Text("Go to Scan") }
                }
            }
        }
        return
    }

    val filtered = remember(report, selectedFilter, anomaliesOnly, searchQuery) {
        val q = searchQuery.trim().lowercase(Locale.US)
        report.findings
            .filter { f ->
                when (selectedFilter) {
                    TyDomainFilter.ALL -> true
                    TyDomainFilter.HARDWARE -> f.domain == "attestation"
                    TyDomainFilter.RUNTIME -> f.domain.startsWith("zygisk_")
                    TyDomainFilter.SYSTEM -> f.domain.startsWith("ksu_")
                    TyDomainFilter.TY_EXTRA -> f.domain == TyExtraProbes.DOMAIN_TY_EXTRA
                }
            }
            .filter { f -> if (!anomaliesOnly) true else f.verdict == "DETECTED" || f.verdict == "SUSPICIOUS" }
            .filter { f ->
                if (q.isEmpty()) true else {
                    ProbeLocalizer.title(f, false).lowercase(Locale.US).contains(q) ||
                        ProbeLocalizer.summary(f, false).lowercase(Locale.US).contains(q) ||
                        f.evidence.lowercase(Locale.US).contains(q)
                }
            }
            .sortedWith(compareBy<HoneyBadgerFinding> { verdictRank(it.verdict) }.thenBy { it.tier })
    }

    val alertCount = remember(report) { report.findings.count { it.verdict == "DETECTED" || it.verdict == "SUSPICIOUS" } }

    LazyColumn(
        state = listState,
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        item(key = "controls") {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = searchQuery,
                    onValueChange = onSearchChange,
                    placeholder = { Text("Search checks, paths, modules…", fontSize = 13.sp) },
                    leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null, modifier = Modifier.size(18.dp)) },
                    trailingIcon = {
                        if (searchQuery.isNotEmpty()) {
                            IconButton(onClick = { onSearchChange("") }) {
                                Icon(Icons.Rounded.Close, contentDescription = "Clear", modifier = Modifier.size(18.dp))
                            }
                        }
                    },
                    singleLine = true,
                    shape = RoundedCornerShape(12.dp),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = accent,
                        unfocusedBorderColor = cs.outlineVariant,
                        focusedContainerColor = cs.surfaceContainer,
                        unfocusedContainerColor = cs.surfaceContainer,
                    ),
                    modifier = Modifier.fillMaxWidth(),
                )

                // Equal-width 5-pill bar so NOTHING ever clips off-screen!
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(12.dp),
                    color = cs.surfaceContainer,
                    border = BorderStroke(1.dp, cs.outlineVariant),
                ) {
                    Row(modifier = Modifier.fillMaxWidth().padding(4.dp), horizontalArrangement = Arrangement.spacedBy(3.dp)) {
                        TyDomainFilter.entries.forEach { f ->
                            val selected = f == selectedFilter
                            Box(
                                modifier = Modifier
                                    .weight(1f)
                                    .clip(RoundedCornerShape(8.dp))
                                    .background(if (selected) accent else Color.Transparent)
                                    .clickable { onSelectFilter(f) }
                                    .padding(vertical = 7.dp),
                                contentAlignment = Alignment.Center,
                            ) {
                                Text(
                                    text = f.label,
                                    style = MaterialTheme.typography.labelSmall.copy(
                                        fontSize = 11.sp,
                                        fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
                                    ),
                                    color = if (selected) (if (isDark) Color(0xFF001428) else Color.White) else cs.onSurfaceVariant,
                                    maxLines = 1,
                                )
                            }
                        }
                    }
                }

                Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        text = "${filtered.size} of ${report.findings.size} checks",
                        style = MaterialTheme.typography.labelSmall,
                        color = cs.onSurfaceVariant,
                        modifier = Modifier.weight(1f),
                    )
                    FilterChip(
                        selected = anomaliesOnly,
                        onClick = { onToggleAnomaliesOnly(!anomaliesOnly) },
                        label = { Text("Flagged ($alertCount)", fontSize = 11.sp) },
                    )
                }
            }
        }

        if (filtered.isEmpty()) {
            item(key = "empty") {
                TyPanel {
                    Text("No checks match your filter.", style = MaterialTheme.typography.bodySmall, color = cs.onSurfaceVariant, modifier = Modifier.padding(16.dp))
                }
            }
        } else {
            items(filtered, key = { it.id }) { finding ->
                TyFindingCard(
                    finding = finding,
                    isDark = isDark,
                    onCopyEvidence = { text -> onCopyEvidence(ProbeLocalizer.displayId(finding), text) },
                )
            }
        }

        item(key = "sp") { Spacer(Modifier.height(10.dp)) }
    }
}

@Composable
private fun TyFindingCard(
    finding: HoneyBadgerFinding,
    isDark: Boolean,
    onCopyEvidence: (String) -> Unit,
) {
    var expanded by rememberSaveable(finding.id) { mutableStateOf(false) }
    val cs = MaterialTheme.colorScheme
    val color = verdictAccent(finding.verdict, isDark)
    val displayTitle = remember(finding.id, finding.title) { ProbeLocalizer.title(finding, false) }
    val displaySummary = remember(finding.id, finding.summary, finding.verdict) { ProbeLocalizer.summary(finding, false) }
    val domainLabel = when {
        finding.domain == "attestation" -> "Trust"
        finding.domain.startsWith("zygisk_") -> "Memory"
        finding.domain.startsWith("ksu_") -> "Kernel"
        finding.domain == TyExtraProbes.DOMAIN_TY_EXTRA -> "Deep"
        else -> "Check"
    }
    val rawRows = remember(finding.rawEvidence) { parseRawRows(finding.rawEvidence) }

    Surface(
        modifier = Modifier.fillMaxWidth().animateContentSize(),
        shape = RoundedCornerShape(14.dp),
        color = cs.surfaceContainer,
        border = BorderStroke(
            width = 1.dp,
            color = if (finding.verdict == "DETECTED" || finding.verdict == "SUSPICIOUS") color.copy(alpha = 0.50f) else cs.outlineVariant,
        ),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clickable { expanded = !expanded }
                .padding(13.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Box(modifier = Modifier.size(9.dp).clip(CircleShape).background(color))
                Text(
                    text = displayTitle,
                    style = MaterialTheme.typography.titleSmall,
                    color = cs.onSurface,
                    maxLines = if (expanded) 2 else 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                TyTag(
                    text = if (finding.score > 0 && finding.verdict != "CLEAN") "${verdictLabel(finding.verdict)} +${finding.score}" else verdictLabel(finding.verdict),
                    color = color,
                )
            }

            Text(
                text = displaySummary,
                style = MaterialTheme.typography.bodySmall.copy(fontSize = 12.sp, lineHeight = 16.5.sp),
                color = cs.onSurfaceVariant,
                maxLines = if (expanded) Int.MAX_VALUE else 2,
                overflow = TextOverflow.Ellipsis,
            )

            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    text = domainLabel + (if (finding.isolation == "root_ro") " · Root View" else ""),
                    style = MaterialTheme.typography.labelSmall.copy(fontSize = 10.sp),
                    color = cs.onSurfaceVariant.copy(alpha = 0.78f),
                    modifier = Modifier.weight(1f),
                )
                Icon(
                    imageVector = if (expanded) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                    contentDescription = null,
                    tint = cs.onSurfaceVariant,
                    modifier = Modifier.size(18.dp),
                )
            }

            AnimatedVisibility(visible = expanded) {
                val copyPayload = remember(finding, displayTitle, displaySummary) {
                    buildString {
                        appendLine("$displayTitle [${verdictLabel(finding.verdict)}]")
                        appendLine(displaySummary)
                        if (finding.evidence.isNotBlank()) appendLine("\nEvidence:\n${finding.evidence}")
                    }
                }
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 4.dp)
                        .clip(RoundedCornerShape(10.dp))
                        .background(cs.surfaceContainerHigh)
                        .padding(11.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                        Text("Evidence Details", style = MaterialTheme.typography.labelMedium, color = cs.primary, modifier = Modifier.weight(1f))
                        IconButton(onClick = { onCopyEvidence(copyPayload) }, modifier = Modifier.size(28.dp)) {
                            Icon(Icons.Rounded.ContentCopy, contentDescription = "Copy", tint = cs.primary, modifier = Modifier.size(15.dp))
                        }
                    }

                    if (finding.evidence.isNotBlank()) {
                        SelectionContainer {
                            Text(
                                text = finding.evidence,
                                style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace, fontSize = 11.sp, lineHeight = 15.5.sp),
                                color = cs.onSurface,
                            )
                        }
                    }

                    // Clean stacked field cards — ZERO single-letter wrapping!
                    if (rawRows.isNotEmpty()) {
                        HorizontalDivider(color = cs.outlineVariant.copy(alpha = 0.6f))
                        Text("Collected Data (${rawRows.size})", style = MaterialTheme.typography.labelSmall, color = cs.onSurfaceVariant)
                        rawRows.take(25).forEach { (k, v) ->
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(6.dp))
                                    .background(cs.surfaceContainer.copy(alpha = 0.6f))
                                    .padding(horizontal = 8.dp, vertical = 5.dp),
                                verticalArrangement = Arrangement.spacedBy(2.dp),
                            ) {
                                Text(k, style = MaterialTheme.typography.labelSmall.copy(fontSize = 10.sp, fontWeight = FontWeight.SemiBold), color = cs.primary, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                SelectionContainer {
                                    Text(v.take(600), style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace, fontSize = 10.5.sp, lineHeight = 14.sp), color = cs.onSurfaceVariant)
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

private fun parseRawRows(rawJson: String?): List<Pair<String, String>> {
    if (rawJson.isNullOrBlank()) return emptyList()
    return runCatching {
        val obj = JSONObject(rawJson)
        val out = mutableListOf<Pair<String, String>>()
        val keys = obj.keys()
        while (keys.hasNext()) {
            val k = keys.next()
            val v = obj.opt(k)
            val txt = when (v) {
                is JSONObject -> v.toString(2)
                is JSONArray -> v.toString()
                null, JSONObject.NULL -> "null"
                is String -> v.ifBlank { "(empty)" }
                else -> v.toString()
            }
            out += k to txt
        }
        out
    }.getOrDefault(emptyList())
}

// =========================================================================
// TAB 3: SUMMARY
// =========================================================================

@Composable
fun TySummaryScreen(
    report: UnifiedHoneyBadgerReport?,
    elapsedMs: Long,
    themeMode: ThemeMode,
    updateState: UpdateCheckState,
    isDark: Boolean,
    listState: LazyListState,
    onCheckUpdate: () -> Unit,
    onThemeModeChange: (ThemeMode) -> Unit,
    onJumpToScan: () -> Unit,
    onJumpToCategory: (TyDomainFilter) -> Unit,
    onCopyMarkdown: (UnifiedHoneyBadgerReport) -> Unit,
    onShareMarkdown: (UnifiedHoneyBadgerReport) -> Unit,
    onCopyJson: (UnifiedHoneyBadgerReport) -> Unit,
    onOpenUrl: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val cs = MaterialTheme.colorScheme
    val accent = if (isDark) TyPalette.CyanAccent else TyPalette.CyanDeep
    val pageKb = remember { runCatching { Os.sysconf(OsConstants._SC_PAGESIZE) / 1024L }.getOrDefault(4L) }

    LazyColumn(
        state = listState,
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        if (report == null) {
            item(key = "empty") {
                TyPanel {
                    Column(modifier = Modifier.padding(22.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Icon(Icons.Rounded.Radar, contentDescription = null, tint = accent, modifier = Modifier.size(34.dp))
                        Text("Summary Unavailable", style = MaterialTheme.typography.titleMedium, color = cs.onSurface)
                        Text("Run a scan first to see your trust grade, breakdown, folder snapshot, and report export options.", style = MaterialTheme.typography.bodySmall, color = cs.onSurfaceVariant, textAlign = TextAlign.Center)
                        Button(
                            onClick = onJumpToScan, shape = RoundedCornerShape(10.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = accent, contentColor = if (isDark) Color(0xFF001428) else Color.White),
                        ) { Text("Start Scan") }
                    }
                }
            }
        } else {
            val passedCount = report.findings.count { it.verdict == "CLEAN" }
            val warnCount = report.findings.count { it.verdict == "SUSPICIOUS" }
            val hitCount = report.findings.count { it.verdict == "DETECTED" }
            val skipCount = report.findings.count { it.verdict == "UNAVAILABLE" }
            val overallColor = verdictAccent(report.overallVerdict, isDark)
            val (grade, gradeText) = gradeForScore(report.totalScore, report.overallVerdict)
            val exposedJson = report.findings.firstOrNull { it.id == "ty_exposed_files" }?.rawEvidence?.let { runCatching { JSONObject(it) }.getOrNull() }

            // 1. Risk Gauge + Grade
            item(key = "gauge") {
                TyPanel(borderColor = overallColor.copy(alpha = 0.50f)) {
                    Column(modifier = Modifier.padding(16.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        Box(modifier = Modifier.size(160.dp), contentAlignment = Alignment.Center) {
                            val trackColor = cs.outlineVariant
                            Canvas(modifier = Modifier.fillMaxSize()) {
                                val stroke = 14.dp.toPx()
                                val inset = stroke / 2f
                                val arcSize = Size(size.width - stroke, size.height - stroke)
                                drawArc(color = trackColor, startAngle = 140f, sweepAngle = 260f, useCenter = false, topLeft = Offset(inset, inset), size = arcSize, style = Stroke(width = stroke, cap = StrokeCap.Round))
                                val sweep = 260f * (report.totalScore.coerceIn(0, 100) / 100f)
                                drawArc(color = overallColor, startAngle = 140f, sweepAngle = if (report.overallVerdict == "CLEAN") 260f else sweep.coerceAtLeast(12f), useCenter = false, topLeft = Offset(inset, inset), size = arcSize, style = Stroke(width = stroke, cap = StrokeCap.Round))
                            }
                            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                Text(grade, style = MaterialTheme.typography.displaySmall, color = overallColor)
                                Text("RISK ${report.totalScore}/100", style = MaterialTheme.typography.labelSmall.copy(fontSize = 10.sp, letterSpacing = 0.8.sp), color = cs.onSurfaceVariant)
                            }
                        }

                        TyTag(gradeText.uppercase(Locale.US), overallColor)

                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            CountTile("Pass", passedCount, if (isDark) TyPalette.MintPass else TyPalette.MintPassDark, Modifier.weight(1f))
                            CountTile("Warn", warnCount, if (isDark) TyPalette.AmberWarn else TyPalette.AmberWarnDark, Modifier.weight(1f))
                            CountTile("Flag", hitCount, if (isDark) TyPalette.CrimsonHit else TyPalette.CrimsonHitDark, Modifier.weight(1f))
                            CountTile("Skip", skipCount, TyPalette.SlateMuted, Modifier.weight(1f))
                        }
                    }
                }
            }

            // 2. Engine Breakdown
            item(key = "cats") {
                val cats = listOf(
                    Triple(TyDomainFilter.HARDWARE, "Trust & Boot", report.findings.filter { it.domain == "attestation" }),
                    Triple(TyDomainFilter.RUNTIME, "Memory & Hooks", report.findings.filter { it.domain.startsWith("zygisk_") }),
                    Triple(TyDomainFilter.SYSTEM, "Kernel & Storage", report.findings.filter { it.domain.startsWith("ksu_") }),
                    Triple(TyDomainFilter.TY_EXTRA, "Deep Root Audit", report.findings.filter { it.domain == TyExtraProbes.DOMAIN_TY_EXTRA }),
                )
                TyPanel {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Text("Engine Breakdown", style = MaterialTheme.typography.titleSmall, color = accent)
                        cats.forEach { (filter, label, list) ->
                            val hits = list.count { it.verdict == "DETECTED" || it.verdict == "SUSPICIOUS" }
                            val passed = list.count { it.verdict == "CLEAN" }
                            val ratio = if (list.isEmpty()) 0f else passed.toFloat() / list.size.toFloat()
                            val barColor = if (hits > 0) (if (isDark) TyPalette.CrimsonHit else TyPalette.CrimsonHitDark) else (if (isDark) TyPalette.MintPass else TyPalette.MintPassDark)
                            Column(
                                modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(8.dp)).clickable { onJumpToCategory(filter) }.padding(vertical = 3.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp),
                            ) {
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                    Text(label, style = MaterialTheme.typography.labelLarge, color = cs.onSurface)
                                    Text(if (hits > 0) "$hits flagged / ${list.size}" else "$passed pass / ${list.size}", style = MaterialTheme.typography.labelSmall, color = barColor)
                                }
                                LinearProgressIndicator(
                                    progress = { ratio.coerceIn(0f, 1f) },
                                    modifier = Modifier.fillMaxWidth().height(6.dp).clip(RoundedCornerShape(6.dp)),
                                    color = barColor,
                                    trackColor = cs.surfaceContainerHighest,
                                )
                            }
                        }
                    }
                }
            }

            // 3. Protected Folders Inspector
            item(key = "paths") {
                val rootGranted = exposedJson?.optBoolean("rootGranted", false) ?: false
                val tmpCnt = exposedJson?.optJSONArray("dataLocalTmp")?.length() ?: 0
                val adbCnt = exposedJson?.optJSONArray("dataAdbModules")?.length() ?: 0
                val andCnt = exposedJson?.optJSONArray("dataAndModules")?.length() ?: 0
                val updCnt = exposedJson?.optJSONArray("dataAdbModulesUpdate")?.length() ?: 0
                TyPanel {
                    Column(modifier = Modifier.clickable { onJumpToCategory(TyDomainFilter.TY_EXTRA) }.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Icon(Icons.Rounded.FolderOpen, contentDescription = null, tint = accent, modifier = Modifier.size(18.dp))
                            Text("Protected Folders", style = MaterialTheme.typography.titleSmall, color = accent, modifier = Modifier.weight(1f))
                            TyTag(if (rootGranted) "ROOT" else "SANDBOX", if (rootGranted) TyPalette.AmberWarn else TyPalette.SlateMuted)
                        }
                        FolderRow("/data/local/tmp", tmpCnt)
                        FolderRow("/data/adb/modules", adbCnt)
                        FolderRow("/data/and/modules", andCnt)
                        FolderRow("/data/adb/modules_update", updCnt)
                        Text("Tap to browse every listed file, module & script.", style = MaterialTheme.typography.labelSmall, color = cs.onSurfaceVariant)
                    }
                }
            }

            // 4. Clean Stacked Device Profile
            item(key = "device") {
                val att = report.attestationTelemetry
                val secStr = if (elapsedMs >= 1000L) String.format(Locale.US, "%.1fs", elapsedMs / 1000.0) else "${elapsedMs}ms"
                TyPanel {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("Device Snapshot", style = MaterialTheme.typography.titleSmall, color = accent)
                        StackedInfo("Device", "${Build.BRAND} ${Build.MODEL} · Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT}) · ${pageKb}KB")
                        StackedInfo("Kernel", report.unameRelease.ifBlank { "-" })
                        StackedInfo("SELinux", report.selinuxCtx.ifBlank { "-" })
                        StackedInfo("Hardware Trust", "${att.attestationSecLevel} · ${att.rootClassification} · ${att.verifiedBootState} (${when (att.deviceLocked) { true -> "Locked"; false -> "Unlocked"; null -> "Unknown" }})")
                        StackedInfo("Scan Session", "UID ${report.uid} · PID ${report.pid} · $secStr")
                    }
                }
            }

            // 5. Export
            item(key = "export") {
                TyPanel {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("Export Report", style = MaterialTheme.typography.titleSmall, color = accent)
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedButton(onClick = { onCopyMarkdown(report) }, shape = RoundedCornerShape(10.dp), modifier = Modifier.weight(1f)) {
                                Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Copy MD")
                            }
                            OutlinedButton(onClick = { onShareMarkdown(report) }, shape = RoundedCornerShape(10.dp), modifier = Modifier.weight(1f)) {
                                Icon(Icons.Rounded.Description, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Export .md")
                            }
                        }
                        OutlinedButton(onClick = { onCopyJson(report) }, shape = RoundedCornerShape(10.dp), modifier = Modifier.fillMaxWidth()) {
                            Icon(Icons.Rounded.Code, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Copy Raw JSON")
                        }
                    }
                }
            }
        }

        // 6. About & Theme
        item(key = "about") {
            TyPanel {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
                        Text("${TyBrandConfig.APP_NAME} · v${BuildConfig.VERSION_NAME}", style = MaterialTheme.typography.titleSmall, color = accent)
                        DevTycoOnFlashingTag(isDark = isDark)
                    }
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        ThemeMode.entries.forEach { mode ->
                            FilterChip(
                                selected = themeMode == mode,
                                onClick = { onThemeModeChange(mode) },
                                label = { Text(mode.name.lowercase().replaceFirstChar { it.uppercase() }) },
                                modifier = Modifier.weight(1f),
                            )
                        }
                    }
                    HorizontalDivider(color = cs.outlineVariant.copy(alpha = 0.6f))
                    ContactRow(Icons.Rounded.Language, "Developer Website", TyBrandConfig.DEV_WEB_URL, accent) { onOpenUrl(TyBrandConfig.DEV_WEB_URL) }
                    ContactRow(Icons.AutoMirrored.Rounded.Send, "Telegram Contact", TyBrandConfig.DEV_TELEGRAM_HANDLE, accent) { onOpenUrl(TyBrandConfig.DEV_TELEGRAM_URL) }
                    HorizontalDivider(color = cs.outlineVariant.copy(alpha = 0.6f))
                    Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Icon(Icons.Rounded.SystemUpdate, contentDescription = null, tint = accent, modifier = Modifier.size(18.dp))
                        Text(
                            text = when (updateState) {
                                UpdateCheckState.Idle -> "Check for updates"
                                UpdateCheckState.Checking -> "Checking…"
                                is UpdateCheckState.UpToDate -> "Up to date (v${updateState.info.version})"
                                is UpdateCheckState.UpdateAvailable -> "New v${updateState.info.version} available"
                                is UpdateCheckState.Error -> "Could not reach feed"
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = cs.onSurfaceVariant,
                            modifier = Modifier.weight(1f),
                        )
                        OutlinedButton(onClick = onCheckUpdate, enabled = updateState !is UpdateCheckState.Checking, shape = RoundedCornerShape(8.dp), contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)) {
                            Text("Check", fontSize = 12.sp)
                        }
                    }
                }
            }
        }

        item(key = "sp") { Spacer(Modifier.height(10.dp)) }
    }
}

@Composable
private fun CountTile(label: String, count: Int, color: Color, modifier: Modifier = Modifier) {
    Surface(modifier = modifier, shape = RoundedCornerShape(10.dp), color = color.copy(alpha = 0.12f), border = BorderStroke(1.dp, color.copy(alpha = 0.30f))) {
        Column(modifier = Modifier.padding(vertical = 8.dp), horizontalAlignment = Alignment.CenterHorizontally) {
            Text("$count", style = MaterialTheme.typography.titleLarge, color = color)
            Text(label, style = MaterialTheme.typography.labelSmall.copy(fontSize = 10.sp), color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
private fun FolderRow(path: String, count: Int) {
    Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
        Text(path, style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace, fontSize = 11.5.sp), color = MaterialTheme.colorScheme.onSurface)
        Text("$count item(s)", style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace), color = if (count > 0) TyPalette.AmberWarn else MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun StackedInfo(label: String, value: String) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(8.dp))
            .background(MaterialTheme.colorScheme.surfaceContainerHigh.copy(alpha = 0.55f))
            .padding(horizontal = 10.dp, vertical = 6.dp),
        verticalArrangement = Arrangement.spacedBy(2.dp),
    ) {
        Text(label, style = MaterialTheme.typography.labelSmall.copy(fontSize = 10.sp, fontWeight = FontWeight.SemiBold), color = MaterialTheme.colorScheme.primary)
        SelectionContainer {
            Text(value, style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace, fontSize = 11.sp, lineHeight = 14.5.sp), color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
private fun ContactRow(icon: ImageVector, title: String, subtitle: String, accent: Color, onClick: () -> Unit) {
    Row(
        modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(8.dp)).clickable(onClick = onClick).padding(vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Icon(icon, contentDescription = null, tint = accent, modifier = Modifier.size(18.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurface)
            Text(subtitle, style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace, fontSize = 11.sp), color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Icon(Icons.AutoMirrored.Rounded.OpenInNew, contentDescription = null, tint = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.size(16.dp))
    }
}
