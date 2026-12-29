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
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.OpenInNew
import androidx.compose.material.icons.automirrored.rounded.Send
import androidx.compose.material.icons.rounded.AdminPanelSettings
import androidx.compose.material.icons.rounded.BugReport
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Code
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Description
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
import androidx.compose.material3.FilterChipDefaults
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
    "DETECTED" -> "HIT"
    else -> "N/A"
}

private fun verdictRank(verdict: String): Int = when (verdict) {
    "DETECTED" -> 0
    "SUSPICIOUS" -> 1
    "UNAVAILABLE" -> 2
    else -> 3
}

/**
 * Flashing live developer tag shown while Ty infinity is running.
 */
@Composable
fun DevTycoOnFlashingTag(
    isDark: Boolean,
    modifier: Modifier = Modifier,
) {
    val inf = rememberInfiniteTransition(label = "dev_tycoon_flash")
    val pulseAlpha by inf.animateFloat(
        initialValue = 0.35f,
        targetValue = 1.0f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 720, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse,
        ),
        label = "pulse_alpha",
    )
    val accent = if (isDark) TyPalette.CyanAccent else TyPalette.CyanDeep
    val bg = accent.copy(alpha = if (isDark) 0.14f else 0.10f)
    val border = accent.copy(alpha = (0.35f + 0.65f * pulseAlpha).coerceIn(0f, 1f))

    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(50),
        color = bg,
        border = BorderStroke(1.dp, border),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 9.dp, vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(5.dp),
        ) {
            Box(
                modifier = Modifier
                    .size(7.dp)
                    .alpha(pulseAlpha)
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
                color = accent.copy(alpha = (0.65f + 0.35f * pulseAlpha).coerceIn(0f, 1f)),
                maxLines = 1,
            )
        }
    }
}

@Composable
private fun TyCard(
    modifier: Modifier = Modifier,
    containerColor: Color = MaterialTheme.colorScheme.surfaceContainer,
    borderColor: Color = MaterialTheme.colorScheme.outlineVariant,
    content: @Composable () -> Unit,
) {
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        color = containerColor,
        border = BorderStroke(1.dp, borderColor),
    ) {
        content()
    }
}

@Composable
private fun TyBadge(
    text: String,
    color: Color,
    modifier: Modifier = Modifier,
) {
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(6.dp),
        color = color.copy(alpha = 0.16f),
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
// TAB 1: START SCAN SCREEN
// =========================================================================

@OptIn(ExperimentalLayoutApi::class)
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
    val inf = rememberInfiniteTransition(label = "radar_anim")
    val radarSweep by inf.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 2200, easing = LinearEasing),
            repeatMode = RepeatMode.Restart,
        ),
        label = "sweep",
    )
    val ringScale by inf.animateFloat(
        initialValue = 0.72f,
        targetValue = 1.0f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 1500, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse,
        ),
        label = "ring_pulse",
    )
    val abi = remember { Build.SUPPORTED_ABIS.firstOrNull() ?: "arm64-v8a" }

    LazyColumn(
        state = listState,
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // Hero Scanner Card
        item(key = "scan_hero") {
            val heroBrush = if (isDark) {
                Brush.verticalGradient(listOf(Color(0xFF0D1D2C), Color(0xFF09121B)))
            } else {
                Brush.verticalGradient(listOf(Color(0xFFE6F6FE), Color(0xFFFFFFFF)))
            }
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(18.dp),
                color = Color.Transparent,
                border = BorderStroke(1.dp, accent.copy(alpha = if (isDark) 0.35f else 0.45f)),
            ) {
                Column(
                    modifier = Modifier
                        .background(heroBrush)
                        .padding(horizontal = 18.dp, vertical = 22.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(14.dp),
                ) {
                    // Pulsing logo radar core
                    Box(
                        modifier = Modifier.size(116.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        Canvas(modifier = Modifier.fillMaxSize()) {
                            val r = size.minDimension / 2f
                            drawCircle(
                                color = accent.copy(alpha = 0.14f),
                                radius = r * (if (isRunning) ringScale else 0.96f),
                                style = Stroke(width = 2f),
                            )
                            drawCircle(
                                color = accent.copy(alpha = 0.24f),
                                radius = r * 0.78f,
                                style = Stroke(width = 2f),
                            )
                            if (isRunning) {
                                drawArc(
                                    color = accent,
                                    startAngle = radarSweep,
                                    sweepAngle = 78f,
                                    useCenter = false,
                                    topLeft = Offset(size.width * 0.08f, size.height * 0.08f),
                                    size = Size(size.width * 0.84f, size.height * 0.84f),
                                    style = Stroke(width = 6f, cap = StrokeCap.Round),
                                )
                            }
                        }
                        Box(
                            modifier = Modifier
                                .size(70.dp)
                                .clip(RoundedCornerShape(18.dp))
                                .background(if (isDark) Color(0xFF0A1622) else Color.White)
                                .border(1.5.dp, accent.copy(alpha = 0.55f), RoundedCornerShape(18.dp)),
                            contentAlignment = Alignment.Center,
                        ) {
                            Image(
                                painter = painterResource(R.drawable.ty_logo),
                                contentDescription = TyBrandConfig.APP_NAME,
                                modifier = Modifier.size(68.dp).clip(RoundedCornerShape(16.dp)),
                            )
                        }
                    }

                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        Text(
                            text = TyBrandConfig.APP_NAME,
                            style = MaterialTheme.typography.headlineMedium,
                            color = cs.onSurface,
                        )
                        Text(
                            text = "${TyBrandConfig.BRAND_NAME} · Android Integrity & Root Scanner",
                            style = MaterialTheme.typography.bodySmall,
                            color = cs.onSurfaceVariant,
                        )
                    }

                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        TyBadge(text = Build.MODEL, color = accent)
                        TyBadge(text = "Android ${Build.VERSION.RELEASE}", color = TyPalette.SlateMuted)
                        TyBadge(text = abi, color = TyPalette.SlateMuted)
                        TyBadge(
                            text = if (rootScanEnabled) "Root-Assisted" else "Non-Root",
                            color = if (rootScanEnabled) TyPalette.AmberWarn else TyPalette.MintPass,
                        )
                    }

                    // Primary Scan CTA
                    Button(
                        onClick = { if (!isRunning) onStartScan() },
                        enabled = !isRunning,
                        shape = RoundedCornerShape(12.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = accent,
                            contentColor = if (isDark) Color(0xFF03171D) else Color.White,
                            disabledContainerColor = accent.copy(alpha = 0.45f),
                        ),
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(50.dp),
                    ) {
                        if (isRunning) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(18.dp),
                                strokeWidth = 2.dp,
                                color = if (isDark) Color(0xFF03171D) else Color.White,
                            )
                            Spacer(Modifier.width(10.dp))
                            Text(
                                text = "Scanning device…",
                                style = MaterialTheme.typography.labelLarge.copy(fontSize = 15.sp),
                            )
                        } else {
                            Icon(
                                imageVector = if (report == null) Icons.Rounded.PlayArrow else Icons.Rounded.Refresh,
                                contentDescription = null,
                                modifier = Modifier.size(20.dp),
                            )
                            Spacer(Modifier.width(8.dp))
                            Text(
                                text = if (report == null) "Run Diagnostic Scan" else "Re-Run Diagnostic",
                                style = MaterialTheme.typography.labelLarge.copy(fontSize = 15.sp),
                            )
                        }
                    }

                    if (isRunning) {
                        Column(
                            modifier = Modifier.fillMaxWidth(),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            LinearProgressIndicator(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(4.dp)
                                    .clip(RoundedCornerShape(4.dp)),
                                color = accent,
                                trackColor = accent.copy(alpha = 0.16f),
                            )
                            Text(
                                text = activePhaseLabel.ifBlank { "Checking hardware, memory, mounts, modules & scripts…" },
                                style = MaterialTheme.typography.labelSmall,
                                color = cs.onSurfaceVariant,
                            )
                        }
                    }
                }
            }
        }

        if (errorMsg != null) {
            item(key = "scan_error") {
                TyCard(
                    containerColor = cs.errorContainer.copy(alpha = 0.45f),
                    borderColor = cs.error.copy(alpha = 0.5f),
                ) {
                    Text(
                        text = "Scan error: $errorMsg",
                        style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                        color = cs.onErrorContainer,
                        modifier = Modifier.padding(12.dp),
                    )
                }
            }
        }

        // Quick Result Preview Card after scan completes
        if (report != null && !isRunning) {
            item(key = "quick_result") {
                val color = verdictAccent(report.overallVerdict, isDark)
                val title = when (report.overallVerdict) {
                    "CLEAN" -> "Device Looks Clean"
                    "SUSPICIOUS" -> "Warnings Found"
                    "DETECTED" -> "Issues Detected"
                    else -> "Scan Incomplete"
                }
                val secStr = if (elapsedMs >= 1000L) String.format(Locale.US, "%.1fs", elapsedMs / 1000.0) else "${elapsedMs}ms"
                val alerts = report.findings.count { it.verdict == "DETECTED" || it.verdict == "SUSPICIOUS" }
                TyCard(borderColor = color.copy(alpha = 0.5f)) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            Icon(
                                imageVector = when (report.overallVerdict) {
                                    "CLEAN" -> Icons.Rounded.VerifiedUser
                                    "SUSPICIOUS" -> Icons.Rounded.WarningAmber
                                    "DETECTED" -> Icons.Rounded.GppBad
                                    else -> Icons.Rounded.Shield
                                },
                                contentDescription = null,
                                tint = color,
                                modifier = Modifier.size(28.dp),
                            )
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = title,
                                    style = MaterialTheme.typography.titleMedium,
                                    color = cs.onSurface,
                                )
                                Text(
                                    text = "${report.findings.size} checks completed in $secStr · Risk ${report.totalScore}/100 · $alerts alert(s)",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = cs.onSurfaceVariant,
                                )
                            }
                            TyBadge(text = verdictLabel(report.overallVerdict), color = color)
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            OutlinedButton(
                                onClick = onJumpToFindings,
                                shape = RoundedCornerShape(10.dp),
                                modifier = Modifier.weight(1f),
                            ) {
                                Text("View Findings")
                            }
                            OutlinedButton(
                                onClick = onJumpToSummary,
                                shape = RoundedCornerShape(10.dp),
                                modifier = Modifier.weight(1f),
                            ) {
                                Text("Open Summary")
                            }
                        }
                    }
                }
            }
        }

        // Optional Root-Assisted Scan Card
        item(key = "root_toggle") {
            TyCard {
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
                            .size(38.dp)
                            .clip(RoundedCornerShape(10.dp))
                            .background(TyPalette.AmberWarn.copy(alpha = 0.14f)),
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.AdminPanelSettings,
                            contentDescription = null,
                            tint = if (isDark) TyPalette.AmberWarn else TyPalette.AmberWarnDark,
                            modifier = Modifier.size(20.dp),
                        )
                    }
                    Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text(
                            text = "Root Deep-Scan (Optional su)",
                            style = MaterialTheme.typography.titleSmall,
                            color = cs.onSurface,
                        )
                        Text(
                            text = "Unlock full inspection of /data/local/tmp, /data/adb & /data/and/modules, CE/DE usage stats, purge/LKM/watchdog scripts, and local WebUI servers.",
                            style = MaterialTheme.typography.bodySmall.copy(fontSize = 11.5.sp, lineHeight = 15.5.sp),
                            color = cs.onSurfaceVariant,
                        )
                        if (rootGranted != null) {
                            Text(
                                text = if (rootGranted) "Last scan: root access granted" else "Last scan: root not granted (sandbox only)",
                                style = MaterialTheme.typography.labelSmall,
                                color = if (rootGranted) TyPalette.MintPass else TyPalette.AmberWarn,
                            )
                        }
                    }
                    Switch(
                        checked = rootScanEnabled,
                        onCheckedChange = onToggleRootScan,
                        colors = SwitchDefaults.colors(
                            checkedThumbColor = if (isDark) Color(0xFF03171D) else Color.White,
                            checkedTrackColor = accent,
                        ),
                    )
                }
            }
        }

        // What gets scanned overview
        item(key = "scan_coverage") {
            TyCard {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Text(
                        text = "Diagnostic Modules (4 Layers)",
                        style = MaterialTheme.typography.titleSmall,
                        color = accent,
                    )
                    CoverageLine(Icons.Rounded.VerifiedUser, "Trust & Attestation", "Hardware key chains, boot state, patch alignment, root anchor")
                    CoverageLine(Icons.Rounded.Memory, "Memory & Runtime", "Library integrity, hidden code regions, hook proxies, signal handlers")
                    CoverageLine(Icons.Rounded.Security, "Kernel & Storage", "Overlay mounts, read-only tampering, SELinux rules, syscall boundaries")
                    CoverageLine(Icons.Rounded.Radar, "Deep Mechanism Scan (T1–T11)", "Soft reboot, /tmp execs, /data/adb & /data/and modules, KernelSU, usage/battery/appops wipes, Zygote restarts, purge scripts, .ko/.kpm loaders, watchdogs, FIFO IPC, local WebUI servers")
                }
            }
        }

        // Developer Contact Strip
        item(key = "dev_contact") {
            TyCard {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            text = "Built by ${TyBrandConfig.BRAND_NAME}",
                            style = MaterialTheme.typography.titleSmall,
                            color = cs.onSurface,
                        )
                        DevTycoOnFlashingTag(isDark = isDark)
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        OutlinedButton(
                            onClick = { onOpenUrl(TyBrandConfig.DEV_WEB_URL) },
                            shape = RoundedCornerShape(10.dp),
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                            modifier = Modifier.weight(1f),
                        ) {
                            Icon(Icons.Rounded.Language, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Dev Web", maxLines = 1)
                        }
                        OutlinedButton(
                            onClick = { onOpenUrl(TyBrandConfig.DEV_TELEGRAM_URL) },
                            shape = RoundedCornerShape(10.dp),
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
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

        item(key = "scan_spacer") { Spacer(Modifier.height(10.dp)) }
    }
}

@Composable
private fun CoverageLine(icon: ImageVector, title: String, subtitle: String) {
    val cs = MaterialTheme.colorScheme
    Row(
        verticalAlignment = Alignment.Top,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            tint = cs.primary,
            modifier = Modifier
                .padding(top = 2.dp)
                .size(17.dp),
        )
        Column(modifier = Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.labelLarge, color = cs.onSurface)
            Text(subtitle, style = MaterialTheme.typography.bodySmall.copy(fontSize = 11.5.sp), color = cs.onSurfaceVariant)
        }
    }
}

// =========================================================================
// TAB 2: FINDINGS SCREEN
// =========================================================================

@OptIn(ExperimentalLayoutApi::class)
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
        Box(
            modifier = modifier
                .fillMaxSize()
                .padding(24.dp),
            contentAlignment = Alignment.Center,
        ) {
            TyCard {
                Column(
                    modifier = Modifier.padding(22.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Search,
                        contentDescription = null,
                        tint = accent,
                        modifier = Modifier.size(34.dp),
                    )
                    Text("No Findings Yet", style = MaterialTheme.typography.titleMedium, color = cs.onSurface)
                    Text(
                        "Run a scan on the Scan tab to inspect all security checks, exposed files, and module detections.",
                        style = MaterialTheme.typography.bodySmall,
                        color = cs.onSurfaceVariant,
                    )
                    Button(
                        onClick = onJumpToScan,
                        shape = RoundedCornerShape(10.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = accent, contentColor = if (isDark) Color(0xFF03171D) else Color.White),
                    ) {
                        Text("Go to Scan")
                    }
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
            .filter { f ->
                if (!anomaliesOnly) true else f.verdict == "DETECTED" || f.verdict == "SUSPICIOUS"
            }
            .filter { f ->
                if (q.isEmpty()) true else {
                    val t = ProbeLocalizer.title(f, false).lowercase(Locale.US)
                    val s = ProbeLocalizer.summary(f, false).lowercase(Locale.US)
                    t.contains(q) || s.contains(q) || f.id.lowercase(Locale.US).contains(q) || f.evidence.lowercase(Locale.US).contains(q)
                }
            }
            .sortedWith(compareBy<HoneyBadgerFinding> { verdictRank(it.verdict) }.thenBy { it.tier })
    }

    val alertCount = remember(report) {
        report.findings.count { it.verdict == "DETECTED" || it.verdict == "SUSPICIOUS" }
    }

    LazyColumn(
        state = listState,
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        item(key = "findings_controls") {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = searchQuery,
                    onValueChange = onSearchChange,
                    placeholder = { Text("Search checks, files, modules…", fontSize = 13.sp) },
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

                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    TyDomainFilter.entries.forEach { f ->
                        val selected = f == selectedFilter
                        FilterChip(
                            selected = selected,
                            onClick = { onSelectFilter(f) },
                            label = {
                                Text(
                                    text = if (f == TyDomainFilter.ALL) "All (${report.findings.size})" else f.label,
                                    maxLines = 1,
                                )
                            },
                            colors = FilterChipDefaults.filterChipColors(
                                selectedContainerColor = accent.copy(alpha = 0.2f),
                                selectedLabelColor = accent,
                            ),
                        )
                    }
                    FilterChip(
                        selected = anomaliesOnly,
                        onClick = { onToggleAnomaliesOnly(!anomaliesOnly) },
                        label = { Text("Alerts ($alertCount)") },
                        colors = FilterChipDefaults.filterChipColors(
                            selectedContainerColor = TyPalette.CrimsonHit.copy(alpha = 0.2f),
                            selectedLabelColor = if (isDark) TyPalette.CrimsonHit else TyPalette.CrimsonHitDark,
                        ),
                    )
                }

                Text(
                    text = "Showing ${filtered.size} check(s) · Tap any card for full details",
                    style = MaterialTheme.typography.labelSmall,
                    color = cs.onSurfaceVariant,
                    modifier = Modifier.padding(horizontal = 2.dp),
                )
            }
        }

        if (filtered.isEmpty()) {
            item(key = "findings_empty") {
                TyCard {
                    Text(
                        text = "No checks match your current search or filter.",
                        style = MaterialTheme.typography.bodySmall,
                        color = cs.onSurfaceVariant,
                        modifier = Modifier.padding(16.dp),
                    )
                }
            }
        } else {
            items(filtered, key = { it.id }) { finding ->
                TyFindingCard(
                    finding = finding,
                    isDark = isDark,
                    onCopyEvidence = { text -> onCopyEvidence(finding.id, text) },
                )
            }
        }

        item(key = "findings_spacer") { Spacer(Modifier.height(10.dp)) }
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
        else -> finding.domain
    }
    val rawRows = remember(finding.rawEvidence) { parseRawRows(finding.rawEvidence) }

    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .animateContentSize(),
        shape = RoundedCornerShape(12.dp),
        color = cs.surfaceContainer,
        border = BorderStroke(
            width = 1.dp,
            color = if (finding.verdict == "DETECTED" || finding.verdict == "SUSPICIOUS") {
                color.copy(alpha = 0.45f)
            } else {
                cs.outlineVariant
            },
        ),
    ) {
        Row(modifier = Modifier.fillMaxWidth()) {
            // Sharp vertical left status bar
            Box(
                modifier = Modifier
                    .width(4.dp)
                    .background(color),
            ) {
                Spacer(Modifier.height(if (expanded) 120.dp else 64.dp))
            }

            Column(
                modifier = Modifier
                    .weight(1f)
                    .clickable { expanded = !expanded }
                    .padding(horizontal = 12.dp, vertical = 10.dp),
                verticalArrangement = Arrangement.spacedBy(5.dp),
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(
                        text = displayTitle,
                        style = MaterialTheme.typography.titleSmall,
                        color = cs.onSurface,
                        maxLines = if (expanded) 2 else 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f),
                    )
                    TyBadge(
                        text = if (finding.score > 0 && finding.verdict != "CLEAN") {
                            "${verdictLabel(finding.verdict)} +${finding.score}"
                        } else {
                            verdictLabel(finding.verdict)
                        },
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

                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Text(
                        text = domainLabel + (if (finding.code.isNotBlank()) " · ${finding.code}" else "") +
                            (if (finding.isolation == "root_ro") " · Root" else ""),
                        style = MaterialTheme.typography.labelSmall.copy(fontSize = 10.sp),
                        color = cs.onSurfaceVariant.copy(alpha = 0.8f),
                        modifier = Modifier.weight(1f),
                    )
                    Icon(
                        imageVector = Icons.Rounded.ChevronRight,
                        contentDescription = null,
                        tint = cs.onSurfaceVariant,
                        modifier = Modifier.size(16.dp),
                    )
                }

                AnimatedVisibility(visible = expanded) {
                    val copyPayload = remember(finding, displayTitle, displaySummary) {
                        buildString {
                            appendLine("$displayTitle (${verdictLabel(finding.verdict)}, Score=${finding.score})")
                            appendLine("Summary: $displaySummary")
                            if (finding.evidence.isNotBlank()) {
                                appendLine("Details:")
                                appendLine(finding.evidence)
                            }
                            if (!finding.rawEvidence.isNullOrBlank()) {
                                appendLine("Raw JSON:")
                                append(finding.rawEvidence)
                            }
                        }
                    }
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(top = 6.dp)
                            .clip(RoundedCornerShape(10.dp))
                            .background(cs.surfaceContainerHigh)
                            .padding(10.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = "Details & Evidence",
                                style = MaterialTheme.typography.labelMedium,
                                color = cs.primary,
                                modifier = Modifier.weight(1f),
                            )
                            IconButton(
                                onClick = { onCopyEvidence(copyPayload) },
                                modifier = Modifier.size(28.dp),
                            ) {
                                Icon(
                                    Icons.Rounded.ContentCopy,
                                    contentDescription = "Copy details",
                                    tint = cs.primary,
                                    modifier = Modifier.size(15.dp),
                                )
                            }
                        }

                        if (finding.evidence.isNotBlank()) {
                            SelectionContainer {
                                Text(
                                    text = finding.evidence,
                                    style = MaterialTheme.typography.bodySmall.copy(
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 11.sp,
                                        lineHeight = 15.5.sp,
                                    ),
                                    color = cs.onSurface,
                                )
                            }
                        }

                        if (rawRows.isNotEmpty()) {
                            HorizontalDivider(color = cs.outlineVariant.copy(alpha = 0.6f))
                            Text(
                                text = "Technical Fields (${rawRows.size})",
                                style = MaterialTheme.typography.labelSmall,
                                color = cs.onSurfaceVariant,
                            )
                            rawRows.take(25).forEach { (k, v) ->
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                ) {
                                    Text(
                                        text = k,
                                        style = MaterialTheme.typography.labelSmall.copy(
                                            fontFamily = FontFamily.Monospace,
                                            fontSize = 10.sp,
                                        ),
                                        color = cs.primary,
                                        modifier = Modifier.weight(0.36f),
                                    )
                                    Text(
                                        text = v.take(500),
                                        style = MaterialTheme.typography.bodySmall.copy(
                                            fontFamily = FontFamily.Monospace,
                                            fontSize = 10.sp,
                                            lineHeight = 13.5.sp,
                                        ),
                                        color = cs.onSurfaceVariant,
                                        modifier = Modifier.weight(0.64f),
                                    )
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
// TAB 3: DETECTION SUMMARY SCREEN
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
    val pageKb = remember {
        runCatching { Os.sysconf(OsConstants._SC_PAGESIZE) / 1024L }.getOrDefault(4L)
    }

    LazyColumn(
        state = listState,
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        if (report == null) {
            item(key = "summary_empty") {
                TyCard {
                    Column(
                        modifier = Modifier.padding(22.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Icon(Icons.Rounded.Radar, contentDescription = null, tint = accent, modifier = Modifier.size(34.dp))
                        Text("Summary Ready After Scan", style = MaterialTheme.typography.titleMedium, color = cs.onSurface)
                        Text(
                            "Run a full scan first to view your risk gauge, category breakdown, exposed paths, and exportable report.",
                            style = MaterialTheme.typography.bodySmall,
                            color = cs.onSurfaceVariant,
                        )
                        Button(
                            onClick = onJumpToScan,
                            shape = RoundedCornerShape(10.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = accent, contentColor = if (isDark) Color(0xFF03171D) else Color.White),
                        ) {
                            Text("Start Scan")
                        }
                    }
                }
            }
        } else {
            val passedCount = report.findings.count { it.verdict == "CLEAN" }
            val warnCount = report.findings.count { it.verdict == "SUSPICIOUS" }
            val hitCount = report.findings.count { it.verdict == "DETECTED" }
            val skipCount = report.findings.count { it.verdict == "UNAVAILABLE" }
            val overallColor = verdictAccent(report.overallVerdict, isDark)
            val exposedFinding = report.findings.firstOrNull { it.id == "ty_exposed_files" }
            val exposedJson = exposedFinding?.rawEvidence?.let { runCatching { JSONObject(it) }.getOrNull() }

            // 1. Radial Risk Gauge Card
            item(key = "summary_gauge") {
                TyCard(borderColor = overallColor.copy(alpha = 0.5f)) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Box(
                            modifier = Modifier.size(154.dp),
                            contentAlignment = Alignment.Center,
                        ) {
                            val trackColor = cs.outlineVariant
                            Canvas(modifier = Modifier.fillMaxSize()) {
                                val stroke = 14.dp.toPx()
                                val inset = stroke / 2f
                                val arcSize = Size(size.width - stroke, size.height - stroke)
                                drawArc(
                                    color = trackColor,
                                    startAngle = 140f,
                                    sweepAngle = 260f,
                                    useCenter = false,
                                    topLeft = Offset(inset, inset),
                                    size = arcSize,
                                    style = Stroke(width = stroke, cap = StrokeCap.Round),
                                )
                                val sweep = 260f * (report.totalScore.coerceIn(0, 100) / 100f)
                                drawArc(
                                    color = overallColor,
                                    startAngle = 140f,
                                    sweepAngle = if (report.overallVerdict == "CLEAN") 260f else sweep.coerceAtLeast(10f),
                                    useCenter = false,
                                    topLeft = Offset(inset, inset),
                                    size = arcSize,
                                    style = Stroke(width = stroke, cap = StrokeCap.Round),
                                )
                            }
                            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                Text(
                                    text = "${report.totalScore}",
                                    style = MaterialTheme.typography.displaySmall,
                                    color = overallColor,
                                )
                                Text(
                                    text = "RISK / 100",
                                    style = MaterialTheme.typography.labelSmall.copy(fontSize = 10.sp, letterSpacing = 0.8.sp),
                                    color = cs.onSurfaceVariant,
                                )
                            }
                        }

                        TyBadge(
                            text = when (report.overallVerdict) {
                                "CLEAN" -> "VERDICT: CLEAN"
                                "SUSPICIOUS" -> "VERDICT: WARNINGS"
                                "DETECTED" -> "VERDICT: DETECTED"
                                else -> "VERDICT: INCOMPLETE"
                            },
                            color = overallColor,
                        )

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            SummaryCountTile("Passed", passedCount, if (isDark) TyPalette.MintPass else TyPalette.MintPassDark, Modifier.weight(1f))
                            SummaryCountTile("Warn", warnCount, if (isDark) TyPalette.AmberWarn else TyPalette.AmberWarnDark, Modifier.weight(1f))
                            SummaryCountTile("Hit", hitCount, if (isDark) TyPalette.CrimsonHit else TyPalette.CrimsonHitDark, Modifier.weight(1f))
                            SummaryCountTile("Skipped", skipCount, TyPalette.SlateMuted, Modifier.weight(1f))
                        }
                    }
                }
            }

            // 2. Category Breakdown
            item(key = "summary_categories") {
                val cats = listOf(
                    Triple(TyDomainFilter.HARDWARE, "Trust & Attestation", report.findings.filter { it.domain == "attestation" }),
                    Triple(TyDomainFilter.RUNTIME, "Memory & Runtime", report.findings.filter { it.domain.startsWith("zygisk_") }),
                    Triple(TyDomainFilter.SYSTEM, "Kernel & Storage", report.findings.filter { it.domain.startsWith("ksu_") }),
                    Triple(TyDomainFilter.TY_EXTRA, "Deep Mechanisms (T1–T11)", report.findings.filter { it.domain == TyExtraProbes.DOMAIN_TY_EXTRA }),
                )
                TyCard {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Text("Category Breakdown", style = MaterialTheme.typography.titleSmall, color = accent)
                        cats.forEach { (filter, label, list) ->
                            val hits = list.count { it.verdict == "DETECTED" || it.verdict == "SUSPICIOUS" }
                            val passed = list.count { it.verdict == "CLEAN" }
                            val ratio = if (list.isEmpty()) 0f else passed.toFloat() / list.size.toFloat()
                            val barColor = if (hits > 0) (if (isDark) TyPalette.CrimsonHit else TyPalette.CrimsonHitDark) else (if (isDark) TyPalette.MintPass else TyPalette.MintPassDark)
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(8.dp))
                                    .clickable { onJumpToCategory(filter) }
                                    .padding(vertical = 3.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp),
                            ) {
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                    Text(label, style = MaterialTheme.typography.labelLarge, color = cs.onSurface)
                                    Text(
                                        text = if (hits > 0) "$hits alert(s) / ${list.size}" else "$passed passed / ${list.size}",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = barColor,
                                    )
                                }
                                LinearProgressIndicator(
                                    progress = { ratio.coerceIn(0f, 1f) },
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .height(6.dp)
                                        .clip(RoundedCornerShape(6.dp)),
                                    color = barColor,
                                    trackColor = cs.surfaceContainerHighest,
                                )
                            }
                        }
                    }
                }
            }

            // 3. Exposed Paths Snapshot
            item(key = "summary_paths") {
                val rootGranted = exposedJson?.optBoolean("rootGranted", false) ?: false
                val tmpCnt = exposedJson?.optJSONArray("dataLocalTmp")?.length() ?: 0
                val adbCnt = exposedJson?.optJSONArray("dataAdbModules")?.length() ?: 0
                val andCnt = exposedJson?.optJSONArray("dataAndModules")?.length() ?: 0
                TyCard {
                    Column(
                        modifier = Modifier
                            .clickable { onJumpToCategory(TyDomainFilter.TY_EXTRA) }
                            .padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Icon(Icons.Rounded.FolderOpen, contentDescription = null, tint = accent, modifier = Modifier.size(18.dp))
                            Text("Exposed Paths Snapshot", style = MaterialTheme.typography.titleSmall, color = accent, modifier = Modifier.weight(1f))
                            TyBadge(
                                text = if (rootGranted) "ROOT VIEW" else "SANDBOX",
                                color = if (rootGranted) TyPalette.AmberWarn else TyPalette.SlateMuted,
                            )
                        }
                        SummaryKv("/data/local/tmp", "$tmpCnt item(s) listed")
                        SummaryKv("/data/adb/modules", "$adbCnt item(s) listed")
                        SummaryKv("/data/and/modules", "$andCnt item(s) listed")
                        Text(
                            text = "Tap to open Deep checks and view every listed file & script.",
                            style = MaterialTheme.typography.labelSmall,
                            color = cs.onSurfaceVariant,
                        )
                    }
                }
            }

            // 4. Device & Boot Telemetry
            item(key = "summary_device") {
                val att = report.attestationTelemetry
                val secStr = if (elapsedMs >= 1000L) String.format(Locale.US, "%.1fs", elapsedMs / 1000.0) else "${elapsedMs}ms"
                TyCard {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Text("Device & Boot Snapshot", style = MaterialTheme.typography.titleSmall, color = accent)
                        SummaryKv("Device", "${Build.BRAND} ${Build.MODEL}")
                        SummaryKv("Android / API", "${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT}) · ${pageKb}KB page")
                        SummaryKv("Kernel", report.unameRelease.ifBlank { "-" })
                        SummaryKv("SELinux", report.selinuxCtx.ifBlank { "-" })
                        SummaryKv("Security Level", "${att.attestationSecLevel} · ${att.rootClassification}")
                        SummaryKv(
                            "Verified Boot",
                            "${att.verifiedBootState} · " + when (att.deviceLocked) {
                                true -> "Locked"
                                false -> "Unlocked"
                                null -> "Unknown"
                            },
                        )
                        SummaryKv("Process / Time", "UID ${report.uid} · PID ${report.pid} · Seccomp ${report.seccompMode}/${report.seccompFilters} · $secStr")
                    }
                }
            }

            // 5. Export Report
            item(key = "summary_export") {
                TyCard {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text("Export Report", style = MaterialTheme.typography.titleSmall, color = accent)
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            OutlinedButton(
                                onClick = { onCopyMarkdown(report) },
                                shape = RoundedCornerShape(10.dp),
                                modifier = Modifier.weight(1f),
                            ) {
                                Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Copy MD")
                            }
                            OutlinedButton(
                                onClick = { onShareMarkdown(report) },
                                shape = RoundedCornerShape(10.dp),
                                modifier = Modifier.weight(1f),
                            ) {
                                Icon(Icons.Rounded.Description, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Export .md")
                            }
                        }
                        OutlinedButton(
                            onClick = { onCopyJson(report) },
                            shape = RoundedCornerShape(10.dp),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Icon(Icons.Rounded.Code, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Copy Raw JSON (${report.rawJson.length} B)")
                        }
                    }
                }
            }
        }

        // 6. Theme, Updates & Ty.builds Credits (always visible on Summary)
        item(key = "summary_about") {
            TyCard {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text(
                            text = "${TyBrandConfig.APP_NAME} · v${BuildConfig.VERSION_NAME}",
                            style = MaterialTheme.typography.titleSmall,
                            color = accent,
                        )
                        DevTycoOnFlashingTag(isDark = isDark)
                    }

                    // Theme switcher pills
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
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

                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp))
                            .clickable { onOpenUrl(TyBrandConfig.DEV_WEB_URL) }
                            .padding(vertical = 6.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Icon(Icons.Rounded.Language, contentDescription = null, tint = accent, modifier = Modifier.size(18.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Developer Website", style = MaterialTheme.typography.labelLarge, color = cs.onSurface)
                            Text(TyBrandConfig.DEV_WEB_URL, style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace, fontSize = 11.sp), color = cs.onSurfaceVariant)
                        }
                        Icon(Icons.AutoMirrored.Rounded.OpenInNew, contentDescription = null, tint = cs.onSurfaceVariant, modifier = Modifier.size(16.dp))
                    }

                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp))
                            .clickable { onOpenUrl(TyBrandConfig.DEV_TELEGRAM_URL) }
                            .padding(vertical = 6.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Icon(Icons.AutoMirrored.Rounded.Send, contentDescription = null, tint = accent, modifier = Modifier.size(18.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Telegram Contact", style = MaterialTheme.typography.labelLarge, color = cs.onSurface)
                            Text(TyBrandConfig.DEV_TELEGRAM_HANDLE, style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace, fontSize = 11.sp), color = cs.onSurfaceVariant)
                        }
                        Icon(Icons.AutoMirrored.Rounded.OpenInNew, contentDescription = null, tint = cs.onSurfaceVariant, modifier = Modifier.size(16.dp))
                    }

                    HorizontalDivider(color = cs.outlineVariant.copy(alpha = 0.6f))

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Icon(Icons.Rounded.SystemUpdate, contentDescription = null, tint = accent, modifier = Modifier.size(18.dp))
                        Text(
                            text = when (updateState) {
                                UpdateCheckState.Idle -> "Check for app updates"
                                UpdateCheckState.Checking -> "Checking updates…"
                                is UpdateCheckState.UpToDate -> "You are up to date (v${updateState.info.version})"
                                is UpdateCheckState.UpdateAvailable -> "New update v${updateState.info.version} available"
                                is UpdateCheckState.Error -> "Update check unavailable"
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = cs.onSurfaceVariant,
                            modifier = Modifier.weight(1f),
                        )
                        OutlinedButton(
                            onClick = onCheckUpdate,
                            enabled = updateState !is UpdateCheckState.Checking,
                            shape = RoundedCornerShape(8.dp),
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                        ) {
                            Text("Check", fontSize = 12.sp)
                        }
                    }
                }
            }
        }

        item(key = "summary_spacer") { Spacer(Modifier.height(10.dp)) }
    }
}

@Composable
private fun SummaryCountTile(label: String, count: Int, color: Color, modifier: Modifier = Modifier) {
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(10.dp),
        color = color.copy(alpha = 0.12f),
        border = BorderStroke(1.dp, color.copy(alpha = 0.30f)),
    ) {
        Column(
            modifier = Modifier.padding(vertical = 8.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Text(
                text = "$count",
                style = MaterialTheme.typography.titleLarge,
                color = color,
            )
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall.copy(fontSize = 10.sp),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun SummaryKv(key: String, value: String) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        verticalAlignment = Alignment.Top,
    ) {
        Text(
            text = key,
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.SemiBold,
            color = MaterialTheme.colorScheme.onSurface,
            modifier = Modifier.weight(0.36f),
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace, fontSize = 11.sp),
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.weight(0.64f),
        )
    }
}
