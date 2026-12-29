package tybuilds.two

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Color as AndroidColor
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ListAlt
import androidx.compose.material.icons.rounded.Assessment
import androidx.compose.material.icons.rounded.DarkMode
import androidx.compose.material.icons.rounded.LightMode
import androidx.compose.material.icons.rounded.Radar
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.FileProvider
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import kotlinx.coroutines.launch
import tybuilds.two.ui.components.DevTycoOnFlashingTag
import tybuilds.two.ui.components.TyDomainFilter
import tybuilds.two.ui.components.TyFindingsScreen
import tybuilds.two.ui.components.TyScanScreen
import tybuilds.two.ui.components.TySummaryScreen
import tybuilds.two.ui.theme.ThemeMode
import tybuilds.two.ui.theme.ThemePreferences
import tybuilds.two.ui.theme.TyInfinityTheme
import tybuilds.two.ui.theme.TyPalette

class MainActivity : ComponentActivity() {
    private val viewModel: HoneypotViewModel by viewModels()
    private val externalTab = mutableStateOf("")
    private val externalThemeOverride = mutableStateOf("")
    private val safeProbeRegex = Regex("^[A-Za-z0-9_,]{1,64}$")

    private fun consumeIntent(intent: Intent?) {
        if (intent == null) return
        val tab = intent.getStringExtra("tab")
        if (!tab.isNullOrBlank()) {
            externalTab.value = tab.lowercase()
            intent.removeExtra("tab")
        }
        val theme = intent.getStringExtra("theme")
        if (!theme.isNullOrBlank()) {
            externalThemeOverride.value = theme.lowercase()
            intent.removeExtra("theme")
        }
        if (BuildConfig.DEBUG && intent.getBooleanExtra("auto_run", false)) {
            val rawProbe = intent.getStringExtra("probe")?.trim().orEmpty()
            val probeCsv = if (rawProbe.isEmpty() || safeProbeRegex.matches(rawProbe)) rawProbe else ""
            val ph = intent.getIntExtra("phase", -1)
            val phaseMask = if (ph in 0..5) (1 shl ph) else 0
            val includeRaw = intent.getBooleanExtra("raw", true)
            intent.removeExtra("auto_run")
            intent.removeExtra("probe")
            intent.removeExtra("phase")
            intent.removeExtra("raw")
            viewModel.triggerScan(
                rawProbeCsv = probeCsv,
                phaseMask = phaseMask,
                includeRaw = includeRaw,
                isExternalIntent = true,
            )
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        TyGuard.ensureVerified(this)
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        if (savedInstanceState == null) {
            consumeIntent(intent)
        }
        setContent {
            var themeMode by remember { mutableStateOf(ThemePreferences.loadThemeMode(this)) }
            var dynamicColor by remember { mutableStateOf(ThemePreferences.loadDynamicColor(this)) }

            val extTheme = externalThemeOverride.value
            LaunchedEffect(extTheme) {
                if (extTheme.isNotEmpty()) {
                    themeMode = ThemeMode.fromKey(extTheme)
                }
            }

            val isDark = when (themeMode) {
                ThemeMode.SYSTEM -> isSystemInDarkTheme()
                ThemeMode.LIGHT -> false
                ThemeMode.DARK -> true
            }

            DisposableEffect(isDark) {
                enableEdgeToEdge(
                    statusBarStyle = SystemBarStyle.auto(
                        AndroidColor.TRANSPARENT,
                        AndroidColor.TRANSPARENT,
                    ) { isDark },
                    navigationBarStyle = SystemBarStyle.auto(
                        AndroidColor.TRANSPARENT,
                        AndroidColor.TRANSPARENT,
                    ) { isDark },
                )
                onDispose {}
            }

            TyInfinityTheme(
                darkTheme = isDark,
                dynamicColor = dynamicColor,
            ) {
                TyInfinityApp(
                    viewModel = viewModel,
                    themeMode = themeMode,
                    isDark = isDark,
                    onThemeModeChange = { next ->
                        themeMode = next
                        ThemePreferences.saveThemeMode(this@MainActivity, next)
                    },
                    externalTab = externalTab.value,
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        consumeIntent(intent)
    }
}

private enum class TyTab(val label: String) {
    SCAN("Scan"),
    FINDINGS("Findings"),
    SUMMARY("Summary"),
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun TyInfinityApp(
    viewModel: HoneypotViewModel,
    themeMode: ThemeMode,
    isDark: Boolean,
    onThemeModeChange: (ThemeMode) -> Unit,
    externalTab: String,
) {
    val context = LocalContext.current
    val resources = LocalResources.current
    val scope = rememberCoroutineScope()
    val uiState by viewModel.uiState.collectAsStateWithLifecycle()

    var currentTab by rememberSaveable { mutableStateOf(TyTab.SCAN) }
    var selectedFilter by rememberSaveable { mutableStateOf(TyDomainFilter.ALL) }
    var anomaliesOnly by rememberSaveable { mutableStateOf(false) }
    var searchQuery by rememberSaveable { mutableStateOf("") }

    val scanListState = rememberLazyListState()
    val findingsListState = rememberLazyListState()
    val summaryListState = rememberLazyListState()
    val accent = if (isDark) TyPalette.CyanAccent else TyPalette.CyanDeep

    LaunchedEffect(externalTab) {
        when (externalTab) {
            "scan", "home" -> currentTab = TyTab.SCAN
            "findings" -> currentTab = TyTab.FINDINGS
            "summary", "settings" -> currentTab = TyTab.SUMMARY
        }
    }

    LaunchedEffect(uiState.report) {
        val rep = uiState.report
        if (rep != null && anomaliesOnly) {
            val count = rep.findings.count { it.verdict == "DETECTED" || it.verdict == "SUSPICIOUS" }
            if (count == 0) anomaliesOnly = false
        }
    }

    fun copyText(label: String, text: String, toast: String) {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText(label, text))
        Toast.makeText(context, toast, Toast.LENGTH_SHORT).show()
    }

    fun openUrl(url: String) {
        if (!url.startsWith("https://", ignoreCase = true)) {
            copyText("URL", url, resources.getString(R.string.toast_no_browser_copied))
            return
        }
        runCatching {
            context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
        }.onFailure {
            copyText("URL", url, resources.getString(R.string.toast_no_browser_copied))
        }
    }

    fun copyMarkdown(target: UnifiedHoneyBadgerReport) {
        scope.launch {
            val md = viewModel.formatMarkdownAsync(target)
            copyText(
                "TyInfinityMarkdown",
                md,
                resources.getString(R.string.toast_copied_md_fmt, md.toByteArray(Charsets.UTF_8).size),
            )
        }
    }

    fun shareMarkdown(target: UnifiedHoneyBadgerReport) {
        scope.launch {
            runCatching {
                val outFile = viewModel.exportMarkdownFileAsync(target)
                val uri = FileProvider.getUriForFile(
                    context,
                    "${BuildConfig.APPLICATION_ID}.fileprovider",
                    outFile,
                )
                val intent = Intent(Intent.ACTION_SEND).apply {
                    type = "text/markdown"
                    putExtra(Intent.EXTRA_SUBJECT, resources.getString(R.string.share_subject_fmt, Build.MODEL))
                    putExtra(Intent.EXTRA_STREAM, uri)
                    clipData = ClipData.newRawUri(outFile.name, uri)
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                }
                context.startActivity(Intent.createChooser(intent, resources.getString(R.string.share_chooser_title)))
            }.onFailure { err ->
                Toast.makeText(
                    context,
                    resources.getString(R.string.toast_share_md_failed_fmt, err.message ?: err.javaClass.simpleName),
                    Toast.LENGTH_SHORT,
                ).show()
            }
        }
    }

    Scaffold(
        modifier = Modifier.fillMaxSize(),
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            Column {
                TopAppBar(
                    colors = TopAppBarDefaults.topAppBarColors(
                        containerColor = MaterialTheme.colorScheme.surfaceContainerLow,
                    ),
                    navigationIcon = {
                        Box(
                            modifier = Modifier
                                .padding(start = 12.dp, end = 8.dp)
                                .size(34.dp)
                                .clip(RoundedCornerShape(10.dp))
                                .background(if (isDark) Color(0xFF0A1622) else Color.White)
                                .border(1.dp, accent.copy(alpha = 0.5f), RoundedCornerShape(10.dp)),
                            contentAlignment = Alignment.Center,
                        ) {
                            Image(
                                painter = painterResource(R.drawable.ty_logo),
                                contentDescription = TyBrandConfig.APP_NAME,
                                modifier = Modifier
                                    .size(34.dp)
                                    .clip(RoundedCornerShape(10.dp)),
                            )
                        }
                    },
                    title = {
                        Column {
                            Text(
                                text = TyBrandConfig.APP_NAME,
                                style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
                                color = MaterialTheme.colorScheme.onSurface,
                            )
                            Text(
                                text = TyBrandConfig.BRAND_NAME,
                                style = MaterialTheme.typography.labelSmall.copy(fontSize = 10.sp, letterSpacing = 0.6.sp),
                                color = accent,
                            )
                        }
                    },
                    actions = {
                        DevTycoOnFlashingTag(
                            isDark = isDark,
                            modifier = Modifier.padding(end = 4.dp),
                        )
                        IconButton(
                            onClick = {
                                val next = if (isDark) ThemeMode.LIGHT else ThemeMode.DARK
                                onThemeModeChange(next)
                                val msg = if (next == ThemeMode.DARK) R.string.toast_theme_switched_dark else R.string.toast_theme_switched_light
                                Toast.makeText(context, resources.getString(msg), Toast.LENGTH_SHORT).show()
                            },
                        ) {
                            Icon(
                                imageVector = if (isDark) Icons.Rounded.LightMode else Icons.Rounded.DarkMode,
                                contentDescription = "Toggle theme",
                                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.size(20.dp),
                            )
                        }
                    },
                )
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            }
        },
        bottomBar = {
            Column {
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                NavigationBar(
                    containerColor = MaterialTheme.colorScheme.surfaceContainerLow,
                    tonalElevation = 0.dp,
                ) {
                    val itemColors = NavigationBarItemDefaults.colors(
                        selectedIconColor = accent,
                        selectedTextColor = accent,
                        indicatorColor = accent.copy(alpha = 0.16f),
                        unselectedIconColor = MaterialTheme.colorScheme.onSurfaceVariant,
                        unselectedTextColor = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    NavigationBarItem(
                        selected = currentTab == TyTab.SCAN,
                        onClick = { currentTab = TyTab.SCAN },
                        icon = { Icon(Icons.Rounded.Radar, contentDescription = TyTab.SCAN.label) },
                        label = { Text(TyTab.SCAN.label, style = MaterialTheme.typography.labelMedium) },
                        colors = itemColors,
                    )
                    NavigationBarItem(
                        selected = currentTab == TyTab.FINDINGS,
                        onClick = { currentTab = TyTab.FINDINGS },
                        icon = { Icon(Icons.AutoMirrored.Rounded.ListAlt, contentDescription = TyTab.FINDINGS.label) },
                        label = { Text(TyTab.FINDINGS.label, style = MaterialTheme.typography.labelMedium) },
                        colors = itemColors,
                    )
                    NavigationBarItem(
                        selected = currentTab == TyTab.SUMMARY,
                        onClick = { currentTab = TyTab.SUMMARY },
                        icon = { Icon(Icons.Rounded.Assessment, contentDescription = TyTab.SUMMARY.label) },
                        label = { Text(TyTab.SUMMARY.label, style = MaterialTheme.typography.labelMedium) },
                        colors = itemColors,
                    )
                }
            }
        },
    ) { innerPadding ->
        when (currentTab) {
            TyTab.SCAN -> TyScanScreen(
                isRunning = uiState.isRunning,
                report = uiState.report,
                elapsedMs = uiState.elapsedMs,
                errorMsg = uiState.errorMsg,
                rootScanEnabled = uiState.rootScanEnabled,
                rootGranted = uiState.rootGranted,
                activePhaseLabel = uiState.activePhaseLabel,
                isDark = isDark,
                listState = scanListState,
                onToggleRootScan = { viewModel.setRootScanEnabled(it) },
                onStartScan = { viewModel.triggerScan() },
                onJumpToFindings = { currentTab = TyTab.FINDINGS },
                onJumpToSummary = { currentTab = TyTab.SUMMARY },
                onOpenUrl = ::openUrl,
                modifier = Modifier.padding(innerPadding),
            )
            TyTab.FINDINGS -> TyFindingsScreen(
                report = uiState.report,
                selectedFilter = selectedFilter,
                anomaliesOnly = anomaliesOnly,
                searchQuery = searchQuery,
                isDark = isDark,
                listState = findingsListState,
                onSelectFilter = { selectedFilter = it },
                onToggleAnomaliesOnly = { anomaliesOnly = it },
                onSearchChange = { searchQuery = it },
                onJumpToScan = { currentTab = TyTab.SCAN },
                onCopyEvidence = { id, text ->
                    copyText("TyEvidence", text, resources.getString(R.string.toast_copied_evidence_fmt, id))
                },
                modifier = Modifier.padding(innerPadding),
            )
            TyTab.SUMMARY -> TySummaryScreen(
                report = uiState.report,
                elapsedMs = uiState.elapsedMs,
                themeMode = themeMode,
                updateState = uiState.updateState,
                isDark = isDark,
                listState = summaryListState,
                onCheckUpdate = { viewModel.checkUpdate() },
                onThemeModeChange = onThemeModeChange,
                onJumpToScan = { currentTab = TyTab.SCAN },
                onJumpToCategory = { filter ->
                    selectedFilter = filter
                    currentTab = TyTab.FINDINGS
                },
                onCopyMarkdown = ::copyMarkdown,
                onShareMarkdown = ::shareMarkdown,
                onCopyJson = { target ->
                    copyText("TyInfinityJson", target.rawJson, resources.getString(R.string.toast_copied_json_fmt, target.rawJson.length))
                },
                onOpenUrl = ::openUrl,
                modifier = Modifier.padding(innerPadding),
            )
        }
    }
}
