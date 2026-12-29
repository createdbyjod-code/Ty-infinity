package tybuilds.two

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.SystemClock
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.Locale
import java.util.concurrent.TimeUnit

/**
 * Ty infinity deep scanner:
 *  - Generic behavioral & module mechanisms (T1–T11)
 *  - Native integration of full root/system audit checks from scan.sh (S1–S7)
 *
 * Strictly zero hardcoded single-module branding; detects real underlying footprints.
 */
object TyExtraProbes {

    const val DOMAIN_TY_EXTRA = "ty_extra"
    const val PATH_LOCAL_TMP = "/data/local/tmp"
    const val PATH_ADB = "/data/adb"
    const val PATH_ADB_MODULES = "/data/adb/modules"
    const val PATH_ADB_MODULES_UPD = "/data/adb/modules_update"
    const val PATH_AND_MODULES = "/data/and/modules"
    const val PATH_SERVICE_D = "/data/adb/service.d"
    const val PATH_POST_FS_D = "/data/adb/post-fs-data.d"
    const val PATH_USAGE_STATS = "/data/system/usagestats"
    const val PATH_USAGE_CE = "/data/system_ce/0/usagestats"
    const val PATH_USAGE_DE = "/data/system_de/0/usagestats"

    private const val SHELL_TIMEOUT_MS = 7_500L
    private const val MAX_OUTPUT_BYTES = 180 * 1024
    private const val MAX_EXPOSED_ENTRIES_PER_DIR = 220

    private val SU_CANDIDATES = listOf(
        "su",
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/su/bin/su",
        "/vendor/bin/su",
        "/debug_ramdisk/su",
        "/data/adb/ksu/bin/su",
        "/data/adb/magisk/su",
        "/system/sbin/su",
        "/magisk/.core/bin/su",
    )

    private val KNOWN_ROOT_MANAGER_PACKAGES = listOf(
        "me.weishu.kernelsu",
        "com.rifsxd.ksunext",
        "com.sukisu.ultra",
        "com.kowx712.kernelsu",
        "me.bmax.apatch",
        "com.topjohnwu.magisk",
    )

    private val KERNEL_TOKENS = listOf(
        "kernelsu",
        "ksunext",
        "sukisu",
        "wildksu",
        "apatch",
        "folkpatch",
        "ksu",
        "suki",
    )

    private val SUSPICIOUS_TMP_TOKENS = listOf(
        "frida",
        "magisk",
        "ksu",
        "ksud",
        "apatch",
        "folkpatch",
        "zygisk",
        "shamiko",
        "tricky",
        "inject",
        "ptrace",
        "gadget",
        "root",
        "bypass",
        "hook",
        "zygote",
        "cleaner",
        "purge",
        "usage",
        "guard",
        "watchdog",
        "driver",
        "hide",
    )

    // Packages that register broad/wildcard intent filters and must NEVER be flagged as KSU URI handlers
    private val KNOWN_WILDCARD_URI_FALSE_POSITIVES = setOf(
        "com.roblox.client",
        "com.google.android.gms",
        "com.android.chrome",
        "com.brave.browser",
        "org.mozilla.firefox",
        "com.opera.browser",
    )

    private val ROOT_PROC_REGEX = "magiskd|ksud|apd|folk|zygiskd|frida|aura|devine|golden|invisible|inx|lspd|shamiko|busybox"
    private val ROOT_PKG_REGEX = "magisk|kernelsu|lsposed|xposed|frida|aura|devine|invisible|folk|shamiko|hidemyapp|zygisk|apatch|rootbeer|root"

    data class ShellResult(
        val ok: Boolean,
        val exitCode: Int,
        val stdout: String,
        val stderr: String,
        val timedOut: Boolean = false,
    )

    data class ExposedFileEntry(
        val path: String,
        val permissions: String,
        val owner: String,
        val sizeBytes: Long,
        val modified: String,
        val isExecutable: Boolean,
        val isScript: Boolean,
        val isKernelBinary: Boolean,
        val isWorldWritable: Boolean,
    )

    data class DirAccessInfo(
        val path: String,
        val existsNonRoot: Boolean,
        val readableNonRoot: Boolean,
        val status: String,
        val nonRootEntries: List<String>,
    )

    @Volatile
    private var resolvedSuBin: String = "su"

    fun checkRootAvailable(): Boolean {
        for (bin in SU_CANDIDATES) {
            val res = runCommand(listOf(bin, "-c", "id"), timeoutMs = 3_000L)
            if (res.ok && res.stdout.contains("uid=0")) {
                resolvedSuBin = bin
                return true
            }
        }
        return false
    }

    internal fun runSuCommand(command: String, timeoutMs: Long = SHELL_TIMEOUT_MS): ShellResult =
        runCommand(listOf(resolvedSuBin, "-c", command), timeoutMs)

    private fun runCommand(argv: List<String>, timeoutMs: Long): ShellResult {
        var proc: Process? = null
        return try {
            val pb = ProcessBuilder(argv)
            pb.redirectErrorStream(false)
            proc = pb.start()
            val outBuf = ByteArrayOutputStream()
            val errBuf = ByteArrayOutputStream()
            val outThread = Thread {
                runCatching {
                    proc.inputStream.use { input ->
                        val tmp = ByteArray(4096)
                        var total = 0
                        while (total < MAX_OUTPUT_BYTES) {
                            val n = input.read(tmp)
                            if (n <= 0) break
                            val take = minOf(n, MAX_OUTPUT_BYTES - total)
                            outBuf.write(tmp, 0, take)
                            total += take
                        }
                    }
                }
            }
            val errThread = Thread {
                runCatching {
                    proc.errorStream.use { input ->
                        val tmp = ByteArray(2048)
                        var total = 0
                        while (total < 16_384) {
                            val n = input.read(tmp)
                            if (n <= 0) break
                            val take = minOf(n, 16_384 - total)
                            errBuf.write(tmp, 0, take)
                            total += take
                        }
                    }
                }
            }
            outThread.start()
            errThread.start()
            val finished = proc.waitFor(timeoutMs, TimeUnit.MILLISECONDS)
            if (!finished) {
                proc.destroyForcibly()
                outThread.join(300)
                errThread.join(300)
                return ShellResult(
                    ok = false,
                    exitCode = -1,
                    stdout = outBuf.toString(Charsets.UTF_8.name()),
                    stderr = "Timed out after ${timeoutMs}ms",
                    timedOut = true,
                )
            }
            outThread.join(500)
            errThread.join(500)
            val exit = proc.exitValue()
            ShellResult(
                ok = exit == 0,
                exitCode = exit,
                stdout = outBuf.toString(Charsets.UTF_8.name()).trimEnd(),
                stderr = errBuf.toString(Charsets.UTF_8.name()).trimEnd(),
            )
        } catch (t: Throwable) {
            ShellResult(false, -1, "", t.message ?: t.javaClass.simpleName)
        } finally {
            runCatching { proc?.destroy() }
        }
    }

    private fun readProp(key: String): String =
        runCatching { ProbeBridge.getSystemProperty(key).trim() }.getOrDefault("")

    private fun inspectDirNonRoot(path: String): DirAccessInfo {
        val f = File(path)
        var status = "MISSING"
        var exists = false
        var readable = false
        val entries = mutableListOf<String>()

        try {
            Os.stat(path)
            exists = true
            status = "EXISTS"
            val listed = f.listFiles()
            if (listed != null) {
                readable = true
                status = "READABLE"
                listed.sortedBy { it.name }.take(MAX_EXPOSED_ENTRIES_PER_DIR).forEach { child ->
                    val kind = when {
                        child.isDirectory -> "dir"
                        child.name.endsWith(".ko") || child.name.endsWith(".kpm") -> "lkm"
                        child.canExecute() -> "exec"
                        else -> "file"
                    }
                    entries += "${child.name} [$kind, ${child.length()}B]"
                }
            } else {
                status = "PROTECTED"
            }
        } catch (e: ErrnoException) {
            when (e.errno) {
                OsConstants.EACCES, OsConstants.EPERM -> {
                    exists = true
                    status = "PROTECTED_EACCES"
                }
                OsConstants.ENOENT -> {
                    exists = false
                    status = "NOT_FOUND"
                }
                else -> status = "ERRNO_${e.errno}"
            }
        } catch (t: Throwable) {
            status = "ERROR_${t.javaClass.simpleName}"
        }

        return DirAccessInfo(path, exists, readable, status, entries)
    }

    private fun parseLsEntry(line: String, baseDir: String): ExposedFileEntry? {
        val parts = line.trim().split(Regex("\\s+"), limit = 8)
        if (parts.size < 8) return null
        val perms = parts[0]
        if (perms.length < 10 || (perms[0] != '-' && perms[0] != 'l' && perms[0] != 'd')) return null
        val owner = "${parts[2]}:${parts[3]}"
        val size = parts[4].toLongOrNull() ?: -1L
        val mod = "${parts[5]} ${parts[6]}"
        val path = parts[7].ifBlank { baseDir }
        val isExec = perms[0] == '-' && (perms[3] == 'x' || perms[6] == 'x' || perms[9] == 'x')
        val isWorldW = perms[8] == 'w'
        val lower = path.lowercase(Locale.US)
        val isScript = lower.endsWith(".sh") || lower.endsWith(".py") || lower.endsWith(".pl") ||
            lower.endsWith(".rc") || lower.endsWith(".js")
        val isKernelBin = lower.endsWith(".ko") || lower.endsWith(".kpm") || lower.endsWith(".ko.sh")
        return ExposedFileEntry(path, perms, owner, size, mod, isExec, isScript, isKernelBin, isWorldW)
    }

    private fun listAllFilesWithRoot(dir: String): Pair<Boolean, List<ExposedFileEntry>> {
        val check = runSuCommand(
            "if [ -d '$dir' ]; then find '$dir' -maxdepth 4 -mindepth 1 -exec ls -ld -- {} + 2>/dev/null | head -n $MAX_EXPOSED_ENTRIES_PER_DIR; else echo '__DIR_MISSING__'; fi",
            timeoutMs = 8_000L,
        )
        if (!check.ok && check.stdout.isBlank()) return false to emptyList()
        if (check.stdout.contains("__DIR_MISSING__")) return true to emptyList()
        val entries = check.stdout.lineSequence()
            .mapNotNull { parseLsEntry(it, dir) }
            .toList()
        return true to entries
    }

    private fun scanScriptContentsWithRoot(
        dirs: List<String>,
        pattern: String,
        maxHits: Int = 40,
    ): List<String> {
        val dirArg = dirs.joinToString(" ") { "'$it'" }
        val cmd = "for d in $dirArg; do [ -d \"\$d\" ] && find \"\$d\" -maxdepth 5 -type f \\( -name '*.sh' -o -name '*.rc' -o -name '*.prop' -o -name '*.conf' -o -name '*.py' -o -name '*.txt' \\) -size -512k -exec grep -InE '$pattern' {} + 2>/dev/null; done | head -n $maxHits"
        val res = runSuCommand(cmd, timeoutMs = 9_000L)
        if (res.stdout.isBlank()) return emptyList()
        return res.stdout.lineSequence().map { it.trim() }.filter { it.isNotEmpty() }.toList()
    }

    fun run(context: Context, rootScanEnabled: Boolean): List<HoneyBadgerFinding> {
        val rootReady = if (rootScanEnabled) checkRootAvailable() else false

        val tmpDirInfo = inspectDirNonRoot(PATH_LOCAL_TMP)
        val adbModInfo = inspectDirNonRoot(PATH_ADB_MODULES)
        val andModInfo = inspectDirNonRoot(PATH_AND_MODULES)
        val adbUpdInfo = inspectDirNonRoot(PATH_ADB_MODULES_UPD)

        val tmpRootResult = if (rootReady) listAllFilesWithRoot(PATH_LOCAL_TMP) else (false to emptyList())
        val adbRootResult = if (rootReady) listAllFilesWithRoot(PATH_ADB_MODULES) else (false to emptyList())
        val andRootResult = if (rootReady) listAllFilesWithRoot(PATH_AND_MODULES) else (false to emptyList())
        val updRootResult = if (rootReady) listAllFilesWithRoot(PATH_ADB_MODULES_UPD) else (false to emptyList())

        val scriptDirs = buildList {
            if (tmpRootResult.first) add(PATH_LOCAL_TMP)
            if (adbRootResult.first) add(PATH_ADB_MODULES)
            if (andRootResult.first) add(PATH_AND_MODULES)
            if (updRootResult.first) add(PATH_ADB_MODULES_UPD)
            if (rootReady) {
                add(PATH_SERVICE_D)
                add(PATH_POST_FS_D)
            }
        }

        val zygoteScriptHits = if (rootReady && scriptDirs.isNotEmpty()) {
            scanScriptContentsWithRoot(
                scriptDirs,
                "ctl\\.restart[[:space:]]+zygote|ctl\\.stop[[:space:]]+zygote|stop[[:space:]]+zygote|start[[:space:]]+zygote|killall[[:space:]]+.*zygote|pkill[[:space:]]+.*zygote|am[[:space:]]+restart|soft[_-]?reboot",
            )
        } else emptyList()

        val usageScriptHits = if (rootReady && scriptDirs.isNotEmpty()) {
            scanScriptContentsWithRoot(
                scriptDirs,
                "usagestats|batterystats\\.bin|appops\\.xml|usage[_-]?cleaner|usage[_-]?wipe",
            )
        } else emptyList()

        val purgeScriptHits = if (rootReady && scriptDirs.isNotEmpty()) {
            scanScriptContentsWithRoot(
                scriptDirs,
                "settings[[:space:]]+delete[[:space:]]+(ssaid|secure[[:space:]]+android_id)|id[[:space:]]+-u.*exec[[:space:]]+su[[:space:]]+-c|pm[[:space:]]+uninstall|find[[:space:]]+/sdcard/.*-exec[[:space:]]+rm|rm[[:space:]]+-[rf]+.*/data/(data|user_de|system_ce|system_de)",
            )
        } else emptyList()

        val lkmScriptHits = if (rootReady && scriptDirs.isNotEmpty()) {
            scanScriptContentsWithRoot(
                scriptDirs,
                "\\binsmod\\b|\\bmodprobe\\b|ksud[[:space:]]+kpm[[:space:]]+load|/sys/module/.*/parameters/|/data/adb/.*/resetprop|\\.ko\\.sh",
            )
        } else emptyList()

        val watchdogScriptHits = if (rootReady && scriptDirs.isNotEmpty()) {
            scanScriptContentsWithRoot(
                scriptDirs,
                "oom_score_adj|\\bmkfifo\\b|chmod[[:space:]]+(666|777)|\\bsetsid\\b.*\\.sh|cgroup\\.procs",
            )
        } else emptyList()

        val allRootEntries = adbRootResult.second + andRootResult.second + updRootResult.second + tmpRootResult.second

        return listOf(
            // T1–T11: Core & Generic Module/Script Mechanism Checks
            checkSoftReboot(rootReady),
            checkTmpExecutables(tmpDirInfo, tmpRootResult, rootReady),
            checkModulesDirectories(adbModInfo, andModInfo, adbRootResult, andRootResult, updRootResult, rootReady),
            checkKernelSuFramework(context, adbRootResult, andRootResult, lkmScriptHits, rootReady),
            checkUsageStatsCleaner(usageScriptHits, rootReady),
            buildExposedFilesFinding(
                tmpDirInfo, adbModInfo, andModInfo, adbUpdInfo,
                tmpRootResult, adbRootResult, andRootResult, updRootResult,
                rootScanEnabled, rootReady,
            ),
            checkZygoteRestart(zygoteScriptHits, rootReady),
            checkPurgeScripts(purgeScriptHits, rootReady),
            checkLkmDriverLoaders(allRootEntries, lkmScriptHits, rootReady),
            checkWatchdogAndIpc(watchdogScriptHits, allRootEntries, rootReady),
            checkLocalControlServer(allRootEntries, rootReady),
            // S1–S7: Native scan.sh audit coverage
            checkBootAndRootProps(rootReady),
            checkSuBinaries(rootReady),
            checkMagiskKsuApatchFolkDirs(rootReady),
            checkSysfsKallsymsDmesg(rootReady),
            checkMountsAndOverlayAudit(rootReady),
            checkSuspiciousProcessesAndPackages(rootReady),
            checkXposedZygiskAndRuntimeTraces(rootReady),
        )
    }

    private fun checkSoftReboot(rootReady: Boolean): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        val bootCompleted = readProp("sys.boot_completed")
        val bootReason = readProp("sys.boot.reason")
        val rescueCount = readProp("crashrecovery.rescue_boot_count")
        val zygoteState = readProp("init.svc.zygote")
        val sfState = readProp("init.svc.surfaceflinger")
        val bootanimState = readProp("init.svc.bootanim")
        val reasonHistory = readProp("persist.sys.boot.reason.history")
        val elapsedMs = SystemClock.elapsedRealtime()

        val signals = mutableListOf<String>()
        var score = 0

        if (rescueCount.toIntOrNull()?.let { it > 0 } == true) {
            signals += "Rescue boot counter is $rescueCount, indicating a userspace restart."
            score += 20
        }
        val combinedReason = "$bootReason $reasonHistory".lowercase(Locale.US)
        if (combinedReason.contains("soft") || combinedReason.contains("userspace") || combinedReason.contains("reboot,shell")) {
            signals += "Boot history indicates a soft or shell-triggered restart ($bootReason)."
            score += 35
        }
        if (bootCompleted == "1" && bootanimState == "running") {
            signals += "Boot animation is active after boot completed."
            score += 30
        }
        if (rootReady && elapsedMs > 180_000L) {
            val zStat = runSuCommand(
                "for p in $(pidof zygote64 zygote 2>/dev/null); do cat /proc/\$p/stat 2>/dev/null; break; done",
                timeoutMs = 4_000L,
            )
            val zStartSec = parseProcStatStartSec(zStat.stdout, readKernelBootTimeSec())
            if (zStartSec != null && zStartSec > 120L) {
                signals += "Zygote started ${zStartSec}s after kernel boot (soft reboot pattern)."
                score += 55
            }
        }

        val verdict = when {
            score >= 50 -> "DETECTED"
            score >= 15 -> "SUSPICIOUS"
            else -> "CLEAN"
        }
        val raw = JSONObject().apply {
            put("bootCompleted", bootCompleted)
            put("bootReason", bootReason.ifBlank { "(empty)" })
            put("rescueBootCount", rescueCount.ifBlank { "(empty)" })
            put("zygoteService", zygoteState)
            put("surfaceFlinger", sfState)
            put("bootAnimation", bootanimState)
            put("elapsedSeconds", elapsedMs / 1000L)
            put("rootMode", rootReady)
        }
        return HoneyBadgerFinding(
            id = "ty_soft_reboot",
            domain = DOMAIN_TY_EXTRA,
            title = "Soft Reboot & Restart Check",
            tier = if (score >= 50) 1 else 2,
            score = score.coerceAtMost(100),
            verdict = verdict,
            summary = if (signals.isEmpty()) "Boot timing and system services match a normal cold start." else signals.joinToString(" "),
            evidence = "boot=$bootCompleted reason=${bootReason.ifBlank { "-" }} rescue=${rescueCount.ifBlank { "-" }} zygote=$zygoteState elapsed=${elapsedMs / 1000L}s",
            code = "T1",
            phase = 5,
            isolation = if (rootReady) "root_ro" else "in_proc",
            durationUs = (System.nanoTime() - t0) / 1000L,
            rawEvidence = raw.toString(),
        )
    }

    private fun checkTmpExecutables(
        dirInfo: DirAccessInfo,
        rootResult: Pair<Boolean, List<ExposedFileEntry>>,
        rootReady: Boolean,
    ): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        val raw = JSONObject().apply {
            put("directory", PATH_LOCAL_TMP)
            put("sandboxStatus", dirInfo.status)
            put("rootMode", rootReady)
        }
        if (rootReady && rootResult.first) {
            val entries = rootResult.second
            val execs = entries.filter { it.isExecutable || it.isScript || it.isKernelBinary }
            val highRisk = execs.filter { e ->
                val lower = e.path.lowercase(Locale.US)
                e.isKernelBinary || SUSPICIOUS_TMP_TOKENS.any { tok -> lower.contains(tok) }
            }
            val execArr = JSONArray()
            execs.take(60).forEach { e -> execArr.put("${e.permissions} ${e.owner} ${e.sizeBytes}B ${e.path}") }
            raw.put("totalItems", entries.size)
            raw.put("runnableItems", execs.size)
            raw.put("highRiskItems", highRisk.size)
            raw.put("files", execArr)

            val verdict = when {
                highRisk.isNotEmpty() -> "DETECTED"
                execs.isNotEmpty() -> "SUSPICIOUS"
                else -> "CLEAN"
            }
            val score = when {
                highRisk.isNotEmpty() -> 65
                execs.isNotEmpty() -> 35
                else -> 0
            }
            return HoneyBadgerFinding(
                id = "ty_tmp_exec_files",
                domain = DOMAIN_TY_EXTRA,
                title = "Executables in /data/local/tmp",
                tier = if (highRisk.isNotEmpty()) 1 else 2,
                score = score,
                verdict = verdict,
                summary = when {
                    highRisk.isNotEmpty() -> "Found ${execs.size} runnable file(s) in /data/local/tmp (${highRisk.size} high-risk)."
                    execs.isNotEmpty() -> "Found ${execs.size} executable or script file(s) inside /data/local/tmp."
                    else -> "No executable binaries, scripts, or drivers found in /data/local/tmp."
                },
                evidence = if (execs.isEmpty()) "scanned=${entries.size} runnable=0" else execs.take(20).joinToString("\n") { "${it.permissions} ${it.owner} ${it.path}" },
                code = "T2",
                phase = 5,
                isolation = "root_ro",
                durationUs = (System.nanoTime() - t0) / 1000L,
                rawEvidence = raw.toString(),
            )
        }

        val hasVisibleExec = dirInfo.readableNonRoot && dirInfo.nonRootEntries.any {
            it.contains("[exec") || it.contains("[lkm") || it.contains(".sh")
        }
        val verdict = when {
            hasVisibleExec -> "SUSPICIOUS"
            dirInfo.readableNonRoot -> "CLEAN"
            else -> "UNAVAILABLE"
        }
        raw.put("visibleEntries", JSONArray(dirInfo.nonRootEntries))
        return HoneyBadgerFinding(
            id = "ty_tmp_exec_files",
            domain = DOMAIN_TY_EXTRA,
            title = "Executables in /data/local/tmp",
            tier = 2,
            score = if (hasVisibleExec) 30 else 0,
            verdict = verdict,
            summary = when (verdict) {
                "SUSPICIOUS" -> "Visible runnable files were detected inside /data/local/tmp."
                "CLEAN" -> "No runnable files were visible inside /data/local/tmp."
                else -> "Protected by Android sandbox (${dirInfo.status}). Turn on Root Deep-Scan to inspect all files."
            },
            evidence = "status=${dirInfo.status} visible=${dirInfo.nonRootEntries.size}",
            code = "T2",
            phase = 5,
            isolation = "in_proc",
            durationUs = (System.nanoTime() - t0) / 1000L,
            rawEvidence = raw.toString(),
        )
    }

    private fun checkModulesDirectories(
        adbInfo: DirAccessInfo,
        andInfo: DirAccessInfo,
        adbRoot: Pair<Boolean, List<ExposedFileEntry>>,
        andRoot: Pair<Boolean, List<ExposedFileEntry>>,
        updRoot: Pair<Boolean, List<ExposedFileEntry>>,
        rootReady: Boolean,
    ): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        val raw = JSONObject().apply {
            put("adbStatus", adbInfo.status)
            put("andStatus", andInfo.status)
            put("rootMode", rootReady)
        }
        if (rootReady) {
            val modules = mutableListOf<String>()
            val propCmd = "for base in '$PATH_ADB_MODULES' '$PATH_AND_MODULES' '$PATH_ADB_MODULES_UPD'; do " +
                "if [ -d \"\$base\" ]; then " +
                "for m in \"\$base\"/*; do [ -e \"\$m\" ] || continue; " +
                "name=''; ver=''; stages=''; " +
                "if [ -f \"\$m/module.prop\" ]; then " +
                "name=$(grep -m1 '^name=' \"\$m/module.prop\" | cut -d= -f2-); " +
                "ver=$(grep -m1 '^version=' \"\$m/module.prop\" | cut -d= -f2-); fi; " +
                "for s in post-fs-data.sh service.sh boot-completed.sh action.sh uninstall.sh; do [ -f \"\$m/\$s\" ] && stages=\"\$stages,\$s\"; done; " +
                "flag=''; [ -f \"\$m/disable\" ] && flag=' [disabled]'; [ -f \"\$m/remove\" ] && flag=\"\$flag [remove]\"; " +
                "[ -f \"\$m/.lic\" ] || [ -f \"\$m/.base\" ] && flag=\"\$flag [state-hidden]\"; " +
                "echo \"\$m | \$name \$ver\$flag | hooks=\${stages#,}\"; done; fi; done | head -n 80"
            val propRes = runSuCommand(propCmd, timeoutMs = 8_000L)
            if (propRes.stdout.isNotBlank()) {
                propRes.stdout.lineSequence().map { it.trim() }.filter { it.isNotEmpty() }.forEach { modules += it }
            }
            val worldWritableScripts = (adbRoot.second + andRoot.second + updRoot.second).count {
                it.isWorldWritable && (it.isScript || it.isExecutable || it.isKernelBinary)
            }
            val totalFiles = adbRoot.second.size + andRoot.second.size + updRoot.second.size
            raw.put("adbFileCount", adbRoot.second.size)
            raw.put("andFileCount", andRoot.second.size)
            raw.put("updateFileCount", updRoot.second.size)
            raw.put("perm777Scripts", worldWritableScripts)
            raw.put("modules", JSONArray(modules))

            val hasModules = modules.isNotEmpty() || totalFiles > 0
            return HoneyBadgerFinding(
                id = "ty_modules_dir",
                domain = DOMAIN_TY_EXTRA,
                title = "Module Folders & Boot Hooks",
                tier = 1,
                score = if (hasModules) 65 else 0,
                verdict = if (hasModules) "DETECTED" else "CLEAN",
                summary = if (hasModules) {
                    buildString {
                        append("Detected ${modules.size} module(s) ($totalFiles file(s)) across /data/adb/modules, /data/and/modules, and modules_update.")
                        if (worldWritableScripts > 0) append(" $worldWritableScripts file(s) use 777 permissions.")
                    }
                } else "No modules found in /data/adb/modules, /data/and/modules, or modules_update.",
                evidence = if (modules.isNotEmpty()) modules.joinToString("\n") else "totalFiles=$totalFiles",
                code = "T3",
                phase = 5,
                isolation = "root_ro",
                durationUs = (System.nanoTime() - t0) / 1000L,
                rawEvidence = raw.toString(),
            )
        }

        val visible = (adbInfo.readableNonRoot && adbInfo.nonRootEntries.isNotEmpty()) ||
            (andInfo.readableNonRoot && andInfo.nonRootEntries.isNotEmpty())
        val verdict = when {
            visible -> "DETECTED"
            adbInfo.status == "NOT_FOUND" && andInfo.status == "NOT_FOUND" -> "CLEAN"
            else -> "UNAVAILABLE"
        }
        return HoneyBadgerFinding(
            id = "ty_modules_dir",
            domain = DOMAIN_TY_EXTRA,
            title = "Module Folders & Boot Hooks",
            tier = if (visible) 1 else 2,
            score = if (visible) 60 else 0,
            verdict = verdict,
            summary = when {
                visible -> "Module files are readable directly without root."
                verdict == "CLEAN" -> "No module folders are visible from this app."
                else -> "Folders are sandbox-protected (adb=${adbInfo.status}, and=${andInfo.status}). Enable Root Deep-Scan to inspect modules."
            },
            evidence = "adb=${adbInfo.status} and=${andInfo.status}",
            code = "T3",
            phase = 5,
            isolation = "in_proc",
            durationUs = (System.nanoTime() - t0) / 1000L,
            rawEvidence = raw.toString(),
        )
    }

    private fun checkKernelSuFramework(
        context: Context,
        adbRoot: Pair<Boolean, List<ExposedFileEntry>>,
        andRoot: Pair<Boolean, List<ExposedFileEntry>>,
        lkmScriptHits: List<String>,
        rootReady: Boolean,
    ): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        val hits = mutableListOf<String>()
        var score = 0

        val kernelRel = (System.getProperty("os.version").orEmpty() + " " + readProp("ro.kernel.version"))
            .trim()
            .lowercase(Locale.US)
        val matchedKernel = KERNEL_TOKENS.filter { kernelRel.contains(it) }
        if (matchedKernel.isNotEmpty()) {
            hits += "Kernel version string contains root marker: ${matchedKernel.joinToString(", ")}"
            score += 65
        }

        // Strict KSU URI handler check — filters out wildcard browsers/games like com.roblox.client!
        val pm = context.packageManager
        val ksuAction = resolveStrictKsuHandlers(pm, Intent(Intent.ACTION_VIEW, Uri.parse("ksu://action")))
        val ksuWebui = resolveStrictKsuHandlers(pm, Intent(Intent.ACTION_VIEW, Uri.parse("ksu://webui")))
        if (ksuAction.isNotEmpty() || ksuWebui.isNotEmpty()) {
            val pkgs = (ksuAction + ksuWebui).distinct()
            hits += "KernelSU URI handler matched: ${pkgs.joinToString(", ")}"
            score += 60
        }

        val managers = KNOWN_ROOT_MANAGER_PACKAGES.filter { pkg ->
            runCatching {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(0))
                } else {
                    @Suppress("DEPRECATION")
                    pm.getPackageInfo(pkg, 0)
                }
                true
            }.getOrDefault(false)
        }
        if (managers.isNotEmpty()) {
            hits += "Root manager app detected: ${managers.joinToString(", ")}"
            score += 45
        }

        var rootOut = ""
        if (rootReady) {
            val res = runSuCommand(
                "for p in /data/adb/ksu /data/adb/ksud /data/adb/ksu/bin/resetprop /data/adb/ap /data/adb/ap/bin/resetprop /data/adb/folkpatch /data/adb/fp /data/adb/magisk /data/adb/magisk/resetprop; do [ -e \"\$p\" ] && echo \"FOUND:\$p\"; done; " +
                    "(command -v ksud >/dev/null 2>&1 && echo \"KSUD:$(ksud -V 2>&1 | head -n 1)\") || true",
                timeoutMs = 5_000L,
            )
            rootOut = res.stdout
            if (rootOut.contains("/data/adb/ksu") || rootOut.contains("KSUD:")) {
                hits += "KernelSU runtime present under /data/adb/ksu"
                score += 75
            }
            if (rootOut.contains("/data/adb/ap")) {
                hits += "APatch runtime present under /data/adb/ap"
                score += 70
            }
            if (rootOut.contains("/data/adb/folkpatch") || rootOut.contains("/data/adb/fp")) {
                hits += "FolkPatch runtime present under /data/adb"
                score += 70
            }
            if (rootOut.contains("/data/adb/magisk")) {
                hits += "Magisk runtime present under /data/adb/magisk"
                score += 65
            }
            if (lkmScriptHits.any { it.contains("resetprop") }) {
                hits += "Module scripts invoke resetprop to modify system properties"
                score += 35
            }
            val ksuFiles = (adbRoot.second + andRoot.second).count {
                val p = it.path.lowercase(Locale.US)
                p.contains("ksu") || p.contains("zygisk") || p.contains("resetprop")
            }
            if (ksuFiles > 0) {
                hits += "$ksuFiles framework-related file(s) inside module folders"
                score += 25
            }
        }

        val verdict = when {
            score >= 50 -> "DETECTED"
            score >= 15 -> "SUSPICIOUS"
            else -> "CLEAN"
        }
        val raw = JSONObject().apply {
            put("kernel", kernelRel)
            put("matchedTokens", JSONArray(matchedKernel))
            put("ksuHandlers", JSONArray((ksuAction + ksuWebui).distinct()))
            put("rootManagers", JSONArray(managers))
            put("rootMode", rootReady)
            if (rootOut.isNotBlank()) put("rootPaths", rootOut)
        }
        return HoneyBadgerFinding(
            id = "ty_kernelsu_framework",
            domain = DOMAIN_TY_EXTRA,
            title = "KernelSU & Root Framework Check",
            tier = 1,
            score = score.coerceAtMost(100),
            verdict = verdict,
            summary = if (hits.isEmpty()) "No KernelSU, APatch, FolkPatch, SukiSU, or Magisk framework signs found." else hits.joinToString(". "),
            evidence = if (hits.isEmpty()) "kernel=$kernelRel handlers=0 managers=0" else hits.joinToString(" | "),
            code = "T4",
            phase = 5,
            isolation = if (rootReady) "root_ro" else "in_proc",
            durationUs = (System.nanoTime() - t0) / 1000L,
            rawEvidence = raw.toString(),
        )
    }

    private fun checkUsageStatsCleaner(
        usageScriptHits: List<String>,
        rootReady: Boolean,
    ): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        val signals = mutableListOf<String>()
        var score = 0
        val statsdState = readProp("init.svc.statsd")
        var snapshot = "sandbox-protected"

        if (usageScriptHits.isNotEmpty()) {
            signals += "Found ${usageScriptHits.size} script line(s) targeting usage stats, batterystats, or appops."
            score += 65
        }
        if (rootReady) {
            val res = runSuCommand(
                "for d in '$PATH_USAGE_STATS' '$PATH_USAGE_CE' '$PATH_USAGE_DE'; do " +
                    "if [ -d \"\$d\" ]; then c=$(find \"\$d\" -type f 2>/dev/null | wc -l); s=$(du -sk \"\$d\" 2>/dev/null | cut -f1); echo \"DIR:\$d FILES=\$c KB=\$s\"; " +
                    "else echo \"MISSING:\$d\"; fi; done; " +
                    "for f in /data/system/batterystats.bin /data/system/appops.xml; do " +
                    "[ -e \"\$f\" ] && echo \"FILE:\$f SIZE=$(stat -c %s \"\$f\" 2>/dev/null || wc -c < \"\$f\")\" || echo \"MISSING_FILE:\$f\"; done",
                timeoutMs = 6_000L,
            )
            snapshot = res.stdout.ifBlank { "empty" }
            val elapsedMs = SystemClock.elapsedRealtime()
            val missingDirs = res.stdout.lineSequence().count { it.startsWith("MISSING:") }
            val emptyUsage = res.stdout.lineSequence().any { it.contains("DIR:") && it.contains("FILES=0 ") }
            val missingSysFiles = res.stdout.lineSequence().count { it.startsWith("MISSING_FILE:") }
            if (emptyUsage && elapsedMs > 180_000L) {
                signals += "One or more usage stats folders (system/CE/DE) are empty after boot."
                score += 60
            }
            if (missingDirs > 0) {
                signals += "$missingDirs usage stats folder(s) are missing."
                score += 40
            }
            if (missingSysFiles > 0) {
                signals += "$missingSysFiles audit file(s) (batterystats.bin / appops.xml) are missing."
                score += 45
            }
        }
        if (statsdState == "stopped") {
            signals += "System stats daemon (statsd) is stopped."
            score += 20
        }

        val verdict = when {
            score >= 50 -> "DETECTED"
            score >= 15 -> "SUSPICIOUS"
            !rootReady && signals.isEmpty() -> "UNAVAILABLE"
            else -> "CLEAN"
        }
        val raw = JSONObject().apply {
            put("statsd", statsdState.ifBlank { "unknown" })
            put("rootMode", rootReady)
            put("auditSnapshot", snapshot.take(2000))
            put("scriptHits", JSONArray(usageScriptHits))
        }
        return HoneyBadgerFinding(
            id = "ty_usage_stats_cleaner",
            domain = DOMAIN_TY_EXTRA,
            title = "Usage, Battery & AppOps Wipe",
            tier = if (score >= 50) 1 else 2,
            score = score.coerceAtMost(100),
            verdict = verdict,
            summary = when {
                signals.isNotEmpty() -> signals.joinToString(" ")
                !rootReady -> "Enable Root Deep-Scan to inspect CE/DE usage stats, batterystats.bin, appops.xml, and wipe scripts."
                else -> "Usage stats (system/CE/DE), batterystats, and appops files look intact."
            },
            evidence = buildString {
                append("statsd=${statsdState.ifBlank { "-" }} scriptHits=${usageScriptHits.size}")
                if (usageScriptHits.isNotEmpty()) append("\n").append(usageScriptHits.take(12).joinToString("\n"))
                else if (rootReady) append("\n").append(snapshot.take(600))
            },
            code = "T5",
            phase = 5,
            isolation = if (rootReady) "root_ro" else "in_proc",
            durationUs = (System.nanoTime() - t0) / 1000L,
            rawEvidence = raw.toString(),
        )
    }

    private fun buildExposedFilesFinding(
        tmpInfo: DirAccessInfo,
        adbInfo: DirAccessInfo,
        andInfo: DirAccessInfo,
        updInfo: DirAccessInfo,
        tmpRoot: Pair<Boolean, List<ExposedFileEntry>>,
        adbRoot: Pair<Boolean, List<ExposedFileEntry>>,
        andRoot: Pair<Boolean, List<ExposedFileEntry>>,
        updRoot: Pair<Boolean, List<ExposedFileEntry>>,
        rootScanEnabled: Boolean,
        rootReady: Boolean,
    ): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        val raw = JSONObject().apply {
            put("rootRequested", rootScanEnabled)
            put("rootGranted", rootReady)
        }
        val sections = mutableListOf<String>()

        fun addSection(label: String, info: DirAccessInfo, rootPair: Pair<Boolean, List<ExposedFileEntry>>, key: String) {
            val arr = JSONArray()
            if (rootReady && rootPair.first) {
                rootPair.second.forEach { e -> arr.put("${e.permissions} ${e.owner} ${e.sizeBytes}B ${e.modified} ${e.path}") }
                sections += "[$label] (${rootPair.second.size})"
                if (rootPair.second.isEmpty()) sections += "  (empty or absent)"
                else rootPair.second.forEach { e ->
                    val tags = buildList {
                        if (e.isKernelBinary) add("LKM")
                        if (e.isExecutable) add("EXEC")
                        if (e.isScript) add("SH")
                        if (e.isWorldWritable) add("777")
                    }
                    sections += "  ${e.permissions} ${e.sizeBytes}B ${e.path}${if (tags.isEmpty()) "" else " [${tags.joinToString(",")}]"}"
                }
            } else {
                info.nonRootEntries.forEach { arr.put(it) }
                sections += "[$label] ${info.status} (${info.nonRootEntries.size} visible)"
                info.nonRootEntries.forEach { sections += "  $it" }
            }
            raw.put(key, arr)
        }

        addSection(PATH_LOCAL_TMP, tmpInfo, tmpRoot, "dataLocalTmp")
        addSection(PATH_ADB_MODULES, adbInfo, adbRoot, "dataAdbModules")
        addSection(PATH_AND_MODULES, andInfo, andRoot, "dataAndModules")
        addSection(PATH_ADB_MODULES_UPD, updInfo, updRoot, "dataAdbModulesUpdate")

        val total = if (rootReady) {
            tmpRoot.second.size + adbRoot.second.size + andRoot.second.size + updRoot.second.size
        } else {
            tmpInfo.nonRootEntries.size + adbInfo.nonRootEntries.size + andInfo.nonRootEntries.size + updInfo.nonRootEntries.size
        }
        val hasModFiles = (rootReady && (adbRoot.second.isNotEmpty() || andRoot.second.isNotEmpty() || updRoot.second.isNotEmpty())) ||
            adbInfo.nonRootEntries.isNotEmpty() || andInfo.nonRootEntries.isNotEmpty()
        val hasExecTmp = rootReady && tmpRoot.second.any { it.isExecutable || it.isScript || it.isKernelBinary }

        val verdict = when {
            !rootReady && total == 0 -> "UNAVAILABLE"
            hasModFiles || hasExecTmp -> "SUSPICIOUS"
            else -> "CLEAN"
        }
        return HoneyBadgerFinding(
            id = "ty_exposed_files",
            domain = DOMAIN_TY_EXTRA,
            title = "Directory Listing (/tmp & Modules)",
            tier = 2,
            score = if (hasModFiles || hasExecTmp) 20 else 0,
            verdict = verdict,
            summary = when {
                rootReady -> "Listed $total item(s) across /tmp (${tmpRoot.second.size}), /adb/modules (${adbRoot.second.size}), /and/modules (${andRoot.second.size}), and modules_update (${updRoot.second.size})."
                total > 0 -> "Listed $total visible item(s) without root."
                rootScanEnabled -> "Root access was denied, so Android blocked full directory exposure."
                else -> "Enable Root Deep-Scan to list all files in /data/local/tmp and module directories."
            },
            evidence = sections.joinToString("\n").take(18_000),
            code = "T6",
            phase = 5,
            isolation = if (rootReady) "root_ro" else "in_proc",
            durationUs = (System.nanoTime() - t0) / 1000L,
            rawEvidence = raw.toString(),
        )
    }

    private fun checkZygoteRestart(zygoteScriptHits: List<String>, rootReady: Boolean): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        val signals = mutableListOf<String>()
        var score = 0
        val zygoteState = readProp("init.svc.zygote")
        val zygote2State = readProp("init.svc.zygote_secondary")

        if (zygoteScriptHits.isNotEmpty()) {
            signals += "Found ${zygoteScriptHits.size} script line(s) restarting or killing Zygote."
            score += 70
        }
        var deltaSec: Long? = null
        if (rootReady) {
            val zPid = runSuCommand("for p in $(pidof zygote64 zygote 2>/dev/null); do echo \$p; break; done", 4_000L)
                .stdout.trim().toIntOrNull()
            if (zPid != null && zPid > 0) {
                val statRes = runSuCommand("cat /proc/$zPid/stat 2>/dev/null", 4_000L)
                deltaSec = parseProcStatStartSec(statRes.stdout, readKernelBootTimeSec())
                if (deltaSec != null && deltaSec > 120L) {
                    signals += "Zygote (PID $zPid) started ${deltaSec}s after boot."
                    score += 60
                }
            }
        }
        val verdict = when {
            score >= 50 -> "DETECTED"
            score >= 15 -> "SUSPICIOUS"
            else -> "CLEAN"
        }
        return HoneyBadgerFinding(
            id = "ty_zygote_restart",
            domain = DOMAIN_TY_EXTRA,
            title = "Zygote Restart Triggers",
            tier = if (score >= 50) 1 else 2,
            score = score.coerceAtMost(100),
            verdict = verdict,
            summary = if (signals.isEmpty()) {
                if (rootReady) "No Zygote restart commands found and start timing matches cold boot."
                else "Zygote service is running normally. Enable Root Deep-Scan to inspect restart scripts."
            } else signals.joinToString(" "),
            evidence = buildString {
                append("zygote=$zygoteState zygote_sec=$zygote2State startDelta=${deltaSec ?: -1}s scriptHits=${zygoteScriptHits.size}")
                if (zygoteScriptHits.isNotEmpty()) append("\n").append(zygoteScriptHits.take(15).joinToString("\n"))
            },
            code = "T7",
            phase = 5,
            isolation = if (rootReady) "root_ro" else "in_proc",
            durationUs = (System.nanoTime() - t0) / 1000L,
            rawEvidence = JSONObject().apply {
                put("zygote", zygoteState)
                put("zygoteSecondary", zygote2State)
                put("startAfterBootSec", deltaSec ?: -1L)
                put("scriptHits", JSONArray(zygoteScriptHits))
            }.toString(),
        )
    }

    private fun checkPurgeScripts(hits: List<String>, rootReady: Boolean): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        if (!rootReady) {
            return HoneyBadgerFinding(
                id = "ty_purge_scripts",
                domain = DOMAIN_TY_EXTRA,
                title = "Anti-Forensics & Purge Scripts",
                tier = 2, score = 0, verdict = "UNAVAILABLE",
                summary = "Enable Root Deep-Scan to detect self-elevation, ID wipes, uninstall, and storage-sweep scripts.",
                evidence = "rootMode=false", code = "T8", phase = 5, isolation = "in_proc",
                durationUs = (System.nanoTime() - t0) / 1000L,
            )
        }
        val idWipe = hits.any { it.contains("ssaid") || it.contains("android_id") }
        val dataWipe = hits.any { it.contains("pm uninstall") || it.contains("/data/data") || it.contains("/sdcard/") }
        val selfSu = hits.any { it.contains("exec su -c") || it.contains("id -u") }
        var score = (if (idWipe) 45 else 0) + (if (dataWipe) 40 else 0) + (if (selfSu) 20 else 0)
        if (hits.isNotEmpty() && score < 25) score = 25
        val verdict = when { score >= 50 -> "DETECTED"; hits.isNotEmpty() -> "SUSPICIOUS"; else -> "CLEAN" }
        return HoneyBadgerFinding(
            id = "ty_purge_scripts",
            domain = DOMAIN_TY_EXTRA,
            title = "Anti-Forensics & Purge Scripts",
            tier = if (score >= 50) 1 else 2,
            score = score.coerceAtMost(100), verdict = verdict,
            summary = if (hits.isEmpty()) "No ID-reset, uninstall, or bulk cleanup script patterns found."
            else "Matched ${hits.size} cleanup pattern(s) (idWipe=$idWipe, dataWipe=$dataWipe, selfSu=$selfSu).",
            evidence = if (hits.isEmpty()) "hits=0" else hits.take(18).joinToString("\n"),
            code = "T8", phase = 5, isolation = "root_ro",
            durationUs = (System.nanoTime() - t0) / 1000L,
            rawEvidence = JSONObject().put("hitCount", hits.size).put("hits", JSONArray(hits)).toString(),
        )
    }

    private fun checkLkmDriverLoaders(
        allRootEntries: List<ExposedFileEntry>,
        lkmScriptHits: List<String>,
        rootReady: Boolean,
    ): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        val signals = mutableListOf<String>()
        var score = 0
        val bundled = allRootEntries.filter { it.isKernelBinary }
        if (bundled.isNotEmpty()) { signals += "${bundled.size} kernel module/wrapper file(s) (.ko/.kpm/.ko.sh)."; score += 65 }
        if (lkmScriptHits.isNotEmpty()) { signals += "${lkmScriptHits.size} script reference(s) to insmod/modprobe/kpm/resetprop."; score += 55 }
        var paramHits = ""; var devHits = ""
        if (rootReady) {
            paramHits = runSuCommand("for d in /sys/module/*/parameters; do [ -d \"\$d\" ] || continue; if [ -e \"\$d/p_uid\" ] || [ -e \"\$d/p_val\" ] || [ -e \"\$d/p_ref\" ]; then echo \"PARAM:\$d\"; fi; done | head -n 20", 5_000L).stdout
            if (paramHits.isNotBlank()) { signals += "Active /sys/module parameter hook interface detected."; score += 75 }
            devHits = runSuCommand("ls -l /dev 2>/dev/null | grep -E '^c(rw-rw-rw-|rwxrwxrwx)' | grep -vE ' (null|zero|full|random|urandom|tty|ptmx|ashmem|binder|hwbinder|vndbinder|mali|kgsl|ion|dma_heap|rtc|fb|alarm|input|dri|snd|log|kmsg|fuse)' | head -n 20", 5_000L).stdout
            if (devHits.isNotBlank()) { signals += "World-accessible (666/777) custom char device node(s) in /dev."; score += 30 }
        }
        val verdict = when { score >= 50 -> "DETECTED"; score >= 15 -> "SUSPICIOUS"; !rootReady -> "UNAVAILABLE"; else -> "CLEAN" }
        return HoneyBadgerFinding(
            id = "ty_lkm_driver_loader",
            domain = DOMAIN_TY_EXTRA,
            title = "Kernel Driver & Module Loaders",
            tier = if (score >= 50) 1 else 2,
            score = score.coerceAtMost(100), verdict = verdict,
            summary = when {
                signals.isNotEmpty() -> signals.joinToString(" ")
                !rootReady -> "Enable Root Deep-Scan to inspect .ko/.kpm loaders, /sys/module hooks, and custom /dev nodes."
                else -> "No external kernel module loaders or custom /dev nodes detected."
            },
            evidence = buildString {
                if (bundled.isNotEmpty()) appendLine(bundled.take(12).joinToString("\n") { it.path })
                if (paramHits.isNotBlank()) appendLine(paramHits)
                if (devHits.isNotBlank()) appendLine(devHits)
                if (lkmScriptHits.isNotEmpty()) appendLine(lkmScriptHits.take(12).joinToString("\n"))
                if (isEmpty()) append("clean")
            }.trim(),
            code = "T9", phase = 5, isolation = if (rootReady) "root_ro" else "in_proc",
            durationUs = (System.nanoTime() - t0) / 1000L,
            rawEvidence = JSONObject().put("bundledCount", bundled.size).put("scriptHits", JSONArray(lkmScriptHits)).put("paramHits", paramHits).put("devNodes", devHits).toString(),
        )
    }

    private fun checkWatchdogAndIpc(hits: List<String>, entries: List<ExposedFileEntry>, rootReady: Boolean): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        if (!rootReady) {
            return HoneyBadgerFinding(
                id = "ty_watchdog_ipc", domain = DOMAIN_TY_EXTRA,
                title = "Watchdog, OOM Pinning & FIFO IPC",
                tier = 2, score = 0, verdict = "UNAVAILABLE",
                summary = "Enable Root Deep-Scan to check oom_score_adj pinning, cgroup escapes, watchdogs, and FIFO pipes.",
                evidence = "rootMode=false", code = "T10", phase = 5, isolation = "in_proc",
                durationUs = (System.nanoTime() - t0) / 1000L,
            )
        }
        val fifos = entries.count { it.path.endsWith(".fifo") }
        val oom = hits.count { it.contains("oom_score_adj") }
        val mkfifo = hits.count { it.contains("mkfifo") }
        val p777 = entries.count { it.isWorldWritable && (it.isScript || it.isExecutable || it.isKernelBinary) }
        var score = 0
        val sig = mutableListOf<String>()
        if (oom > 0) { sig += "Scripts pin processes with oom_score_adj -1000."; score += 35 }
        if (mkfifo > 0 || fifos > 0) { sig += "Named-pipe (FIFO) IPC detected for root processes."; score += 30 }
        if (p777 > 0) { sig += "$p777 script/binary file(s) use 777 permissions."; score += 25 }
        if (hits.any { it.contains("cgroup.procs") }) { sig += "Scripts move PIDs across cgroups to evade app scopes."; score += 40 }
        val verdict = when { score >= 50 -> "DETECTED"; score >= 15 -> "SUSPICIOUS"; else -> "CLEAN" }
        return HoneyBadgerFinding(
            id = "ty_watchdog_ipc", domain = DOMAIN_TY_EXTRA,
            title = "Watchdog, OOM Pinning & FIFO IPC",
            tier = if (score >= 50) 1 else 2, score = score.coerceAtMost(100), verdict = verdict,
            summary = if (sig.isEmpty()) "No watchdog loops, OOM pinning, cgroup escapes, or FIFO pipes found." else sig.joinToString(" "),
            evidence = if (hits.isEmpty()) "clean" else hits.take(15).joinToString("\n"),
            code = "T10", phase = 5, isolation = "root_ro",
            durationUs = (System.nanoTime() - t0) / 1000L,
            rawEvidence = JSONObject().put("oomHits", oom).put("fifoFiles", fifos).put("perm777", p777).toString(),
        )
    }

    private fun checkLocalControlServer(entries: List<ExposedFileEntry>, rootReady: Boolean): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        val sig = mutableListOf<String>()
        var score = 0
        var active = ""
        val ctrlFiles = entries.filter {
            val l = it.path.lowercase(Locale.US)
            l.endsWith("ui_server.py") || l.endsWith("ui_url.txt") || l.contains("/run/token")
        }
        if (ctrlFiles.isNotEmpty()) { sig += "${ctrlFiles.size} local WebUI server/token file(s) found."; score += 45 }
        val nonRootTcp = runCatching {
            File("/proc/net/tcp").takeIf { it.canRead() }?.useLines { lines ->
                lines.drop(1).filter { line ->
                    val cols = line.trim().split(Regex("\\s+"))
                    cols.size > 3 && cols[1].startsWith("0100007F:") && cols[3] == "0A"
                }.toList()
            }.orEmpty()
        }.getOrDefault(emptyList())
        if (rootReady) {
            active = runSuCommand("ps -Ao pid,args 2>/dev/null | grep -E 'python.*\\.py|http\\.server|/data/adb/modules/' | grep -v grep | head -n 15", 4_000L).stdout
            if (active.isNotBlank()) { sig += "Active module/Python HTTP server process running."; score += 50 }
        } else if (nonRootTcp.isNotEmpty()) {
            sig += "${nonRootTcp.size} loopback listener(s) detected."
            score += 15
        }
        val verdict = when { score >= 50 -> "DETECTED"; score >= 15 -> "SUSPICIOUS"; else -> "CLEAN" }
        return HoneyBadgerFinding(
            id = "ty_local_control_server", domain = DOMAIN_TY_EXTRA,
            title = "Localhost WebUI Control Server",
            tier = if (score >= 50) 1 else 2, score = score.coerceAtMost(100), verdict = verdict,
            summary = if (sig.isEmpty()) "No local module WebUI servers or token files found." else sig.joinToString(" "),
            evidence = buildString {
                if (ctrlFiles.isNotEmpty()) appendLine(ctrlFiles.joinToString("\n") { it.path })
                if (active.isNotBlank()) appendLine(active)
                if (isEmpty()) append("loopback=${nonRootTcp.size}")
            }.trim(),
            code = "T11", phase = 5, isolation = if (rootReady) "root_ro" else "in_proc",
            durationUs = (System.nanoTime() - t0) / 1000L,
            rawEvidence = JSONObject().put("controlFiles", JSONArray(ctrlFiles.map { it.path })).put("loopbackCount", nonRootTcp.size).toString(),
        )
    }

    // =========================================================================
    // S1–S7: Native Integration of scan-ffn70t.sh Checks
    // =========================================================================

    private fun checkBootAndRootProps(rootReady: Boolean): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        val keys = listOf(
            "ro.boot.verifiedbootstate", "ro.boot.flash.locked", "ro.boot.vbmeta.device_state",
            "ro.boot.warranty_bit", "ro.boot.veritymode", "ro.oem_unlock_supported",
            "ro.build.tags", "ro.build.type", "ro.debuggable", "ro.secure",
            "ro.build.selinux", "ro.modversion", "ro.lineage.version", "ro.build.flavor",
        )
        val obj = JSONObject()
        val flags = mutableListOf<String>()
        var score = 0
        keys.forEach { k ->
            val v = readProp(k)
            if (v.isNotEmpty()) obj.put(k, v)
        }
        val vb = readProp("ro.boot.verifiedbootstate")
        val fl = readProp("ro.boot.flash.locked")
        val tags = readProp("ro.build.tags")
        val dbg = readProp("ro.debuggable")
        val btype = readProp("ro.build.type")
        val sec = readProp("ro.secure")
        if (vb.isNotEmpty() && vb != "green") { flags += "verifiedbootstate=$vb"; score += 45 }
        if (fl == "0") { flags += "flash.locked=0 (bootloader unlocked)"; score += 50 }
        if (tags.contains("test-keys")) { flags += "build.tags=$tags"; score += 35 }
        if (dbg == "1") { flags += "ro.debuggable=1"; score += 35 }
        if (btype == "eng" || btype == "userdebug") { flags += "build.type=$btype"; score += 25 }
        if (sec == "0") { flags += "ro.secure=0"; score += 40 }
        if (rootReady) {
            val cmdline = runSuCommand("cat /proc/cmdline 2>/dev/null | head -c 500", 3_000L).stdout
            val procVer = runSuCommand("cat /proc/version 2>/dev/null | head -c 300", 3_000L).stdout
            if (cmdline.isNotBlank()) obj.put("cmdline", cmdline)
            if (procVer.isNotBlank()) obj.put("procVersion", procVer)
        }
        val verdict = when { score >= 50 -> "DETECTED"; score >= 15 -> "SUSPICIOUS"; else -> "CLEAN" }
        return HoneyBadgerFinding(
            id = "ty_scan_boot_props", domain = DOMAIN_TY_EXTRA,
            title = "Boot & Build Property Audit",
            tier = if (score >= 50) 1 else 2, score = score.coerceAtMost(100), verdict = verdict,
            summary = if (flags.isEmpty()) "Verified boot, lock state, build tags, and security props look stock." else "Abnormal properties: ${flags.joinToString(", ")}.",
            evidence = obj.toString(2).take(1500),
            code = "S1", phase = 5, isolation = if (rootReady) "root_ro" else "in_proc",
            durationUs = (System.nanoTime() - t0) / 1000L, rawEvidence = obj.toString(),
        )
    }

    private fun checkSuBinaries(rootReady: Boolean): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        val paths = listOf(
            "/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su", "/vendor/bin/su",
            "/debug_ramdisk/su", "/data/adb/ksu/bin/su", "/data/adb/magisk/su",
            "/system/sbin/su", "/magisk/.core/bin/su",
        )
        val found = mutableListOf<String>()
        paths.forEach { p -> if (runCatching { File(p).exists() }.getOrDefault(false)) found += p }
        if (rootReady) {
            val out = runSuCommand(paths.joinToString("; ") { "[ -e '$it' ] && echo 'FOUND:$it'" }, 4_000L).stdout
            out.lineSequence().filter { it.startsWith("FOUND:") }.map { it.removePrefix("FOUND:").trim() }.forEach {
                if (it !in found) found += it
            }
        }
        val verdict = if (found.isNotEmpty()) "DETECTED" else "CLEAN"
        return HoneyBadgerFinding(
            id = "ty_scan_su_bins", domain = DOMAIN_TY_EXTRA,
            title = "SU Binary Path Sweep",
            tier = 1, score = if (found.isNotEmpty()) 75 else 0, verdict = verdict,
            summary = if (found.isEmpty()) "No su binaries found across all 10 standard root paths." else "Found ${found.size} su binary path(s): ${found.joinToString(", ")}.",
            evidence = if (found.isEmpty()) "checked=10 found=0" else found.joinToString("\n"),
            code = "S2", phase = 5, isolation = if (rootReady) "root_ro" else "in_proc",
            durationUs = (System.nanoTime() - t0) / 1000L,
            rawEvidence = JSONObject().put("found", JSONArray(found)).put("checkedCount", paths.size).toString(),
        )
    }

    private fun checkMagiskKsuApatchFolkDirs(rootReady: Boolean): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        if (!rootReady) {
            return HoneyBadgerFinding(
                id = "ty_scan_root_dirs", domain = DOMAIN_TY_EXTRA,
                title = "Magisk / KSU / APatch / FolkPatch Dirs",
                tier = 2, score = 0, verdict = "UNAVAILABLE",
                summary = "Enable Root Deep-Scan to inspect /data/adb, denylist, Magisk, KSU, APatch, and FolkPatch folders.",
                evidence = "rootMode=false", code = "S3", phase = 5, isolation = "in_proc",
                durationUs = (System.nanoTime() - t0) / 1000L,
            )
        }
        val cmd = "for p in /data/adb/magisk /sbin/.magisk /debug_ramdisk/.magisk /data/adb/ksu /data/adb/ksu/bin /data/adb/ap /data/adb/apd /data/adb/folkpatch /data/adb/fp /data/adb/magisk/denylist /data/adb/lspd /data/adb/riru; do [ -e \"\$p\" ] && echo \"DIR:\$p\"; done; " +
            "(grep -m1 'MAGISK_VER' /data/adb/magisk/util_functions.sh 2>/dev/null) || true; " +
            "ls /data/adb/apatch* 2>/dev/null || true"
        val out = runSuCommand(cmd, 5_000L).stdout
        val hits = out.lineSequence().map { it.trim() }.filter { it.isNotEmpty() }.toList()
        val verdict = if (hits.isNotEmpty()) "DETECTED" else "CLEAN"
        return HoneyBadgerFinding(
            id = "ty_scan_root_dirs", domain = DOMAIN_TY_EXTRA,
            title = "Magisk / KSU / APatch / FolkPatch Dirs",
            tier = 1, score = if (hits.isNotEmpty()) 75 else 0, verdict = verdict,
            summary = if (hits.isEmpty()) "No Magisk, KernelSU, APatch, FolkPatch, LSPosed, or Riru directories present." else "Found ${hits.size} root framework path/marker(s).",
            evidence = if (hits.isEmpty()) "clean" else hits.joinToString("\n"),
            code = "S3", phase = 5, isolation = "root_ro",
            durationUs = (System.nanoTime() - t0) / 1000L,
            rawEvidence = JSONObject().put("matches", JSONArray(hits)).toString(),
        )
    }

    private fun checkSysfsKallsymsDmesg(rootReady: Boolean): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        if (!rootReady) {
            return HoneyBadgerFinding(
                id = "ty_scan_kernel_traces", domain = DOMAIN_TY_EXTRA,
                title = "Sysfs, Kallsyms & Dmesg Traces",
                tier = 2, score = 0, verdict = "UNAVAILABLE",
                summary = "Enable Root Deep-Scan to inspect /sys/module, /proc/kallsyms, and dmesg for root kernel traces.",
                evidence = "rootMode=false", code = "S4", phase = 5, isolation = "in_proc",
                durationUs = (System.nanoTime() - t0) / 1000L,
            )
        }
        val sysfs = runSuCommand("ls /sys/module 2>/dev/null | grep -iE 'magisk|ksu|kernelsu|apatch|folk|overlay' | head -n 20", 4_000L).stdout
        val kall = runSuCommand("grep -iE 'kernelsu|apatch|folkpatch|magisk|ksu_' /proc/kallsyms 2>/dev/null | head -n 20", 5_000L).stdout
        val dmesg = runSuCommand("dmesg 2>/dev/null | grep -iE 'magisk|kernelsu|apatch|folkpatch' | tail -n 15", 5_000L).stdout
        val hits = buildList {
            if (sysfs.isNotBlank()) add("sysfs modules: ${sysfs.replace("\n", ", ")}")
            if (kall.isNotBlank()) add("kallsyms matched ${kall.lines().size} symbol(s)")
            if (dmesg.isNotBlank()) add("dmesg matched ${dmesg.lines().size} line(s)")
        }
        val verdict = if (hits.isNotEmpty()) "DETECTED" else "CLEAN"
        return HoneyBadgerFinding(
            id = "ty_scan_kernel_traces", domain = DOMAIN_TY_EXTRA,
            title = "Sysfs, Kallsyms & Dmesg Traces",
            tier = 1, score = if (hits.isNotEmpty()) 70 else 0, verdict = verdict,
            summary = if (hits.isEmpty()) "No root module symbols found in /sys/module, /proc/kallsyms, or dmesg." else hits.joinToString("; "),
            evidence = listOf(sysfs, kall, dmesg).filter { it.isNotBlank() }.joinToString("\n---\n").ifBlank { "clean" },
            code = "S4", phase = 5, isolation = "root_ro",
            durationUs = (System.nanoTime() - t0) / 1000L,
            rawEvidence = JSONObject().put("sysfs", sysfs).put("kallsymsCount", if (kall.isBlank()) 0 else kall.lines().size).put("dmesgCount", if (dmesg.isBlank()) 0 else dmesg.lines().size).toString(),
        )
    }

    private fun checkMountsAndOverlayAudit(rootReady: Boolean): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        val selfHits = runCatching {
            File("/proc/self/mountinfo").takeIf { it.canRead() }?.useLines { lines ->
                lines.filter { l ->
                    val lc = l.lowercase(Locale.US)
                    lc.contains("magisk") || lc.contains("ksu") || lc.contains("apatch") || lc.contains("/data/adb")
                }.take(15).toList()
            }.orEmpty()
        }.getOrDefault(emptyList())
        var pid1Hits = ""
        var overlayHits = ""
        if (rootReady) {
            pid1Hits = runSuCommand("grep -iE 'magisk|ksu|apatch|worker|/data/adb' /proc/1/mountinfo 2>/dev/null | head -n 20", 4_000L).stdout
            overlayHits = runSuCommand("mount 2>/dev/null | grep -iE 'overlay|tmpfs on /system' | head -n 15", 4_000L).stdout
        }
        val hits = selfHits.size + (if (pid1Hits.isBlank()) 0 else pid1Hits.lines().size) + (if (overlayHits.isBlank()) 0 else overlayHits.lines().size)
        val verdict = when {
            selfHits.isNotEmpty() || pid1Hits.isNotBlank() -> "DETECTED"
            overlayHits.isNotBlank() -> "SUSPICIOUS"
            else -> "CLEAN"
        }
        return HoneyBadgerFinding(
            id = "ty_scan_mounts_audit", domain = DOMAIN_TY_EXTRA,
            title = "PID 1 & Overlay Mount Audit",
            tier = if (verdict == "DETECTED") 1 else 2,
            score = when (verdict) { "DETECTED" -> 65; "SUSPICIOUS" -> 30; else -> 0 },
            verdict = verdict,
            summary = if (hits == 0) "No root mounts or suspicious /system overlays found." else "Detected $hits suspicious mount/overlay entry/entries.",
            evidence = listOf(selfHits.joinToString("\n"), pid1Hits, overlayHits).filter { it.isNotBlank() }.joinToString("\n---\n").ifBlank { "clean" },
            code = "S5", phase = 5, isolation = if (rootReady) "root_ro" else "in_proc",
            durationUs = (System.nanoTime() - t0) / 1000L,
            rawEvidence = JSONObject().put("selfHits", selfHits.size).put("pid1Hit", pid1Hits.isNotBlank()).put("overlayHit", overlayHits.isNotBlank()).toString(),
        )
    }

    private fun checkSuspiciousProcessesAndPackages(rootReady: Boolean): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        if (!rootReady) {
            return HoneyBadgerFinding(
                id = "ty_scan_ps_pkg", domain = DOMAIN_TY_EXTRA,
                title = "Hidden Daemons & Root Packages",
                tier = 2, score = 0, verdict = "UNAVAILABLE",
                summary = "Enable Root Deep-Scan to scan running daemons and installed packages for root/hook tools.",
                evidence = "rootMode=false", code = "S6", phase = 5, isolation = "in_proc",
                durationUs = (System.nanoTime() - t0) / 1000L,
            )
        }
        val psHits = runSuCommand("ps -A -o PID,PPID,USER,NAME,ARGS 2>/dev/null | grep -iE '$ROOT_PROC_REGEX' | grep -v grep | head -n 25", 5_000L).stdout
        val pkgHits = runSuCommand("pm list packages -f 2>/dev/null | grep -iE '$ROOT_PKG_REGEX' | grep -v 'tybuilds.two' | head -n 25", 6_000L).stdout
        val parts = buildList {
            if (psHits.isNotBlank()) add("${psHits.lines().size} daemon(s)")
            if (pkgHits.isNotBlank()) add("${pkgHits.lines().size} package(s)")
        }
        val verdict = when {
            psHits.isNotBlank() || pkgHits.isNotBlank() -> "DETECTED"
            else -> "CLEAN"
        }
        return HoneyBadgerFinding(
            id = "ty_scan_ps_pkg", domain = DOMAIN_TY_EXTRA,
            title = "Hidden Daemons & Root Packages",
            tier = 1, score = if (verdict == "DETECTED") 70 else 0, verdict = verdict,
            summary = if (parts.isEmpty()) "No known root daemons or hook packages matched." else "Matched ${parts.joinToString(" and ")}.",
            evidence = listOf(psHits, pkgHits).filter { it.isNotBlank() }.joinToString("\n---\n").ifBlank { "clean" },
            code = "S6", phase = 5, isolation = "root_ro",
            durationUs = (System.nanoTime() - t0) / 1000L,
            rawEvidence = JSONObject().put("procMatches", if (psHits.isBlank()) 0 else psHits.lines().size).put("pkgMatches", if (pkgHits.isBlank()) 0 else pkgHits.lines().size).toString(),
        )
    }

    private fun checkXposedZygiskAndRuntimeTraces(rootReady: Boolean): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        val xposedJar = runCatching { File("/system/framework/XposedBridge.jar").exists() }.getOrDefault(false)
        val delFds = runCatching {
            File("/proc/self/fd").listFiles()?.count { f ->
                runCatching { Os.readlink(f.absolutePath).contains("deleted", ignoreCase = true) }.getOrDefault(false)
            } ?: 0
        }.getOrDefault(0)
        var selinuxEnforce = ""
        var zygModHits = ""
        if (rootReady) {
            selinuxEnforce = runSuCommand("cat /sys/fs/selinux/enforce 2>/dev/null", 3_000L).stdout.trim()
            zygModHits = runSuCommand("ls /data/adb/modules 2>/dev/null | grep -iE 'lsposed|xposed|riru|zygisk|shamiko|hide' | head -n 20", 4_000L).stdout
        }
        val issues = mutableListOf<String>()
        var score = 0
        if (xposedJar) { issues += "XposedBridge.jar found"; score += 70 }
        if (selinuxEnforce == "0") { issues += "SELinux is Permissive (enforce=0)"; score += 55 }
        if (zygModHits.isNotBlank()) { issues += "Hide/Zygisk/Xposed modules found: ${zygModHits.replace("\n", ", ")}"; score += 60 }
        val verdict = when { score >= 50 -> "DETECTED"; score >= 15 -> "SUSPICIOUS"; else -> "CLEAN" }
        return HoneyBadgerFinding(
            id = "ty_scan_xposed_runtime", domain = DOMAIN_TY_EXTRA,
            title = "Xposed, Zygisk & SELinux Audit",
            tier = if (score >= 50) 1 else 2, score = score.coerceAtMost(100), verdict = verdict,
            summary = if (issues.isEmpty()) "No XposedBridge, permissive SELinux, or Zygisk/hide modules detected." else issues.joinToString("; "),
            evidence = "xposedJar=$xposedJar selinux=${selinuxEnforce.ifBlank { "-" }} deletedFds=$delFds\n$zygModHits".trim(),
            code = "S7", phase = 5, isolation = if (rootReady) "root_ro" else "in_proc",
            durationUs = (System.nanoTime() - t0) / 1000L,
            rawEvidence = JSONObject().put("xposedJar", xposedJar).put("selinuxEnforce", selinuxEnforce.ifBlank { "unknown" }).put("deletedFds", delFds).put("zygiskModules", zygModHits).toString(),
        )
    }

    /**
     * Strictly verifies that a package actually declares a "ksu" URI scheme (not a wildcard handler
     * such as com.roblox.client or generic browsers).
     */
    private fun resolveStrictKsuHandlers(pm: PackageManager, intent: Intent): List<String> = runCatching {
        val flags = PackageManager.MATCH_DEFAULT_ONLY or PackageManager.GET_RESOLVED_FILTER
        val list = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.queryIntentActivities(intent, PackageManager.ResolveInfoFlags.of(flags.toLong()))
        } else {
            @Suppress("DEPRECATION")
            pm.queryIntentActivities(intent, flags)
        }
        list.mapNotNull { ri ->
            val pkg = ri.activityInfo?.packageName ?: return@mapNotNull null
            if (pkg in KNOWN_WILDCARD_URI_FALSE_POSITIVES) return@mapNotNull null
            val hasExplicitKsuScheme = ri.filter?.hasDataScheme("ksu") == true
            val isKnownPkg = pkg in KNOWN_ROOT_MANAGER_PACKAGES ||
                pkg.contains("kernelsu", ignoreCase = true) ||
                pkg.contains("sukisu", ignoreCase = true) ||
                pkg.contains("apatch", ignoreCase = true) ||
                pkg.contains("ksunext", ignoreCase = true)
            if (hasExplicitKsuScheme || isKnownPkg) pkg else null
        }.distinct()
    }.getOrDefault(emptyList())

    private fun readKernelBootTimeSec(): Long = runCatching {
        File("/proc/stat").useLines { lines ->
            lines.firstOrNull { it.startsWith("btime ") }
                ?.removePrefix("btime ")?.trim()?.toLongOrNull() ?: 0L
        }
    }.getOrDefault(0L)

    private fun parseProcStatStartSec(statLine: String, btimeSec: Long): Long? {
        if (statLine.isBlank()) return null
        val closeParen = statLine.lastIndexOf(')')
        if (closeParen < 0 || closeParen + 2 >= statLine.length) return null
        val rest = statLine.substring(closeParen + 2).trim().split(Regex("\\s+"))
        if (rest.size <= 19) return null
        val startTicks = rest[19].toLongOrNull() ?: return null
        val clkTck = runCatching { Os.sysconf(OsConstants._SC_CLK_TCK) }.getOrDefault(100L).coerceAtLeast(1L)
        return if (btimeSec >= 0) startTicks / clkTck else null
    }
}
