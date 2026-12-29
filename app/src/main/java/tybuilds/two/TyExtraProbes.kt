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
 * Ty infinity deep behavioral & environment scanner (T1–T11).
 *
 * Detects generic root, hiding, driver-loader, anti-forensics, and persistence
 * mechanisms — never relying on hardcoded module brand names:
 *   T1  Soft reboot / userspace restart indicators
 *   T2  Executable & script payloads inside /data/local/tmp
 *   T3  Root module directories (/data/adb/modules & /data/and/modules) + 777/boot-stage layout
 *   T4  KernelSU / SukiSU / APatch / Magisk framework & resetprop mechanisms
 *   T5  Usage stats, batterystats & appops cleaner/wiper activity (CE/DE/system)
 *   T6  Full exposed file listing (/data/local/tmp, /data/adb/modules, /data/and/modules)
 *   T7  Zygote restart commands or post-boot Zygote start-time shift
 *   T8  Anti-forensics purge scripts (self-su, ssaid/android_id delete, storage sweep, pm uninstall)
 *   T9  LKM / KPM / wrapped .ko.sh driver loaders & /sys/module dynamic parameter hooks
 *   T10 Detached watchdog processes, oom_score_adj -1000 pinning, cgroup escape & FIFO IPC
 *   T11 Loopback (127.0.0.1) module HTTP/WebUI control servers & token files
 */
object TyExtraProbes {

    const val DOMAIN_TY_EXTRA = "ty_extra"
    const val PATH_LOCAL_TMP = "/data/local/tmp"
    const val PATH_ADB_MODULES = "/data/adb/modules"
    const val PATH_AND_MODULES = "/data/and/modules"
    const val PATH_SERVICE_D = "/data/adb/service.d"
    const val PATH_POST_FS_D = "/data/adb/post-fs-data.d"
    const val PATH_USAGE_STATS = "/data/system/usagestats"
    const val PATH_USAGE_CE = "/data/system_ce/0/usagestats"
    const val PATH_USAGE_DE = "/data/system_de/0/usagestats"

    private const val SHELL_TIMEOUT_MS = 7_000L
    private const val MAX_OUTPUT_BYTES = 160 * 1024
    private const val MAX_EXPOSED_ENTRIES_PER_DIR = 220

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
        "ksu",
        "suki",
    )

    private val SUSPICIOUS_TMP_TOKENS = listOf(
        "frida",
        "magisk",
        "ksu",
        "ksud",
        "apatch",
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

    fun checkRootAvailable(): Boolean {
        val res = runSuCommand("id", timeoutMs = 4_000L)
        return res.ok && res.stdout.contains("uid=0")
    }

    internal fun runSuCommand(command: String, timeoutMs: Long = SHELL_TIMEOUT_MS): ShellResult =
        runCommand(listOf("su", "-c", command), timeoutMs)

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
            ShellResult(
                ok = false,
                exitCode = -1,
                stdout = "",
                stderr = t.message ?: t.javaClass.simpleName,
            )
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

        val tmpRootResult = if (rootReady) listAllFilesWithRoot(PATH_LOCAL_TMP) else (false to emptyList())
        val adbRootResult = if (rootReady) listAllFilesWithRoot(PATH_ADB_MODULES) else (false to emptyList())
        val andRootResult = if (rootReady) listAllFilesWithRoot(PATH_AND_MODULES) else (false to emptyList())

        val scriptDirs = buildList {
            if (tmpRootResult.first) add(PATH_LOCAL_TMP)
            if (adbRootResult.first) add(PATH_ADB_MODULES)
            if (andRootResult.first) add(PATH_AND_MODULES)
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

        val allRootEntries = adbRootResult.second + andRootResult.second + tmpRootResult.second

        return listOf(
            checkSoftReboot(rootReady),
            checkTmpExecutables(tmpDirInfo, tmpRootResult, rootReady),
            checkModulesDirectories(adbModInfo, andModInfo, adbRootResult, andRootResult, rootReady),
            checkKernelSuFramework(context, adbRootResult, andRootResult, lkmScriptHits, rootReady),
            checkUsageStatsCleaner(usageScriptHits, rootReady),
            buildExposedFilesFinding(
                tmpDirInfo, adbModInfo, andModInfo,
                tmpRootResult, adbRootResult, andRootResult,
                rootScanEnabled, rootReady,
            ),
            checkZygoteRestart(zygoteScriptHits, rootReady),
            checkPurgeScripts(purgeScriptHits, rootReady),
            checkLkmDriverLoaders(allRootEntries, lkmScriptHits, rootReady),
            checkWatchdogAndIpc(watchdogScriptHits, allRootEntries, rootReady),
            checkLocalControlServer(allRootEntries, rootReady),
        )
    }

    private fun checkSoftReboot(rootReady: Boolean): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        val bootCompleted = readProp("sys.boot_completed")
        val devBootComplete = readProp("dev.bootcomplete")
        val bootReason = readProp("sys.boot.reason")
        val rescueCount = readProp("crashrecovery.rescue_boot_count")
        val zygoteState = readProp("init.svc.zygote")
        val sfState = readProp("init.svc.surfaceflinger")
        val bootanimState = readProp("init.svc.bootanim")
        val reasonHistory = readProp("persist.sys.boot.reason.history")
        val uptimeMs = SystemClock.uptimeMillis()
        val elapsedMs = SystemClock.elapsedRealtime()
        val procStartElapsed = runCatching { ProcessUtils.startElapsedMs() }.getOrDefault(-1L)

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
            signals += "Boot animation is active after boot completed (soft reboot indicator)."
            score += 30
        }
        if (rootReady && elapsedMs > 180_000L) {
            val zStat = runSuCommand(
                "for p in $(pidof zygote64 zygote 2>/dev/null); do cat /proc/\$p/stat 2>/dev/null; break; done",
                timeoutMs = 4_000L,
            )
            val zStartSec = parseProcStatStartSec(zStat.stdout, readKernelBootTimeSec())
            if (zStartSec != null && zStartSec > 120L) {
                signals += "Zygote started ${zStartSec}s after kernel boot, strongly matching a soft reboot."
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
            put("devBootComplete", devBootComplete)
            put("bootReason", bootReason.ifBlank { "(empty)" })
            put("rescueBootCount", rescueCount.ifBlank { "(empty)" })
            put("initSvcZygote", zygoteState)
            put("initSvcSurfaceFlinger", sfState)
            put("initSvcBootanim", bootanimState)
            put("uptimeSec", uptimeMs / 1000L)
            put("elapsedSec", elapsedMs / 1000L)
            put("appStartElapsedSec", if (procStartElapsed >= 0) procStartElapsed / 1000L else -1L)
            put("rootAssisted", rootReady)
            put("signals", JSONArray(signals))
        }
        return HoneyBadgerFinding(
            id = "ty_soft_reboot",
            domain = DOMAIN_TY_EXTRA,
            title = "Soft Reboot & Userspace Restart",
            tier = if (score >= 50) 1 else 2,
            score = score.coerceAtMost(100),
            verdict = verdict,
            summary = if (signals.isEmpty()) "Boot timing and system services match a clean hardware startup." else signals.joinToString(" "),
            evidence = "boot=$bootCompleted reason=${bootReason.ifBlank { "-" }} rescue=${rescueCount.ifBlank { "-" }} zygote=$zygoteState sf=$sfState elapsed=${elapsedMs / 1000L}s",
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
            put("path", PATH_LOCAL_TMP)
            put("nonRootStatus", dirInfo.status)
            put("rootAssisted", rootReady)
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
            raw.put("totalEntries", entries.size)
            raw.put("executableOrScriptCount", execs.size)
            raw.put("highRiskCount", highRisk.size)
            raw.put("executables", execArr)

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
            val summary = when {
                highRisk.isNotEmpty() ->
                    "Found ${execs.size} runnable file(s) in /data/local/tmp (${highRisk.size} match driver, root, or cleanup patterns)."
                execs.isNotEmpty() ->
                    "Found ${execs.size} executable or script file(s) inside /data/local/tmp."
                else ->
                    "No scripts, drivers, or executable binaries were found in /data/local/tmp."
            }
            return HoneyBadgerFinding(
                id = "ty_tmp_exec_files",
                domain = DOMAIN_TY_EXTRA,
                title = "Dropped Executables in /data/local/tmp",
                tier = if (highRisk.isNotEmpty()) 1 else 2,
                score = score,
                verdict = verdict,
                summary = summary,
                evidence = if (execs.isEmpty()) "scanned=${entries.size} exec=0" else execs.take(20).joinToString("\n") { "${it.permissions} ${it.owner} ${it.path}" },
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
        raw.put("nonRootEntries", JSONArray(dirInfo.nonRootEntries))
        return HoneyBadgerFinding(
            id = "ty_tmp_exec_files",
            domain = DOMAIN_TY_EXTRA,
            title = "Dropped Executables in /data/local/tmp",
            tier = 2,
            score = if (hasVisibleExec) 30 else 0,
            verdict = verdict,
            summary = when (verdict) {
                "SUSPICIOUS" -> "Visible runnable files were detected inside /data/local/tmp."
                "CLEAN" -> "No runnable files were visible inside /data/local/tmp."
                else -> "Android restricts direct reading of /data/local/tmp (${dirInfo.status}). Enable Root Deep-Scan to inspect every file."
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
        rootReady: Boolean,
    ): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        val raw = JSONObject().apply {
            put("adbModulesNonRootStatus", adbInfo.status)
            put("andModulesNonRootStatus", andInfo.status)
            put("rootAssisted", rootReady)
        }
        if (rootReady) {
            val modules = mutableListOf<String>()
            val propCmd = "for base in '$PATH_ADB_MODULES' '$PATH_AND_MODULES'; do " +
                "if [ -d \"\$base\" ]; then " +
                "for m in \"\$base\"/*; do [ -e \"\$m\" ] || continue; " +
                "name=''; ver=''; stages=''; " +
                "if [ -f \"\$m/module.prop\" ]; then " +
                "name=$(grep -m1 '^name=' \"\$m/module.prop\" | cut -d= -f2-); " +
                "ver=$(grep -m1 '^version=' \"\$m/module.prop\" | cut -d= -f2-); " +
                "fi; " +
                "for s in post-fs-data.sh service.sh boot-completed.sh action.sh uninstall.sh; do [ -f \"\$m/\$s\" ] && stages=\"\$stages,\$s\"; done; " +
                "flag=''; [ -f \"\$m/disable\" ] && flag=' [disabled]'; [ -f \"\$m/remove\" ] && flag=\"\$flag [pending-remove]\"; " +
                "[ -f \"\$m/.lic\" ] || [ -f \"\$m/.base\" ] && flag=\"\$flag [state-hidden]\"; " +
                "echo \"\$m | \$name \$ver\$flag | hooks=\${stages#,}\"; done; fi; done | head -n 80"
            val propRes = runSuCommand(propCmd, timeoutMs = 8_000L)
            if (propRes.stdout.isNotBlank()) {
                propRes.stdout.lineSequence().map { it.trim() }.filter { it.isNotEmpty() }.forEach { modules += it }
            }
            val worldWritableScripts = (adbRoot.second + andRoot.second).count {
                it.isWorldWritable && (it.isScript || it.isExecutable || it.isKernelBinary)
            }
            val totalFiles = adbRoot.second.size + andRoot.second.size
            raw.put("adbModulesFileCount", adbRoot.second.size)
            raw.put("andModulesFileCount", andRoot.second.size)
            raw.put("worldWritableScriptCount", worldWritableScripts)
            raw.put("detectedModules", JSONArray(modules))

            val hasModules = modules.isNotEmpty() || totalFiles > 0
            val summary = if (hasModules) {
                buildString {
                    append("Detected ${modules.size} installed module(s) ($totalFiles file(s)) in /data/adb/modules and /data/and/modules.")
                    if (worldWritableScripts > 0) append(" $worldWritableScripts file(s) use world-writable (777) permissions.")
                }
            } else {
                "No modules were found in /data/adb/modules or /data/and/modules."
            }
            return HoneyBadgerFinding(
                id = "ty_modules_dir",
                domain = DOMAIN_TY_EXTRA,
                title = "Module Folders (/data/adb & /data/and)",
                tier = 1,
                score = if (hasModules) 65 else 0,
                verdict = if (hasModules) "DETECTED" else "CLEAN",
                summary = summary,
                evidence = if (modules.isNotEmpty()) modules.joinToString("\n") else "adbFiles=${adbRoot.second.size} andFiles=${andRoot.second.size}",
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
            title = "Module Folders (/data/adb & /data/and)",
            tier = if (visible) 1 else 2,
            score = if (visible) 60 else 0,
            verdict = verdict,
            summary = when {
                visible -> "Module files are readable directly from this app's context."
                verdict == "CLEAN" -> "Neither /data/adb/modules nor /data/and/modules is visible on this device."
                else -> "Folders are sandbox-protected (adb=${adbInfo.status}, and=${andInfo.status}). Enable Root Deep-Scan to inspect all modules and boot hooks."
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
            hits += "Kernel version string matches root kernel token(s): ${matchedKernel.joinToString(", ")}"
            score += 65
        }

        val pm = context.packageManager
        val ksuAction = resolveIntentPackages(pm, Intent(Intent.ACTION_VIEW, Uri.parse("ksu://action")))
        val ksuWebui = resolveIntentPackages(pm, Intent(Intent.ACTION_VIEW, Uri.parse("ksu://webui")))
        if (ksuAction.isNotEmpty() || ksuWebui.isNotEmpty()) {
            val pkgs = (ksuAction + ksuWebui).distinct()
            hits += "KernelSU URI scheme handler active (${pkgs.joinToString(", ")})"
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
            hits += "Root manager package detected: ${managers.joinToString(", ")}"
            score += 45
        }

        var rootOut = ""
        if (rootReady) {
            val res = runSuCommand(
                "for p in /data/adb/ksu /data/adb/ksud /data/adb/ksu/bin/resetprop /data/adb/ap /data/adb/ap/bin/resetprop /data/adb/magisk /data/adb/magisk/resetprop /system/bin/su; do [ -e \"\$p\" ] && echo \"FOUND:\$p\"; done; " +
                    "(command -v ksud >/dev/null 2>&1 && echo \"KSUD:$(ksud -V 2>&1 | head -n 1)\") || true",
                timeoutMs = 5_000L,
            )
            rootOut = res.stdout
            if (rootOut.contains("/data/adb/ksu") || rootOut.contains("KSUD:")) {
                hits += "KernelSU runtime files/binary present under /data/adb/ksu"
                score += 75
            }
            if (rootOut.contains("/data/adb/ap")) {
                hits += "APatch runtime files present under /data/adb/ap"
                score += 70
            }
            if (rootOut.contains("/data/adb/magisk")) {
                hits += "Magisk runtime files present under /data/adb/magisk"
                score += 65
            }
            if (lkmScriptHits.any { it.contains("resetprop") }) {
                hits += "Module scripts invoke root resetprop binary to alter system properties"
                score += 35
            }
            val ksuFiles = (adbRoot.second + andRoot.second).count {
                val p = it.path.lowercase(Locale.US)
                p.contains("ksu") || p.contains("zygisk") || p.contains("resetprop")
            }
            if (ksuFiles > 0) {
                hits += "$ksuFiles root-framework file(s) found inside module folders"
                score += 25
            }
        }

        val verdict = when {
            score >= 50 -> "DETECTED"
            score >= 15 -> "SUSPICIOUS"
            else -> "CLEAN"
        }
        val raw = JSONObject().apply {
            put("kernelRelease", kernelRel)
            put("matchedKernelTokens", JSONArray(matchedKernel))
            put("ksuActionHandlers", JSONArray(ksuAction))
            put("ksuWebuiHandlers", JSONArray(ksuWebui))
            put("visibleRootManagers", JSONArray(managers))
            put("rootAssisted", rootReady)
            if (rootOut.isNotBlank()) put("rootCheckOutput", rootOut)
        }
        return HoneyBadgerFinding(
            id = "ty_kernelsu_framework",
            domain = DOMAIN_TY_EXTRA,
            title = "KernelSU & Root Framework Check",
            tier = 1,
            score = score.coerceAtMost(100),
            verdict = verdict,
            summary = if (hits.isEmpty()) "No KernelSU, APatch, SukiSU, or resetprop framework signs were found." else hits.joinToString(". "),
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
            signals += "Found ${usageScriptHits.size} script reference(s) targeting usage stats, batterystats, or appops cleanup."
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
                signals += "One or more usage stats folders (/data/system, CE, DE) are completely empty after boot."
                score += 60
            }
            if (missingDirs > 0) {
                signals += "$missingDirs usage stats folder(s) are missing."
                score += 40
            }
            if (missingSysFiles > 0) {
                signals += "$missingSysFiles system audit file(s) (batterystats.bin / appops.xml) are missing or wiped."
                score += 45
            }
        }

        if (statsdState == "stopped") {
            signals += "System stats daemon (statsd) is currently stopped."
            score += 20
        }

        val verdict = when {
            score >= 50 -> "DETECTED"
            score >= 15 -> "SUSPICIOUS"
            !rootReady && signals.isEmpty() -> "UNAVAILABLE"
            else -> "CLEAN"
        }
        val raw = JSONObject().apply {
            put("statsdState", statsdState.ifBlank { "(unknown)" })
            put("rootAssisted", rootReady)
            put("auditSnapshot", snapshot.take(2000))
            put("scriptHits", JSONArray(usageScriptHits))
        }
        return HoneyBadgerFinding(
            id = "ty_usage_stats_cleaner",
            domain = DOMAIN_TY_EXTRA,
            title = "Usage, Battery & AppOps Wipe Check",
            tier = if (score >= 50) 1 else 2,
            score = score.coerceAtMost(100),
            verdict = verdict,
            summary = when {
                signals.isNotEmpty() -> signals.joinToString(" ")
                !rootReady -> "Enable Root Deep-Scan to inspect CE/DE usage stats, batterystats.bin, appops.xml, and cleaner scripts."
                else -> "Usage stats (system/CE/DE), batterystats, and appops records look intact."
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
        tmpRoot: Pair<Boolean, List<ExposedFileEntry>>,
        adbRoot: Pair<Boolean, List<ExposedFileEntry>>,
        andRoot: Pair<Boolean, List<ExposedFileEntry>>,
        rootScanEnabled: Boolean,
        rootReady: Boolean,
    ): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        val raw = JSONObject().apply {
            put("rootRequested", rootScanEnabled)
            put("rootGranted", rootReady)
        }
        val sections = mutableListOf<String>()

        fun formatSection(
            label: String,
            dirInfo: DirAccessInfo,
            rootPair: Pair<Boolean, List<ExposedFileEntry>>,
            jsonKey: String,
        ) {
            val arr = JSONArray()
            if (rootReady && rootPair.first) {
                rootPair.second.forEach { e -> arr.put("${e.permissions} ${e.owner} ${e.sizeBytes}B ${e.modified} ${e.path}") }
                sections += "[$label] (${rootPair.second.size} item(s))"
                if (rootPair.second.isEmpty()) {
                    sections += "  (empty or absent)"
                } else {
                    rootPair.second.forEach { e ->
                        val tags = buildList {
                            if (e.isKernelBinary) add("LKM")
                            if (e.isExecutable) add("EXEC")
                            if (e.isScript) add("SCRIPT")
                            if (e.isWorldWritable) add("777")
                        }
                        val suffix = if (tags.isEmpty()) "" else " [${tags.joinToString(",")}]"
                        sections += "  ${e.permissions} ${e.sizeBytes}B ${e.path}$suffix"
                    }
                }
            } else {
                dirInfo.nonRootEntries.forEach { arr.put(it) }
                sections += "[$label] status=${dirInfo.status} (${dirInfo.nonRootEntries.size} visible)"
                dirInfo.nonRootEntries.forEach { sections += "  $it" }
            }
            raw.put(jsonKey, arr)
        }

        formatSection(PATH_LOCAL_TMP, tmpInfo, tmpRoot, "dataLocalTmp")
        formatSection(PATH_ADB_MODULES, adbInfo, adbRoot, "dataAdbModules")
        formatSection(PATH_AND_MODULES, andInfo, andRoot, "dataAndModules")

        val totalExposed = if (rootReady) {
            tmpRoot.second.size + adbRoot.second.size + andRoot.second.size
        } else {
            tmpInfo.nonRootEntries.size + adbInfo.nonRootEntries.size + andInfo.nonRootEntries.size
        }
        val hasModFiles = (rootReady && (adbRoot.second.isNotEmpty() || andRoot.second.isNotEmpty())) ||
            adbInfo.nonRootEntries.isNotEmpty() || andInfo.nonRootEntries.isNotEmpty()
        val hasExecTmp = rootReady && tmpRoot.second.any { it.isExecutable || it.isScript || it.isKernelBinary }

        val verdict = when {
            !rootReady && totalExposed == 0 -> "UNAVAILABLE"
            hasModFiles || hasExecTmp -> "SUSPICIOUS"
            else -> "CLEAN"
        }
        val summary = when {
            rootReady ->
                "Listed $totalExposed item(s): /data/local/tmp (${tmpRoot.second.size}), /data/adb/modules (${adbRoot.second.size}), /data/and/modules (${andRoot.second.size})."
            totalExposed > 0 ->
                "Listed $totalExposed readable entry/entries without root. Turn on Root Deep-Scan for full visibility."
            rootScanEnabled ->
                "Root access was denied, so Android blocked full folder exposure."
            else ->
                "Android protects these directories from standard apps. Toggle Root Deep-Scan on the Scan tab to expose all files."
        }
        return HoneyBadgerFinding(
            id = "ty_exposed_files",
            domain = DOMAIN_TY_EXTRA,
            title = "Directory Dump (/tmp & Modules)",
            tier = 2,
            score = if (hasModFiles || hasExecTmp) 20 else 0,
            verdict = verdict,
            summary = summary,
            evidence = sections.joinToString("\n").take(18_000),
            code = "T6",
            phase = 5,
            isolation = if (rootReady) "root_ro" else "in_proc",
            durationUs = (System.nanoTime() - t0) / 1000L,
            rawEvidence = raw.toString(),
        )
    }

    private fun checkZygoteRestart(
        zygoteScriptHits: List<String>,
        rootReady: Boolean,
    ): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        val signals = mutableListOf<String>()
        var score = 0

        val zygoteState = readProp("init.svc.zygote")
        val zygote2State = readProp("init.svc.zygote_secondary")
        val zygotePidProp = readProp("init.svc_debug_pid.zygote")

        if (zygoteScriptHits.isNotEmpty()) {
            signals += "Found ${zygoteScriptHits.size} script line(s) triggering Zygote restart or kill."
            score += 70
        }

        var zygoteStartDeltaSec: Long? = null
        if (rootReady) {
            val btime = readKernelBootTimeSec()
            val zPidRes = runSuCommand("for p in $(pidof zygote64 zygote 2>/dev/null); do echo \$p; break; done", timeoutMs = 4_000L)
            val zPid = zPidRes.stdout.trim().toIntOrNull()
            if (zPid != null && zPid > 0) {
                val statRes = runSuCommand("cat /proc/$zPid/stat 2>/dev/null", timeoutMs = 4_000L)
                val startSec = parseProcStatStartSec(statRes.stdout, btime)
                zygoteStartDeltaSec = startSec
                if (startSec != null && startSec > 120L) {
                    signals += "Zygote (PID $zPid) started ${startSec}s after boot instead of at cold start."
                    score += 60
                }
            }
        }

        val verdict = when {
            score >= 50 -> "DETECTED"
            score >= 15 -> "SUSPICIOUS"
            else -> "CLEAN"
        }
        val raw = JSONObject().apply {
            put("initSvcZygote", zygoteState)
            put("initSvcZygoteSecondary", zygote2State)
            put("debugZygotePid", zygotePidProp.ifBlank { "(hidden)" })
            put("zygoteStartAfterBootSec", zygoteStartDeltaSec ?: -1L)
            put("rootAssisted", rootReady)
            put("restartScriptHits", JSONArray(zygoteScriptHits))
        }
        return HoneyBadgerFinding(
            id = "ty_zygote_restart",
            domain = DOMAIN_TY_EXTRA,
            title = "Zygote Restart Triggers",
            tier = if (score >= 50) 1 else 2,
            score = score.coerceAtMost(100),
            verdict = verdict,
            summary = if (signals.isEmpty()) {
                if (rootReady) "No Zygote restart commands were found and Zygote timing matches cold boot."
                else "Zygote service state looks normal. Enable Root Deep-Scan to inspect scripts for restart triggers."
            } else signals.joinToString(" "),
            evidence = buildString {
                append("zygote=$zygoteState zygote_sec=$zygote2State startDelta=${zygoteStartDeltaSec ?: -1}s scriptHits=${zygoteScriptHits.size}")
                if (zygoteScriptHits.isNotEmpty()) append("\n").append(zygoteScriptHits.take(15).joinToString("\n"))
            },
            code = "T7",
            phase = 5,
            isolation = if (rootReady) "root_ro" else "in_proc",
            durationUs = (System.nanoTime() - t0) / 1000L,
            rawEvidence = raw.toString(),
        )
    }

    private fun checkPurgeScripts(
        purgeScriptHits: List<String>,
        rootReady: Boolean,
    ): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        if (!rootReady) {
            return HoneyBadgerFinding(
                id = "ty_purge_scripts",
                domain = DOMAIN_TY_EXTRA,
                title = "Anti-Forensics & Purge Scripts",
                tier = 2,
                score = 0,
                verdict = "UNAVAILABLE",
                summary = "Enable Root Deep-Scan to check scripts for self-elevation, ID deletion, uninstall, and storage-wipe routines.",
                evidence = "rootAssisted=false",
                code = "T8",
                phase = 5,
                isolation = "in_proc",
                durationUs = (System.nanoTime() - t0) / 1000L,
            )
        }
        val hasIdWipe = purgeScriptHits.any { it.contains("ssaid") || it.contains("android_id") }
        val hasDataWipe = purgeScriptHits.any { it.contains("pm uninstall") || it.contains("/data/data") || it.contains("/sdcard/") }
        val hasSelfSu = purgeScriptHits.any { it.contains("exec su -c") || it.contains("id -u") }
        var score = 0
        if (hasIdWipe) score += 45
        if (hasDataWipe) score += 40
        if (hasSelfSu) score += 20
        if (purgeScriptHits.isNotEmpty() && score < 25) score = 25

        val verdict = when {
            score >= 50 -> "DETECTED"
            purgeScriptHits.isNotEmpty() -> "SUSPICIOUS"
            else -> "CLEAN"
        }
        val raw = JSONObject().apply {
            put("hitCount", purgeScriptHits.size)
            put("hasIdWipe", hasIdWipe)
            put("hasDataWipe", hasDataWipe)
            put("hasSelfSu", hasSelfSu)
            put("hits", JSONArray(purgeScriptHits))
        }
        return HoneyBadgerFinding(
            id = "ty_purge_scripts",
            domain = DOMAIN_TY_EXTRA,
            title = "Anti-Forensics & Purge Scripts",
            tier = if (score >= 50) 1 else 2,
            score = score.coerceAtMost(100),
            verdict = verdict,
            summary = if (purgeScriptHits.isEmpty()) {
                "No self-elevation, device-ID reset, or bulk storage-wipe script patterns were found."
            } else {
                "Matched ${purgeScriptHits.size} cleanup/anti-forensics pattern(s) (idWipe=$hasIdWipe, dataWipe=$hasDataWipe, selfRoot=$hasSelfSu)."
            },
            evidence = if (purgeScriptHits.isEmpty()) "hits=0" else purgeScriptHits.take(18).joinToString("\n"),
            code = "T8",
            phase = 5,
            isolation = "root_ro",
            durationUs = (System.nanoTime() - t0) / 1000L,
            rawEvidence = raw.toString(),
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
        val bundledKernels = allRootEntries.filter { it.isKernelBinary }
        if (bundledKernels.isNotEmpty()) {
            signals += "Found ${bundledKernels.size} bundled kernel module / wrapper file(s) (.ko / .kpm / .ko.sh)."
            score += 65
        }
        if (lkmScriptHits.isNotEmpty()) {
            signals += "Found ${lkmScriptHits.size} script reference(s) to insmod, modprobe, kpm load, /sys/module parameters, or resetprop."
            score += 55
        }

        var paramTriadHits = ""
        var worldDevNodes = ""
        if (rootReady) {
            // Check /sys/module/*/parameters for generic dynamic UID/value hiding triads (e.g. p_uid + p_val + p_ref)
            val paramRes = runSuCommand(
                "for d in /sys/module/*/parameters; do [ -d \"\$d\" ] || continue; " +
                    "if [ -e \"\$d/p_uid\" ] || [ -e \"\$d/p_val\" ] || [ -e \"\$d/p_ref\" ]; then echo \"PARAM:\$d\"; fi; done | head -n 20",
                timeoutMs = 5_000L,
            )
            paramTriadHits = paramRes.stdout
            if (paramTriadHits.isNotBlank()) {
                signals += "Detected active kernel module parameter hook interface under /sys/module."
                score += 75
            }
            // Check for world-readable/writable custom memory-access character device nodes in /dev
            val devRes = runSuCommand(
                "ls -l /dev 2>/dev/null | grep -E '^c(rw-rw-rw-|rwxrwxrwx)' | grep -vE ' (null|zero|full|random|urandom|tty|ptmx|ashmem|binder|hwbinder|vndbinder|mali|kgsl|ion|dma_heap|rtc|fb|alarm|input|dri|snd|log|kmsg|fuse)' | head -n 20",
                timeoutMs = 5_000L,
            )
            worldDevNodes = devRes.stdout
            if (worldDevNodes.isNotBlank()) {
                signals += "Found unusual world-accessible (666/777) character device node(s) in /dev."
                score += 30
            }
        }

        val verdict = when {
            score >= 50 -> "DETECTED"
            score >= 15 -> "SUSPICIOUS"
            !rootReady -> "UNAVAILABLE"
            else -> "CLEAN"
        }
        val raw = JSONObject().apply {
            put("rootAssisted", rootReady)
            put("bundledKernelCount", bundledKernels.size)
            put("bundledKernels", JSONArray(bundledKernels.take(25).map { it.path }))
            put("scriptHits", JSONArray(lkmScriptHits))
            if (paramTriadHits.isNotBlank()) put("sysModuleParamHits", paramTriadHits)
            if (worldDevNodes.isNotBlank()) put("suspiciousDevNodes", worldDevNodes)
        }
        return HoneyBadgerFinding(
            id = "ty_lkm_driver_loader",
            domain = DOMAIN_TY_EXTRA,
            title = "Kernel Driver & Module Loaders",
            tier = if (score >= 50) 1 else 2,
            score = score.coerceAtMost(100),
            verdict = verdict,
            summary = when {
                signals.isNotEmpty() -> signals.joinToString(" ")
                !rootReady -> "Enable Root Deep-Scan to inspect bundled .ko/.kpm/.ko.sh loaders, /sys/module hooks, and custom /dev nodes."
                else -> "No external kernel module loaders, parameter hooks, or unusual /dev nodes were found."
            },
            evidence = buildString {
                if (bundledKernels.isNotEmpty()) appendLine(bundledKernels.take(12).joinToString("\n") { it.path })
                if (paramTriadHits.isNotBlank()) appendLine(paramTriadHits)
                if (lkmScriptHits.isNotEmpty()) appendLine(lkmScriptHits.take(12).joinToString("\n"))
                if (isEmpty()) append("clean")
            }.trim(),
            code = "T9",
            phase = 5,
            isolation = if (rootReady) "root_ro" else "in_proc",
            durationUs = (System.nanoTime() - t0) / 1000L,
            rawEvidence = raw.toString(),
        )
    }

    private fun checkWatchdogAndIpc(
        watchdogScriptHits: List<String>,
        allRootEntries: List<ExposedFileEntry>,
        rootReady: Boolean,
    ): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        if (!rootReady) {
            return HoneyBadgerFinding(
                id = "ty_watchdog_ipc",
                domain = DOMAIN_TY_EXTRA,
                title = "Detached Watchdog, OOM & FIFO IPC",
                tier = 2,
                score = 0,
                verdict = "UNAVAILABLE",
                summary = "Enable Root Deep-Scan to inspect oom_score_adj pinning, cgroup detachment, watchdog daemons, and FIFO pipes.",
                evidence = "rootAssisted=false",
                code = "T10",
                phase = 5,
                isolation = "in_proc",
                durationUs = (System.nanoTime() - t0) / 1000L,
            )
        }
        val fifoFiles = allRootEntries.filter { it.path.endsWith(".fifo") }
        val oomPinHits = watchdogScriptHits.count { it.contains("oom_score_adj") }
        val fifoHits = watchdogScriptHits.count { it.contains("mkfifo") }
        val perm777Hits = allRootEntries.count { it.isWorldWritable && (it.isScript || it.isExecutable || it.isKernelBinary) }

        val signals = mutableListOf<String>()
        var score = 0
        if (oomPinHits > 0) {
            signals += "Scripts pin background processes with oom_score_adj (-1000) to avoid termination."
            score += 35
        }
        if (fifoHits > 0 || fifoFiles.isNotEmpty()) {
            signals += "Detected named-pipe (FIFO) IPC used to feed background root processes."
            score += 30
        }
        if (perm777Hits > 0) {
            signals += "Found $perm777Hits script/binary file(s) exposed with world-writable (777) permissions."
            score += 25
        }
        if (watchdogScriptHits.any { it.contains("cgroup.procs") }) {
            signals += "Scripts reassign running PIDs across cgroups to detach from app scopes."
            score += 40
        }

        val verdict = when {
            score >= 50 -> "DETECTED"
            score >= 15 -> "SUSPICIOUS"
            else -> "CLEAN"
        }
        val raw = JSONObject().apply {
            put("oomPinHits", oomPinHits)
            put("fifoHits", fifoHits)
            put("fifoFileCount", fifoFiles.size)
            put("perm777Count", perm777Hits)
            put("scriptHits", JSONArray(watchdogScriptHits))
        }
        return HoneyBadgerFinding(
            id = "ty_watchdog_ipc",
            domain = DOMAIN_TY_EXTRA,
            title = "Detached Watchdog, OOM & FIFO IPC",
            tier = if (score >= 50) 1 else 2,
            score = score.coerceAtMost(100),
            verdict = verdict,
            summary = if (signals.isEmpty()) "No detached watchdog loops, OOM pinning, cgroup escapes, or FIFO pipes were found." else signals.joinToString(" "),
            evidence = if (watchdogScriptHits.isEmpty() && fifoFiles.isEmpty()) "clean" else watchdogScriptHits.take(15).joinToString("\n"),
            code = "T10",
            phase = 5,
            isolation = "root_ro",
            durationUs = (System.nanoTime() - t0) / 1000L,
            rawEvidence = raw.toString(),
        )
    }

    private fun checkLocalControlServer(
        allRootEntries: List<ExposedFileEntry>,
        rootReady: Boolean,
    ): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        val signals = mutableListOf<String>()
        var score = 0
        var loopbackListeners = ""

        // Non-root readable check on /proc/net/tcp when ROM permits
        val nonRootTcp = runCatching {
            File("/proc/net/tcp").takeIf { it.canRead() }?.useLines { lines ->
                lines.drop(1).filter { line ->
                    val cols = line.trim().split(Regex("\\s+"))
                    cols.size > 3 && cols[1].startsWith("0100007F:") && cols[3] == "0A"
                }.toList()
            }.orEmpty()
        }.getOrDefault(emptyList())

        val controlFiles = allRootEntries.filter {
            val l = it.path.lowercase(Locale.US)
            l.endsWith("ui_server.py") || l.endsWith("ui_url.txt") || l.contains("/run/token")
        }
        if (controlFiles.isNotEmpty()) {
            signals += "Found ${controlFiles.size} local WebUI server/token artifact(s) inside module folders."
            score += 45
        }

        if (rootReady) {
            val psRes = runSuCommand(
                "ps -Ao pid,args 2>/dev/null | grep -E 'python.*\\.py|http\\.server|/data/adb/modules/' | grep -v grep | head -n 15",
                timeoutMs = 4_000L,
            )
            loopbackListeners = psRes.stdout
            if (loopbackListeners.isNotBlank()) {
                signals += "Active background server/script process detected running from module or Python runtime."
                score += 50
            }
            val tcpRes = runSuCommand(
                "cat /proc/net/tcp 2>/dev/null | grep '0100007F:' | grep ' 0A ' | head -n 20",
                timeoutMs = 4_000L,
            )
            if (tcpRes.stdout.isNotBlank()) {
                loopbackListeners = (loopbackListeners + "\n" + tcpRes.stdout).trim()
            }
        } else if (nonRootTcp.isNotEmpty()) {
            signals += "Detected ${nonRootTcp.size} loopback (127.0.0.1) listening socket(s)."
            score += 15
        }

        val verdict = when {
            score >= 50 -> "DETECTED"
            score >= 15 -> "SUSPICIOUS"
            else -> "CLEAN"
        }
        val raw = JSONObject().apply {
            put("rootAssisted", rootReady)
            put("controlFileHits", JSONArray(controlFiles.map { it.path }))
            put("nonRootLoopbackCount", nonRootTcp.size)
            if (loopbackListeners.isNotBlank()) put("activeListeners", loopbackListeners.take(1000))
        }
        return HoneyBadgerFinding(
            id = "ty_local_control_server",
            domain = DOMAIN_TY_EXTRA,
            title = "Localhost WebUI Control Server",
            tier = if (score >= 50) 1 else 2,
            score = score.coerceAtMost(100),
            verdict = verdict,
            summary = if (signals.isEmpty()) "No local HTTP control servers or module token artifacts were detected." else signals.joinToString(" "),
            evidence = buildString {
                if (controlFiles.isNotEmpty()) appendLine(controlFiles.joinToString("\n") { it.path })
                if (loopbackListeners.isNotBlank()) appendLine(loopbackListeners)
                if (isEmpty()) append("loopbackSockets=${nonRootTcp.size}")
            }.trim(),
            code = "T11",
            phase = 5,
            isolation = if (rootReady) "root_ro" else "in_proc",
            durationUs = (System.nanoTime() - t0) / 1000L,
            rawEvidence = raw.toString(),
        )
    }

    private fun resolveIntentPackages(pm: PackageManager, intent: Intent): List<String> = runCatching {
        val list = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.queryIntentActivities(intent, PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_DEFAULT_ONLY.toLong()))
        } else {
            @Suppress("DEPRECATION")
            pm.queryIntentActivities(intent, PackageManager.MATCH_DEFAULT_ONLY)
        }
        list.mapNotNull { it.activityInfo?.packageName }.distinct()
    }.getOrDefault(emptyList())

    private fun readKernelBootTimeSec(): Long = runCatching {
        File("/proc/stat").useLines { lines ->
            lines.firstOrNull { it.startsWith("btime ") }
                ?.removePrefix("btime ")
                ?.trim()
                ?.toLongOrNull() ?: 0L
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

    private object ProcessUtils {
        fun startElapsedMs(): Long =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) android.os.Process.getStartElapsedRealtime() else -1L
    }
}
