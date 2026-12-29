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
 * Additional environment & root-assisted checks requested for Ty infinity:
 *  - Soft reboot detection (boot counters, runtime vs boot clock, zygote/system service state)
 *  - Executable & root-dropped files inside /data/local/tmp
 *  - Modules directory inspection (/data/adb/modules and /data/and/modules)
 *  - KernelSU / APatch / SukiSU framework detection
 *  - Usage stats cleaner detection (/data/system/usagestats + module script signatures)
 *  - Full exposed file listing for /data/local/tmp, /data/adb/modules, and /data/and/modules
 *  - Zygote restart detection (process start delta + script/root restart patterns)
 *
 * Non-root probes run safely inside the standard untrusted_app sandbox.
 * When the user enables "Root-Assisted Scan (su)", read-only shell commands are executed
 * with strict timeouts to expose protected directories and inspect module scripts.
 */
object TyExtraProbes {

    const val DOMAIN_TY_EXTRA = "ty_extra"
    const val PATH_LOCAL_TMP = "/data/local/tmp"
    const val PATH_ADB_MODULES = "/data/adb/modules"
    const val PATH_AND_MODULES = "/data/and/modules"
    const val PATH_USAGE_STATS = "/data/system/usagestats"

    private const val SHELL_TIMEOUT_MS = 6_000L
    private const val MAX_OUTPUT_BYTES = 128 * 1024
    private const val MAX_EXPOSED_ENTRIES_PER_DIR = 200

    private val ZYGOTE_RESTART_REGEX = Regex(
        pattern = """(?i)\b(ctl\.restart\s+zygote|ctl\.stop\s+zygote|stop\s+zygote|start\s+zygote|killall\s+(-9\s+)?zygote\d*|pkill\s+.*zygote|kill\s+-\w+\s+.*zygote|am\s+restart|soft[_\s-]?reboot)\b""",
    )

    private val USAGE_CLEANER_REGEX = Regex(
        pattern = """(?i)(usagestats|/data/system/usagestats|cmd\s+usagestats|dumpsys\s+usagestats.*(reset|clear|delete)|rm\s+-[rf]+\s+.*usagestats|truncate\s+.*usagestats|usage[_\s-]?cleaner|usage[_\s-]?wipe)""",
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
        "su",
        "bypass",
        "hook",
        "zygote",
        "cleaner",
        "usage",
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
                    val kind = if (child.isDirectory) "dir" else if (child.canExecute()) "exec" else "file"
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
                else -> {
                    status = "ERRNO_${e.errno}"
                }
            }
        } catch (t: Throwable) {
            status = "ERROR_${t.javaClass.simpleName}"
        }

        return DirAccessInfo(
            path = path,
            existsNonRoot = exists,
            readableNonRoot = readable,
            status = status,
            nonRootEntries = entries,
        )
    }

    private fun parseLsEntry(line: String, baseDir: String): ExposedFileEntry? {
        // Expects `ls -laR` / `find -exec ls -ld` output:
        // -rwxr-xr-x 1 root root 12345 2026-12-01 10:00 /data/local/tmp/tool
        val parts = line.trim().split(Regex("\\s+"), limit = 8)
        if (parts.size < 8) return null
        val perms = parts[0]
        if (perms.length < 10 || (perms[0] != '-' && perms[0] != 'l' && perms[0] != 'd')) return null
        val owner = "${parts[2]}:${parts[3]}"
        val size = parts[4].toLongOrNull() ?: -1L
        val mod = "${parts[5]} ${parts[6]}"
        val path = parts[7].ifBlank { baseDir }
        val isExec = perms[0] == '-' && (perms[3] == 'x' || perms[6] == 'x' || perms[9] == 'x')
        val lower = path.lowercase(Locale.US)
        val isScript = lower.endsWith(".sh") || lower.endsWith(".py") || lower.endsWith(".pl") ||
            lower.endsWith(".rc") || lower.endsWith(".js")
        return ExposedFileEntry(
            path = path,
            permissions = perms,
            owner = owner,
            sizeBytes = size,
            modified = mod,
            isExecutable = isExec,
            isScript = isScript,
        )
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
    ): List<String> {
        val dirArg = dirs.joinToString(" ") { "'$it'" }
        val cmd = "for d in $dirArg; do [ -d \"\$d\" ] && find \"\$d\" -maxdepth 5 -type f \\( -name '*.sh' -o -name '*.rc' -o -name '*.prop' -o -name '*.conf' -o -name '*.txt' \\) -exec grep -InE '$pattern' {} + 2>/dev/null; done | head -n 40"
        val res = runSuCommand(cmd, timeoutMs = 8_000L)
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
        }

        val zygoteScriptHits = if (rootReady && scriptDirs.isNotEmpty()) {
            scanScriptContentsWithRoot(
                scriptDirs,
                "ctl\\.restart[[:space:]]+zygote|ctl\\.stop[[:space:]]+zygote|stop[[:space:]]+zygote|start[[:space:]]+zygote|killall[[:space:]]+.*zygote|pkill[[:space:]]+.*zygote|am[[:space:]]+restart|soft[_-]?reboot",
            )
        } else {
            emptyList()
        }

        val usageScriptHits = if (rootReady && scriptDirs.isNotEmpty()) {
            scanScriptContentsWithRoot(
                scriptDirs,
                "usagestats|usage[_-]?cleaner|usage[_-]?wipe",
            )
        } else {
            emptyList()
        }

        val fSoftReboot = checkSoftReboot(rootReady)
        val fTmpExec = checkTmpExecutables(tmpDirInfo, tmpRootResult, rootReady)
        val fModules = checkModulesDirectories(adbModInfo, andModInfo, adbRootResult, andRootResult, rootReady)
        val fKernelSu = checkKernelSuFramework(context, adbRootResult, andRootResult, rootReady)
        val fUsageCleaner = checkUsageStatsCleaner(usageScriptHits, rootReady)
        val fExposedFiles = buildExposedFilesFinding(
            tmpDirInfo, adbModInfo, andModInfo,
            tmpRootResult, adbRootResult, andRootResult,
            rootScanEnabled, rootReady,
        )
        val fZygoteRestart = checkZygoteRestart(zygoteScriptHits, rootReady)

        return listOf(
            fSoftReboot,
            fTmpExec,
            fModules,
            fKernelSu,
            fUsageCleaner,
            fExposedFiles,
            fZygoteRestart,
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
            signals += "Rescue boot counter is $rescueCount (device recovered or restarted userspace)."
            score += 20
        }
        val combinedReason = "$bootReason $reasonHistory".lowercase(Locale.US)
        if (combinedReason.contains("soft") || combinedReason.contains("userspace") || combinedReason.contains("reboot,shell")) {
            signals += "Boot reason history mentions userspace/soft reboot ($bootReason)."
            score += 35
        }
        if (bootCompleted == "1" && bootanimState == "running") {
            signals += "Boot animation is still running after boot completed, which can happen during a soft reboot."
            score += 30
        }
        if (rootReady && elapsedMs > 180_000L) {
            val zStat = runSuCommand("for p in $(pidof zygote64 zygote 2>/dev/null); do cat /proc/\$p/stat 2>/dev/null; break; done", timeoutMs = 4_000L)
            val zStartSec = parseProcStatStartSec(zStat.stdout, readKernelBootTimeSec())
            if (zStartSec != null && zStartSec > 120L) {
                signals += "Zygote process started ${zStartSec}s after kernel boot (strong soft-reboot sign)."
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
        val summary = if (signals.isEmpty()) {
            "No soft reboot signs found. Boot properties and system service states match a normal cold boot."
        } else {
            signals.joinToString(" ")
        }
        return HoneyBadgerFinding(
            id = "ty_soft_reboot",
            domain = DOMAIN_TY_EXTRA,
            title = "Soft Reboot Check",
            tier = if (score >= 50) 1 else 2,
            score = score.coerceAtMost(100),
            verdict = verdict,
            summary = summary,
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
            val execs = entries.filter { it.isExecutable || it.isScript }
            val suspicious = execs.filter { e ->
                val lower = e.path.lowercase(Locale.US)
                SUSPICIOUS_TMP_TOKENS.any { tok -> lower.contains(tok) }
            }
            val execArr = JSONArray()
            execs.take(60).forEach { e ->
                execArr.put("${e.permissions} ${e.owner} ${e.sizeBytes}B ${e.path}")
            }
            raw.put("totalEntries", entries.size)
            raw.put("executableOrScriptCount", execs.size)
            raw.put("suspiciousNameCount", suspicious.size)
            raw.put("executables", execArr)

            val verdict = when {
                suspicious.isNotEmpty() -> "DETECTED"
                execs.isNotEmpty() -> "SUSPICIOUS"
                else -> "CLEAN"
            }
            val score = when {
                suspicious.isNotEmpty() -> 65
                execs.isNotEmpty() -> 35
                else -> 0
            }
            val summary = when {
                suspicious.isNotEmpty() ->
                    "Found ${execs.size} executable/script file(s) in /data/local/tmp, including ${suspicious.size} with high-risk tool names."
                execs.isNotEmpty() ->
                    "Found ${execs.size} executable or script file(s) in /data/local/tmp. Review them below."
                else ->
                    "No executable binaries or shell scripts were found in /data/local/tmp (${entries.size} total items checked)."
            }
            val ev = if (execs.isEmpty()) {
                "scanned=${entries.size} exec=0"
            } else {
                execs.take(15).joinToString("\n") { "${it.permissions} ${it.owner} ${it.path}" }
            }
            return HoneyBadgerFinding(
                id = "ty_tmp_exec_files",
                domain = DOMAIN_TY_EXTRA,
                title = "Executable Files in /data/local/tmp",
                tier = if (suspicious.isNotEmpty()) 1 else 2,
                score = score,
                verdict = verdict,
                summary = summary,
                evidence = ev,
                code = "T2",
                phase = 5,
                isolation = "root_ro",
                durationUs = (System.nanoTime() - t0) / 1000L,
                rawEvidence = raw.toString(),
            )
        }

        // Non-root fallback
        val verdict = when {
            dirInfo.readableNonRoot && dirInfo.nonRootEntries.any { it.contains("[exec") || it.contains(".sh") } -> "SUSPICIOUS"
            dirInfo.readableNonRoot -> "CLEAN"
            else -> "UNAVAILABLE"
        }
        val score = if (verdict == "SUSPICIOUS") 30 else 0
        raw.put("nonRootEntries", JSONArray(dirInfo.nonRootEntries))
        val summary = when (verdict) {
            "SUSPICIOUS" -> "Non-root scan found executable files inside /data/local/tmp."
            "CLEAN" -> "No executable files were visible inside /data/local/tmp."
            else -> "Android sandbox blocks non-root listing of /data/local/tmp (${dirInfo.status}). Turn on Root-Assisted Scan to list all files."
        }
        return HoneyBadgerFinding(
            id = "ty_tmp_exec_files",
            domain = DOMAIN_TY_EXTRA,
            title = "Executable Files in /data/local/tmp",
            tier = 2,
            score = score,
            verdict = verdict,
            summary = summary,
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
            val moduleNames = mutableListOf<String>()
            val propCmd = "for base in '$PATH_ADB_MODULES' '$PATH_AND_MODULES'; do " +
                "if [ -d \"\$base\" ]; then " +
                "for m in \"\$base\"/*; do [ -e \"\$m\" ] || continue; " +
                "name=''; ver=''; " +
                "if [ -f \"\$m/module.prop\" ]; then " +
                "name=$(grep -m1 '^name=' \"\$m/module.prop\" | cut -d= -f2-); " +
                "ver=$(grep -m1 '^version=' \"\$m/module.prop\" | cut -d= -f2-); " +
                "fi; " +
                "flag=''; [ -f \"\$m/disable\" ] && flag=' [disabled]'; [ -f \"\$m/remove\" ] && flag=\"\$flag [pending-remove]\"; " +
                "echo \"\$m | \$name \$ver\$flag\"; done; fi; done | head -n 80"
            val propRes = runSuCommand(propCmd, timeoutMs = 8_000L)
            if (propRes.stdout.isNotBlank()) {
                propRes.stdout.lineSequence().map { it.trim() }.filter { it.isNotEmpty() }.forEach {
                    moduleNames += it
                }
            }
            val totalFiles = adbRoot.second.size + andRoot.second.size
            raw.put("adbModulesFileCount", adbRoot.second.size)
            raw.put("andModulesFileCount", andRoot.second.size)
            raw.put("detectedModules", JSONArray(moduleNames))

            val hasModules = moduleNames.isNotEmpty() || totalFiles > 0
            val verdict = if (hasModules) "DETECTED" else "CLEAN"
            val score = if (hasModules) 60 else 0
            val summary = if (hasModules) {
                "Found ${moduleNames.size} module folder(s) (${totalFiles} total files) across /data/adb/modules and /data/and/modules."
            } else {
                "Both /data/adb/modules and /data/and/modules are empty or not present."
            }
            val ev = if (moduleNames.isNotEmpty()) {
                moduleNames.joinToString("\n")
            } else {
                "adbFiles=${adbRoot.second.size} andFiles=${andRoot.second.size}"
            }
            return HoneyBadgerFinding(
                id = "ty_modules_dir",
                domain = DOMAIN_TY_EXTRA,
                title = "Root Modules (/data/adb & /data/and/modules)",
                tier = 1,
                score = score,
                verdict = verdict,
                summary = summary,
                evidence = ev,
                code = "T3",
                phase = 5,
                isolation = "root_ro",
                durationUs = (System.nanoTime() - t0) / 1000L,
                rawEvidence = raw.toString(),
            )
        }

        val adbVisible = adbInfo.readableNonRoot && adbInfo.nonRootEntries.isNotEmpty()
        val andVisible = andInfo.readableNonRoot && andInfo.nonRootEntries.isNotEmpty()
        val verdict = when {
            adbVisible || andVisible -> "DETECTED"
            adbInfo.status == "NOT_FOUND" && andInfo.status == "NOT_FOUND" -> "CLEAN"
            else -> "UNAVAILABLE"
        }
        val summary = when {
            adbVisible || andVisible -> "One or both module directories are directly readable and contain files."
            verdict == "CLEAN" -> "Neither /data/adb/modules nor /data/and/modules exists from this app's view."
            else -> "Protected by Android sandbox (adb=${adbInfo.status}, and=${andInfo.status}). Turn on Root-Assisted Scan to list all modules."
        }
        return HoneyBadgerFinding(
            id = "ty_modules_dir",
            domain = DOMAIN_TY_EXTRA,
            title = "Root Modules (/data/adb & /data/and/modules)",
            tier = if (verdict == "DETECTED") 1 else 2,
            score = if (verdict == "DETECTED") 60 else 0,
            verdict = verdict,
            summary = summary,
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
        rootReady: Boolean,
    ): HoneyBadgerFinding {
        val t0 = System.nanoTime()
        val hits = mutableListOf<String>()
        var score = 0

        // 1. Kernel release string check
        val kernelRel = (System.getProperty("os.version").orEmpty() + " " + readProp("ro.kernel.version"))
            .trim()
            .lowercase(Locale.US)
        val matchedKernel = KERNEL_TOKENS.filter { kernelRel.contains(it) }
        if (matchedKernel.isNotEmpty()) {
            hits += "Kernel version string contains root framework marker: ${matchedKernel.joinToString(", ")}"
            score += 65
        }

        // 2. Deep-link handler check (ksu://action, ksu://webui declared in <queries>)
        val pm = context.packageManager
        val ksuActionResolved = resolveIntentPackages(pm, Intent(Intent.ACTION_VIEW, Uri.parse("ksu://action")))
        val ksuWebuiResolved = resolveIntentPackages(pm, Intent(Intent.ACTION_VIEW, Uri.parse("ksu://webui")))
        if (ksuActionResolved.isNotEmpty() || ksuWebuiResolved.isNotEmpty()) {
            val pkgs = (ksuActionResolved + ksuWebuiResolved).distinct()
            hits += "KernelSU deep-link handler detected (${pkgs.joinToString(", ")})"
            score += 60
        }

        // 3. Root manager package visibility check (if visible)
        val foundManagers = KNOWN_ROOT_MANAGER_PACKAGES.filter { pkg ->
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
        if (foundManagers.isNotEmpty()) {
            hits += "Root manager app visible: ${foundManagers.joinToString(", ")}"
            score += 45
        }

        // 4. Optional Root-assisted KernelSU / APatch binary & directory audit
        var rootKsuInfo = ""
        if (rootReady) {
            val res = runSuCommand(
                "for p in /data/adb/ksu /data/adb/ksud /data/adb/ap /data/adb/apd /data/adb/magisk /system/bin/su; do [ -e \"\$p\" ] && echo \"FOUND:\$p\"; done; " +
                    "(command -v ksud >/dev/null 2>&1 && echo \"KSUD_VER:$(ksud -V 2>&1 | head -n 1)\") || true",
                timeoutMs = 5_000L,
            )
            if (res.stdout.isNotBlank()) {
                rootKsuInfo = res.stdout
                if (res.stdout.contains("/data/adb/ksu") || res.stdout.contains("KSUD_VER:")) {
                    hits += "KernelSU daemon/files found under /data/adb/ksu"
                    score += 75
                }
                if (res.stdout.contains("/data/adb/ap")) {
                    hits += "APatch files found under /data/adb/ap"
                    score += 70
                }
                if (res.stdout.contains("/data/adb/magisk")) {
                    hits += "Magisk files found under /data/adb/magisk"
                    score += 65
                }
            }
            val modKsuRefs = (adbRoot.second + andRoot.second).count {
                val p = it.path.lowercase(Locale.US)
                p.contains("ksu") || p.contains("kernelsu") || p.contains("zygisk") || p.contains("shamiko")
            }
            if (modKsuRefs > 0) {
                hits += "Found $modKsuRefs KernelSU/Zygisk-related file(s) inside module directories"
                score += 30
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
            put("ksuActionHandlers", JSONArray(ksuActionResolved))
            put("ksuWebuiHandlers", JSONArray(ksuWebuiResolved))
            put("visibleRootManagers", JSONArray(foundManagers))
            put("rootAssisted", rootReady)
            if (rootKsuInfo.isNotBlank()) put("rootCheckOutput", rootKsuInfo)
        }
        val summary = if (hits.isEmpty()) {
            "No KernelSU, SukiSU, APatch, or matching root framework indicators were found."
        } else {
            hits.joinToString(". ")
        }
        return HoneyBadgerFinding(
            id = "ty_kernelsu_framework",
            domain = DOMAIN_TY_EXTRA,
            title = "KernelSU Framework Detection",
            tier = 1,
            score = score.coerceAtMost(100),
            verdict = verdict,
            summary = summary,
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
        var statsdState = readProp("init.svc.statsd")
        var usageDirSummary = "sandbox-protected"

        if (usageScriptHits.isNotEmpty()) {
            signals += "Found ${usageScriptHits.size} script line(s) referencing usage stats cleaning or wiping."
            score += 65
        }

        if (rootReady) {
            val res = runSuCommand(
                "if [ -d '$PATH_USAGE_STATS/0' ]; then " +
                    "cnt=$(find '$PATH_USAGE_STATS/0' -type f 2>/dev/null | wc -l); " +
                    "sz=$(du -sk '$PATH_USAGE_STATS/0' 2>/dev/null | cut -f1); " +
                    "echo \"FILES=\$cnt SIZE_KB=\$sz\"; " +
                    "ls -la '$PATH_USAGE_STATS/0' 2>/dev/null | head -n 20; " +
                    "else echo 'MISSING_USAGE_DIR'; fi",
                timeoutMs = 6_000L,
            )
            usageDirSummary = res.stdout.ifBlank { "empty" }
            if (res.stdout.contains("MISSING_USAGE_DIR")) {
                signals += "Usage stats folder (/data/system/usagestats/0) is missing."
                score += 45
            } else {
                val fileCnt = Regex("FILES=(\\d+)").find(res.stdout)?.groupValues?.get(1)?.toIntOrNull() ?: -1
                val sizeKb = Regex("SIZE_KB=(\\d+)").find(res.stdout)?.groupValues?.get(1)?.toIntOrNull() ?: -1
                if (fileCnt == 0 && SystemClock.elapsedRealtime() > 300_000L) {
                    signals += "Usage stats folder is completely empty even though the device has been running for over 5 minutes."
                    score += 55
                } else if (sizeKb in 0..4 && SystemClock.elapsedRealtime() > 600_000L) {
                    signals += "Usage stats folder size is unusually small (${sizeKb} KB), which may indicate cleaning."
                    score += 25
                }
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
            put("statsdState", statsdState.ifBlank { "(unknown)" })
            put("rootAssisted", rootReady)
            put("usageDirSnapshot", usageDirSummary.take(2000))
            put("scriptHits", JSONArray(usageScriptHits))
        }
        val summary = when {
            signals.isNotEmpty() -> signals.joinToString(" ")
            !rootReady -> "Turn on Root-Assisted Scan to inspect /data/system/usagestats and scan module scripts for usage cleaners."
            else -> "Usage stats directory and module scripts look normal with no cleaner signatures found."
        }
        val ev = buildString {
            append("statsd=${statsdState.ifBlank { "-" }} scriptHits=${usageScriptHits.size}")
            if (usageScriptHits.isNotEmpty()) {
                append("\n")
                append(usageScriptHits.take(10).joinToString("\n"))
            } else if (rootReady) {
                append("\n")
                append(usageDirSummary.take(400))
            }
        }
        return HoneyBadgerFinding(
            id = "ty_usage_stats_cleaner",
            domain = DOMAIN_TY_EXTRA,
            title = "Usage Stats Cleaner Check",
            tier = if (score >= 50) 1 else 2,
            score = score.coerceAtMost(100),
            verdict = verdict,
            summary = summary,
            evidence = ev,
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
                rootPair.second.forEach { e ->
                    arr.put("${e.permissions} ${e.owner} ${e.sizeBytes}B ${e.modified} ${e.path}")
                }
                sections += "[$label] (${rootPair.second.size} item(s))"
                if (rootPair.second.isEmpty()) {
                    sections += "  (empty or missing)"
                } else {
                    rootPair.second.forEach { e ->
                        val tag = when {
                            e.isExecutable -> "[EXEC]"
                            e.isScript -> "[SCRIPT]"
                            else -> ""
                        }
                        sections += "  ${e.permissions} ${e.sizeBytes}B ${e.path} $tag".trimEnd()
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
        val hasModuleFiles = (rootReady && (adbRoot.second.isNotEmpty() || andRoot.second.isNotEmpty())) ||
            adbInfo.nonRootEntries.isNotEmpty() || andInfo.nonRootEntries.isNotEmpty()
        val hasExecTmp = (rootReady && tmpRoot.second.any { it.isExecutable || it.isScript })

        val verdict = when {
            !rootReady && totalExposed == 0 -> "UNAVAILABLE"
            hasModuleFiles || hasExecTmp -> "SUSPICIOUS"
            else -> "CLEAN"
        }
        val summary = when {
            rootReady ->
                "Exposed $totalExposed file(s) across /data/local/tmp (${tmpRoot.second.size}), /data/adb/modules (${adbRoot.second.size}), and /data/and/modules (${andRoot.second.size})."
            totalExposed > 0 ->
                "Listed $totalExposed readable file(s) without root. Enable Root-Assisted Scan for full listing."
            rootScanEnabled ->
                "Root access was not granted, so Android blocked full file listing. Use a rooted device and allow su to expose protected files."
            else ->
                "Android protects these folders from standard apps. Turn on Root-Assisted Scan on the Scan tab to expose all files."
        }
        return HoneyBadgerFinding(
            id = "ty_exposed_files",
            domain = DOMAIN_TY_EXTRA,
            title = "Exposed Files (/data/local/tmp & modules)",
            tier = 2,
            score = if (hasModuleFiles || hasExecTmp) 20 else 0,
            verdict = verdict,
            summary = summary,
            evidence = sections.joinToString("\n").take(16_000),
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
            signals += "Found ${zygoteScriptHits.size} script line(s) that restart or kill Zygote."
            score += 70
        }

        var zygoteStartDeltaSec: Long? = null
        if (rootReady) {
            val btime = readKernelBootTimeSec()
            val zPidRes = runSuCommand("pidof zygote64 zygote | awk '{print \$1}'", timeoutMs = 4_000L)
            val zPid = zPidRes.stdout.trim().toIntOrNull()
            if (zPid != null && zPid > 0) {
                val statRes = runSuCommand("cat /proc/$zPid/stat 2>/dev/null", timeoutMs = 4_000L)
                val startSec = parseProcStatStartSec(statRes.stdout, btime)
                zygoteStartDeltaSec = startSec
                if (startSec != null && startSec > 120L) {
                    signals += "Zygote (PID $zPid) started ${startSec}s after boot instead of at cold boot."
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
        val summary = if (signals.isEmpty()) {
            if (rootReady) {
                "No Zygote restart scripts found and Zygote start time matches normal boot."
            } else {
                "Zygote service state is normal. Enable Root-Assisted Scan to also inspect scripts for Zygote restart commands."
            }
        } else {
            signals.joinToString(" ")
        }
        val ev = buildString {
            append("zygote=$zygoteState zygote_sec=$zygote2State startDelta=${zygoteStartDeltaSec ?: -1}s scriptHits=${zygoteScriptHits.size}")
            if (zygoteScriptHits.isNotEmpty()) {
                append("\n")
                append(zygoteScriptHits.take(15).joinToString("\n"))
            }
        }
        return HoneyBadgerFinding(
            id = "ty_zygote_restart",
            domain = DOMAIN_TY_EXTRA,
            title = "Zygote Restart (Script / Root)",
            tier = if (score >= 50) 1 else 2,
            score = score.coerceAtMost(100),
            verdict = verdict,
            summary = summary,
            evidence = ev,
            code = "T7",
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

    private fun readKernelBootTimeSec(): Long {
        return runCatching {
            File("/proc/stat").useLines { lines ->
                lines.firstOrNull { it.startsWith("btime ") }
                    ?.removePrefix("btime ")
                    ?.trim()
                    ?.toLongOrNull() ?: 0L
            }
        }.getOrDefault(0L)
    }

    private fun parseProcStatStartSec(statLine: String, btimeSec: Long): Long? {
        if (statLine.isBlank()) return null
        val closeParen = statLine.lastIndexOf(')')
        if (closeParen < 0 || closeParen + 2 >= statLine.length) return null
        val rest = statLine.substring(closeParen + 2).trim().split(Regex("\\s+"))
        // Field 22 in /proc/<pid>/stat is index 19 after comm + ')'
        if (rest.size <= 19) return null
        val startTicks = rest[19].toLongOrNull() ?: return null
        val clkTck = runCatching { Os.sysconf(OsConstants._SC_CLK_TCK) }.getOrDefault(100L).coerceAtLeast(1L)
        return if (btimeSec >= 0) startTicks / clkTck else null
    }

    private object ProcessUtils {
        fun startElapsedMs(): Long {
            return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                android.os.Process.getStartElapsedRealtime()
            } else {
                -1L
            }
        }
    }
}
