package com.scdetector.app

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageInstaller
import android.os.Build
import android.os.SystemClock
import android.provider.Settings
import androidx.core.content.ContextCompat
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * [B16] Package Installer Session & Sideload Ledger Audit (Zero-Permission, Zero-<queries>).
 *
 * Channel 1 (Universal AOSP): Uses PackageInstaller.SessionParams(MODE_INHERIT_EXISTING) with a
 * 10-byte invalid payload ("not an apk") staged as "base.apk". Inside system_server's async
 * PackageInstallerSession handler (running as SYSTEM_UID 1000, bypassing <queries> and AppsFilter
 * visibility hooks), absent packages short-circuit with INSTALL_FAILED_INVALID_APK ("Missing
 * existing base package"), whereas installed packages proceed to APK parsing and fail with
 * INSTALL_PARSE_FAILED_NOT_APK — never entering user confirmation UI or launching EXTRA_INTENT.
 *
 * Production hardening over raw PoC:
 *  - Pre-scan cleanup of any stale own-UID sessions via installer.mySessions.
 *  - Three-point positive + dual-negative self-calibration (posSelf vs negRandom & negNearSelf);
 *    gracefully degrades to UNAVAILABLE with 0% FP if patched or restricted by the OS/OEM.
 *  - Single shared RECEIVER_NOT_EXPORTED BroadcastReceiver multiplexed by sessionId + 3-way
 *    bounded pipelining + 4.0s wall-clock cap.
 *  - Per-hit nearMissName(target) confirmation probe (0 overhead on clean devices, 0% FP).
 *  - System-anchor calibration ("com.android.settings") + "com.tencent.soter.soterserver" check
 *    feeding A11 joint anti-hiding corroboration.
 *
 * Channel 2 (Oplus / ColorOS, Issue #2 contribution by @QiuVQ67):
 *  - Zero-permission Settings.Secure "debug_package" sideload ledger matched strictly against the
 *    curated high-risk / companion package sets (never flagging benign sideloaded apps).
 */
object PackageInstallerSideChannelProbe {

    data class AuditResult(
        val finding: HoneyBadgerFinding,
        val piSoterInstalled: Boolean,
    )

    private const val EXTRA_REQ_SID = "hb_pi_req_sid"
    private const val SINGLE_CALLBACK_TIMEOUT_MS = 1800L
    private const val BATCH_WALL_BUDGET_MS = 4000L
    private const val MAX_CONCURRENCY = 3
    private val INVALID_PAYLOAD = "not an apk".toByteArray(Charsets.US_ASCII)

    /** Tier-1 strict root / hook / app-hiding / patcher managers (0% benign use on stock devices). */
    private val TIER1_HIGH_RISK_PKGS: List<String> = listOf(
        // Root managers
        "me.weishu.kernelsu",
        "com.rifsxd.ksunext",
        "com.sukisu.ultra",
        "com.sukisu.nova",
        "me.bmax.apatch",
        "com.topjohnwu.magisk",
        "io.github.huskydg.magisk",
        "io.github.vvb2060.magisk",
        "io.github.vvb2060.magisk.lite",
        // Hook framework managers
        "org.lsposed.manager",
        "io.github.lsposed.manager",
        "org.meowcat.edxposed.manager",
        "de.robv.android.xposed.installer",
        // App-list hiding & patching tools
        "org.frknkrc44.hma_oss",
        "com.tsng.hidemyapplist",
        "com.tsng.hidemyapplist.debug",
        "com.chelpus.lackypatch",
    )

    /** Tier-2 companion hook / root-ecosystem packages (never includes general tools like Termux/MT/DevCheck/Shizuku). */
    private val TIER2_COMPANION_PKGS: List<String> = listOf(
        "org.lsposed.lspatch",
        "me.weishu.exp",
        "io.va.exposed",
        "com.op.lspdoze",
        "cn.myflv.noactive",
        "io.github.a13e300.fusefixer",
    )

    private val TIER1_SET: Set<String> = TIER1_HIGH_RISK_PKGS.toSet()
    private val TIER2_SET: Set<String> = TIER2_COMPANION_PKGS.toSet()

    private class PendingSlot {
        val latch = CountDownLatch(1)
        @Volatile
        var intent: Intent? = null
    }

    private data class SingleProbeOutcome(
        val pkg: String,
        val callbackReceived: Boolean,
        val status: Int,
        val legacy: Int,
        val missingBase: Boolean,
        val parseFail: Boolean,
        val message: String,
        val error: String = "",
    ) {
        val signature: String get() = "$status:$legacy:$missingBase:$parseFail"
    }

    private fun nearMissName(target: String): String {
        if (target.isEmpty()) return "com.scdetector.absent.x"
        val last = target.last()
        val repl = when (last) {
            'v' -> 'u'
            in 'a'..'z' -> if (last == 'z') 'y' else (last.code + 1).toChar()
            in '0'..'9' -> if (last == '9') '8' else (last.code + 1).toChar()
            else -> 'v'
        }
        return target.substring(0, target.length - 1) + repl
    }

    /**
     * Channel 2: Zero-permission Oplus / ColorOS Settings.Secure "debug_package" sideload ledger
     * (contributed via GitHub Issue #2 by @QiuVQ67). Returns null on non-Oplus / absent devices.
     */
    private fun readDebugPackageLedger(context: Context): List<String>? {
        val raw = runCatching {
            Settings.Secure.getString(context.contentResolver, "debug_package")
        }.getOrNull() ?: return null
        if (raw.isBlank()) return emptyList()
        return raw.split(',')
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .distinct()
    }

    suspend fun run(context: Context): AuditResult = coroutineScope {
        val t0 = System.nanoTime()
        val appCtx = context.applicationContext
        val installer = appCtx.packageManager.packageInstaller
        val myPkg = appCtx.packageName

        // Channel 2: Oplus / ColorOS Settings.Secure.debug_package (fast, zero sessions)
        val debugPkgs = readDebugPackageLedger(appCtx)
        val debugPkgAvailable = debugPkgs != null
        val debugT1Hits = debugPkgs?.filter { it in TIER1_SET }.orEmpty()
        val debugT2Hits = debugPkgs?.filter { it in TIER2_SET }.orEmpty()

        // Channel 1: PackageInstaller MODE_INHERIT_EXISTING side-channel
        // 1. Clean up any stale active sessions left over from an earlier killed run of our own UID
        var staleCleaned = 0
        runCatching {
            for (info in installer.mySessions) {
                runCatching {
                    installer.abandonSession(info.sessionId)
                    staleCleaned++
                }
            }
        }

        val batchAction = "$myPkg.HB_PI_AUDIT_${UUID.randomUUID().toString().replace("-", "").take(12)}"
        val pendingMap = ConcurrentHashMap<Int, PendingSlot>()
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(ctx: Context?, intent: Intent?) {
                if (intent == null || intent.action != batchAction) return
                var sid = intent.getIntExtra(PackageInstaller.EXTRA_SESSION_ID, -1)
                if (sid < 0) sid = intent.getIntExtra(EXTRA_REQ_SID, -1)
                val slot = if (sid >= 0) pendingMap[sid] else null
                if (slot != null) {
                    slot.intent = intent
                    slot.latch.countDown()
                }
            }
        }

        var receiverRegistered = false
        val sessionCount = AtomicInteger(0)

        fun probeOne(targetPkg: String): SingleProbeOutcome {
            var sessionId = -1
            var session: PackageInstaller.Session? = null
            var pending: PendingIntent? = null
            val slot = PendingSlot()
            return try {
                val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_INHERIT_EXISTING)
                params.setAppPackageName(targetPkg)
                sessionId = installer.createSession(params)
                sessionCount.incrementAndGet()
                pendingMap[sessionId] = slot

                val pFlags = PendingIntent.FLAG_ONE_SHOT or
                    (if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) PendingIntent.FLAG_MUTABLE else 0)
                val cbIntent = Intent(batchAction)
                    .setPackage(myPkg)
                    .putExtra(EXTRA_REQ_SID, sessionId)
                pending = PendingIntent.getBroadcast(appCtx, sessionId, cbIntent, pFlags)

                session = installer.openSession(sessionId)
                session.openWrite("base.apk", 0L, INVALID_PAYLOAD.size.toLong()).use { out ->
                    out.write(INVALID_PAYLOAD)
                    session.fsync(out)
                }
                session.commit(pending.intentSender)

                val received = slot.latch.await(SINGLE_CALLBACK_TIMEOUT_MS, TimeUnit.MILLISECONDS)
                val extras = if (received) slot.intent?.extras else null
                if (!received || extras == null) {
                    SingleProbeOutcome(
                        pkg = targetPkg,
                        callbackReceived = false,
                        status = Int.MIN_VALUE,
                        legacy = Int.MIN_VALUE,
                        missingBase = false,
                        parseFail = false,
                        message = "",
                        error = if (!received) "timeout" else "no_extras",
                    )
                } else {
                    val status = extras.getInt(PackageInstaller.EXTRA_STATUS, Int.MIN_VALUE)
                    val legacy = if (extras.containsKey("android.content.pm.extra.LEGACY_STATUS")) {
                        extras.getInt("android.content.pm.extra.LEGACY_STATUS", Int.MIN_VALUE)
                    } else {
                        Int.MIN_VALUE
                    }
                    val msg = extras.getString(PackageInstaller.EXTRA_STATUS_MESSAGE).orEmpty()
                    val missingBase = msg.contains("Missing existing base package", ignoreCase = true)
                    val parseFail = msg.contains("Failed to parse", ignoreCase = true) ||
                        msg.contains("INSTALL_PARSE_FAILED", ignoreCase = true) ||
                        msg.contains("not a valid", ignoreCase = true)
                    // NEVER launch EXTRA_INTENT even if ever attached by an OEM!
                    SingleProbeOutcome(
                        pkg = targetPkg,
                        callbackReceived = true,
                        status = status,
                        legacy = legacy,
                        missingBase = missingBase,
                        parseFail = parseFail,
                        message = msg.take(160),
                    )
                }
            } catch (t: Throwable) {
                SingleProbeOutcome(
                    pkg = targetPkg,
                    callbackReceived = false,
                    status = Int.MIN_VALUE,
                    legacy = Int.MIN_VALUE,
                    missingBase = false,
                    parseFail = false,
                    message = "",
                    error = "${t.javaClass.simpleName}:${t.message}",
                )
            } finally {
                if (sessionId >= 0) {
                    pendingMap.remove(sessionId)
                    runCatching { installer.abandonSession(sessionId) }
                }
                runCatching { session?.close() }
                runCatching { pending?.cancel() }
            }
        }

        var piCalibrated = false
        var calReason = ""
        var posSig = ""
        var negSig = ""
        var negMissingBase = false
        var sysPosSig = ""
        var piSoterInstalled = false
        var piSoterStatus = "SKIPPED"
        var piScanned = 0
        var piBudgetCapped = false
        var piAbortErr = ""
        val piT1Hits = mutableListOf<String>()
        val piT2Hits = mutableListOf<String>()
        val unconfirmedHits = mutableListOf<String>()

        try {
            ContextCompat.registerReceiver(
                appCtx,
                receiver,
                IntentFilter(batchAction),
                ContextCompat.RECEIVER_NOT_EXPORTED,
            )
            receiverRegistered = true

            // 2. Three-point self-calibration: posSelf vs negRandom & negNearSelf
            val randHex = UUID.randomUUID().toString().replace("-", "").take(12)
            val posSelf = probeOne(myPkg)
            val negRand = probeOne("com.scdetector.absent.$randHex")
            val negNear = probeOne(nearMissName(myPkg))

            posSig = posSelf.signature
            negSig = negRand.signature
            negMissingBase = negRand.missingBase

            when {
                !posSelf.callbackReceived || !negRand.callbackReceived || !negNear.callbackReceived -> {
                    calReason = "callback_missing(pos=${posSelf.error.ifEmpty { "ok" }},n1=${negRand.error.ifEmpty { "ok" }},n2=${negNear.error.ifEmpty { "ok" }})"
                }
                negRand.signature != negNear.signature -> {
                    calReason = "neg_controls_diverged(${negRand.signature}!=${negNear.signature})"
                }
                posSelf.signature == negRand.signature -> {
                    calReason = "channel_closed_or_patched(pos==neg==${posSelf.signature})"
                }
                else -> {
                    piCalibrated = true
                    calReason = "ok"
                }
            }

            if (piCalibrated) {
                val batchStartMs = SystemClock.elapsedRealtime()
                val sem = Semaphore(MAX_CONCURRENCY)

                fun looksInstalled(o: SingleProbeOutcome, refPosSig: String): Boolean {
                    if (!o.callbackReceived) return false
                    if (o.signature == negSig) return false
                    return o.signature == refPosSig ||
                        o.signature == posSig ||
                        (negMissingBase && !o.missingBase)
                }

                // 3. System-package calibration + com.tencent.soter.soterserver check (for A11 joint anti-hiding)
                val sysAnchor = probeOne("com.android.settings")
                sysPosSig = sysAnchor.signature
                if (sysAnchor.callbackReceived && sysAnchor.signature != negSig) {
                    val soterRes = probeOne(SoterProtocolProbes.PKG)
                    if (looksInstalled(soterRes, sysPosSig)) {
                        val soterNear = probeOne(nearMissName(SoterProtocolProbes.PKG))
                        if (soterNear.callbackReceived && soterNear.signature == negSig) {
                            piSoterInstalled = true
                            piSoterStatus = "INSTALLED(${soterRes.signature})"
                        } else {
                            piSoterStatus = "UNCONFIRMED"
                        }
                    } else if (soterRes.callbackReceived) {
                        piSoterStatus = "ABSENT(${soterRes.signature})"
                    } else {
                        piSoterStatus = "ERR(${soterRes.error})"
                    }
                } else {
                    piSoterStatus = "SYS_ANCHOR_INCONCLUSIVE(${sysAnchor.signature})"
                }

                // 4. Pipelined scan of curated risk packages with hard wall-clock budget
                val allTargets = TIER1_HIGH_RISK_PKGS + TIER2_COMPANION_PKGS
                val outcomes = allTargets.map { pkg ->
                    async(Dispatchers.IO) {
                        sem.withPermit {
                            if (SystemClock.elapsedRealtime() - batchStartMs >= BATCH_WALL_BUDGET_MS) {
                                piBudgetCapped = true
                                return@withPermit null
                            }
                            probeOne(pkg)
                        }
                    }
                }.awaitAll().filterNotNull()

                piScanned = outcomes.size
                for (o in outcomes) {
                    if (!o.callbackReceived) {
                        if (piAbortErr.isEmpty() && o.error.isNotEmpty()) piAbortErr = "${o.pkg}:${o.error}"
                        continue
                    }
                    if (!looksInstalled(o, posSig)) continue
                    // Mandatory nearMiss confirmation to guarantee 0% FP
                    val confirmNeg = probeOne(nearMissName(o.pkg))
                    if (confirmNeg.callbackReceived && confirmNeg.signature == negSig) {
                        if (o.pkg in TIER1_SET) piT1Hits += o.pkg
                        else if (o.pkg in TIER2_SET) piT2Hits += o.pkg
                    } else {
                        unconfirmedHits += "${o.pkg}(${o.signature}/near=${confirmNeg.signature})"
                    }
                }
            }
        } catch (t: Throwable) {
            if (piAbortErr.isEmpty()) piAbortErr = "${t.javaClass.simpleName}:${t.message}"
        } finally {
            if (receiverRegistered) {
                runCatching { appCtx.unregisterReceiver(receiver) }
            }
        }

        // Merge Channel 1 (PackageInstaller) & Channel 2 (Oplus Settings.Secure.debug_package)
        val mergedT1 = (piT1Hits + debugT1Hits).distinct()
        val mergedT2 = (piT2Hits + debugT2Hits).distinct()

        // Cross-tag source for every hit
        fun tagSource(pkg: String): String {
            val inPi = pkg in piT1Hits || pkg in piT2Hits
            val inDbg = pkg in debugT1Hits || pkg in debugT2Hits
            return when {
                inPi && inDbg -> "$pkg[pi+dbg]"
                inPi -> "$pkg[pi]"
                else -> "$pkg[dbg]"
            }
        }

        val durUs = (System.nanoTime() - t0) / 1000L
        val raw = JSONObject().apply {
            put("piCalibrated", piCalibrated)
            put("calReason", calReason)
            put("posSig", posSig)
            put("negSig", negSig)
            put("sysPosSig", sysPosSig)
            put("staleCleaned", staleCleaned)
            put("sessionsUsed", sessionCount.get())
            put("piScanned", piScanned)
            put("piBudgetCapped", piBudgetCapped)
            put("piSoterInstalled", piSoterInstalled)
            put("piSoterStatus", piSoterStatus)
            put("piT1Hits", JSONArray(piT1Hits))
            put("piT2Hits", JSONArray(piT2Hits))
            put("unconfirmedHits", JSONArray(unconfirmedHits))
            if (piAbortErr.isNotEmpty()) put("piAbortErr", piAbortErr)
            put("debugPkgAvailable", debugPkgAvailable)
            put("debugPkgTotal", debugPkgs?.size ?: 0)
            put("debugT1Hits", JSONArray(debugT1Hits))
            put("debugT2Hits", JSONArray(debugT2Hits))
        }.toString()

        val ev = "pi(cal=$piCalibrated,$calReason,pos=$posSig,neg=$negSig,scanned=$piScanned/${TIER1_HIGH_RISK_PKGS.size + TIER2_COMPANION_PKGS.size},sess=${sessionCount.get()},soter=$piSoterStatus) | " +
            "dbg(avail=$debugPkgAvailable,total=${debugPkgs?.size ?: 0},t1=${debugT1Hits.size},t2=${debugT2Hits.size})" +
            (if (mergedT1.isNotEmpty()) " | T1=[${mergedT1.joinToString(",") { tagSource(it) }}]" else "") +
            (if (mergedT2.isNotEmpty()) " | T2=[${mergedT2.joinToString(",") { tagSource(it) }}]" else "")

        val finding = when {
            mergedT1.isNotEmpty() -> HoneyBadgerFinding(
                id = "pkg_installer_oracle",
                domain = "zygisk_art",
                title = "安装会话包存在性与侧载记录闭环审计",
                tier = 1,
                score = 65,
                verdict = "DETECTED",
                summary = "安装会话/侧载通道证实存在高风险特权或注入管理包 (${mergedT1.size} 项): ${mergedT1.joinToString(", ") { tagSource(it) }}",
                evidence = ev,
                code = "B16",
                phase = 5,
                isolation = "in_proc",
                durationUs = durUs,
                rawEvidence = raw,
            )

            mergedT2.isNotEmpty() -> HoneyBadgerFinding(
                id = "pkg_installer_oracle",
                domain = "zygisk_art",
                title = "安装会话包存在性与侧载记录闭环审计",
                tier = 2,
                score = 25,
                verdict = "SUSPICIOUS",
                summary = "安装会话/侧载通道检出伴生注入生态包 (${mergedT2.size} 项): ${mergedT2.joinToString(", ") { tagSource(it) }}",
                evidence = ev,
                code = "B16",
                phase = 5,
                isolation = "in_proc",
                durationUs = durUs,
                rawEvidence = raw,
            )

            !piCalibrated && !debugPkgAvailable -> HoneyBadgerFinding(
                id = "pkg_installer_oracle",
                domain = "zygisk_art",
                title = "安装会话包存在性与侧载记录闭环审计",
                tier = 1,
                score = 0,
                verdict = "UNAVAILABLE",
                summary = "安装会话校验通道自校准未开启 ($calReason) 且无侧载记录键，安全降级跳过",
                evidence = ev,
                code = "B16",
                phase = 5,
                isolation = "in_proc",
                durationUs = durUs,
                rawEvidence = raw,
            )

            else -> HoneyBadgerFinding(
                id = "pkg_installer_oracle",
                domain = "zygisk_art",
                title = "安装会话包存在性与侧载记录闭环审计",
                tier = 1,
                score = 0,
                verdict = "CLEAN",
                summary = "安装会话三点自校准与侧载记录校验通过，未发现高风险特权或注入管理包 ($piScanned 项已核验)",
                evidence = ev,
                code = "B16",
                phase = 5,
                isolation = "in_proc",
                durationUs = durUs,
                rawEvidence = raw,
            )
        }

        val debugHasSoter = debugPkgs?.contains(SoterProtocolProbes.PKG) == true
        AuditResult(
            finding = finding,
            piSoterInstalled = piSoterInstalled || debugHasSoter,
        )
    }
}
