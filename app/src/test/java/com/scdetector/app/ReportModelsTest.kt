package com.scdetector.app

import com.scdetector.app.ui.i18n.ProbeLocalizer
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.Callable
import java.util.concurrent.Executors

class ReportModelsTest {

    private fun sampleTelemetry(): AttestationTelemetry = AttestationTelemetry(
        teeEcOk = true,
        teeRsaOk = true,
        strongBoxSupported = true,
        strongBoxOk = true,
        rootClassification = "Google Official Hardware Root",
        chainLength = 4,
        attestationVersion = 400,
        keyMintVersion = 400,
        attestationSecLevel = "TEE",
        keyMintSecLevel = "TEE",
        deviceLocked = true,
        verifiedBootState = "VERIFIED",
        verifiedBootKeyHex = "ab".repeat(32),
        verifiedBootHashHex = "cd".repeat(32),
        propVbmetaDigest = "cd".repeat(32),
        propVbmetaPubKeyDigest = "ab".repeat(32),
        osVersion = 160000,
        osPatchLevel = 202604,
        bootPatchLevel = 20260405,
        vendorPatchLevel = 20260405,
        hasModuleHash = true,
        derOrderValid = true,
        bootStateClass = "NATIVE_GREEN",
        rkpVbState = "green",
        rkpAttestedEntity = "TEE",
        crlStatus = "CLEAN (150 entries)",
    )

    private fun makeFinding(
        id: String,
        domain: String,
        verdict: String = "CLEAN",
        tier: Int = 1,
        score: Int = 0,
        code: String = "",
    ): HoneyBadgerFinding = HoneyBadgerFinding(
        id = id,
        domain = domain,
        title = "Title $id",
        tier = tier,
        score = score,
        verdict = verdict,
        summary = "Summary $id",
        evidence = "ev=$id",
        code = code,
        phase = 2,
    )

    @Test
    fun combine_mergesFull53ProbesCleanlyAndPreservesAbiFields() {
        val natFindings = JSONArray()
        // 13 native zygisk_* findings + 14 native ksu_* findings = 27 native findings
        for (i in 1..13) {
            natFindings.put(
                JSONObject()
                    .put("id", "native_zyg_$i")
                    .put("domain", if (i <= 5) "zygisk_elf" else "zygisk_mem")
                    .put("title", "Zyg $i")
                    .put("tier", 1)
                    .put("score", 0)
                    .put("verdict", "CLEAN")
                    .put("summary", "ok")
                    .put("evidence", "ok")
                    .put("code", "B$i")
                    .put("phase", 1),
            )
        }
        for (i in 1..14) {
            natFindings.put(
                JSONObject()
                    .put("id", "native_ksu_$i")
                    .put("domain", if (i <= 8) "ksu_vfs" else "ksu_abi")
                    .put("title", "Ksu $i")
                    .put("tier", 1)
                    .put("score", 0)
                    .put("verdict", "CLEAN")
                    .put("summary", "ok")
                    .put("evidence", "ok")
                    .put("code", "C$i")
                    .put("phase", 2),
            )
        }

        val nativeJson = JSONObject()
            .put(
                "process",
                JSONObject()
                    .put("pid", 24680)
                    .put("ppid", 1024)
                    .put("uid", 10312)
                    .put("abi", "arm64-v8a")
                    .put("ptrBits", 64)
                    .put("seccompMode", 2)
                    .put("seccompFilters", 1)
                    .put("tracerPid", 0)
                    .put("selinuxCtx", "u:r:untrusted_app:s0:c10,c256")
                    .put("unameRelease", "6.12.23-android16-0-g1234"),
            )
            .put(
                "metrics",
                JSONObject()
                    .put("mountinfoLines", 142)
                    .put("roFilesScanned", 64)
                    .put("erofsRedirectHits", 0)
                    .put("hiddenMountHits", 0)
                    .put("prioSysVisible", 12)
                    .put("prioAppVisible", 3)
                    .put("elfLibsChecked", 18),
            )
            .put("findings", natFindings)
            .toString()

        // 14 attestation + 3 art + 9 extra (6 zygisk_* + 3 ksu_*) + 27 native = 53 total probes
        val attFindings = (1..14).map { makeFinding("att_$it", "attestation", code = "A$it") }
        val artFindings = (1..3).map { makeFinding("art_$it", "zygisk_art", code = "B8A") }
        val extraFindings = (1..6).map { makeFinding("extra_zyg_$it", "zygisk_art", code = "E$it") } +
            (1..3).map { makeFinding("extra_ksu_$it", "ksu_abi", code = "D$it") }

        val report = UnifiedHoneyBadgerReport.combine(
            nativeJson = nativeJson,
            attestationTelemetry = sampleTelemetry(),
            attestationFindings = attFindings,
            artFindings = artFindings,
            timestampUtc = "2026-04-20T00:00:00Z",
            extraFindings = extraFindings,
        )

        assertEquals(53, report.findings.size)
        assertEquals("CLEAN", report.overallVerdict)
        assertEquals(0, report.totalTier1Hits)
        assertEquals(0, report.totalScore)
        assertEquals(3, report.domains.size)
        assertTrue(report.domains.all { it.verdict == "CLEAN" })

        // Verify process & metrics parsing + ABI preservation in rawJson
        assertEquals(24680, report.pid)
        assertEquals(1024, report.ppid)
        assertEquals(10312, report.uid)
        assertEquals(2, report.seccompMode)
        assertEquals(1, report.seccompFilters)
        assertEquals(0, report.tracerPid)
        assertEquals("u:r:untrusted_app:s0:c10,c256", report.selinuxCtx)
        assertEquals("6.12.23-android16-0-g1234", report.unameRelease)
        assertEquals(142, report.mountinfoLines)
        assertEquals(64, report.roFilesScanned)
        assertEquals(18, report.elfLibsChecked)

        val parsedRaw = JSONObject(report.rawJson)
        assertEquals("arm64-v8a", parsedRaw.getJSONObject("process").getString("abi"))
        assertEquals(64, parsedRaw.getJSONObject("process").getInt("ptrBits"))
        assertEquals(53, parsedRaw.getJSONArray("findings").length())
        assertEquals("CLEAN", parsedRaw.getJSONObject("overall").getString("verdict"))
    }

    @Test
    fun combine_handlesArm32AbiMetadataCleanly() {
        val nativeJson = JSONObject()
            .put(
                "process",
                JSONObject()
                    .put("pid", 9001)
                    .put("uid", 10111)
                    .put("abi", "armeabi-v7a")
                    .put("ptrBits", 32),
            )
            .put("metrics", JSONObject())
            .put("findings", JSONArray())
            .toString()

        val report = UnifiedHoneyBadgerReport.combine(
            nativeJson = nativeJson,
            attestationTelemetry = sampleTelemetry(),
            attestationFindings = listOf(makeFinding("att_chain_root", "attestation", verdict = "CLEAN")),
            artFindings = emptyList(),
            timestampUtc = "2026-04-20T00:00:00Z",
        )
        val proc = JSONObject(report.rawJson).getJSONObject("process")
        assertEquals("armeabi-v7a", proc.getString("abi"))
        assertEquals(32, proc.getInt("ptrBits"))
        assertEquals("CLEAN", report.overallVerdict)
    }

    @Test
    fun combine_resilientAgainstMalformedAndErrorNativeJson() {
        val malformed = UnifiedHoneyBadgerReport.combine(
            nativeJson = "{broken json!!!",
            attestationTelemetry = sampleTelemetry(),
            attestationFindings = emptyList(),
            artFindings = emptyList(),
            timestampUtc = "2026-04-20T00:00:00Z",
        )
        assertEquals("UNAVAILABLE", malformed.overallVerdict)
        assertEquals(1, malformed.findings.size)
        assertEquals("native_engine_error", malformed.findings.first().id)
        assertEquals("UNAVAILABLE", malformed.findings.first().verdict)

        val explicitErr = UnifiedHoneyBadgerReport.combine(
            nativeJson = "{\"error\":\"scan_mutex_locked\"}",
            attestationTelemetry = sampleTelemetry(),
            attestationFindings = listOf(makeFinding("att_chain_root", "attestation", verdict = "CLEAN")),
            artFindings = emptyList(),
            timestampUtc = "2026-04-20T00:00:00Z",
        )
        assertEquals("UNAVAILABLE", explicitErr.overallVerdict)
        assertTrue(explicitErr.findings.any { it.id == "native_engine_error" && it.summary.contains("scan_mutex_locked") })

        // Even if native returned error, a Tier-1 attestation hit must still escalate overall to DETECTED!
        val errWithAttHit = UnifiedHoneyBadgerReport.combine(
            nativeJson = "{\"error\":\"scan_mutex_locked\"}",
            attestationTelemetry = sampleTelemetry(),
            attestationFindings = listOf(
                makeFinding("att_chain_root", "attestation", verdict = "DETECTED", tier = 1, score = 70),
            ),
            artFindings = emptyList(),
            timestampUtc = "2026-04-20T00:00:00Z",
        )
        assertEquals("DETECTED", errWithAttHit.overallVerdict)
        assertEquals(1, errWithAttHit.totalTier1Hits)
        assertEquals(70, errWithAttHit.totalScore)
    }

    @Test
    fun combine_clampsDomainAndTotalScoresAt100AndAggregatesVerdicts() {
        val emptyNative = "{\"process\":{},\"metrics\":{},\"findings\":[]}"

        // Multiple Tier-1 hits across domains clamp domain and total score at 100
        val clamped = UnifiedHoneyBadgerReport.combine(
            nativeJson = emptyNative,
            attestationTelemetry = sampleTelemetry(),
            attestationFindings = listOf(
                makeFinding("a1", "attestation", verdict = "DETECTED", tier = 1, score = 65),
                makeFinding("a2", "attestation", verdict = "DETECTED", tier = 1, score = 70),
            ),
            artFindings = listOf(
                makeFinding("b8a", "zygisk_art", verdict = "DETECTED", tier = 1, score = 65),
            ),
            timestampUtc = "2026-04-20T00:00:00Z",
            extraFindings = listOf(
                makeFinding("d1", "ksu_abi", verdict = "DETECTED", tier = 1, score = 65),
            ),
        )
        assertEquals("DETECTED", clamped.overallVerdict)
        assertEquals(4, clamped.totalTier1Hits)
        assertEquals(100, clamped.totalScore)
        assertEquals(100, clamped.domains.first { it.key == "attestation" }.score)
        assertEquals(65, clamped.domains.first { it.key == "zygisk" }.score)
        assertEquals(65, clamped.domains.first { it.key == "ksu" }.score)

        // Single Tier-2 SUSPICIOUS (score 25) -> overall SUSPICIOUS
        val susp = UnifiedHoneyBadgerReport.combine(
            nativeJson = emptyNative,
            attestationTelemetry = sampleTelemetry(),
            attestationFindings = listOf(
                makeFinding("a_clean", "attestation", verdict = "CLEAN", tier = 1, score = 0),
            ),
            artFindings = emptyList(),
            timestampUtc = "2026-04-20T00:00:00Z",
            extraFindings = listOf(
                makeFinding("b16", "zygisk_art", verdict = "SUSPICIOUS", tier = 2, score = 25),
            ),
        )
        assertEquals("SUSPICIOUS", susp.overallVerdict)
        assertEquals(0, susp.totalTier1Hits)
        assertEquals(25, susp.totalScore)

        // Two Tier-2 SUSPICIOUS summing to >= 50 -> overall DETECTED
        val t2Escalated = UnifiedHoneyBadgerReport.combine(
            nativeJson = emptyNative,
            attestationTelemetry = sampleTelemetry(),
            attestationFindings = listOf(
                makeFinding("a11", "attestation", verdict = "SUSPICIOUS", tier = 2, score = 35),
            ),
            artFindings = emptyList(),
            timestampUtc = "2026-04-20T00:00:00Z",
            extraFindings = listOf(
                makeFinding("b16", "zygisk_art", verdict = "SUSPICIOUS", tier = 2, score = 25),
            ),
        )
        assertEquals("DETECTED", t2Escalated.overallVerdict)
        assertEquals(0, t2Escalated.totalTier1Hits)
        assertEquals(60, t2Escalated.totalScore)

        // All UNAVAILABLE -> overall UNAVAILABLE
        val allUnavail = UnifiedHoneyBadgerReport.combine(
            nativeJson = emptyNative,
            attestationTelemetry = sampleTelemetry(),
            attestationFindings = listOf(makeFinding("a1", "attestation", verdict = "UNAVAILABLE")),
            artFindings = emptyList(),
            timestampUtc = "2026-04-20T00:00:00Z",
        )
        assertEquals("UNAVAILABLE", allUnavail.overallVerdict)
    }

    @Test
    fun combine_isThreadSafeUnderConcurrentCalls() {
        val pool = Executors.newFixedThreadPool(8)
        try {
            val tasks = (1..64).map { idx ->
                Callable {
                    val isHit = (idx % 2 == 0)
                    val nat = JSONObject()
                        .put("process", JSONObject().put("pid", 1000 + idx).put("uid", 20000 + idx))
                        .put("metrics", JSONObject().put("mountinfoLines", idx))
                        .put("findings", JSONArray())
                        .toString()
                    val rep = UnifiedHoneyBadgerReport.combine(
                        nativeJson = nat,
                        attestationTelemetry = sampleTelemetry(),
                        attestationFindings = listOf(
                            makeFinding(
                                id = "att_$idx",
                                domain = "attestation",
                                verdict = if (isHit) "DETECTED" else "CLEAN",
                                tier = 1,
                                score = if (isHit) 70 else 0,
                            ),
                        ),
                        artFindings = emptyList(),
                        timestampUtc = "2026-04-20T00:00:${"%02d".format(idx % 60)}Z",
                    )
                    assertEquals(1000 + idx, rep.pid)
                    assertEquals(20000 + idx, rep.uid)
                    assertEquals(idx, rep.mountinfoLines)
                    assertEquals(if (isHit) "DETECTED" else "CLEAN", rep.overallVerdict)
                    assertEquals(if (isHit) 70 else 0, rep.totalScore)
                    true
                }
            }
            val results = pool.invokeAll(tasks).map { it.get() }
            assertEquals(64, results.count { it })
        } finally {
            pool.shutdownNow()
        }
    }

    @Test
    fun k10_combineHandlesNullFindingEntriesAndPreservesExtraAttestationAndUnknownDomains() {
        // Native JSON with null and non-object entries in findings array MUST NOT crash!
        val withNullFindings = """{"process":{},"metrics":{},"findings":[null,"str",{"id":"ksu_ok","domain":"ksu_abi","title":"K","tier":1,"score":0,"verdict":"CLEAN","summary":"ok","evidence":"ok"}]}"""
        val extraAtt = makeFinding("extra_att_probe", "attestation", verdict = "DETECTED", tier = 1, score = 60, code = "A99")
        val unknownDom = makeFinding("future_domain_probe", "custom_future", verdict = "SUSPICIOUS", tier = 2, score = 20, code = "X1")

        val report = UnifiedHoneyBadgerReport.combine(
            nativeJson = withNullFindings,
            attestationTelemetry = sampleTelemetry(),
            attestationFindings = listOf(makeFinding("att_base", "attestation", verdict = "CLEAN")),
            artFindings = emptyList(),
            timestampUtc = "2026-04-20T00:00:00Z",
            extraFindings = listOf(extraAtt, unknownDom),
        )

        // All 4 valid findings preserved (null & "str" skipped without JSONException!)
        assertEquals(4, report.findings.size)
        assertTrue(report.findings.any { it.id == "ksu_ok" })
        assertTrue(report.findings.any { it.id == "extra_att_probe" })
        assertTrue(report.findings.any { it.id == "future_domain_probe" })

        // Extra attestation finding merged into attDomain rollup!
        val attDomain = report.domains.first { it.key == "attestation" }
        assertEquals("DETECTED", attDomain.verdict)
        assertEquals(1, attDomain.tier1Hits)
        assertEquals(60, attDomain.score)

        // Unknown domain finding preserved in overall score as well (60 + 20 = 80)
        assertEquals("DETECTED", report.overallVerdict)
        assertEquals(80, report.totalScore)
    }

    @Test
    fun k11_updateCheckerSupportsMultiAbiUniversalWildcardAndCsvLists() {
        val arm64Only = arrayOf("arm64-v8a")
        val arm32Only = arrayOf("armeabi-v7a")

        assertTrue(UpdateChecker.isAbiCompatible("multiabi", arm64Only))
        assertTrue(UpdateChecker.isAbiCompatible("MULTIABI", arm32Only))
        assertTrue(UpdateChecker.isAbiCompatible("universal", arm32Only))
        assertTrue(UpdateChecker.isAbiCompatible("*", arm32Only))
        assertTrue(UpdateChecker.isAbiCompatible("arm64-v8a,armeabi-v7a,x86_64", arm64Only))
        assertTrue(UpdateChecker.isAbiCompatible("arm64-v8a, armeabi-v7a, x86_64", arm32Only))
        assertFalse(UpdateChecker.isAbiCompatible("x86_64,riscv64", arm64Only))
        assertFalse(UpdateChecker.isAbiCompatible("armeabi-v7a", arm64Only))

        val multiAbiJson = JSONObject()
            .put("version", "2.6.1")
            .put("versionCode", 261)
            .put("minSdk", 28)
            .put("abi", "arm64-v8a,armeabi-v7a,x86_64")
        val okInfo = UpdateChecker.parseUpdateJson(multiAbiJson, deviceSdkInt = 35, supportedAbis = arm32Only)
        assertTrue(okInfo.compatible)
        assertEquals(261, okInfo.versionCode)

        val tooOldSdk = UpdateChecker.parseUpdateJson(multiAbiJson, deviceSdkInt = 27, supportedAbis = arm64Only)
        assertFalse(tooOldSdk.compatible)
    }

    @Test
    fun k15_probeLocalizerPreservesSpecificEnglishMeanings() {
        val a8Spoofed = makeFinding(
            id = "att_rkp_crl_egreen",
            domain = "attestation",
            verdict = "CLEAN",
            code = "A8",
        ).copy(summary = "RKP/CRL (150 条) 与 MODULE_HASH (MATCH) 本项未见异常，但因域 A 其他探针触发硬性破绽，综合归类为 SPOOFED_GREEN (eGreen)")
        val enA8Spoofed = ProbeLocalizer.summary(a8Spoofed, isZh = false)
        assertTrue("Expected SPOOFED_GREEN in: $enA8Spoofed", enA8Spoofed.contains("SPOOFED_GREEN"))

        val a8Unpinned = a8Spoofed.copy(
            summary = "证书链归类为 UNPINNED_OEM_ROOT（OEM 硬件根尚未锚定）；Google CRL (150 条) 与 RKP/API 36 MODULE_HASH (SKIP) 校验通过",
        )
        val enA8Unpinned = ProbeLocalizer.summary(a8Unpinned, isZh = false)
        assertTrue("Expected UNPINNED_OEM_ROOT in: $enA8Unpinned", enA8Unpinned.contains("UNPINNED_OEM_ROOT"))

        val a2Unpinned = makeFinding(
            id = "att_chain_root",
            domain = "attestation",
            verdict = "UNAVAILABLE",
            code = "A2",
        ).copy(summary = "华为/荣耀 OEM 根证书尚未内置官方 SHA-256 指纹锚定 (UNPINNED_OEM_ROOT)，证书链逐级验签与 CA 约束通过但根锚定校验不可用")
        val enA2Unpinned = ProbeLocalizer.summary(a2Unpinned, isZh = false)
        assertTrue("Expected UNPINNED_OEM_ROOT in: $enA2Unpinned", enA2Unpinned.contains("UNPINNED_OEM_ROOT"))

        val a7SelfSigned = makeFinding(
            id = "att_rot_vbmeta",
            domain = "attestation",
            verdict = "CLEAN",
            code = "A7",
        ).copy(summary = "已锁自定义 AVB (SELF_SIGNED_YELLOW) 硬件 RootOfTrust、vbmeta 摘要与同源补丁对齐")
        val enA7SelfSigned = ProbeLocalizer.summary(a7SelfSigned, isZh = false)
        assertTrue("Expected SELF_SIGNED_YELLOW in: $enA7SelfSigned", enA7SelfSigned.contains("SELF_SIGNED_YELLOW"))

        val b13Blanket = makeFinding(
            id = "tosya_kernel_hiding",
            domain = "ksu_abi",
            verdict = "CLEAN",
            code = "B13",
        ).copy(summary = "未见选择性单应用隐藏（检测到全局同级 UID 优先级阻断 5/5，已由 B6 负责检出）")
        val enB13Blanket = ProbeLocalizer.summary(b13Blanket, isZh = false)
        assertTrue("Expected blanket blocking mention in: $enB13Blanket", enB13Blanket.contains("blanket") && enB13Blanket.contains("B6"))
    }
}
