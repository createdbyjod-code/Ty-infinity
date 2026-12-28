package com.scdetector.app

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.math.BigInteger

class KeyAttestationLogicTest {

    private fun derBool(value: Boolean, rawByte: Byte? = null): ByteArray {
        val b = rawByte ?: if (value) 0xFF.toByte() else 0x00.toByte()
        return byteArrayOf(0x01, 0x01, b)
    }

    private fun derEnum(value: Int): ByteArray = byteArrayOf(0x0A, 0x01, value.toByte())

    private fun derSeq(vararg chunks: ByteArray): ByteArray {
        val body = ByteArrayOutputStream()
        chunks.forEach { body.write(it) }
        return KeyAttestationHoneyBadger.derTlv(byteArrayOf(0x30), body.toByteArray())
    }

    private fun derSet(vararg chunks: ByteArray): ByteArray {
        val body = ByteArrayOutputStream()
        chunks.forEach { body.write(it) }
        return KeyAttestationHoneyBadger.derTlv(byteArrayOf(0x31), body.toByteArray())
    }

    private fun highEntropyBytes(seed: Int): ByteArray =
        ByteArray(32) { i -> ((i * 37 + seed * 13 + 7) and 0xFF).toByte() }

    private fun buildKeyDescriptionExt(
        challenge: ByteArray = byteArrayOf(1, 2, 3, 4),
        swTags: ByteArray = byteArrayOf(),
        teeTags: ByteArray = byteArrayOf(),
    ): ByteArray {
        val seq = derSeq(
            KeyAttestationHoneyBadger.derInt(300),        // attestationVersion
            derEnum(1),                                   // attestationSecurityLevel = TEE
            KeyAttestationHoneyBadger.derInt(300),        // keymasterVersion
            derEnum(1),                                   // keymasterSecurityLevel = TEE
            KeyAttestationHoneyBadger.derOctets(challenge),
            KeyAttestationHoneyBadger.derOctets(byteArrayOf()),
            KeyAttestationHoneyBadger.derTlv(byteArrayOf(0x30), swTags),
            KeyAttestationHoneyBadger.derTlv(byteArrayOf(0x30), teeTags),
        )
        return KeyAttestationHoneyBadger.derOctets(seq)
    }

    @Test
    fun derParser_parsesCanonicalKeyDescriptionWithAllCoreTags() {
        val vbk = highEntropyBytes(1)
        val vbh = highEntropyBytes(2)
        val modHash = highEntropyBytes(3)
        val rotSeq = derSeq(
            KeyAttestationHoneyBadger.derOctets(vbk),
            derBool(true),
            derEnum(0),
            KeyAttestationHoneyBadger.derOctets(vbh),
        )
        val teeBody = ByteArrayOutputStream().apply {
            write(KeyAttestationHoneyBadger.derExplicitSetOfInt(1, 2))               // PURPOSE_SIGN
            write(KeyAttestationHoneyBadger.derExplicitInt(2, 3))                    // EC
            write(KeyAttestationHoneyBadger.derExplicitInt(3, 256))                  // KEY_SIZE
            write(KeyAttestationHoneyBadger.derExplicitInt(702, 0))                  // ORIGIN = GENERATED
            write(KeyAttestationHoneyBadger.derTlv(KeyAttestationHoneyBadger.derCtxTag(704), rotSeq))
            write(KeyAttestationHoneyBadger.derExplicitInt(705, 160000))             // OS_VERSION
            write(KeyAttestationHoneyBadger.derExplicitInt(706, 202604))             // OS_PATCHLEVEL
            write(
                KeyAttestationHoneyBadger.derTlv(
                    KeyAttestationHoneyBadger.derCtxTag(710),
                    KeyAttestationHoneyBadger.derOctets("Google".toByteArray()),
                ),
            )
            write(
                KeyAttestationHoneyBadger.derTlv(
                    KeyAttestationHoneyBadger.derCtxTag(717),
                    KeyAttestationHoneyBadger.derOctets("Pixel 9 Pro".toByteArray()),
                ),
            )
            write(KeyAttestationHoneyBadger.derExplicitInt(718, 20260405))           // VENDOR_PATCHLEVEL
            write(KeyAttestationHoneyBadger.derExplicitInt(719, 20260405))           // BOOT_PATCHLEVEL
            write(
                KeyAttestationHoneyBadger.derTlv(
                    KeyAttestationHoneyBadger.derCtxTag(724),
                    KeyAttestationHoneyBadger.derOctets(modHash),
                ),
            )
        }.toByteArray()

        val challenge = "hb-challenge-123".toByteArray()
        val ext = buildKeyDescriptionExt(challenge = challenge, teeTags = teeBody)
        val kd = KeyAttestationHoneyBadger.parseKeyDescriptionFromExtension(ext)

        assertFalse(kd.derMalformed)
        assertTrue(kd.teeEnforced.derStrictlyAscending)
        assertFalse(kd.teeEnforced.nonCanonicalDer)
        assertEquals(300, kd.attestationVersion)
        assertEquals(1, kd.attestationSecurityLevel)
        assertEquals(300, kd.keymasterVersion)
        assertArrayEquals(challenge, kd.challenge)
        assertEquals(160000, kd.teeEnforced.osVersion)
        assertEquals(202604, kd.teeEnforced.osPatchLevel)
        assertEquals(20260405, kd.teeEnforced.vendorPatchLevel)
        assertEquals(20260405, kd.teeEnforced.bootPatchLevel)
        assertEquals("Google", kd.teeEnforced.attBrand)
        assertEquals("Pixel 9 Pro", kd.teeEnforced.attModel)
        assertTrue(kd.teeEnforced.hasModuleHash)
        assertEquals(32, kd.teeEnforced.moduleHashLen)

        val rot = kd.teeEnforced.rootOfTrust
        assertNotNull(rot)
        assertTrue(rot!!.deviceLocked)
        assertEquals(0, rot.verifiedBootState)
        assertFalse(rot.nonCanonicalBool)
        assertArrayEquals(vbk, rot.verifiedBootKey)
        assertArrayEquals(vbh, rot.verifiedBootHash)
    }

    @Test
    fun derParser_detectsOutOfOrderTagsNonMinimalLengthAndNonCanonicalBool() {
        // Out-of-order tags: 706 before 705
        val outOfOrder = ByteArrayOutputStream().apply {
            write(KeyAttestationHoneyBadger.derExplicitInt(706, 202604))
            write(KeyAttestationHoneyBadger.derExplicitInt(705, 160000))
        }.toByteArray()
        val kdOrder = KeyAttestationHoneyBadger.parseKeyDescriptionFromExtension(
            buildKeyDescriptionExt(teeTags = outOfOrder),
        )
        assertFalse(kdOrder.teeEnforced.derStrictlyAscending)
        assertTrue(kdOrder.teeEnforced.outOfOrderDetail.contains("705 after 706"))

        // Non-minimal DER length encoding: 0x81 0x02 for 2-byte payload (< 128)
        val nonMinTlv = byteArrayOf(0x04, 0x81.toByte(), 0x02, 0xAA.toByte(), 0xBB.toByte())
        val parsedTlv = KeyAttestationHoneyBadger.readDerTlv(nonMinTlv, 0, nonMinTlv.size)
        assertNotNull(parsedTlv)
        assertTrue(parsedTlv!!.nonCanonicalLength)

        // Non-canonical DER boolean (0x01 instead of 0xFF) inside RootOfTrust
        val badBoolRot = derSeq(
            KeyAttestationHoneyBadger.derOctets(highEntropyBytes(5)),
            derBool(true, rawByte = 0x01),
            derEnum(0),
            KeyAttestationHoneyBadger.derOctets(highEntropyBytes(6)),
        )
        val badBoolTee = KeyAttestationHoneyBadger.derTlv(KeyAttestationHoneyBadger.derCtxTag(704), badBoolRot)
        val kdBadBool = KeyAttestationHoneyBadger.parseKeyDescriptionFromExtension(
            buildKeyDescriptionExt(teeTags = badBoolTee),
        )
        assertTrue(kdBadBool.teeEnforced.rootOfTrust?.nonCanonicalBool == true)
        assertTrue(kdBadBool.teeEnforced.nonCanonicalDer)

        // Trailing garbage after outer OCTET STRING -> malformed
        val validExt = buildKeyDescriptionExt()
        val withTrailing = validExt + byteArrayOf(0x00)
        val kdTrail = KeyAttestationHoneyBadger.parseKeyDescriptionFromExtension(withTrailing)
        assertTrue(kdTrail.derMalformed)
    }

    @Test
    fun parseApi36ModulesDer_checksCanonicalSetOrder() {
        val modA = derSeq(
            KeyAttestationHoneyBadger.derOctets("com.android.art".toByteArray()),
            KeyAttestationHoneyBadger.derInt(360001),
        )
        val modB = derSeq(
            KeyAttestationHoneyBadger.derOctets("com.android.tzdata".toByteArray()),
            KeyAttestationHoneyBadger.derInt(360002),
        )
        val canonSet = derSet(modA, modB)
        val parsedOk = KeyAttestationHoneyBadger.parseApi36ModulesDer(canonSet)
        assertTrue(parsedOk.outerValid)
        assertTrue(parsedOk.setCanonicalOrder)
        assertEquals(listOf("com.android.art" to 360001L, "com.android.tzdata" to 360002L), parsedOk.modules)

        val reversedSet = derSet(modB, modA)
        val parsedBadOrder = KeyAttestationHoneyBadger.parseApi36ModulesDer(reversedSet)
        assertTrue(parsedBadOrder.outerValid)
        assertFalse(parsedBadOrder.setCanonicalOrder)
    }

    @Test
    fun cborDecoder_parsesDefiniteAndIndefiniteProvisioningInfoAndRejectsMalformed() {
        // Definite CBOR map with 5 entries:
        //  1: 12 (certsIssued)
        //  4: "TEE" (attestedEntity)
        //  6: false (isLostDevice)
        //  7: 202604 (sysPatchLevel, uint32)
        //  8: "green" (vbState)
        val definite = ByteArrayOutputStream().apply {
            write(0xA5) // map(5)
            write(0x01); write(0x0C) // 1 -> 12
            write(0x04); write(0x63); write("TEE".toByteArray()) // 4 -> "TEE"
            write(0x06); write(0xF4) // 6 -> false
            write(0x07); write(0x1A); write(byteArrayOf(0x00, 0x03, 0x17, 0x6C)) // 7 -> 202604
            write(0x08); write(0x65); write("green".toByteArray()) // 8 -> "green"
        }.toByteArray()

        val parsedDef = KeyAttestationHoneyBadger.decodeProvisioningInfoCbor(definite, certIndex = 1, nonCanonicalDer = false)
        assertNotNull(parsedDef)
        assertEquals(12L, parsedDef!!.certsIssued)
        assertEquals("TEE", parsedDef.attestedEntity)
        assertEquals(false, parsedDef.isLostDevice)
        assertEquals(202604L, parsedDef.sysPatchLevel)
        assertEquals("green", parsedDef.vbState)
        assertEquals(1, parsedDef.certIndex)

        // Indefinite-length CBOR map with unknown nested array skipped cleanly
        val indefinite = ByteArrayOutputStream().apply {
            write(0xBF) // indefinite map
            write(0x04); write(0x6A); write("STRONG_BOX".toByteArray())
            write(0x06); write(0xF5) // isLostDevice = true
            write(0x09); write(0x82); write(0x01); write(0x02) // unknown key 9 -> [1, 2]
            write(0x08); write(0x66); write("orange".toByteArray())
            write(0xFF) // break
        }.toByteArray()

        val parsedIndef = KeyAttestationHoneyBadger.decodeProvisioningInfoCbor(indefinite, certIndex = 2, nonCanonicalDer = true)
        assertNotNull(parsedIndef)
        assertEquals("STRONG_BOX", parsedIndef!!.attestedEntity)
        assertEquals(true, parsedIndef.isLostDevice)
        assertEquals("orange", parsedIndef.vbState)
        assertTrue(parsedIndef.nonCanonicalDer)

        // Non-map CBOR & empty buffer -> null
        assertNull(KeyAttestationHoneyBadger.decodeProvisioningInfoCbor(byteArrayOf(), 1, false))
        assertNull(KeyAttestationHoneyBadger.decodeProvisioningInfoCbor(byteArrayOf(0x81.toByte(), 0x01), 1, false))
    }

    @Test
    fun bootStateClassification_distinguishesGrapheneSelfSignedYellowVsSpoofedYellow() {
        val vbk = highEntropyBytes(11)
        val vbh = highEntropyBytes(22)
        val vbhHex = vbh.joinToString("") { "%02x".format(it) }

        val grapheneRot = KeyAttestationHoneyBadger.ParsedRootOfTrust(
            verifiedBootKey = vbk,
            deviceLocked = true,
            verifiedBootState = 1, // SELF_SIGNED
            verifiedBootHash = vbh,
        )

        // Valid GrapheneOS / CalyxOS locked custom-AVB ROM: NO A7 hard break -> A8 SELF_SIGNED_YELLOW
        assertTrue(
            KeyAttestationHoneyBadger.isValidLockedSelfSignedCustomAvb(
                rot = grapheneRot,
                isOfficialGoogleHw = true,
                propVbState = "yellow",
                propFlashLocked = "1",
                propVbDevState = "locked",
                propVbDigest = vbhHex,
            ),
        )
        assertEquals(
            "SELF_SIGNED_YELLOW",
            KeyAttestationHoneyBadger.classifyBootState(
                rot = grapheneRot,
                isOfficialGoogleHw = true,
                isOemHwRoot = false,
                crlHardHit = false,
                rkpVbMismatch = false,
                propVbState = "yellow",
                propFlashLocked = "1",
                propVbDevState = "locked",
                anyHardBreak = false,
            ),
        )

        // Contradictory props (ro.boot.verifiedbootstate=green or orange or unlocked) -> SPOOFED_YELLOW!
        assertFalse(
            KeyAttestationHoneyBadger.isValidLockedSelfSignedCustomAvb(
                rot = grapheneRot,
                isOfficialGoogleHw = true,
                propVbState = "green",
                propFlashLocked = "1",
                propVbDevState = "locked",
                propVbDigest = vbhHex,
            ),
        )
        assertEquals(
            "SPOOFED_YELLOW",
            KeyAttestationHoneyBadger.classifyBootState(
                rot = grapheneRot,
                isOfficialGoogleHw = true,
                isOemHwRoot = false,
                crlHardHit = false,
                rkpVbMismatch = false,
                propVbState = "green",
                propFlashLocked = "1",
                propVbDevState = "locked",
                anyHardBreak = false,
            ),
        )

        // Unlocked SELF_SIGNED or low-entropy VBK or non-Google root -> invalid custom-AVB
        assertFalse(
            KeyAttestationHoneyBadger.isValidLockedSelfSignedCustomAvb(
                rot = grapheneRot.copy(deviceLocked = false),
                isOfficialGoogleHw = true,
                propVbState = "yellow",
                propFlashLocked = "0",
                propVbDevState = "unlocked",
                propVbDigest = vbhHex,
            ),
        )
        assertFalse(
            KeyAttestationHoneyBadger.isValidLockedSelfSignedCustomAvb(
                rot = grapheneRot.copy(verifiedBootKey = ByteArray(32) { 0x42 }),
                isOfficialGoogleHw = true,
                propVbState = "yellow",
                propFlashLocked = "1",
                propVbDevState = "locked",
                propVbDigest = vbhHex,
            ),
        )
        assertFalse(
            KeyAttestationHoneyBadger.isValidLockedSelfSignedCustomAvb(
                rot = grapheneRot,
                isOfficialGoogleHw = false,
                propVbState = "yellow",
                propFlashLocked = "1",
                propVbDevState = "locked",
                propVbDigest = vbhHex,
            ),
        )

        // Standard GREEN / eGreen / NATIVE_ORANGE / fOrange
        val greenRot = grapheneRot.copy(verifiedBootState = 0)
        assertEquals(
            "NATIVE_GREEN",
            KeyAttestationHoneyBadger.classifyBootState(
                greenRot, true, false, false, false, "green", "1", "locked", false,
            ),
        )
        assertEquals(
            "SPOOFED_GREEN (eGreen)",
            KeyAttestationHoneyBadger.classifyBootState(
                greenRot, true, false, true, false, "green", "1", "locked", false,
            ),
        )
        val orangeRot = grapheneRot.copy(deviceLocked = false, verifiedBootState = 2)
        assertEquals(
            "NATIVE_ORANGE",
            KeyAttestationHoneyBadger.classifyBootState(
                orangeRot, true, false, false, false, "orange", "0", "unlocked", false,
            ),
        )
        assertEquals(
            "FORCED_OR_SPLIT_ORANGE (fOrange)",
            KeyAttestationHoneyBadger.classifyBootState(
                orangeRot, true, false, false, false, "green", "1", "locked", false,
            ),
        )
    }

    @Test
    fun keyMintGenerationNormalization_handlesKeyMint41WithoutFalsePositive() {
        assertEquals(4, KeyAttestationHoneyBadger.normalizeKeyMintGeneration(40))
        assertEquals(4, KeyAttestationHoneyBadger.normalizeKeyMintGeneration(41))
        assertEquals(400, KeyAttestationHoneyBadger.normalizeKeyMintGeneration(400))
        assertEquals(400, KeyAttestationHoneyBadger.normalizeKeyMintGeneration(410))
        assertEquals(300, KeyAttestationHoneyBadger.normalizeKeyMintGeneration(300))
        assertEquals(200, KeyAttestationHoneyBadger.normalizeKeyMintGeneration(200))
        assertEquals(100, KeyAttestationHoneyBadger.normalizeKeyMintGeneration(100))

        // KeyMint 4.1 feature (410) vs attested 400 -> equal after normalization!
        assertEquals(
            KeyAttestationHoneyBadger.normalizeKeyMintGeneration(410),
            KeyAttestationHoneyBadger.normalizeKeyMintGeneration(400),
        )
        // Cross-generation mismatch (OMK emitting 400 on StrongBox 300) -> still detected!
        assertFalse(
            KeyAttestationHoneyBadger.normalizeKeyMintGeneration(300) ==
                KeyAttestationHoneyBadger.normalizeKeyMintGeneration(400),
        )
    }

    @Test
    fun pixelQualcommAntiBypass_excludesLegacyPixelsAndBlocksSpoofingOnApi35Plus() {
        val legacyCodenames = listOf(
            "sailfish", "marlin", "walleye", "taimen", "blueline", "crosshatch",
            "sargo", "bonito", "flame", "coral", "sunfish", "redfin", "bramble", "barbet",
        )
        for (code in legacyCodenames) {
            assertTrue("Expected legacy codename: $code", KeyAttestationHoneyBadger.isLegacyQualcommPixel(code, code, "Pixel 4a"))
            assertFalse(
                "Real legacy Pixel ($code) on SDK 34 must NOT FP",
                KeyAttestationHoneyBadger.isTensorPixelQualcommContradiction(
                    gpuOk = true,
                    isQualcommGpu = true,
                    sdkInt = 34,
                    buildBrand = "google",
                    buildDevice = code,
                    buildProduct = code,
                    buildModel = "Pixel 5a",
                    attBrand = "google",
                    attDevice = code,
                    attProduct = code,
                    attModel = "Pixel 5a",
                ),
            )
        }

        // Modern Tensor Pixel 8 Pro with Qualcomm GPU on SDK 34 -> DETECTED even if first_api_level was spoofed to 30!
        assertTrue(
            KeyAttestationHoneyBadger.isTensorPixelQualcommContradiction(
                gpuOk = true,
                isQualcommGpu = true,
                sdkInt = 34,
                buildBrand = "google",
                buildDevice = "husky",
                buildProduct = "husky",
                buildModel = "Pixel 8 Pro",
            ),
        )

        // Spoofing legacy Pixel 5a (barbet) on Android 15 (SDK 35) -> DETECTED (Pixel 5a EOL'd at Android 14)!
        assertTrue(
            KeyAttestationHoneyBadger.isTensorPixelQualcommContradiction(
                gpuOk = true,
                isQualcommGpu = true,
                sdkInt = 35,
                buildBrand = "google",
                buildDevice = "barbet",
                buildProduct = "barbet",
                buildModel = "Pixel 5a",
                attBrand = "google",
                attDevice = "barbet",
                attProduct = "barbet",
                attModel = "Pixel 5a",
            ),
        )

        // Real Qualcomm non-Pixel (OnePlus 13 on SDK 36) -> CLEAN
        assertFalse(
            KeyAttestationHoneyBadger.isTensorPixelQualcommContradiction(
                gpuOk = true,
                isQualcommGpu = true,
                sdkInt = 36,
                buildBrand = "OnePlus",
                buildDevice = "OP5D0DL1",
                buildProduct = "PJZ110",
                buildModel = "PJZ110",
                attBrand = "OnePlus",
                attDevice = "OP5D0DL1",
                attProduct = "PJZ110",
                attModel = "PJZ110",
            ),
        )

        // Real Tensor Pixel 9 Pro with Mali/PowerVR GPU -> CLEAN
        assertFalse(
            KeyAttestationHoneyBadger.isTensorPixelQualcommContradiction(
                gpuOk = true,
                isQualcommGpu = false,
                sdkInt = 36,
                buildBrand = "google",
                buildDevice = "caiman",
                buildProduct = "caiman",
                buildModel = "Pixel 9 Pro",
            ),
        )
    }

    @Test
    fun huaweiHonorOemRootMatching_supportsBothBrandsAndRejectsTestMarkers() {
        assertTrue(KeyAttestationHoneyBadger.matchesHuaweiHonorOemIdentity("HUAWEI", "HUAWEI"))
        assertTrue(KeyAttestationHoneyBadger.matchesHuaweiHonorOemIdentity("HONOR", "HONOR"))
        assertTrue(KeyAttestationHoneyBadger.matchesHuaweiHonorOemIdentity("Huawei Technologies", "HONOR"))
        assertFalse(KeyAttestationHoneyBadger.matchesHuaweiHonorOemIdentity("Google", "google"))

        assertTrue(KeyAttestationHoneyBadger.matchesHuaweiHonorSubject("CN=Huawei CBG Root CA, OU=Huawei CBG, O=Huawei"))
        assertTrue(KeyAttestationHoneyBadger.matchesHuaweiHonorSubject("CN=Honor Device Root CA, O=Honor"))
        assertFalse(KeyAttestationHoneyBadger.matchesHuaweiHonorSubject("CN=Huawei Test Root CA"))
        assertFalse(KeyAttestationHoneyBadger.matchesHuaweiHonorSubject("CN=AOSP Software Attestation Root"))
    }

    @Test
    fun offlineCrlMatching_matchesHexTrimmedAndDecimalSerials() {
        val crl = mapOf(
            "deadbeef01" to ("REVOKED" to "KEY_COMPROMISE"),
            "00ff1234" to ("REVOKED" to "CA_COMPROMISE"),
            "12345678901234567890" to ("SUSPENDED" to "SOFTWARE_FLAW"),
        )

        val hitHex = KeyAttestationHoneyBadger.matchCrlEntry(crl, BigInteger("deadbeef01", 16))
        assertEquals("REVOKED" to "KEY_COMPROMISE", hitHex)

        // High-bit set serial whose toByteArray() starts with 0x00 sign byte
        val hitPadded = KeyAttestationHoneyBadger.matchCrlEntry(crl, BigInteger("ff1234", 16))
        assertEquals("REVOKED" to "CA_COMPROMISE", hitPadded)

        val hitDec = KeyAttestationHoneyBadger.matchCrlEntry(crl, BigInteger("12345678901234567890"))
        assertEquals("SUSPENDED" to "SOFTWARE_FLAW", hitDec)

        assertNull(KeyAttestationHoneyBadger.matchCrlEntry(crl, BigInteger("1122334455", 16)))
    }

    // Helper throwable exposing getErrorCode() / getNumericErrorCode() like android.security.KeyStoreException
    private class FakeKeyStoreException(
        message: String,
        private val errCode: Int,
        private val numCode: Int,
        cause: Throwable? = null,
    ) : Exception(message, cause) {
        @Suppress("unused")
        fun getErrorCode(): Int = errCode

        @Suppress("unused")
        fun getNumericErrorCode(): Int = numCode
    }

    @Test
    fun k01_offlineRkpAndUnprovisionedErrorDetectionAndCauseChainDepth() {
        val positiveCases = listOf(
            "ProviderException: Failed [cause=KeyStoreException(24/16): Pending internet connectivity]",
            "ProviderException: Failed [cause=KeyStoreException(22/16): Out of keys]",
            "ProviderException: Failed [cause=KeyStoreException(25/16): RKP server error]",
            "ProviderException: Failed [cause=KeyStoreException(26/16): RKP unavailable]",
            "Pending internet connectivity",
            "OUT_OF_KEYS",
            "OUT_OF_KEYS_PENDING_INTERNET_CONNECTIVITY",
            "KeyMint error -74",
            "ATTESTATION_KEYS_NOT_PROVISIONED",
            "ERROR_PENDING_INTERNET_CONNECTIVITY",
            "ERROR_ATTESTATION_KEYS_UNAVAILABLE",
            "ERROR_PERMANENTLY_UNSUPPORTED",
            "KeyStoreException(99/16)",
        )
        for (err in positiveCases) {
            assertTrue("Expected offline/unprovisioned match for: $err", KeyAttestationHoneyBadger.isUnprovisionedOrOfflineRkpError(err))
        }

        val negativeCases = listOf(
            "",
            "   ",
            "StrongBoxUnavailableException",
            "InvalidAlgorithmParameterException: unsupported curve",
            "Signature verification failed",
        )
        for (err in negativeCases) {
            assertFalse("Unexpected match for: $err", KeyAttestationHoneyBadger.isUnprovisionedOrOfflineRkpError(err))
        }

        // Verify formatThrowableCause traverses up to 5 nested cause levels and extracts (errCode/numCode)
        val level7 = RuntimeException("level7_should_not_appear")
        val level6 = FakeKeyStoreException("Pending internet connectivity", errCode = 24, numCode = 16, cause = level7)
        val level5 = RuntimeException("wrap5", level6)
        val level4 = RuntimeException("wrap4", level5)
        val level3 = RuntimeException("wrap3", level4)
        val level2 = RuntimeException("wrap2", level3)
        val level1 = RuntimeException("wrap1", level2)
        val formatted = KeyAttestationHoneyBadger.formatThrowableCause(level1)
        assertTrue("Expected 5th-level KeyStoreException(24/16) in: $formatted", formatted.contains("FakeKeyStoreException(24/16): Pending internet connectivity"))
        assertFalse("Must stop at 5 nested cause levels: $formatted", formatted.contains("level7_should_not_appear"))
        assertTrue(KeyAttestationHoneyBadger.isUnprovisionedOrOfflineRkpError(formatted))
    }

    @Test
    fun k02_classifyBootState_unpinnedOemRootAndIllegalUnlockedSelfSigned() {
        val vbk = highEntropyBytes(31)
        val vbh = highEntropyBytes(32)
        val lockedGreenRot = KeyAttestationHoneyBadger.ParsedRootOfTrust(
            verifiedBootKey = vbk,
            deviceLocked = true,
            verifiedBootState = 0,
            verifiedBootHash = vbh,
        )

        // Unpinned Huawei/Honor OEM root MUST NEVER be classified as NATIVE_GREEN!
        assertEquals(
            "UNPINNED_OEM_ROOT",
            KeyAttestationHoneyBadger.classifyBootState(
                rot = lockedGreenRot,
                isOfficialGoogleHw = false,
                isOemHwRoot = false,
                crlHardHit = false,
                rkpVbMismatch = false,
                propVbState = "green",
                propFlashLocked = "1",
                propVbDevState = "locked",
                anyHardBreak = false,
                isUnpinnedOemRoot = true,
            ),
        )

        // Unpinned OEM root with CRL compromise or hard break MUST still classify as SPOOFED_GREEN (eGreen)!
        assertEquals(
            "SPOOFED_GREEN (eGreen)",
            KeyAttestationHoneyBadger.classifyBootState(
                rot = lockedGreenRot,
                isOfficialGoogleHw = false,
                isOemHwRoot = false,
                crlHardHit = true,
                rkpVbMismatch = false,
                propVbState = "green",
                propFlashLocked = "1",
                propVbDevState = "locked",
                anyHardBreak = false,
                isUnpinnedOemRoot = true,
            ),
        )
        assertEquals(
            "SPOOFED_GREEN (eGreen)",
            KeyAttestationHoneyBadger.classifyBootState(
                rot = lockedGreenRot,
                isOfficialGoogleHw = false,
                isOemHwRoot = false,
                crlHardHit = false,
                rkpVbMismatch = false,
                propVbState = "green",
                propFlashLocked = "1",
                propVbDevState = "locked",
                anyHardBreak = true,
                isUnpinnedOemRoot = true,
            ),
        )

        // Illegal !deviceLocked && verifiedBootState == 1 MUST classify as SPOOFED_YELLOW (NOT UNKNOWN(1)!)
        val illegalUnlockedYellow = lockedGreenRot.copy(deviceLocked = false, verifiedBootState = 1)
        assertEquals(
            "SPOOFED_YELLOW",
            KeyAttestationHoneyBadger.classifyBootState(
                rot = illegalUnlockedYellow,
                isOfficialGoogleHw = true,
                isOemHwRoot = false,
                crlHardHit = false,
                rkpVbMismatch = false,
                propVbState = "yellow",
                propFlashLocked = "0",
                propVbDevState = "unlocked",
                anyHardBreak = false,
            ),
        )
    }
}
