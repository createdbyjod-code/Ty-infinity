package tybuilds.two

import android.content.Context

/**
 * Loads and invokes the native C++ anti-tamper guard (libtyguard.so).
 * Any modification to package name, signing certificate, or APK entries
 * triggers an immediate unrecoverable native crash inside C++.
 */
object TyGuard {
    @Volatile
    private var verified: Boolean = false

    init {
        System.loadLibrary("tyguard")
    }

    @JvmStatic
    external fun nativeVerify(sourceDir: String): Boolean

    fun ensureVerified(context: Context? = null) {
        if (verified && context == null) return
        val srcDir = runCatching { context?.applicationInfo?.sourceDir.orEmpty() }.getOrDefault("")
        nativeVerify(srcDir)
        if (srcDir.isNotEmpty()) {
            verified = true
        }
    }
}
