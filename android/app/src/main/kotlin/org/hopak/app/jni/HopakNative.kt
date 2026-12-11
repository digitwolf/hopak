package org.hopak.app.jni

/**
 * JNI wrapper over `libhopak_jni.so` -> `libhopak_mobile.a` (`hopak-spoke-engine` + `hopak-ffi`).
 *
 * Secret inputs (`configUtf8`, `optionsUtf8`, `tokenUtf8`) are passed as raw `ByteArray` slices so
 * callers can zeroize their buffers in `finally` blocks instead of leaving immutable JVM `String`
 * copies on the heap.
 */
object HopakNative {
    @Volatile
    var isLoaded: Boolean = false
        private set

    @Volatile
    var loadError: String? = null
        private set

    init {
        try {
            System.loadLibrary("hopak_jni")
            isLoaded = true
        } catch (err: UnsatisfiedLinkError) {
            loadError = err.message ?: "Failed to load libhopak_jni.so"
        }
    }

    const val HPK_OK: Int = 0

    // Spoke Engine C ABI (`hpk_spoke.h`)
    external fun spokeSummary(configUtf8: ByteArray): String?
    external fun spokeStart(
        configUtf8: ByteArray,
        endpoint: String?,
        tunFd: Int,
        optionsUtf8: ByteArray?,
    ): Int
    external fun spokeSetEndpoint(endpoint: String): Int
    external fun spokeNetChanged()
    external fun spokeSleep()
    external fun spokeWake()
    external fun spokeStatus(): String?
    external fun spokeStop()
    external fun spokeTakeFatalError(): String?

    // Full Mesh Member & Join Token C ABI (`hopak_ffi.h`)
    external fun joinTokenSummary(tokenUtf8: ByteArray): String?
    external fun memberCreate(configJsonUtf8: ByteArray, outHandle: LongArray): Int
    external fun memberStart(handle: Long): Int
    external fun memberNetworkChanged(handle: Long, pathJson: String?): Int
    external fun memberSleep(handle: Long): Int
    external fun memberWake(handle: Long, sleptMs: Long): Int
    external fun memberStatusJson(handle: Long): String?
    external fun memberShedMemory(handle: Long): Int
    external fun memberStop(handle: Long): Int
    external fun memberDestroy(handle: Long)

    // Common `hopak-admin` C ABI (`crates/hopak-admin` via `hopak-ffi`)
    external fun adminCatalogJson(permsCsv: String?): String?
    external fun adminParseSnapshotJson(statusJson: String): String?
    external fun adminBuildGraphJson(statusJson: String, permsCsv: String?): String?
    external fun adminBuildRequestJson(opJson: String): String?
    external fun adminMatchFingerprint(input: String, expected: String): Int

    fun describeSpokeCode(code: Int): String = when (code) {
        0 -> "OK"
        -1 -> "Required native argument was null"
        -2 -> "Configuration string is invalid UTF-8 or exceeds 4096 bytes"
        -3 -> "Spoke configuration text was rejected"
        -4 -> "Resolved hub endpoint is invalid"
        -5 -> "Tunnel engine is already running"
        -6 -> "Tunnel engine is not running"
        -7 -> "Android TUN file descriptor is invalid"
        -8 -> "Profile has no PrivateKey"
        -9 -> "Tokio async runtime could not be started"
        -10 -> "Tunnel backend device failed to bind or configure"
        -11 -> "Tunnel engine timed out"
        -12 -> "Tunnel engine command queue is full"
        -13 -> "Tunnel protocol options JSON failed validation"
        -14 -> "Requested tunnel backend is not compiled into this binary"
        -15 -> "Defensive FFI boundary caught an internal panic"
        else -> "Native error code $code"
    }
}
