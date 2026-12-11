/* Audited C11 JNI bridge between Kotlin (`org.hopak.app.jni.HopakNative`) and Hopak's
 * hand-written Rust C ABIs (`hpk_spoke.h` and `hopak_ffi.h`).
 *
 * Security & memory invariants:
 * 1. Secret byte arrays (`config_utf8`, `options_utf8`, `token_utf8`) are copied into bounded
 *    NUL-terminated buffers, passed to Rust, and wiped via a volatile byte loop (`secure_wipe`)
 *    before freeing so plaintext keys do not linger on the native heap.
 * 2. Every heap string returned by Rust (`hpk_spoke_summary`, `hpk_spoke_status`,
 *    `hpk_member_join_token_summary`, `hpk_member_status_json`) is converted to `jstring` and
 *    freed immediately with its matching deallocator (`hpk_free` or `hpk_member_free_string`).
 * 3. `HpkMember *` handles are returned via a 1-element `jlongArray` out-parameter rather than
 *    overloading negative `jlong` return values, preserving soundness under Android ARM64 TBI /
 *    Scudo top-byte pointer tagging (`0xB400...`).
 */

#include <android/log.h>
#include <jni.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* Avoid macro redefinition warnings between the two headers' shared HPK_OK / HPK_ERR_* constants. */
#include "hpk_spoke.h"
#undef HPK_OK
#undef HPK_ERR_NULL_ARGUMENT
#undef HPK_ERR_INVALID_CONFIG
#undef HPK_ERR_INTERNAL_PANIC
#include "hopak_ffi.h"

#define LOG_TAG "HopakEngine"
#define MAX_JNI_SECRET_BYTES 131072U
/* Exceeds Rust `logging::MAX_LINE` (512 bytes) so fatal log lines are never truncated mid-UTF-8. */
#define FATAL_BUF_CAP 520U

typedef enum {
    COPY_OK = 0,
    COPY_NULL = 1,
    COPY_OVERSIZE = 2,
    COPY_OOM = 3,
    COPY_JNI_EXC = 4,
} CopyStatus;

static pthread_mutex_t g_fatal_mu = PTHREAD_MUTEX_INITIALIZER;
static char g_fatal_msg[FATAL_BUF_CAP];
static int g_has_fatal = 0;

static void secure_wipe(void *ptr, size_t len) {
    if (ptr == NULL || len == 0) {
        return;
    }
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len-- > 0) {
        *p++ = 0;
    }
}

/* Copies a Java `byte[]` into a newly allocated NUL-terminated buffer of `len + 1` bytes.
 * Sets `*out_buf` and `*out_len` on `COPY_OK`, or clears both on failure. Never invokes
 * further JNI functions once `ExceptionCheck` is true (`COPY_JNI_EXC`). */
static CopyStatus copy_byte_array_cstr(
    JNIEnv *env,
    jbyteArray arr,
    size_t max_bytes,
    char **out_buf,
    size_t *out_len
) {
    *out_buf = NULL;
    if (out_len != NULL) {
        *out_len = 0;
    }
    if ((*env)->ExceptionCheck(env)) {
        return COPY_JNI_EXC;
    }
    if (arr == NULL) {
        return COPY_NULL;
    }
    jsize raw_len = (*env)->GetArrayLength(env, arr);
    if ((*env)->ExceptionCheck(env)) {
        return COPY_JNI_EXC;
    }
    if (raw_len < 0 || (size_t)raw_len > max_bytes || (size_t)raw_len == SIZE_MAX) {
        return COPY_OVERSIZE;
    }
    size_t len = (size_t)raw_len;
    char *buf = (char *)malloc(len + 1U);
    if (buf == NULL) {
        return COPY_OOM;
    }
    if (len > 0) {
        (*env)->GetByteArrayRegion(env, arr, 0, raw_len, (jbyte *)buf);
        if ((*env)->ExceptionCheck(env)) {
            secure_wipe(buf, len + 1U);
            free(buf);
            return COPY_JNI_EXC;
        }
    }
    buf[len] = '\0';
    *out_buf = buf;
    if (out_len != NULL) {
        *out_len = len;
    }
    return COPY_OK;
}

static void free_wiped_cstr(char *buf, size_t len) {
    if (buf != NULL) {
        secure_wipe(buf, len + 1U);
        free(buf);
    }
}

/* Converts a NUL-terminated UTF-8 C string to `jstring` safely under Android ART CheckJNI.
 * Pure non-NUL ASCII (`0x01..=0x7F`) fast-paths directly into `NewStringUTF`; any non-ASCII,
 * 4-byte supplementary, or truncated/ill-formed UTF-8 bytes are sanitized to `'?'` in a
 * temporary buffer first so `NewStringUTF` never aborts on Modified UTF-8. */
static jstring new_safe_jstring_utf8(JNIEnv *env, const char *utf8) {
    if (utf8 == NULL || (*env)->ExceptionCheck(env)) {
        return NULL;
    }
    size_t len = 0;
    int pure_ascii = 1;
    while (utf8[len] != '\0') {
        if ((unsigned char)utf8[len] > 0x7FU) {
            pure_ascii = 0;
        }
        len++;
    }
    if (pure_ascii) {
        return (*env)->NewStringUTF(env, utf8);
    }
    char *clean = (char *)malloc(len + 1U);
    if (clean == NULL) {
        return NULL;
    }
    size_t i = 0;
    size_t out = 0;
    while (i < len) {
        unsigned char b = (unsigned char)utf8[i];
        if (b <= 0x7FU) {
            clean[out++] = (char)b;
            i++;
        } else if (b >= 0xC2U && b <= 0xDFU && i + 1U < len &&
                   ((unsigned char)utf8[i + 1U] & 0xC0U) == 0x80U) {
            clean[out++] = '?';
            i += 2U;
        } else if (b >= 0xE0U && b <= 0xEFU && i + 2U < len &&
                   ((unsigned char)utf8[i + 1U] & 0xC0U) == 0x80U &&
                   ((unsigned char)utf8[i + 2U] & 0xC0U) == 0x80U) {
            clean[out++] = '?';
            i += 3U;
        } else if (b >= 0xF0U && b <= 0xF4U && i + 3U < len &&
                   ((unsigned char)utf8[i + 1U] & 0xC0U) == 0x80U &&
                   ((unsigned char)utf8[i + 2U] & 0xC0U) == 0x80U &&
                   ((unsigned char)utf8[i + 3U] & 0xC0U) == 0x80U) {
            clean[out++] = '?';
            i += 4U;
        } else {
            clean[out++] = '?';
            i++;
        }
    }
    clean[out] = '\0';
    jstring jstr = (*env)->NewStringUTF(env, clean);
    free(clean);
    return jstr;
}

static void android_spoke_log_cb(void *ctx, int32_t level, const char *line) {
    (void)ctx;
    const char *safe_line = (line != NULL) ? line : "";
    int prio = ANDROID_LOG_INFO;
    switch (level) {
        case HPK_LOG_FATAL: {
            prio = ANDROID_LOG_FATAL;
            pthread_mutex_lock(&g_fatal_mu);
            size_t n = 0;
            while (n < FATAL_BUF_CAP - 1U && safe_line[n] != '\0') {
                g_fatal_msg[n] = safe_line[n];
                n++;
            }
            g_fatal_msg[n] = '\0';
            g_has_fatal = 1;
            pthread_mutex_unlock(&g_fatal_mu);
            break;
        }
        case HPK_LOG_ERROR:
            prio = ANDROID_LOG_ERROR;
            break;
        case HPK_LOG_WARN:
            prio = ANDROID_LOG_WARN;
            break;
        case HPK_LOG_INFO:
            prio = ANDROID_LOG_INFO;
            break;
        default:
            prio = ANDROID_LOG_DEBUG;
            break;
    }
    __android_log_write(prio, LOG_TAG, safe_line);
}

JNIEXPORT jstring JNICALL
Java_org_hopak_app_jni_HopakNative_spokeSummary(JNIEnv *env, jobject thiz, jbyteArray config_utf8) {
    (void)thiz;
    if (config_utf8 == NULL || (*env)->ExceptionCheck(env)) {
        return NULL;
    }
    char *cfg = NULL;
    size_t cfg_len = 0;
    /* Allow slightly over 4096 so Rust's own line/length error JSON path can report oversize text. */
    CopyStatus st = copy_byte_array_cstr(env, config_utf8, MAX_JNI_SECRET_BYTES, &cfg, &cfg_len);
    switch (st) {
        case COPY_OK:
            break;
        case COPY_OVERSIZE:
            return new_safe_jstring_utf8(
                env, "{\"error\":\"the configuration exceeds maximum buffer size\",\"code\":-2}");
        case COPY_OOM:
            return new_safe_jstring_utf8(
                env, "{\"error\":\"native memory allocation failed\",\"code\":-12}");
        case COPY_NULL:
        case COPY_JNI_EXC:
        default:
            return NULL;
    }
    char *json = hpk_spoke_summary(cfg);
    free_wiped_cstr(cfg, cfg_len);
    if (json == NULL) {
        return NULL;
    }
    jstring out = new_safe_jstring_utf8(env, json);
    hpk_free(json);
    return out;
}

JNIEXPORT jint JNICALL
Java_org_hopak_app_jni_HopakNative_spokeStart(
    JNIEnv *env,
    jobject thiz,
    jbyteArray config_utf8,
    jstring endpoint,
    jint tun_fd,
    jbyteArray options_utf8
) {
    (void)thiz;
    if ((*env)->ExceptionCheck(env) || config_utf8 == NULL) {
        return -1; /* HPK_ERR_NULL_ARGUMENT */
    }
    char *cfg = NULL;
    size_t cfg_len = 0;
    CopyStatus cfg_st = copy_byte_array_cstr(env, config_utf8, MAX_JNI_SECRET_BYTES, &cfg, &cfg_len);
    if (cfg_st != COPY_OK) {
        if (cfg_st == COPY_OOM) {
            return -9; /* HPK_ERR_RUNTIME */
        }
        return (cfg_st == COPY_JNI_EXC) ? -1 : -2; /* HPK_ERR_INVALID_STRING */
    }

    char *opt = NULL;
    size_t opt_len = 0;
    if (options_utf8 != NULL) {
        CopyStatus opt_st = copy_byte_array_cstr(env, options_utf8, MAX_JNI_SECRET_BYTES, &opt, &opt_len);
        if (opt_st != COPY_OK) {
            free_wiped_cstr(cfg, cfg_len);
            if (opt_st == COPY_OOM) {
                return -9; /* HPK_ERR_RUNTIME */
            }
            return (opt_st == COPY_JNI_EXC) ? -1 : -13; /* HPK_ERR_INVALID_OPTIONS */
        }
    }

    const char *ep_cstr = NULL;
    if (endpoint != NULL) {
        ep_cstr = (*env)->GetStringUTFChars(env, endpoint, NULL);
        if (ep_cstr == NULL) {
            free_wiped_cstr(opt, opt_len);
            free_wiped_cstr(cfg, cfg_len);
            return -4; /* HPK_ERR_INVALID_ENDPOINT */
        }
    }

    pthread_mutex_lock(&g_fatal_mu);
    g_fatal_msg[0] = '\0';
    g_has_fatal = 0;
    pthread_mutex_unlock(&g_fatal_mu);

    int32_t rc = hpk_spoke_start_with_options(
        cfg, ep_cstr, (int32_t)tun_fd, opt, android_spoke_log_cb, NULL);

    if (endpoint != NULL && ep_cstr != NULL) {
        (*env)->ReleaseStringUTFChars(env, endpoint, ep_cstr);
    }
    free_wiped_cstr(opt, opt_len);
    free_wiped_cstr(cfg, cfg_len);
    return (jint)rc;
}

JNIEXPORT jint JNICALL
Java_org_hopak_app_jni_HopakNative_spokeSetEndpoint(JNIEnv *env, jobject thiz, jstring endpoint) {
    (void)thiz;
    if (endpoint == NULL || (*env)->ExceptionCheck(env)) {
        return -1;
    }
    const char *ep_cstr = (*env)->GetStringUTFChars(env, endpoint, NULL);
    if (ep_cstr == NULL) {
        return -1;
    }
    int32_t rc = hpk_spoke_set_endpoint(ep_cstr);
    (*env)->ReleaseStringUTFChars(env, endpoint, ep_cstr);
    return (jint)rc;
}

JNIEXPORT void JNICALL
Java_org_hopak_app_jni_HopakNative_spokeNetChanged(JNIEnv *env, jobject thiz) {
    (void)env;
    (void)thiz;
    hpk_spoke_net_changed();
}

JNIEXPORT void JNICALL
Java_org_hopak_app_jni_HopakNative_spokeSleep(JNIEnv *env, jobject thiz) {
    (void)env;
    (void)thiz;
    hpk_spoke_sleep();
}

JNIEXPORT void JNICALL
Java_org_hopak_app_jni_HopakNative_spokeWake(JNIEnv *env, jobject thiz) {
    (void)env;
    (void)thiz;
    hpk_spoke_wake();
}

JNIEXPORT jstring JNICALL
Java_org_hopak_app_jni_HopakNative_spokeStatus(JNIEnv *env, jobject thiz) {
    (void)thiz;
    if ((*env)->ExceptionCheck(env)) {
        return NULL;
    }
    char *json = hpk_spoke_status();
    if (json == NULL) {
        return NULL;
    }
    jstring out = new_safe_jstring_utf8(env, json);
    hpk_free(json);
    return out;
}

JNIEXPORT void JNICALL
Java_org_hopak_app_jni_HopakNative_spokeStop(JNIEnv *env, jobject thiz) {
    (void)env;
    (void)thiz;
    hpk_spoke_stop();
}

JNIEXPORT jstring JNICALL
Java_org_hopak_app_jni_HopakNative_spokeTakeFatalError(JNIEnv *env, jobject thiz) {
    (void)thiz;
    if ((*env)->ExceptionCheck(env)) {
        return NULL;
    }
    char copy[FATAL_BUF_CAP];
    int had_fatal = 0;
    pthread_mutex_lock(&g_fatal_mu);
    if (g_has_fatal) {
        memcpy(copy, g_fatal_msg, FATAL_BUF_CAP);
        g_fatal_msg[0] = '\0';
        g_has_fatal = 0;
        had_fatal = 1;
    }
    pthread_mutex_unlock(&g_fatal_mu);
    if (!had_fatal) {
        return NULL;
    }
    return new_safe_jstring_utf8(env, copy);
}

JNIEXPORT jstring JNICALL
Java_org_hopak_app_jni_HopakNative_joinTokenSummary(JNIEnv *env, jobject thiz, jbyteArray token_utf8) {
    (void)thiz;
    if (token_utf8 == NULL || (*env)->ExceptionCheck(env)) {
        return NULL;
    }
    char *tok = NULL;
    size_t tok_len = 0;
    CopyStatus st = copy_byte_array_cstr(env, token_utf8, MAX_JNI_SECRET_BYTES, &tok, &tok_len);
    switch (st) {
        case COPY_OK:
            break;
        case COPY_OVERSIZE:
            return new_safe_jstring_utf8(
                env, "{\"ok\":false,\"code\":-3,\"error\":\"join token exceeds maximum length\"}");
        case COPY_OOM:
            return new_safe_jstring_utf8(
                env, "{\"ok\":false,\"code\":-12,\"error\":\"native memory allocation failed\"}");
        case COPY_NULL:
        case COPY_JNI_EXC:
        default:
            return NULL;
    }
    char *json = hpk_member_join_token_summary(tok);
    free_wiped_cstr(tok, tok_len);
    if (json == NULL) {
        return NULL;
    }
    jstring out = new_safe_jstring_utf8(env, json);
    hpk_member_free_string(json);
    return out;
}

JNIEXPORT jint JNICALL
Java_org_hopak_app_jni_HopakNative_memberCreate(
    JNIEnv *env,
    jobject thiz,
    jbyteArray config_json_utf8,
    jlongArray out_handle
) {
    (void)thiz;
    if ((*env)->ExceptionCheck(env)) {
        return HPK_ERR_NULL_ARGUMENT;
    }
    if (config_json_utf8 == NULL || out_handle == NULL) {
        return HPK_ERR_NULL_ARGUMENT;
    }
    jsize out_len = (*env)->GetArrayLength(env, out_handle);
    if ((*env)->ExceptionCheck(env) || out_len < 1) {
        return HPK_ERR_NULL_ARGUMENT;
    }
    jlong zero = 0;
    (*env)->SetLongArrayRegion(env, out_handle, 0, 1, &zero);
    if ((*env)->ExceptionCheck(env)) {
        return HPK_ERR_NULL_ARGUMENT;
    }

    char *cfg = NULL;
    size_t cfg_len = 0;
    CopyStatus st = copy_byte_array_cstr(env, config_json_utf8, MAX_JNI_SECRET_BYTES, &cfg, &cfg_len);
    switch (st) {
        case COPY_OK:
            break;
        case COPY_OVERSIZE:
            return HPK_ERR_INPUT_TOO_LONG;
        case COPY_OOM:
            return HPK_ERR_ALLOCATION;
        case COPY_NULL:
        case COPY_JNI_EXC:
        default:
            return HPK_ERR_NULL_ARGUMENT;
    }

    HpkMember *member = NULL;
    int32_t rc = hpk_member_create(cfg, &member);
    free_wiped_cstr(cfg, cfg_len);

    if (rc == HPK_OK && member != NULL) {
        jlong raw_ptr = (jlong)(uintptr_t)member;
        (*env)->SetLongArrayRegion(env, out_handle, 0, 1, &raw_ptr);
        if ((*env)->ExceptionCheck(env)) {
            hpk_member_destroy(member);
            return HPK_ERR_INTERNAL_PANIC;
        }
    }
    return (jint)rc;
}

JNIEXPORT jint JNICALL
Java_org_hopak_app_jni_HopakNative_memberStart(JNIEnv *env, jobject thiz, jlong handle) {
    (void)env;
    (void)thiz;
    if (handle == 0) {
        return HPK_ERR_NULL_ARGUMENT;
    }
    return (jint)hpk_member_start((HpkMember *)(uintptr_t)handle);
}

JNIEXPORT jint JNICALL
Java_org_hopak_app_jni_HopakNative_memberNetworkChanged(
    JNIEnv *env,
    jobject thiz,
    jlong handle,
    jstring path_json
) {
    (void)thiz;
    if (handle == 0 || (*env)->ExceptionCheck(env)) {
        return HPK_ERR_NULL_ARGUMENT;
    }
    const char *path_cstr = NULL;
    if (path_json != NULL) {
        path_cstr = (*env)->GetStringUTFChars(env, path_json, NULL);
        if (path_cstr == NULL) {
            return HPK_ERR_ALLOCATION;
        }
    }
    int32_t rc = hpk_member_network_changed((HpkMember *)(uintptr_t)handle, path_cstr);
    if (path_json != NULL && path_cstr != NULL) {
        (*env)->ReleaseStringUTFChars(env, path_json, path_cstr);
    }
    return (jint)rc;
}

JNIEXPORT jint JNICALL
Java_org_hopak_app_jni_HopakNative_memberSleep(JNIEnv *env, jobject thiz, jlong handle) {
    (void)env;
    (void)thiz;
    if (handle == 0) {
        return HPK_ERR_NULL_ARGUMENT;
    }
    return (jint)hpk_member_sleep((HpkMember *)(uintptr_t)handle);
}

JNIEXPORT jint JNICALL
Java_org_hopak_app_jni_HopakNative_memberWake(JNIEnv *env, jobject thiz, jlong handle, jlong slept_ms) {
    (void)env;
    (void)thiz;
    if (handle == 0) {
        return HPK_ERR_NULL_ARGUMENT;
    }
    uint64_t ms = (slept_ms > 0) ? (uint64_t)slept_ms : 0ULL;
    return (jint)hpk_member_wake((HpkMember *)(uintptr_t)handle, ms);
}

JNIEXPORT jstring JNICALL
Java_org_hopak_app_jni_HopakNative_memberStatusJson(JNIEnv *env, jobject thiz, jlong handle) {
    (void)thiz;
    if (handle == 0 || (*env)->ExceptionCheck(env)) {
        return NULL;
    }
    char *json = hpk_member_status_json((HpkMember *)(uintptr_t)handle);
    if (json == NULL) {
        return NULL;
    }
    jstring out = new_safe_jstring_utf8(env, json);
    hpk_member_free_string(json);
    return out;
}

JNIEXPORT jint JNICALL
Java_org_hopak_app_jni_HopakNative_memberShedMemory(JNIEnv *env, jobject thiz, jlong handle) {
    (void)env;
    (void)thiz;
    if (handle == 0) {
        return HPK_ERR_NULL_ARGUMENT;
    }
    return (jint)hpk_member_shed_memory((HpkMember *)(uintptr_t)handle);
}

JNIEXPORT jint JNICALL
Java_org_hopak_app_jni_HopakNative_memberStop(JNIEnv *env, jobject thiz, jlong handle) {
    (void)env;
    (void)thiz;
    if (handle == 0) {
        return HPK_ERR_NULL_ARGUMENT;
    }
    return (jint)hpk_member_stop((HpkMember *)(uintptr_t)handle);
}

JNIEXPORT void JNICALL
Java_org_hopak_app_jni_HopakNative_memberDestroy(JNIEnv *env, jobject thiz, jlong handle) {
    (void)env;
    (void)thiz;
    if (handle != 0) {
        hpk_member_destroy((HpkMember *)(uintptr_t)handle);
    }
}

/* Common hopak-admin C ABI JNI bridges (`crates/hopak-admin` via `hopak-ffi`). */

JNIEXPORT jstring JNICALL
Java_org_hopak_app_jni_HopakNative_adminCatalogJson(JNIEnv *env, jobject thiz, jstring perms_csv) {
    (void)thiz;
    if ((*env)->ExceptionCheck(env)) {
        return NULL;
    }
    const char *c_perms = NULL;
    if (perms_csv != NULL) {
        c_perms = (*env)->GetStringUTFChars(env, perms_csv, NULL);
        if (c_perms == NULL) {
            return NULL;
        }
    }
    char *json = hpk_member_admin_catalog_json(c_perms);
    if (perms_csv != NULL && c_perms != NULL) {
        (*env)->ReleaseStringUTFChars(env, perms_csv, c_perms);
    }
    if (json == NULL) {
        return NULL;
    }
    jstring out = new_safe_jstring_utf8(env, json);
    hpk_member_free_string(json);
    return out;
}

JNIEXPORT jstring JNICALL
Java_org_hopak_app_jni_HopakNative_adminParseSnapshotJson(JNIEnv *env, jobject thiz, jstring status_json) {
    (void)thiz;
    if (status_json == NULL || (*env)->ExceptionCheck(env)) {
        return NULL;
    }
    const char *c_status = (*env)->GetStringUTFChars(env, status_json, NULL);
    if (c_status == NULL) {
        return NULL;
    }
    char *json = hpk_member_admin_parse_snapshot_json(c_status);
    (*env)->ReleaseStringUTFChars(env, status_json, c_status);
    if (json == NULL) {
        return NULL;
    }
    jstring out = new_safe_jstring_utf8(env, json);
    hpk_member_free_string(json);
    return out;
}

JNIEXPORT jstring JNICALL
Java_org_hopak_app_jni_HopakNative_adminBuildGraphJson(
    JNIEnv *env,
    jobject thiz,
    jstring status_json,
    jstring perms_csv
) {
    (void)thiz;
    if (status_json == NULL || (*env)->ExceptionCheck(env)) {
        return NULL;
    }
    const char *c_status = (*env)->GetStringUTFChars(env, status_json, NULL);
    if (c_status == NULL) {
        return NULL;
    }
    const char *c_perms = NULL;
    if (perms_csv != NULL) {
        c_perms = (*env)->GetStringUTFChars(env, perms_csv, NULL);
        if (c_perms == NULL) {
            (*env)->ReleaseStringUTFChars(env, status_json, c_status);
            return NULL;
        }
    }
    char *json = hpk_member_admin_build_graph_json(c_status, c_perms);
    if (perms_csv != NULL && c_perms != NULL) {
        (*env)->ReleaseStringUTFChars(env, perms_csv, c_perms);
    }
    (*env)->ReleaseStringUTFChars(env, status_json, c_status);
    if (json == NULL) {
        return NULL;
    }
    jstring out = new_safe_jstring_utf8(env, json);
    hpk_member_free_string(json);
    return out;
}

JNIEXPORT jstring JNICALL
Java_org_hopak_app_jni_HopakNative_adminBuildRequestJson(JNIEnv *env, jobject thiz, jstring op_json) {
    (void)thiz;
    if (op_json == NULL || (*env)->ExceptionCheck(env)) {
        return NULL;
    }
    const char *c_op = (*env)->GetStringUTFChars(env, op_json, NULL);
    if (c_op == NULL) {
        return NULL;
    }
    char *json = hpk_member_admin_build_request_json(c_op);
    (*env)->ReleaseStringUTFChars(env, op_json, c_op);
    if (json == NULL) {
        return NULL;
    }
    jstring out = new_safe_jstring_utf8(env, json);
    hpk_member_free_string(json);
    return out;
}

JNIEXPORT jint JNICALL
Java_org_hopak_app_jni_HopakNative_adminMatchFingerprint(
    JNIEnv *env,
    jobject thiz,
    jstring input,
    jstring expected
) {
    (void)thiz;
    if (input == NULL || expected == NULL || (*env)->ExceptionCheck(env)) {
        return HPK_ERR_NULL_ARGUMENT;
    }
    const char *c_in = (*env)->GetStringUTFChars(env, input, NULL);
    if (c_in == NULL) {
        return HPK_ERR_ALLOCATION;
    }
    const char *c_exp = (*env)->GetStringUTFChars(env, expected, NULL);
    if (c_exp == NULL) {
        (*env)->ReleaseStringUTFChars(env, input, c_in);
        return HPK_ERR_ALLOCATION;
    }
    int32_t rc = hpk_member_admin_match_fingerprint(c_in, c_exp);
    (*env)->ReleaseStringUTFChars(env, expected, c_exp);
    (*env)->ReleaseStringUTFChars(env, input, c_in);
    return (jint)rc;
}
