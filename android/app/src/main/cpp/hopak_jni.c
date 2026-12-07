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
#define FATAL_BUF_CAP 512U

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
 * Writes `*out_len = len`. Returns NULL on NULL input, oversize input, or OOM. */
static char *copy_byte_array_cstr(JNIEnv *env, jbyteArray arr, size_t max_bytes, size_t *out_len) {
    if (arr == NULL) {
        return NULL;
    }
    jsize raw_len = (*env)->GetArrayLength(env, arr);
    if (raw_len < 0 || (size_t)raw_len > max_bytes) {
        return NULL;
    }
    size_t len = (size_t)raw_len;
    char *buf = (char *)malloc(len + 1U);
    if (buf == NULL) {
        return NULL;
    }
    if (len > 0) {
        (*env)->GetByteArrayRegion(env, arr, 0, raw_len, (jbyte *)buf);
        if ((*env)->ExceptionCheck(env)) {
            secure_wipe(buf, len + 1U);
            free(buf);
            return NULL;
        }
    }
    buf[len] = '\0';
    if (out_len != NULL) {
        *out_len = len;
    }
    return buf;
}

static void free_wiped_cstr(char *buf, size_t len) {
    if (buf != NULL) {
        secure_wipe(buf, len + 1U);
        free(buf);
    }
}

static void android_spoke_log_cb(void *ctx, int32_t level, const char *line) {
    (void)ctx;
    const char *safe_line = (line != NULL) ? line : "";
    int prio = ANDROID_LOG_INFO;
    switch (level) {
        case HPK_LOG_FATAL:
            prio = ANDROID_LOG_FATAL;
            pthread_mutex_lock(&g_fatal_mu);
            strncpy(g_fatal_msg, safe_line, FATAL_BUF_CAP - 1U);
            g_fatal_msg[FATAL_BUF_CAP - 1U] = '\0';
            g_has_fatal = 1;
            pthread_mutex_unlock(&g_fatal_mu);
            break;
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
    if (config_utf8 == NULL) {
        return NULL;
    }
    size_t cfg_len = 0;
    /* Allow slightly over 4096 so Rust's own line/length error JSON path can report oversize text. */
    char *cfg = copy_byte_array_cstr(env, config_utf8, MAX_JNI_SECRET_BYTES, &cfg_len);
    if (cfg == NULL) {
        return (*env)->NewStringUTF(
            env, "{\"error\":\"the configuration exceeds maximum buffer size\",\"code\":-2}");
    }
    char *json = hpk_spoke_summary(cfg);
    free_wiped_cstr(cfg, cfg_len);
    if (json == NULL) {
        return NULL;
    }
    jstring out = (*env)->NewStringUTF(env, json);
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
    if (config_utf8 == NULL) {
        return -1; /* HPK_ERR_NULL_ARGUMENT */
    }
    size_t cfg_len = 0;
    char *cfg = copy_byte_array_cstr(env, config_utf8, MAX_JNI_SECRET_BYTES, &cfg_len);
    if (cfg == NULL) {
        return -2; /* HPK_ERR_INVALID_STRING */
    }

    size_t opt_len = 0;
    char *opt = NULL;
    if (options_utf8 != NULL) {
        opt = copy_byte_array_cstr(env, options_utf8, MAX_JNI_SECRET_BYTES, &opt_len);
        if (opt == NULL) {
            free_wiped_cstr(cfg, cfg_len);
            return -13; /* HPK_ERR_INVALID_OPTIONS */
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
    if (endpoint == NULL) {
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
    char *json = hpk_spoke_status();
    if (json == NULL) {
        return NULL;
    }
    jstring out = (*env)->NewStringUTF(env, json);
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
    return (*env)->NewStringUTF(env, copy);
}

JNIEXPORT jstring JNICALL
Java_org_hopak_app_jni_HopakNative_joinTokenSummary(JNIEnv *env, jobject thiz, jbyteArray token_utf8) {
    (void)thiz;
    if (token_utf8 == NULL) {
        return NULL;
    }
    size_t tok_len = 0;
    char *tok = copy_byte_array_cstr(env, token_utf8, MAX_JNI_SECRET_BYTES, &tok_len);
    if (tok == NULL) {
        return (*env)->NewStringUTF(
            env, "{\"ok\":false,\"code\":-3,\"error\":\"join token exceeds maximum length\"}");
    }
    char *json = hpk_member_join_token_summary(tok);
    free_wiped_cstr(tok, tok_len);
    if (json == NULL) {
        return NULL;
    }
    jstring out = (*env)->NewStringUTF(env, json);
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
    if (config_json_utf8 == NULL || out_handle == NULL) {
        return HPK_ERR_NULL_ARGUMENT;
    }
    if ((*env)->GetArrayLength(env, out_handle) < 1) {
        return HPK_ERR_NULL_ARGUMENT;
    }
    jlong zero = 0;
    (*env)->SetLongArrayRegion(env, out_handle, 0, 1, &zero);

    size_t cfg_len = 0;
    char *cfg = copy_byte_array_cstr(env, config_json_utf8, MAX_JNI_SECRET_BYTES, &cfg_len);
    if (cfg == NULL) {
        return HPK_ERR_INPUT_TOO_LONG;
    }

    HpkMember *member = NULL;
    int32_t rc = hpk_member_create(cfg, &member);
    free_wiped_cstr(cfg, cfg_len);

    if (rc == HPK_OK && member != NULL) {
        jlong raw_ptr = (jlong)(uintptr_t)member;
        (*env)->SetLongArrayRegion(env, out_handle, 0, 1, &raw_ptr);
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
    if (handle == 0) {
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
    if (handle == 0) {
        return NULL;
    }
    char *json = hpk_member_status_json((HpkMember *)(uintptr_t)handle);
    if (json == NULL) {
        return NULL;
    }
    jstring out = (*env)->NewStringUTF(env, json);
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
