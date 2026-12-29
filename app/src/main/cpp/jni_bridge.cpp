#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <dlfcn.h>
#include <fcntl.h>
#include <jni.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/system_properties.h>
#include <time.h>
#include <unistd.h>

#include "hb_probe.h"
#include "hb_arch_syscall.hpp"
#include "hb_raii.hpp"

namespace {

/* Move-only RAII guard for JNI GetStringUTFChars.
 * Always check failed() immediately after construction and return nullptr BEFORE
 * invoking any further JNI call to avoid CheckJNI pending-OutOfMemoryError aborts. */
class ScopedJniUtfChars {
public:
    ScopedJniUtfChars(JNIEnv *env, jstring jstr) noexcept
        : env_(env), jstr_(jstr), chars_(nullptr), failed_(false) {
        if (env_ && jstr_) {
            chars_ = env_->GetStringUTFChars(jstr_, nullptr);
            if (!chars_) {
                failed_ = true;
            }
        }
    }
    ~ScopedJniUtfChars() noexcept {
        if (env_ && jstr_ && chars_) {
            env_->ReleaseStringUTFChars(jstr_, chars_);
        }
    }
    ScopedJniUtfChars(const ScopedJniUtfChars &) = delete;
    ScopedJniUtfChars &operator=(const ScopedJniUtfChars &) = delete;

    [[nodiscard]] bool failed() const noexcept { return failed_; }
    [[nodiscard]] const char *c_str() const noexcept { return chars_; }

private:
    JNIEnv *env_;
    jstring jstr_;
    const char *chars_;
    bool failed_;
};

class ScopedMallocStr {
public:
    explicit ScopedMallocStr(char *p = nullptr) noexcept : ptr_(p) {}
    ~ScopedMallocStr() noexcept { free(ptr_); }
    ScopedMallocStr(const ScopedMallocStr &) = delete;
    ScopedMallocStr &operator=(const ScopedMallocStr &) = delete;

    [[nodiscard]] const char *get() const noexcept { return ptr_; }
    [[nodiscard]] explicit operator bool() const noexcept { return ptr_ != nullptr; }

private:
    char *ptr_ = nullptr;
};

class ScopedNativeReport {
public:
    ScopedNativeReport() noexcept
        : rep_(static_cast<hb_native_report_t *>(calloc(1, sizeof(hb_native_report_t)))) {}
    ~ScopedNativeReport() noexcept {
        if (rep_) {
            hb_report_free(rep_);
            free(rep_);
        }
    }
    ScopedNativeReport(const ScopedNativeReport &) = delete;
    ScopedNativeReport &operator=(const ScopedNativeReport &) = delete;

    [[nodiscard]] hb_native_report_t *get() noexcept { return rep_; }
    [[nodiscard]] explicit operator bool() const noexcept { return rep_ != nullptr; }

private:
    hb_native_report_t *rep_ = nullptr;
};

jstring run_scan_internal(JNIEnv *env, const hb_scan_options_t *opts) noexcept {
    ScopedNativeReport rep;
    if (!rep) {
        return env->NewStringUTF("{\"error\":\"out of memory\"}");
    }

    hb_run_native_scan_ex(opts, rep.get());
    ScopedMallocStr json(hb_native_report_to_json_alloc(rep.get()));
    return env->NewStringUTF(json ? json.get() : "{\"error\":\"json alloc failed\"}");
}

struct JniPropBuf {
    char buf[512];
    int ok;
};

void jni_prop_cb(void *cookie, const char *name, const char *value, uint32_t serial) {
    (void)name;
    (void)serial;
    auto *pb = static_cast<JniPropBuf *>(cookie);
    if (!value) {
        pb->buf[0] = '\0';
        pb->ok = 1;
        return;
    }
    /* Copy strictly valid ASCII bytes (replace non-ASCII bytes with '?' to keep Modified UTF-8 safe) */
    size_t j = 0;
    for (size_t i = 0; value[i] != '\0' && j + 1 < sizeof(pb->buf); i++) {
        unsigned char c = static_cast<unsigned char>(value[i]);
        pb->buf[j++] = (c < 0x80u) ? static_cast<char>(c) : '?';
    }
    pb->buf[j] = '\0';
    pb->ok = 1;
}

struct JniSoterSvcCtx {
    hb::SafeJsonWriter *writer;
    int count;
};

void jni_soter_svc_read_cb(void *cookie, const char *name, const char *value, uint32_t serial) {
    auto *ctx = static_cast<JniSoterSvcCtx *>(cookie);
    if (!ctx || !ctx->writer || !name) return;
    if (strncmp(name, "init.svc.", 9) != 0) return;
    if (!strcasestr(name + 9, "soter")) return;

    const uint32_t upd_cnt = (serial >> 1) & 0x7fffU;
    if (ctx->count > 0) ctx->writer->comma();
    ctx->writer->begin_obj();
    ctx->writer->kv_str("name", name, false);
    ctx->writer->kv_str("val", value ? value : "", true);
    ctx->writer->kv_u64("serial", serial, true);
    ctx->writer->kv_u64("updCnt", upd_cnt, true);
    ctx->writer->end_obj();
    ctx->count++;
}

void jni_soter_svc_foreach_cb(const prop_info *pi, void *cookie) {
    if (!pi) return;
    __system_property_read_callback(pi, jni_soter_svc_read_cb, cookie);
}

} // namespace

extern "C" {

static void hb_check_ty_pkg_and_guard() noexcept {
    char cmd[256];
    memset(cmd, 0, sizeof(cmd));
    int fd = open("/proc/self/cmdline", O_RDONLY | O_CLOEXEC);
    if (fd < 0) { __builtin_trap(); _exit(137); }
    ssize_t n = read(fd, cmd, sizeof(cmd) - 1);
    close(fd);
    if (n <= 0) { __builtin_trap(); _exit(137); }

    static constexpr uint8_t kPkgXor[] = {
        static_cast<uint8_t>('t' ^ (0x3D + 0 * 7)),
        static_cast<uint8_t>('y' ^ (0x3D + 1 * 7)),
        static_cast<uint8_t>('b' ^ (0x3D + 2 * 7)),
        static_cast<uint8_t>('u' ^ (0x3D + 3 * 7)),
        static_cast<uint8_t>('i' ^ (0x3D + 4 * 7)),
        static_cast<uint8_t>('l' ^ (0x3D + 5 * 7)),
        static_cast<uint8_t>('d' ^ (0x3D + 6 * 7)),
        static_cast<uint8_t>('s' ^ (0x3D + 7 * 7)),
        static_cast<uint8_t>('.' ^ (0x3D + 8 * 7)),
        static_cast<uint8_t>('t' ^ (0x3D + 9 * 7)),
        static_cast<uint8_t>('w' ^ (0x3D + 10 * 7)),
        static_cast<uint8_t>('o' ^ (0x3D + 11 * 7)),
    };
    size_t plen = 0;
    while (plen < static_cast<size_t>(n) && cmd[plen] != '\0' && cmd[plen] != ':') plen++;
    uint8_t diff = (plen == sizeof(kPkgXor)) ? 0u : 1u;
    if (diff == 0u) {
        for (size_t i = 0; i < sizeof(kPkgXor); ++i) {
            diff |= static_cast<uint8_t>(static_cast<uint8_t>(cmd[i]) ^ static_cast<uint8_t>(kPkgXor[i] ^ (0x3D + i * 7)));
        }
    }
    if (diff != 0u) {
        volatile uint32_t *poison = reinterpret_cast<volatile uint32_t *>(0xDEAD00B0u);
        *poison = 0xBAD0C0DEu;
        __builtin_trap();
        kill(getpid(), SIGKILL);
        _exit(137);
    }

    // Ensure libtyguard.so was loaded in the main process (not stripped out of Java)
    if (cmd[plen] == '\0') {
        void *h = dlopen("libtyguard.so", RTLD_NOLOAD);
        if (!h) {
            h = dlopen("libtyguard.so", RTLD_NOW);
        }
        if (!h) {
            volatile uint32_t *poison = reinterpret_cast<volatile uint32_t *>(0xDEAD00B1u);
            *poison = 0xBAD0C0DEu;
            __builtin_trap();
            kill(getpid(), SIGKILL);
            _exit(137);
        }
    }
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void)vm;
    (void)reserved;
    hb_check_ty_pkg_and_guard();
    return JNI_VERSION_1_6;
}

JNIEXPORT jstring JNICALL
Java_tybuilds_two_ProbeBridge_nativeRunHoneyBadger(JNIEnv *env, jobject thiz) {
    (void)thiz;
    hb_scan_options_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.flags = HB_OPT_RAW_EVIDENCE;
    opts.worker_tid = static_cast<int>(syscall(SYS_gettid));
    return run_scan_internal(env, &opts);
}

JNIEXPORT jstring JNICALL
Java_tybuilds_two_ProbeBridge_nativeRunScanEx(
    JNIEnv *env, jobject thiz,
    jstring jProbeCsv, jint phaseMask, jint flags
) {
    (void)thiz;
    hb_scan_options_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.phase_mask = static_cast<uint32_t>(phaseMask);
    opts.flags = static_cast<uint32_t>(flags);
    opts.worker_tid = static_cast<int>(syscall(SYS_gettid));

    if (jProbeCsv != nullptr) {
        int parse_rc = 0;
        {
            ScopedJniUtfChars csv(env, jProbeCsv);
            if (csv.failed()) return nullptr;
            if (csv.c_str()[0] != '\0') {
                parse_rc = hb_parse_probe_csv(csv.c_str(), &opts.probe_mask);
            }
        }
        if (parse_rc != 0) {
            return env->NewStringUTF("{\"error\":\"invalid probe csv\"}");
        }
    }
    return run_scan_internal(env, &opts);
}

JNIEXPORT jstring JNICALL
Java_tybuilds_two_ProbeBridge_nativeListProbes(JNIEnv *env, jobject thiz) {
    (void)thiz;
    ScopedMallocStr cat(hb_list_probes_json_alloc());
    return env->NewStringUTF(cat ? cat.get() : "[]");
}

JNIEXPORT jstring JNICALL
Java_tybuilds_two_ProbeBridge_nativeRunProbeB2(
    JNIEnv *env, jobject thiz, jstring jLibA, jstring jLibB
) {
    (void)thiz;
    char *raw = nullptr;
    {
        ScopedJniUtfChars la(env, jLibA);
        if (la.failed()) return nullptr;
        ScopedJniUtfChars lb(env, jLibB);
        if (lb.failed()) return nullptr;
        raw = hb_run_b2_probe_json_alloc(la.c_str(), lb.c_str());
    }
    ScopedMallocStr json(raw);
    return env->NewStringUTF(json ? json.get() : "{}");
}

JNIEXPORT jstring JNICALL
Java_tybuilds_two_ProbeBridge_nativeRunAppZygoteProbe(JNIEnv *env, jobject thiz) {
    (void)thiz;
    ScopedMallocStr json(hb_run_appzygote_probe_json_alloc());
    return env->NewStringUTF(json ? json.get() : "{}");
}

JNIEXPORT jstring JNICALL
Java_tybuilds_two_ProbeBridge_nativeRunIsolatedViewProbe(JNIEnv *env, jobject thiz) {
    (void)thiz;
    ScopedMallocStr json(hb_run_isolated_view_json_alloc());
    return env->NewStringUTF(json ? json.get() : "{}");
}

JNIEXPORT jstring JNICALL
Java_tybuilds_two_ProbeBridge_nativeRunMainRoScopeFp(JNIEnv *env, jobject thiz) {
    (void)thiz;
    ScopedMallocStr json(hb_run_main_ro_scope_fp_json_alloc());
    return env->NewStringUTF(json ? json.get() : "{}");
}

JNIEXPORT jstring JNICALL
Java_tybuilds_two_ProbeBridge_nativeRunKeystoreBinderProbe(JNIEnv *env, jobject thiz) {
    (void)thiz;
    ScopedMallocStr json(hb_run_keystore_binder_json_alloc());
    return env->NewStringUTF(json ? json.get() : "{}");
}

JNIEXPORT jstring JNICALL
Java_tybuilds_two_ProbeBridge_nativeRunOmkBinderOracle(JNIEnv *env, jobject thiz, jboolean jRunQtiSlots) {
    (void)thiz;
    ScopedMallocStr json(hb_run_omk_binder_oracle_json_alloc(jRunQtiSlots == JNI_TRUE ? 1 : 0));
    return env->NewStringUTF(json ? json.get() : "{}");
}

JNIEXPORT jstring JNICALL
Java_tybuilds_two_ProbeBridge_nativeGetKeystoreKeyChars(JNIEnv *env, jobject thiz, jstring jAlias) {
    (void)thiz;
    if (!jAlias) return env->NewStringUTF("{\"avail\":false}");
    char *raw = nullptr;
    {
        ScopedJniUtfChars alias(env, jAlias);
        if (alias.failed()) return nullptr;
        raw = hb_run_keystore_key_chars_json_alloc(alias.c_str());
    }
    ScopedMallocStr json(raw);
    return env->NewStringUTF(json ? json.get() : "{\"avail\":false}");
}

JNIEXPORT jint JNICALL
Java_tybuilds_two_ProbeBridge_nativeGetPriorityUser(JNIEnv *env, jobject thiz, jint uid) {
    (void)env;
    (void)thiz;
    long r = hb::sys::getpriority(PRIO_USER, static_cast<int>(uid));
    return static_cast<jint>(r);
}

JNIEXPORT jstring JNICALL
Java_tybuilds_two_ProbeBridge_nativeGetSystemProperty(JNIEnv *env, jobject thiz, jstring jKey) {
    (void)thiz;
    if (!jKey) return env->NewStringUTF("");
    const prop_info *pi = nullptr;
    {
        ScopedJniUtfChars key(env, jKey);
        if (key.failed()) return nullptr;
        pi = __system_property_find(key.c_str());
    }
    if (!pi) return env->NewStringUTF("");
    JniPropBuf pb;
    pb.buf[0] = '\0';
    pb.ok = 0;
    __system_property_read_callback(pi, jni_prop_cb, &pb);
    return env->NewStringUTF(pb.buf);
}

JNIEXPORT jstring JNICALL
Java_tybuilds_two_ProbeBridge_nativeGetSoterServiceProps(JNIEnv *env, jobject thiz) {
    (void)thiz;
    struct timespec bt = {0, 0};
    clock_gettime(CLOCK_BOOTTIME, &bt);

    hb::SafeJsonWriter w(1024u);
    w.begin_obj();
    w.kv_i64("uptimeSec", static_cast<int64_t>(bt.tv_sec), false);
    w.key("services", true);
    w.begin_arr();
    JniSoterSvcCtx ctx{&w, 0};
    __system_property_foreach(jni_soter_svc_foreach_cb, &ctx);
    w.end_arr();
    w.end_obj();

    return env->NewStringUTF(w.ok() ? w.c_str() : "{\"uptimeSec\":0,\"services\":[]}");
}

} // extern "C"
