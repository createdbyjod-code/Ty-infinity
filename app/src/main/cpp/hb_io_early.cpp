#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <jni.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "hb_arch_syscall.hpp"
#include "hb_raii.hpp"

#ifndef AT_FDCWD
#define AT_FDCWD -100
#endif

namespace {

struct IoAcct {
    int ok;
    int err;
    long raw_bytes;
    int64_t rchar;
    int64_t wchar;
    int64_t syscr;
    int64_t syscw;
    int64_t read_bytes;
    int64_t write_bytes;
    int64_t cancelled_write_bytes;
};

/* Linux kernel struct linux_dirent64 fixed header field offsets (ABI invariant across all Linux arches) */
constexpr size_t kDirentRecLenOff = 16u;
constexpr size_t kDirentNameOff   = 19u;

bool decode_dirent64_name(const hb::CheckedSpan &span, size_t pos,
                          uint16_t *out_reclen, char *out_name, size_t name_cap) noexcept {
    uint16_t reclen = 0;
    if (!span.read<uint16_t>(pos + kDirentRecLenOff, &reclen)) return false;
    if (reclen < kDirentNameOff + 1u || !span.in_bounds(pos, reclen)) return false;
    size_t max_name = static_cast<size_t>(reclen) - kDirentNameOff;
    const char *raw_name = reinterpret_cast<const char *>(span.data() + pos + kDirentNameOff);
    size_t nlen = strnlen(raw_name, max_name);
    if (nlen >= max_name) return false; /* Missing NUL terminator inside reclen */
    if (out_name && name_cap > 0) {
        size_t copy_n = (nlen < name_cap - 1u) ? nlen : (name_cap - 1u);
        memcpy(out_name, raw_name, copy_n);
        out_name[copy_n] = '\0';
    }
    if (out_reclen) *out_reclen = reclen;
    return true;
}

/* Thread-safe PR_SET_DUMPABLE refcounted guard (eliminates race between concurrent
 * /proc/self/task/<tid>/io readers on release APKs where PR_GET_DUMPABLE == 0). */
pthread_mutex_t g_dumpable_mu = PTHREAD_MUTEX_INITIALIZER;
int g_dumpable_refcount = 0;
int g_dumpable_orig = -1;

class ScopedDumpableGuard {
public:
    ScopedDumpableGuard() noexcept {
        pthread_mutex_lock(&g_dumpable_mu);
        if (g_dumpable_refcount == 0) {
            int prev = prctl(PR_GET_DUMPABLE, 0, 0, 0, 0);
            g_dumpable_orig = prev;
            if (prev == 0) {
                (void)prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);
            }
        }
        g_dumpable_refcount++;
        active_ = true;
        pthread_mutex_unlock(&g_dumpable_mu);
    }

    ~ScopedDumpableGuard() noexcept {
        if (!active_) return;
        pthread_mutex_lock(&g_dumpable_mu);
        if (g_dumpable_refcount > 0) {
            g_dumpable_refcount--;
            if (g_dumpable_refcount == 0) {
                if (g_dumpable_orig == 0) {
                    (void)prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
                }
                g_dumpable_orig = -1;
            }
        }
        pthread_mutex_unlock(&g_dumpable_mu);
    }

    ScopedDumpableGuard(const ScopedDumpableGuard &) = delete;
    ScopedDumpableGuard &operator=(const ScopedDumpableGuard &) = delete;

private:
    bool active_ = false;
};

int parse_io_buf(const char *buf, IoAcct *out) noexcept {
    int found = 0;
    const char *p = buf;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? static_cast<size_t>(nl - p) : strlen(p);
        char line[96];
        if (len >= sizeof(line)) len = sizeof(line) - 1;
        memcpy(line, p, len);
        line[len] = '\0';

        long long v = 0;
        if (sscanf(line, "rchar: %lld", &v) == 1) { out->rchar = v; found++; }
        else if (sscanf(line, "wchar: %lld", &v) == 1) { out->wchar = v; found++; }
        else if (sscanf(line, "syscr: %lld", &v) == 1) { out->syscr = v; found++; }
        else if (sscanf(line, "syscw: %lld", &v) == 1) { out->syscw = v; found++; }
        else if (sscanf(line, "read_bytes: %lld", &v) == 1) { out->read_bytes = v; found++; }
        else if (sscanf(line, "write_bytes: %lld", &v) == 1) { out->write_bytes = v; found++; }
        else if (sscanf(line, "cancelled_write_bytes: %lld", &v) == 1) { out->cancelled_write_bytes = v; found++; }

        if (!nl) break;
        p = nl + 1;
    }
    return (found >= 4) ? 0 : -1;
}

int raw_read_io_file(const char *path, IoAcct *out) noexcept {
    memset(out, 0, sizeof(*out));
    long fd_rc = hb::sys::openat(AT_FDCWD, path, O_RDONLY | O_CLOEXEC, 0);
    if (fd_rc < 0) {
        out->err = static_cast<int>(-fd_rc);
        return -1;
    }
    hb::ScopedFd fd(static_cast<int>(fd_rc));
    char buf[512];
    long nr = 0;
    do {
        nr = hb::sys::read(fd.get(), buf, sizeof(buf) - 1);
    } while (nr == -EINTR);
    if (nr <= 0) {
        out->err = (nr < 0) ? static_cast<int>(-nr) : EIO;
        return -1;
    }
    buf[nr] = '\0';
    out->raw_bytes = nr;
    if (parse_io_buf(buf, out) == 0) {
        out->ok = 1;
        return 0;
    }
    out->err = EINVAL;
    return -1;
}

int raw_read_small(const char *path, char *buf, size_t cap) noexcept {
    if (!buf || cap < 2) return -1;
    buf[0] = '\0';
    long fd_rc = hb::sys::openat(AT_FDCWD, path, O_RDONLY | O_CLOEXEC, 0);
    if (fd_rc < 0) return -1;
    hb::ScopedFd fd(static_cast<int>(fd_rc));
    size_t got = 0;
    while (got < cap - 1u) {
        long nr = hb::sys::read(fd.get(), buf + got, (cap - 1u) - got);
        if (nr == -EINTR) continue;
        if (nr < 0) {
            if (got == 0) return -1;
            break;
        }
        if (nr == 0) break;
        got += static_cast<size_t>(nr);
    }
    buf[got] = '\0';
    return static_cast<int>(got);
}

/* Process-lifetime early JSON snapshot (trivially zero-initialized POD; zero __cxa_atexit). */
char *g_early_json_ptr = nullptr;

/*
 * Executed IMMEDIATELY when System.loadLibrary("hb_io_early") runs inside
 * HbAppComponentFactory.instantiateClassLoader() — before ContentProvider,
 * Application.onCreate(), Resources, or Service.onCreate()!
 * Captures all I/O counters via raw syscalls + stack buffers BEFORE any heap allocation.
 */
__attribute__((constructor))
void hb_io_early_ctor(void) {
    const int pid = static_cast<int>(getpid());
    const int tid = static_cast<int>(syscall(SYS_gettid));
    const int uid = static_cast<int>(getuid());

    char main_io_path[64], cur_io_path[64];
    snprintf(main_io_path, sizeof(main_io_path), "/proc/self/task/%d/io", pid);
    snprintf(cur_io_path, sizeof(cur_io_path), "/proc/self/task/%d/io", tid);

    IoAcct main_init{};
    IoAcct other_sum{};
    IoAcct self_before{};
    IoAcct whole{};
    int live_threads = 0;
    int other_read_ok = 0, other_read_fail = 0;
    int sb_ok = 0, wh_ok = 0;

    {
        /* Temporarily ensure PR_SET_DUMPABLE=1 on release APKs (zero syscr/syscw impact!) */
        ScopedDumpableGuard dump_guard;

        /* 1. Capture pure main-thread ioac FIRST before any of our own /proc reads */
        (void)raw_read_io_file(main_io_path, &main_init);

        /* 2. Exact dead-thread ghost I/O conservation law (Scheme B: signal->ioac)
         * Read all OTHER live threads first, then read self_before immediately before /proc/self/io.
         * Because fs/read_write.c increments syscr/rchar AFTER vfs_read returns,
         * whole == signal->ioac + other_sum + (self_before + {syscr:1, rchar:n_self_before})! */
        long tdfd_rc = hb::sys::openat(AT_FDCWD, "/proc/self/task",
                                       O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
        if (tdfd_rc >= 0) {
            hb::ScopedFd tdfd(static_cast<int>(tdfd_rc));
            uint8_t dbuf[4096];
            for (;;) {
                long nr = hb::sys::getdents64(tdfd.get(), dbuf, sizeof(dbuf));
                if (nr <= 0) break;
                hb::CheckedSpan span(dbuf, static_cast<size_t>(nr));
                size_t pos = 0;
                while (pos < span.size()) {
                    uint16_t reclen = 0;
                    char dname[64];
                    if (!decode_dirent64_name(span, pos, &reclen, dname, sizeof(dname))) break;
                    pos += reclen;
                    if (dname[0] < '0' || dname[0] > '9') continue;
                    int t = atoi(dname);
                    if (t <= 0) continue;
                    live_threads++;
                    if (t == tid) continue;
                    char tp[64];
                    snprintf(tp, sizeof(tp), "/proc/self/task/%d/io", t);
                    IoAcct ti{};
                    if (raw_read_io_file(tp, &ti) == 0) {
                        other_read_ok++;
                        other_sum.rchar += ti.rchar;
                        other_sum.wchar += ti.wchar;
                        other_sum.syscr += ti.syscr;
                        other_sum.syscw += ti.syscw;
                        other_sum.read_bytes += ti.read_bytes;
                        other_sum.write_bytes += ti.write_bytes;
                        other_sum.cancelled_write_bytes += ti.cancelled_write_bytes;
                    } else {
                        other_read_fail++;
                    }
                }
            }
        }

        sb_ok = (raw_read_io_file(cur_io_path, &self_before) == 0) ? 1 : 0;
        wh_ok = (raw_read_io_file("/proc/self/io", &whole) == 0) ? 1 : 0;
    }

    const int ghost_valid = (sb_ok && wh_ok && other_read_fail == 0) ? 1 : 0;
    int64_t ghost_syscr = 0, ghost_syscw = 0, ghost_rchar = 0, ghost_wchar = 0;
    int64_t ghost_rbytes = 0, ghost_wbytes = 0;
    if (ghost_valid) {
        ghost_syscr  = whole.syscr - other_sum.syscr - (self_before.syscr + 1);
        ghost_rchar  = whole.rchar - other_sum.rchar - (self_before.rchar + self_before.raw_bytes);
        ghost_syscw  = whole.syscw - other_sum.syscw - self_before.syscw;
        ghost_wchar  = whole.wchar - other_sum.wchar - self_before.wchar;
        ghost_rbytes = whole.read_bytes - other_sum.read_bytes - self_before.read_bytes;
        ghost_wbytes = whole.write_bytes - other_sum.write_bytes - self_before.write_bytes;
    }

    /* 3. Scheme D auxiliary unerasable kernel counters (read AFTER io snapshot is frozen!) */
    int64_t ppid = -1, threads_status = -1, seccomp = -1;
    int64_t vol_ctx = -1, nonvol_ctx = -1;
    char st_path[64], st_buf[4096];
    snprintf(st_path, sizeof(st_path), "/proc/self/task/%d/status", pid);
    if (raw_read_small(st_path, st_buf, sizeof(st_buf)) > 0) {
        char *line = st_buf;
        while (line && *line) {
            char *nl = strchr(line, '\n');
            if (nl) *nl = '\0';
            if (strncmp(line, "PPid:", 5) == 0) ppid = atoll(line + 5);
            else if (strncmp(line, "Threads:", 8) == 0) threads_status = atoll(line + 8);
            else if (strncmp(line, "Seccomp:", 8) == 0) seccomp = atoll(line + 8);
            else if (strncmp(line, "voluntary_ctxt_switches:", 24) == 0) vol_ctx = atoll(line + 24);
            else if (strncmp(line, "nonvoluntary_ctxt_switches:", 27) == 0) nonvol_ctx = atoll(line + 27);
            line = nl ? (nl + 1) : nullptr;
        }
    }

    unsigned long long minflt = 0, cminflt = 0, majflt = 0, cmajflt = 0, starttime = 0;
    char stat_buf[1024];
    if (raw_read_small("/proc/self/stat", stat_buf, sizeof(stat_buf)) > 0) {
        char *rp = strrchr(stat_buf, ')');
        if (rp && rp[1] == ' ') {
            /* Fields after ") ": state(3), ppid(4)..tpgid(8), flags(9), minflt(10)..cmajflt(13),
             * utime(14), stime(15), cutime(16)..itrealvalue(21), starttime(22).
             * All numeric fields use 64-bit %lld/%llu for ARM32/ARM64/x86_64 parity. */
            char state = 0;
            (void)sscanf(
                rp + 2,
                "%c %*lld %*lld %*lld %*lld %*lld %*llu %llu %llu %llu %llu %*llu %*llu %*lld %*lld %*lld %*lld %*lld %*lld %llu",
                &state, &minflt, &cminflt, &majflt, &cmajflt, &starttime
            );
        }
    }

    int open_fds = 0, max_fd = -1;
    long fdfd_rc = hb::sys::openat(AT_FDCWD, "/proc/self/fd",
                                   O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (fdfd_rc >= 0) {
        hb::ScopedFd fdfd(static_cast<int>(fdfd_rc));
        uint8_t dbuf[4096];
        for (;;) {
            long nr = hb::sys::getdents64(fdfd.get(), dbuf, sizeof(dbuf));
            if (nr <= 0) break;
            hb::CheckedSpan span(dbuf, static_cast<size_t>(nr));
            size_t pos = 0;
            while (pos < span.size()) {
                uint16_t reclen = 0;
                char dname[64];
                if (!decode_dirent64_name(span, pos, &reclen, dname, sizeof(dname))) break;
                pos += reclen;
                if (dname[0] < '0' || dname[0] > '9') continue;
                int n = atoi(dname);
                if (n == fdfd.get()) continue;
                open_fds++;
                if (n > max_fd) max_fd = n;
            }
        }
    }
    const int fd_holes = (max_fd >= 0 && max_fd + 1 >= open_fds) ? (max_fd + 1 - open_fds) : 0;

    char se_ctx[128] = "";
    int cl = raw_read_small("/proc/self/attr/current", se_ctx, sizeof(se_ctx));
    while (cl > 0 && (se_ctx[cl - 1] == '\n' || se_ctx[cl - 1] == '\0')) se_ctx[--cl] = '\0';

    char cmd_buf[160] = "";
    int cmd_len = 0;
    if (raw_read_small("/proc/self/cmdline", cmd_buf, sizeof(cmd_buf)) > 0) {
        cmd_len = static_cast<int>(strlen(cmd_buf));
    }

    const int64_t ipc_rchar = main_init.rchar - main_init.read_bytes;
    const int64_t ipc_wchar = main_init.wchar - main_init.write_bytes;

    hb::SafeJsonWriter w(1024u);
    w.begin_obj();
    w.kv_i64("pid", pid, false);
    w.kv_i64("tid", tid, true);
    w.kv_i64("uid", uid, true);
    w.kv_i64("ppid", ppid, true);
    w.kv_i64("seccomp", seccomp, true);
    w.kv_i64("procNameLen", cmd_len, true);
    w.kv_str("ctx", se_ctx, true);
    w.kv_bool("mainOk", main_init.ok != 0, true);
    w.kv_i64("mainErr", main_init.err, true);

    w.key("main", true);
    w.begin_obj();
    w.kv_i64("syscr", main_init.syscr, false);
    w.kv_i64("syscw", main_init.syscw, true);
    w.kv_i64("rchar", main_init.rchar, true);
    w.kv_i64("wchar", main_init.wchar, true);
    w.kv_i64("readBytes", main_init.read_bytes, true);
    w.kv_i64("writeBytes", main_init.write_bytes, true);
    w.kv_i64("ipcRchar", ipc_rchar, true);
    w.kv_i64("ipcWchar", ipc_wchar, true);
    w.end_obj();

    w.key("whole", true);
    w.begin_obj();
    w.kv_bool("ok", wh_ok != 0, false);
    w.kv_i64("syscr", whole.syscr, true);
    w.kv_i64("syscw", whole.syscw, true);
    w.kv_i64("rchar", whole.rchar, true);
    w.kv_i64("wchar", whole.wchar, true);
    w.end_obj();

    w.key("otherSum", true);
    w.begin_obj();
    w.kv_i64("count", other_read_ok, false);
    w.kv_i64("fail", other_read_fail, true);
    w.kv_i64("syscr", other_sum.syscr, true);
    w.kv_i64("syscw", other_sum.syscw, true);
    w.kv_i64("rchar", other_sum.rchar, true);
    w.kv_i64("wchar", other_sum.wchar, true);
    w.end_obj();

    w.key("ghost", true);
    w.begin_obj();
    w.kv_bool("valid", ghost_valid != 0, false);
    w.kv_i64("syscr", ghost_syscr, true);
    w.kv_i64("syscw", ghost_syscw, true);
    w.kv_i64("rchar", ghost_rchar, true);
    w.kv_i64("wchar", ghost_wchar, true);
    w.kv_i64("readBytes", ghost_rbytes, true);
    w.kv_i64("writeBytes", ghost_wbytes, true);
    w.end_obj();

    w.key("aux", true);
    w.begin_obj();
    w.kv_i64("liveThreads", live_threads, false);
    w.kv_i64("statusThreads", threads_status, true);
    w.kv_i64("volCtx", vol_ctx, true);
    w.kv_i64("nonvolCtx", nonvol_ctx, true);
    w.kv_u64("minflt", minflt, true);
    w.kv_u64("majflt", majflt, true);
    w.kv_i64("openFds", open_fds, true);
    w.kv_i64("maxFd", max_fd, true);
    w.kv_i64("fdHoles", fd_holes, true);
    w.kv_u64("startTick", starttime, true);
    w.end_obj();

    w.end_obj();

    char *published = w.release_c_str();
    __atomic_store_n(&g_early_json_ptr, published, __ATOMIC_RELEASE);
}

/* ============================================================================
 * Scheme C: In-Process Pure-ioctl Binder Channel Zero-Delta Self-Calibration
 * Linux binder_ioctl() NEVER calls vfs_read()/vfs_write(), so wrapping a warmed
 * AIBinder_transact(IKeystoreService.getInterfaceVersion) with raw reads of
 * /proc/self/task/<cur_tid>/io MUST show extra_syscr == 0, extra_syscw == 0,
 * extra_wchar == 0 across ALL stock OEMs (0% OEM startup baseline coupling!).
 * ============================================================================ */
struct AIBinder;
struct AIBinder_Class;
struct AParcel;
using binder_status_t = int32_t;
using transaction_code_t = uint32_t; /* Matches NDK <android/binder_ibinder.h> */
using binder_flags_t = uint32_t;

using fn_check_svc_t  = AIBinder *(*)(const char *);
using fn_dec_strong_t = void (*)(AIBinder *);
using fn_cls_def_t    = AIBinder_Class *(*)(
    const char *, void *(*)(void *), void (*)(void *),
    binder_status_t (*)(AIBinder *, transaction_code_t, const AParcel *, AParcel *));
using fn_get_cls_t    = const AIBinder_Class *(*)(AIBinder *);
using fn_assoc_t      = bool (*)(AIBinder *, const AIBinder_Class *);
using fn_prep_tx_t    = binder_status_t (*)(AIBinder *, AParcel **);
using fn_transact_t   = binder_status_t (*)(AIBinder *, transaction_code_t, AParcel **, AParcel **, binder_flags_t);
using fn_parcel_del_t = void (*)(AParcel *);
using fn_read_i32_t   = binder_status_t (*)(const AParcel *, int32_t *);

void *early_dummy_on_create(void *a) { return a; }
void early_dummy_on_destroy(void *u) { (void)u; }
binder_status_t early_dummy_on_tx(AIBinder *b, transaction_code_t c, const AParcel *in, AParcel *out) {
    (void)b;
    (void)c;
    (void)in;
    (void)out;
    return -38;
}

/* Process-lifetime libbinder_ndk.so + AIBinder_Class singleton initialized once via pthread_once
 * (fixes repeated dlopen refcount leak and g_ks_cls data race; zero __cxa_atexit). */
struct BinderNdkApi {
    void *handle;
    fn_check_svc_t check_svc;
    fn_dec_strong_t dec_strong;
    fn_cls_def_t cls_def;
    fn_get_cls_t get_cls;
    fn_assoc_t assoc;
    fn_prep_tx_t prep_tx;
    fn_transact_t transact;
    fn_parcel_del_t parcel_del;
    fn_read_i32_t read_i32;
    AIBinder_Class *ks_cls;
    int ready;
    const char *err_msg;
};

pthread_once_t g_binder_once = PTHREAD_ONCE_INIT;
BinderNdkApi g_binder_api = {};

void init_binder_ndk_once(void) {
    hb::ScopedDlHandle lib(dlopen("libbinder_ndk.so", RTLD_NOW | RTLD_LOCAL));
    if (!lib) {
        g_binder_api.err_msg = "dlopen libbinder_ndk failed";
        return;
    }
    g_binder_api.check_svc  = reinterpret_cast<fn_check_svc_t>(dlsym(lib.get(), "AServiceManager_checkService"));
    g_binder_api.dec_strong = reinterpret_cast<fn_dec_strong_t>(dlsym(lib.get(), "AIBinder_decStrong"));
    g_binder_api.cls_def    = reinterpret_cast<fn_cls_def_t>(dlsym(lib.get(), "AIBinder_Class_define"));
    g_binder_api.get_cls    = reinterpret_cast<fn_get_cls_t>(dlsym(lib.get(), "AIBinder_getClass"));
    g_binder_api.assoc      = reinterpret_cast<fn_assoc_t>(dlsym(lib.get(), "AIBinder_associateClass"));
    g_binder_api.prep_tx    = reinterpret_cast<fn_prep_tx_t>(dlsym(lib.get(), "AIBinder_prepareTransaction"));
    g_binder_api.transact   = reinterpret_cast<fn_transact_t>(dlsym(lib.get(), "AIBinder_transact"));
    g_binder_api.parcel_del = reinterpret_cast<fn_parcel_del_t>(dlsym(lib.get(), "AParcel_delete"));
    g_binder_api.read_i32   = reinterpret_cast<fn_read_i32_t>(dlsym(lib.get(), "AParcel_readInt32"));
    if (!g_binder_api.check_svc || !g_binder_api.dec_strong || !g_binder_api.cls_def ||
        !g_binder_api.assoc || !g_binder_api.prep_tx || !g_binder_api.transact ||
        !g_binder_api.parcel_del || !g_binder_api.read_i32) {
        g_binder_api.err_msg = "dlsym missing";
        return;
    }
    g_binder_api.ks_cls = g_binder_api.cls_def(
        "android.system.keystore2.IKeystoreService",
        early_dummy_on_create, early_dummy_on_destroy, early_dummy_on_tx
    );
    if (!g_binder_api.ks_cls) {
        g_binder_api.err_msg = "AIBinder_Class_define failed";
        return;
    }
    g_binder_api.handle = lib.release();
    g_binder_api.ready = 1;
}

int run_single_ks_ver_tx(const BinderNdkApi *api, AIBinder *svc, int32_t *out_ver) noexcept {
    AParcel *in_raw = nullptr;
    hb::ScopedAParcel<AParcel> out(api->parcel_del);
    binder_status_t st = api->prep_tx(svc, &in_raw);
    if (st != 0 || !in_raw) {
        if (in_raw) api->parcel_del(in_raw);
        return (st != 0) ? static_cast<int>(st) : -1;
    }
    /* AIBinder_transact takes ownership of in_raw; ScopedAParcel frees out automatically. */
    st = api->transact(svc, 0x00ffffffu, &in_raw, out.addr(), 0u);
    if (st == 0 && out) {
        int32_t exc = 0, ver = -1;
        (void)api->read_i32(out.get(), &exc);
        if (exc == 0 && api->read_i32(out.get(), &ver) == 0 && out_ver) {
            *out_ver = ver;
        }
    }
    return static_cast<int>(st);
}

jstring make_unavail_json(JNIEnv *env, const char *err) noexcept {
    hb::SafeJsonWriter w(128u);
    w.begin_obj();
    w.kv_bool("avail", false, false);
    w.kv_str("err", err ? err : "unavailable", true);
    w.end_obj();
    return env->NewStringUTF(w.ok() ? w.c_str() : "{\"avail\":false}");
}

} // namespace

extern "C" {

JNIEXPORT jstring JNICALL
Java_com_scdetector_app_EarlyIoBridge_nativeGetEarlyIoJson(JNIEnv *env, jobject thiz) {
    (void)thiz;
    const char *json = __atomic_load_n(&g_early_json_ptr, __ATOMIC_ACQUIRE);
    return env->NewStringUTF(json ? json : "{}");
}

JNIEXPORT jstring JNICALL
Java_com_scdetector_app_EarlyIoBridge_nativeRunBinderIoctlSelfCheck(JNIEnv *env, jobject thiz) {
    (void)thiz;
    const int tid = static_cast<int>(syscall(SYS_gettid));
    char io_path[64];
    snprintf(io_path, sizeof(io_path), "/proc/self/task/%d/io", tid);

    (void)pthread_once(&g_binder_once, init_binder_ndk_once);
    if (!g_binder_api.ready) {
        return make_unavail_json(env, g_binder_api.err_msg ? g_binder_api.err_msg : "binder init failed");
    }

    hb::ScopedAIBinder<AIBinder> svc(
        g_binder_api.check_svc("android.system.keystore2.IKeystoreService/default"),
        g_binder_api.dec_strong
    );
    if (!svc) {
        return make_unavail_json(env, "keystore2 service unavailable");
    }
    /* AUD-08: Only call associateClass when AIBinder_getClass(svc) == nullptr so we do not
     * collide with libhbprobe.so's already-associated ABpBinder class for keystore2. */
    const AIBinder_Class *existing_cls = g_binder_api.get_cls ? g_binder_api.get_cls(svc.get()) : nullptr;
    if (existing_cls == nullptr) {
        if (!g_binder_api.assoc(svc.get(), g_binder_api.ks_cls)) {
            return make_unavail_json(env, "keystore2 service unavailable");
        }
    }

    /* Warm up 1 transaction so binder mmap & service proxy are settled */
    int32_t ver = -1;
    const int warm_st = run_single_ks_ver_tx(&g_binder_api, svc.get(), &ver);

    bool cal_ok = false;
    bool trial_ok[2] = { false, false };
    int64_t cal_syscr = 0, cal_syscw = 0, cal_rchar = 0, cal_wchar = 0;
    int tx_st[2] = { -1, -1 };
    int64_t ex_syscr[2] = { 0, 0 }, ex_syscw[2] = { 0, 0 };
    int64_t ex_rchar[2] = { 0, 0 }, ex_wchar[2] = { 0, 0 };

    {
        ScopedDumpableGuard dump_guard;

        /* Self-calibration: 2 consecutive reads of /proc/self/task/<tid>/io with NO binder tx */
        IoAcct c0{}, c1{};
        const bool r0_ok = (raw_read_io_file(io_path, &c0) == 0);
        const bool r1_ok = r0_ok && (raw_read_io_file(io_path, &c1) == 0);
        cal_ok = (r0_ok && r1_ok);
        if (cal_ok) {
            cal_syscr = c1.syscr - c0.syscr;
            cal_syscw = c1.syscw - c0.syscw;
            cal_rchar = c1.rchar - c0.rchar;
            cal_wchar = c1.wchar - c0.wchar;

            /* 2 consecutive trials wrapping AIBinder_transact(getInterfaceVersion) */
            for (int t = 0; t < 2; t++) {
                IoAcct a{}, b{};
                if (raw_read_io_file(io_path, &a) == 0) {
                    tx_st[t] = run_single_ks_ver_tx(&g_binder_api, svc.get(), &ver);
                    if (raw_read_io_file(io_path, &b) == 0) {
                        ex_syscr[t] = (b.syscr - a.syscr) - cal_syscr;
                        ex_syscw[t] = (b.syscw - a.syscw) - cal_syscw;
                        ex_rchar[t] = (b.rchar - a.rchar) - cal_rchar;
                        ex_wchar[t] = (b.wchar - a.wchar) - cal_wchar;
                        trial_ok[t] = (tx_st[t] == 0);
                    }
                }
            }
        }
    }

    hb::SafeJsonWriter w(512u);
    w.begin_obj();
    w.kv_bool("avail", cal_ok && warm_st == 0 && trial_ok[0] && trial_ok[1], false);
    w.kv_i64("warmSt", warm_st, true);
    w.kv_i64("ifaceVer", ver, true);

    w.key("cal", true);
    w.begin_obj();
    w.kv_i64("syscr", cal_syscr, false);
    w.kv_i64("syscw", cal_syscw, true);
    w.kv_i64("rchar", cal_rchar, true);
    w.kv_i64("wchar", cal_wchar, true);
    w.end_obj();

    const char *trial_keys[2] = { "t1", "t2" };
    for (int t = 0; t < 2; t++) {
        w.key(trial_keys[t], true);
        w.begin_obj();
        w.kv_i64("txSt", tx_st[t], false);
        w.kv_i64("extraSyscr", ex_syscr[t], true);
        w.kv_i64("extraSyscw", ex_syscw[t], true);
        w.kv_i64("extraRchar", ex_rchar[t], true);
        w.kv_i64("extraWchar", ex_wchar[t], true);
        w.end_obj();
    }
    w.end_obj();

    return env->NewStringUTF(w.ok() ? w.c_str() : "{\"avail\":false}");
}

} // extern "C"
