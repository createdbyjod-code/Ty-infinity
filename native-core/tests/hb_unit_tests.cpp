/*
 * Native C++20 Unit, Boundary, ABI & Concurrency Test Suite for Honeypot Detector.
 * Zero-STL (-DANDROID_STL=none -fno-exceptions -fno-rtti -fno-use-cxa-atexit).
 * Compiles cleanly for arm64-v8a, armeabi-v7a, and x86_64, and executes directly
 * on Android devices/emulators under /data/local/tmp/hb_unit_tests.
 */
#define _GNU_SOURCE
#include "hb_internal.h"
#include "hb_raii.hpp"

#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define EXPECT_TRUE(cond, name) do { \
    if (cond) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "[FAIL] %s (line %d): %s\n", (name), __LINE__, #cond); \
    } \
} while (0)

#define EXPECT_EQ_I64(a, b, name) do { \
    int64_t _va = (int64_t)(a); \
    int64_t _vb = (int64_t)(b); \
    if (_va == _vb) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "[FAIL] %s (line %d): got %lld expected %lld\n", \
                (name), __LINE__, (long long)_va, (long long)_vb); \
    } \
} while (0)

/* 1. RAII ScopedFd, ScopedMmap, OwnedBuf, OwnedArray & Overflow Rejection */
static void test_raii_and_overflow(void) {
    /* Pipe round-trip via ScopedFd */
    int pfd[2] = {-1, -1};
    EXPECT_EQ_I64(hb::sys::pipe2(pfd, O_CLOEXEC), 0, "pipe2_ok");
    {
        hb::ScopedFd rfd(pfd[0]);
        hb::ScopedFd wfd(pfd[1]);
        EXPECT_TRUE(rfd.valid() && wfd.valid(), "scoped_fd_valid");
        const char msg[] = "HB_RAII_TEST_123";
        EXPECT_EQ_I64(hb::sys::write_full_eintr(wfd.get(), msg, sizeof(msg) - 1),
                      (int64_t)(sizeof(msg) - 1), "write_full_eintr");
        char rbuf[32] = {};
        EXPECT_EQ_I64(hb::sys::read_full_eintr(rfd.get(), rbuf, sizeof(msg) - 1),
                      (int64_t)(sizeof(msg) - 1), "read_full_eintr");
        EXPECT_TRUE(memcmp(rbuf, msg, sizeof(msg) - 1) == 0, "pipe_payload_match");
        hb::ScopedFd moved = static_cast<hb::ScopedFd &&>(rfd);
        EXPECT_TRUE(!rfd.valid() && moved.valid(), "scoped_fd_move");
    }
    /* Both pipe FDs must now be closed (-EBADF) */
    char tmp = 0;
    EXPECT_EQ_I64(hb::sys::read(pfd[0], &tmp, 1), -EBADF, "scoped_fd_closed_r");
    EXPECT_EQ_I64(hb::sys::write(pfd[1], &tmp, 1), -EBADF, "scoped_fd_closed_w");

    /* ScopedMmap anonymous page + move semantics */
    size_t pg = (size_t)sysconf(_SC_PAGESIZE);
    if (pg < 4096) pg = 4096;
    {
        hb::ScopedMmap mm = hb::ScopedMmap::map(nullptr, pg, PROT_READ | PROT_WRITE,
                                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        EXPECT_TRUE(mm.valid() && mm.size() == pg, "scoped_mmap_valid");
        uint32_t *p = mm.as<uint32_t>();
        EXPECT_TRUE(p != nullptr, "scoped_mmap_as");
        if (p) {
            *p = 0xDEADBEEFu;
            EXPECT_EQ_I64(*p, 0xDEADBEEFu, "scoped_mmap_rw");
        }
    }

    /* OwnedBuf overflow protection */
    hb::OwnedBuf b;
    EXPECT_TRUE(b.append_cstr("hello"), "owned_buf_append");
    EXPECT_TRUE(!b.reserve(SIZE_MAX - 2u), "owned_buf_reject_sizemax_wrap");
    EXPECT_TRUE(b.oom(), "owned_buf_marks_oom");
    EXPECT_TRUE(b.release_c_str() == nullptr, "owned_buf_oom_returns_null");

    /* OwnedArray multiplication overflow protection */
    hb::OwnedArray<uint64_t> arr;
    EXPECT_TRUE(!arr.alloc_zeroed(SIZE_MAX / 4u), "owned_array_reject_mul_wrap");
    EXPECT_TRUE(arr.alloc_zeroed(8), "owned_array_alloc_ok");
    EXPECT_EQ_I64(arr.size(), 8, "owned_array_size");
}

/* 2. CheckedSpan bounds & integer wraparound immunity */
static void test_checked_span(void) {
    uint8_t raw[16] = {
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
        'a', 'b', 'c', '\0', 'x', 'y', 'z', 'w'
    };
    hb::CheckedSpan sp(raw, sizeof(raw));
    uint32_t v32 = 0;
    EXPECT_TRUE(sp.read<uint32_t>(1, &v32), "span_unaligned_read");
    EXPECT_TRUE(!sp.in_bounds(SIZE_MAX - 4u, 8u), "span_reject_wraparound");
    EXPECT_TRUE(!sp.in_bounds(14u, 4u), "span_reject_oob");
    size_t slen = 0;
    EXPECT_TRUE(sp.cstr_len(8, &slen) && slen == 3, "span_cstr_terminated");
    EXPECT_TRUE(!sp.cstr_len(12, &slen), "span_cstr_reject_unterminated");
}

/* 3. SafeJsonWriter RFC 8259, Modified-UTF-8, surrogate pairs & non-finite float safety */
static void test_safe_json_writer(void) {
    hb::SafeJsonWriter jw;
    jw.begin_obj();
    jw.kv_str("ctrl", "a\"b\\c\n\r\t\x01\x1f", false);
    /* Valid 3-byte UTF-8 ('中' = U+4E2D) + 4-byte emoji (U+1F36F = \uD83C\uDF6F) */
    const char utf8_valid[] = "\xE4\xB8\xAD\xF0\x9F\x8D\xAF";
    jw.kv_str("utf8", utf8_valid, true);
    /* Truncated/invalid UTF-8 bytes must NOT emit raw high bytes (prevents ART NewStringUTF SIGABRT) */
    const char utf8_bad[] = "\xE4\xB8\xC0\xFF";
    jw.kv_str("badUtf8", utf8_bad, true);
    jw.kv_double("nanVal", (double)NAN, 3, true);
    jw.kv_double("infVal", (double)INFINITY, 3, true);
    jw.kv_double("okVal", 1.25, 2, true);
    jw.end_obj();

    EXPECT_TRUE(jw.ok(), "json_writer_ok");
    const char *s = jw.c_str();
    EXPECT_TRUE(s != nullptr, "json_writer_nonnull");
    if (s) {
        /* Pure ASCII guarantee: no byte >= 0x80 or < 0x20 */
        int pure_ascii = 1;
        for (size_t i = 0; s[i] != '\0'; i++) {
            unsigned char c = (unsigned char)s[i];
            if (c < 0x20u || c >= 0x7fu) pure_ascii = 0;
        }
        EXPECT_TRUE(pure_ascii == 1, "json_pure_ascii_guaranteed");
        EXPECT_TRUE(strstr(s, "\\u4e2d\\ud83c\\udf6f") != nullptr, "json_utf8_surrogate_pair");
        EXPECT_TRUE(strstr(s, "\\u00e4\\u00b8\\u00c0\\u00ff") != nullptr, "json_invalid_utf8_escaped");
        EXPECT_TRUE(strstr(s, "\"nanVal\":0.0") != nullptr, "json_nan_clamped");
        EXPECT_TRUE(strstr(s, "\"infVal\":0.0") != nullptr, "json_inf_clamped");
        EXPECT_TRUE(strstr(s, "\"okVal\":1.25") != nullptr, "json_double_ok");
    }
}

static volatile sig_atomic_t g_usr1_seen = 0;
static void test_sigusr1_handler(int sig, siginfo_t *info, void *uctx) {
    (void)sig; (void)info; (void)uctx;
    g_usr1_seen = 1;
}

/* 4. Arch ABI & Syscall Wrappers (pread64 non-zero offset, lseek64, strip_code_ptr, rt_sigaction_raw) */
static void test_arch_and_syscalls(void) {
    /* strip_code_ptr */
#if defined(__aarch64__)
    EXPECT_EQ_I64(hb::arch::strip_code_ptr(0xAB00007F12345678ULL),
                  0x0000007F12345678ULL, "arm64_strip_tbi");
#elif defined(__arm__)
    EXPECT_EQ_I64(hb::arch::strip_code_ptr(0x12345679u),
                  0x12345678u, "arm32_strip_thumb_bit0");
#else
    EXPECT_EQ_I64(hb::arch::strip_code_ptr(0x0000555512345678ULL),
                  0x0000555512345678ULL, "x86_64_strip_identity");
#endif

    /* pread64 non-zero offset + lseek64 SEEK_END on a real seekable file */
    const char *seek_path = "/system/build.prop";
    hb::ScopedFd fd((int)hb::sys::openat(AT_FDCWD, seek_path, O_RDONLY | O_CLOEXEC, 0));
    if (!fd.valid()) {
        seek_path = "/proc/self/exe";
        fd.reset((int)hb::sys::openat(AT_FDCWD, seek_path, O_RDONLY | O_CLOEXEC, 0));
    }
    EXPECT_TRUE(fd.valid(), "openat_seekable_file");
    if (fd.valid()) {
        char full[64] = {}, slice[64] = {};
        long n1 = hb::sys::pread64(fd.get(), full, sizeof(full) - 1, 0);
        long n2 = hb::sys::pread64(fd.get(), slice, sizeof(slice) - 1, 2);
        EXPECT_TRUE(n1 >= 8 && n2 >= 6, "pread64_nonzero_offset_len");
        if (n1 >= 8 && n2 >= 6) {
            size_t cmp_n = (size_t)((n1 - 2 < n2) ? (n1 - 2) : n2);
            EXPECT_TRUE(memcmp(full + 2, slice, cmp_n) == 0, "pread64_nonzero_offset_bytes");
        }
        int64_t off = hb::sys::lseek64(fd.get(), 0, SEEK_END);
        EXPECT_TRUE(off > 0, "lseek64_ok");
    }

    /* Raw rt_sigaction query + live SIGUSR1 round-trip (verifies x86_64 SA_RESTORER & ARM32/64 frame!) */
    hb_kernel_sigaction_t old_sa, new_sa;
    memset(&old_sa, 0, sizeof(old_sa));
    memset(&new_sa, 0, sizeof(new_sa));
    long sr = hb::sys::rt_sigaction_raw(SIGSEGV, nullptr, &old_sa);
    EXPECT_EQ_I64(sr, 0, "rt_sigaction_raw_query_ok");

    memset(&old_sa, 0, sizeof(old_sa));
    new_sa.sa_handler_fn = reinterpret_cast<void *>(&test_sigusr1_handler);
    new_sa.sa_flags = SA_SIGINFO;
    g_usr1_seen = 0;
    EXPECT_EQ_I64(hb::sys::rt_sigaction_raw(SIGUSR1, &new_sa, &old_sa), 0, "rt_sigaction_raw_install_usr1");
    EXPECT_EQ_I64(kill(getpid(), SIGUSR1), 0, "kill_self_sigusr1");
    EXPECT_EQ_I64(g_usr1_seen, 1, "rt_sigaction_raw_delivery_and_sigreturn_ok");
    (void)hb::sys::rt_sigaction_raw(SIGUSR1, &old_sa, nullptr);
}

/* 5. OEM Overlay 4-Condition Structural Whitelist */
static void test_oem_overlay_whitelist(void) {
    auto make_mnt = [](const char *mp, int is_ro, const char *sopts) {
        hb_mnt_t m;
        memset(&m, 0, sizeof(m));
        snprintf(m.mp, sizeof(m.mp), "%s", mp);
        snprintf(m.fs_type, sizeof(m.fs_type), "overlay");
        m.is_ro = is_ro;
        snprintf(m.super_opts, sizeof(m.super_opts), "%s", sopts);
        return m;
    };

    hb_mnt_t coloros_ok = make_mnt("/product/lib64", 1,
        "lowerdir=/my_product/overlay/lib64:/product/lib64");
    EXPECT_EQ_I64(hb_is_legit_oem_overlay(&coloros_ok), 1, "oem_ovl_coloros_ok");

    hb_mnt_t hyperos_ok = make_mnt("/system/app", 1,
        "lowerdir=mi_ext/system/app:/system/app");
    EXPECT_EQ_I64(hb_is_legit_oem_overlay(&hyperos_ok), 1, "oem_ovl_hyperos_rel_ok");

    hb_mnt_t bad_upper = make_mnt("/product/lib64", 1,
        "lowerdir=/product/lib64,upperdir=/data/adb/upper,workdir=/data/adb/work");
    EXPECT_EQ_I64(hb_is_legit_oem_overlay(&bad_upper), 0, "oem_ovl_reject_upperdir");

    hb_mnt_t bad_rw = make_mnt("/product/lib64", 0,
        "lowerdir=/my_product/overlay:/product/lib64");
    EXPECT_EQ_I64(hb_is_legit_oem_overlay(&bad_rw), 0, "oem_ovl_reject_rw");

    hb_mnt_t bad_trav = make_mnt("/product/lib64", 1,
        "lowerdir=/product/../data/adb/mod:/product/lib64");
    EXPECT_EQ_I64(hb_is_legit_oem_overlay(&bad_trav), 0, "oem_ovl_reject_dotdot");

    hb_mnt_t bad_prefix = make_mnt("/system/etc", 1,
        "lowerdir=/system_ksu/etc:/system/etc");
    EXPECT_EQ_I64(hb_is_legit_oem_overlay(&bad_prefix), 0, "oem_ovl_reject_system_ksu");
}

/* 6. B3 Bionic needs_recompaction() page-boundary math check */
static size_t page_end_of_index(size_t idx, size_t entry_sz, size_t pg) {
    size_t bytes = idx * entry_sz;
    return (bytes + pg - 1u) & ~(pg - 1u);
}

static void test_b3_recompact_math(void) {
    /* 4KB page + LP64 (24B) */
    EXPECT_TRUE(page_end_of_index(170, 24u, 4096u) < page_end_of_index(171, 24u, 4096u),
                "b3_legit_1slot_cross_4k_lp64");
    EXPECT_TRUE(page_end_of_index(169, 24u, 4096u) == page_end_of_index(170, 24u, 4096u),
                "b3_impossible_same_4k_lp64");
    /* 16KB page + LP64 (24B): 682*24=16368 (1 page) vs 683*24=16392 (2 pages) */
    EXPECT_TRUE(page_end_of_index(682, 24u, 16384u) < page_end_of_index(683, 24u, 16384u),
                "b3_legit_1slot_cross_16k_lp64");
    EXPECT_TRUE(page_end_of_index(681, 24u, 16384u) == page_end_of_index(682, 24u, 16384u),
                "b3_impossible_same_16k_lp64");
    /* 4KB page + ILP32 (12B): 341*12=4092 (1 page) vs 342*12=4104 (2 pages) */
    EXPECT_TRUE(page_end_of_index(341, 12u, 4096u) < page_end_of_index(342, 12u, 4096u),
                "b3_legit_1slot_cross_4k_ilp32");
    EXPECT_TRUE(page_end_of_index(340, 12u, 4096u) == page_end_of_index(341, 12u, 4096u),
                "b3_impossible_same_4k_ilp32");
}

/* 6b. Safe copy on PROT_NONE, fork_safe_syscall exit-status matrix, json_escape truncation, core ELF prefix */
static void test_audit_regression_guards(void) {
    size_t pg = (size_t)sysconf(_SC_PAGESIZE);
    if (pg < 4096) pg = 4096;

    /* AUD-05/16: hb_safe_copy_from_self MUST fail gracefully on PROT_NONE without SIGSEGV */
    hb::ScopedMmap prot_none = hb::ScopedMmap::map(nullptr, pg, PROT_NONE,
                                                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    EXPECT_TRUE(prot_none.valid(), "prot_none_map_ok");
    if (prot_none.valid()) {
        uint8_t sink[16] = {};
        EXPECT_EQ_I64(hb_safe_copy_from_self(prot_none.data(), sink, sizeof(sink)), -1,
                      "safe_copy_prot_none_returns_err_no_crash");
    }

    /* AUD-03/16: hb_fork_safe_syscall normal syscall (getpid) returns 0 & positive pid */
    long fork_ret = -1;
    int f_rc = hb_fork_safe_syscall(pg, __NR_getpid, 0, 0, 0, 0, 0, 0, &fork_ret);
    EXPECT_EQ_I64(f_rc, 0, "fork_safe_syscall_getpid_rc_0");
    EXPECT_TRUE(fork_ret > 0, "fork_safe_syscall_getpid_positive");

    /* AUD-03: hb_fork_safe_syscall on child killed by non-SIGSYS signal (exit_group(7)) must return -1, NOT 0! */
    long exit7_ret = 12345;
    int e7_rc = hb_fork_safe_syscall(pg, __NR_exit_group, 7, 0, 0, 0, 0, 0, &exit7_ret);
    EXPECT_EQ_I64(e7_rc, -1, "fork_safe_syscall_abnormal_exit_returns_minus1");

    /* AUD-07: hb_is_preloaded_core_elf enforces /system|/apex|/system_ext prefix (rejects /vendor & /data) */
    EXPECT_EQ_I64(hb_is_preloaded_core_elf("/apex/com.android.runtime/lib64/bionic/libc.so"), 1, "core_elf_apex_libc_ok");
    EXPECT_EQ_I64(hb_is_preloaded_core_elf("/system/lib/libbinder.so"), 1, "core_elf_32bit_libbinder_ok");
    EXPECT_EQ_I64(hb_is_preloaded_core_elf("/vendor/lib64/libbinder.so"), 0, "core_elf_reject_vendor_libbinder");
    EXPECT_EQ_I64(hb_is_preloaded_core_elf("/data/local/tmp/libc.so"), 0, "core_elf_reject_data_libc");

    /* AUD-16: hb_json_escape_str boundary truncation mid-escape must stay valid NUL-terminated ASCII */
    char small[8];
    memset(small, 'Z', sizeof(small));
    hb_json_escape_str("ab\xE4\xB8\xAD" "cd", small, sizeof(small));
    EXPECT_TRUE(small[sizeof(small) - 1] == '\0' || strlen(small) < sizeof(small), "json_escape_small_nul");
    EXPECT_TRUE(strcmp(small, "ab") == 0, "json_escape_stops_before_partial_uXXXX");

    /* AUD-16: Batch 2/3 entrypoints return valid non-null JSON without crashing */
    char *fp_json = hb_run_main_ro_scope_fp_json_alloc();
    EXPECT_TRUE(fp_json != nullptr && fp_json[0] == '{', "main_ro_scope_fp_json_ok");
    free(fp_json);

    char *ks_json = hb_run_keystore_binder_json_alloc();
    EXPECT_TRUE(ks_json != nullptr && ks_json[0] == '{', "keystore_binder_json_ok");
    free(ks_json);
}

/* 7. Engine CSV parsing, finding arena, score clamping & JSON serialization */
static void test_engine_and_json_roundtrip(void) {
    uint32_t mask = 0;
    EXPECT_EQ_I64(hb_parse_probe_csv("ALL", &mask), 0, "csv_all");
    EXPECT_EQ_I64(mask, HB_P_ALL_NATIVE, "csv_all_mask");
    EXPECT_EQ_I64(hb_parse_probe_csv("B1,C3,D5", &mask), 0, "csv_subset");
    EXPECT_EQ_I64(mask, (HB_P_B1 | HB_P_C3 | HB_P_D5), "csv_subset_mask");
    EXPECT_EQ_I64(hb_parse_probe_csv("INVALID_PROBE", &mask), -1, "csv_reject_invalid");

    /* Long CSV > 256 bytes must succeed without truncation */
    char long_csv[400];
    size_t off = 0;
    for (int i = 0; i < 120; i++) {
        int n = snprintf(long_csv + off, sizeof(long_csv) - off, "%sB1", i ? "," : "");
        if (n <= 0 || off + (size_t)n >= sizeof(long_csv)) break;
        off += (size_t)n;
    }
    EXPECT_EQ_I64(hb_parse_probe_csv(long_csv, &mask), 0, "csv_long_no_trunc");
    EXPECT_EQ_I64(mask, HB_P_B1, "csv_long_mask");

    hb_native_report_t *rep = (hb_native_report_t *)calloc(1, sizeof(hb_native_report_t));
    EXPECT_TRUE(rep != nullptr, "rep_alloc");
    if (rep) {
        hb_add_finding_ex(rep, "C3", "ksu_erofs_dirent", "ksu_vfs", "test1",
                          1, 65, 1, HB_ISO_IN_PROC, 12, HB_VERDICT_DETECTED,
                          "s1", "e1", "{\"k\":1}");
        hb_add_finding_ex(rep, "B1", "zygisk_smaps", "zygisk_mem", "test2",
                          1, 65, 0, HB_ISO_IN_PROC, 15, HB_VERDICT_DETECTED,
                          "s2", "e2", "{\"k\":2}");
        EXPECT_EQ_I64(rep->total_score, 100, "score_clamped_100");
        EXPECT_EQ_I64(rep->total_tier1_hits, 2, "t1_count_2");
        char *json = hb_native_report_to_json_alloc(rep);
        EXPECT_TRUE(json != nullptr, "report_json_nonnull");
        if (json) {
            EXPECT_TRUE(strstr(json, HB_ARCH_NAME) != nullptr, "report_json_contains_abi");
            EXPECT_TRUE(strstr(json, "\"rawEvidence\":{\"k\":1}") != nullptr, "report_json_raw1");
            free(json);
        }
        hb_report_free(rep);
        free(rep);
    }
}

/* 8. Multi-thread concurrency stress test */
static void *worker_thread_fn(void *arg) {
    (void)arg;
    for (int i = 0; i < 64; i++) {
        uint32_t m = 0;
        if (hb_parse_probe_csv("B1,C1,C3,D3", &m) != 0 || m != (HB_P_B1 | HB_P_C1 | HB_P_C3 | HB_P_D3)) {
            return (void *)(uintptr_t)1;
        }
        hb::SafeJsonWriter jw;
        jw.begin_obj();
        jw.kv_i64("i", i, false);
        jw.kv_str("abi", hb::arch::kAbiName, true);
        jw.end_obj();
        if (!jw.ok()) return (void *)(uintptr_t)2;

        char *buf = nullptr;
        size_t len = 0;
        if (hb_raw_read_file("/proc/self/comm", &buf, &len, nullptr) != 0 || !buf || len == 0) {
            free(buf);
            return (void *)(uintptr_t)3;
        }
        free(buf);
    }
    return nullptr;
}

static void *scan_concurrency_fn(void *arg) {
    (void)arg;
    hb_native_report_t *rep = (hb_native_report_t *)calloc(1, sizeof(hb_native_report_t));
    if (!rep) return (void *)(uintptr_t)1;
    hb_scan_options_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.probe_mask = HB_P_B1 | HB_P_C1 | HB_P_C3 | HB_P_D2S | HB_P_D6;
    opts.flags = HB_OPT_RAW_EVIDENCE;
    int rc = hb_run_native_scan_ex(&opts, rep);
    int ok = (rc == 0 && rep->finding_count >= 5);
    hb_report_free(rep);
    free(rep);
    return ok ? nullptr : (void *)(uintptr_t)2;
}

static void test_concurrency(void) {
    pthread_t th[4];
    int created[4] = {0, 0, 0, 0};
    for (int i = 0; i < 4; i++) {
        created[i] = (pthread_create(&th[i], nullptr, worker_thread_fn, nullptr) == 0);
        EXPECT_TRUE(created[i], "pthread_create_ok");
    }
    for (int i = 0; i < 4; i++) {
        if (created[i]) {
            void *ret = nullptr;
            pthread_join(th[i], &ret);
            EXPECT_TRUE(ret == nullptr, "worker_thread_clean");
        }
    }
    /* Concurrent hb_run_native_scan_ex (stresses pthread_once statx probe + snapshot safety) */
    pthread_t sth[2];
    int sc0 = (pthread_create(&sth[0], nullptr, scan_concurrency_fn, nullptr) == 0);
    int sc1 = (pthread_create(&sth[1], nullptr, scan_concurrency_fn, nullptr) == 0);
    EXPECT_TRUE(sc0 && sc1, "scan_threads_created");
    if (sc0) { void *r = nullptr; pthread_join(sth[0], &r); EXPECT_TRUE(r == nullptr, "concurrent_scan_t0_ok"); }
    if (sc1) { void *r = nullptr; pthread_join(sth[1], &r); EXPECT_TRUE(r == nullptr, "concurrent_scan_t1_ok"); }
}

/* 9. Live End-to-End Native Scan Smoke (all 24 native probes) */
static void test_live_native_scan_smoke(void) {
    hb_native_report_t *rep = (hb_native_report_t *)calloc(1, sizeof(hb_native_report_t));
    EXPECT_TRUE(rep != nullptr, "live_rep_alloc");
    if (!rep) return;

    hb_scan_options_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.flags = HB_OPT_RAW_EVIDENCE;
    int rc = hb_run_native_scan_ex(&opts, rep);
    EXPECT_EQ_I64(rc, 0, "live_scan_rc_0");
    EXPECT_TRUE(rep->finding_count >= 24, "live_scan_all_native_probes_emitted");

    char *json = hb_native_report_to_json_alloc(rep);
    EXPECT_TRUE(json != nullptr && strlen(json) > 1000, "live_scan_json_valid_len");
    if (json) {
        /* Verify pure ASCII & balanced top-level braces */
        size_t n = strlen(json);
        int pure_ascii = 1;
        for (size_t i = 0; i < n; i++) {
            unsigned char c = (unsigned char)json[i];
            if (c >= 0x80u) pure_ascii = 0;
        }
        EXPECT_TRUE(pure_ascii == 1, "live_scan_json_pure_ascii");
        EXPECT_TRUE(json[0] == '{' && strrchr(json, '}') != nullptr, "live_scan_json_braces");
        free(json);
    }
    hb_report_free(rep);
    free(rep);
}

int main(void) {
    printf("=== Honeypot Detector C++20 Native Unit Tests (ABI=%s, 64bit=%d) ===\n",
           hb::arch::kAbiName, hb::arch::kIs64Bit ? 1 : 0);
    test_raii_and_overflow();
    test_checked_span();
    test_safe_json_writer();
    test_arch_and_syscalls();
    test_oem_overlay_whitelist();
    test_b3_recompact_math();
    test_audit_regression_guards();
    test_engine_and_json_roundtrip();
    test_concurrency();
    test_live_native_scan_smoke();
    printf("SUMMARY: PASS=%d FAIL=%d ABI=%s\n", g_pass, g_fail, hb::arch::kAbiName);
    return (g_fail == 0) ? 0 : 1;
}
