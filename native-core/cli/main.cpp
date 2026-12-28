#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "hb_probe.h"
#include "hb_arch_syscall.hpp"

#include <errno.h>
#include <grp.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

namespace {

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

class ScopedFile {
public:
    explicit ScopedFile(FILE *f = nullptr) noexcept : f_(f) {}
    ~ScopedFile() noexcept {
        if (f_) fclose(f_);
    }
    ScopedFile(const ScopedFile &) = delete;
    ScopedFile &operator=(const ScopedFile &) = delete;

    [[nodiscard]] FILE *get() noexcept { return f_; }
    [[nodiscard]] explicit operator bool() const noexcept { return f_ != nullptr; }

private:
    FILE *f_ = nullptr;
};

const char *vstr(hb_verdict_t v) noexcept {
    switch (v) {
        case HB_VERDICT_CLEAN:      return "CLEAN";
        case HB_VERDICT_SUSPICIOUS: return "SUSPICIOUS";
        case HB_VERDICT_DETECTED:   return "DETECTED";
        default:                    return "UNAVAILABLE";
    }
}

const char *isostr(hb_iso_mode_t m) noexcept {
    switch (m) {
        case HB_ISO_IN_PROC:  return "in_proc";
        case HB_ISO_FORK:     return "fork";
        case HB_ISO_PROC_SVC: return "svc";
        case HB_ISO_LATCHED:  return "latch";
        default:              return "in_proc";
    }
}

bool parse_strict_long(const char *s, long min_val, long max_val, long *out) noexcept {
    if (!s || !s[0] || !out) return false;
    errno = 0;
    char *end = nullptr;
    long v = strtol(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || v < min_val || v > max_val) {
        return false;
    }
    *out = v;
    return true;
}

void print_report(const hb_native_report_t *rep, int show_raw) noexcept {
    printf("====================================================================================================\n");
    printf("HONEYPOT DETECTOR v2.0 (Native Core — Consolidated + Segmented Pipeline, ABI=%s, Android 13-18)\n",
           hb::arch::kAbiName);
    printf("====================================================================================================\n");
    printf("PID=%d PPID=%d UID=%d(user=%d) Seccomp=%d(filters=%d) TracerPid=%d Page=%zu Kernel=%d.%d ABI=%s\n",
           rep->pid, rep->ppid, rep->uid, rep->user_id, rep->seccomp_mode, rep->seccomp_filters,
           rep->tracer_pid, rep->page_size, rep->kernel_major, rep->kernel_minor, hb::arch::kAbiName);
    printf("HW: PACA=%d BTI=%d MTE=%d GPU/WV=%d | SELinux=%s\n",
           rep->has_paca, rep->has_bti, rep->has_mte, rep->has_gpu_or_webview, rep->selinux_ctx);
    printf("Kernel=%s\n", rep->uname_release);
    printf("\n[Domain Summaries]\n");
    printf("  KSU/VFS/ABI : [%s] %s\n", vstr(rep->ksu_verdict), rep->ksu_summary);
    printf("  Zygisk/ELF  : [%s] %s\n", vstr(rep->zygisk_verdict), rep->zygisk_summary);
    printf("  OVERALL     : [%s] %s\n", vstr(rep->overall_verdict), rep->overall_summary);

    printf("\n[Findings (%d)]\n", rep->finding_count);
    for (int i = 0; i < rep->finding_count; i++) {
        const hb_finding_t *f = &rep->findings[i];
        printf("  [P%d][%-4s][T%d][%-11s][%-10s] %-22s (+%2d, %4lluus): %s\n",
               f->phase, f->code[0] ? f->code : "-", f->tier, vstr(f->verdict),
               f->domain, f->id, f->score, static_cast<unsigned long long>(f->duration_us), f->summary);
        if (f->evidence[0]) {
            printf("      evidence [%s]: %s\n", isostr(f->iso_mode), f->evidence);
        }
        if (show_raw && f->raw_len > 0 && rep->raw_arena &&
            f->raw_off <= rep->raw_arena_len &&
            f->raw_len <= rep->raw_arena_len - f->raw_off) {
            printf("      raw: %.*s\n", static_cast<int>(f->raw_len), rep->raw_arena + f->raw_off);
        }
    }
    printf("====================================================================================================\n");
}

void print_usage(const char *prog) noexcept {
    fprintf(stderr,
        "Usage: %s [options]  (ABI: %s)\n"
        "  --list-probes      Print JSON catalog of all native probes\n"
        "  --probe <csv>      Run only specific probes (e.g. B1,C1,D5 or ksu_erofs_statx)\n"
        "  --phase <0..5>     Run only probes in a specific phase\n"
        "  --raw              Include structured rawEvidence JSON for each probe\n"
        "  --no-pollute       Skip irreversible in-process mutations\n"
        "  --json             Output full JSON report\n"
        "  --out <path>       Write output to file instead of stdout\n"
        "  --drop-uid <uid>   Drop root to given UID before scanning\n",
        prog, hb::arch::kAbiName);
}

} // namespace

int main(int argc, char **argv) {
    int json = 0, list_probes = 0, show_raw = 0;
    int drop_uid = -1;
    const char *probe_csv = nullptr;
    const char *out_path = nullptr;
    hb_scan_options_t opts;
    memset(&opts, 0, sizeof(opts));

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--json") == 0) {
            json = 1;
        } else if (strcmp(argv[i], "--list-probes") == 0) {
            list_probes = 1;
        } else if (strcmp(argv[i], "--raw") == 0) {
            show_raw = 1;
            opts.flags |= HB_OPT_RAW_EVIDENCE;
        } else if (strcmp(argv[i], "--no-pollute") == 0) {
            opts.flags |= HB_OPT_NO_POLLUTE;
        } else if (strcmp(argv[i], "--probe") == 0 && i + 1 < argc) {
            probe_csv = argv[++i];
        } else if (strcmp(argv[i], "--phase") == 0 && i + 1 < argc) {
            long ph = 0;
            if (!parse_strict_long(argv[++i], 0, 5, &ph)) {
                fprintf(stderr, "Invalid --phase value: %s (expected 0..5)\n", argv[i]);
                return 2;
            }
            opts.phase_mask |= (1u << static_cast<unsigned>(ph));
        } else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) {
            out_path = argv[++i];
        } else if (strcmp(argv[i], "--drop-uid") == 0 && i + 1 < argc) {
            long uid_val = 0;
            if (!parse_strict_long(argv[++i], 1, INT_MAX, &uid_val)) {
                fprintf(stderr, "Invalid --drop-uid value: %s\n", argv[i]);
                return 2;
            }
            drop_uid = static_cast<int>(uid_val);
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        }
    }

    if (list_probes) {
        ScopedMallocStr cat(hb_list_probes_json_alloc());
        if (cat) fputs(cat.get(), stdout);
        return 0;
    }

    if (probe_csv) {
        if (hb_parse_probe_csv(probe_csv, &opts.probe_mask) != 0) {
            fprintf(stderr, "Invalid probe spec: %s\n", probe_csv);
            return 2;
        }
    }

    if (drop_uid > 0 && getuid() == 0) {
        if (setgroups(0, nullptr) != 0 ||
            setgid(static_cast<gid_t>(drop_uid)) != 0 ||
            setuid(static_cast<uid_t>(drop_uid)) != 0) {
            fprintf(stderr, "drop uid failed: %s\n", strerror(errno));
            return 1;
        }
    }

    ScopedNativeReport rep;
    if (!rep) return 1;
    hb_run_native_scan_ex(&opts, rep.get());

    if (json) {
        ScopedMallocStr buf(hb_native_report_to_json_alloc(rep.get()));
        if (buf) {
            if (out_path) {
                ScopedFile f(fopen(out_path, "w"));
                if (f) {
                    fputs(buf.get(), f.get());
                } else {
                    fprintf(stderr, "open %s failed: %s\n", out_path, strerror(errno));
                    return 1;
                }
            } else {
                fputs(buf.get(), stdout);
            }
        }
    } else {
        print_report(rep.get(), show_raw);
    }

    return 0;
}
