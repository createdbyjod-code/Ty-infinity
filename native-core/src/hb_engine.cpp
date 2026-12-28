#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "hb_internal.h"
#include "hb_raii.hpp"

#include <ctype.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/utsname.h>
#include <unistd.h>

namespace {

constexpr uint32_t kDepNone    = 0u;
constexpr uint32_t kDepSnap    = (1u << 0);
constexpr uint32_t kDepVfsWalk = (1u << 1);

struct ProbeDesc {
    uint32_t bit;
    const char *code;
    const char *id;
    const char *domain;
    int phase;
    hb_iso_mode_t iso_mode;
    uint32_t deps;
    void (*fn)(hb_ctx_t *ctx);
};

/* Strict topological Phase 0 -> Phase 4 native probe registry.
 * Phase 0a read-only memory/mount/auxv/prop snapshot ALWAYS runs BEFORE any
 * disk mmap (0b), VFS walk (1), fork() child (3B/4B/4C), or active provocation! */
constexpr ProbeDesc kProbes[] = {
    /* Phase 0: Consolidated zero-pollution process snapshot consumers */
    { HB_P_B1,  "B1",  "zygisk_smaps",              "zygisk_mem", 0, HB_ISO_IN_PROC, kDepSnap,               hb_probe_b1_smaps_relro_bti },
    { HB_P_B3,  "B3",  "zygisk_atexit",             "zygisk_mem", 0, HB_ISO_IN_PROC, kDepSnap,               hb_probe_b3_atexit_audit },
    { HB_P_B4,  "B4",  "zygisk_anon_elf",           "zygisk_mem", 0, HB_ISO_IN_PROC, kDepSnap,               hb_probe_b4_vma_closed_loop },
    { HB_P_B10, "B10", "zygisk_cfi_shadow",         "zygisk_mem", 0, HB_ISO_IN_PROC, kDepSnap,               hb_probe_b10_cfi_shadow },
    { HB_P_B12, "B12", "zygisk_sigaction",          "zygisk_mem", 0, HB_ISO_IN_PROC, kDepSnap,               hb_probe_b12_sigaction_audit },
    { HB_P_C6,  "C6",  "ksu_global_residue",        "ksu_vfs",    0, HB_ISO_IN_PROC, kDepSnap,               hb_probe_c6_global_residue },
    { HB_P_D3,  "D3",  "ksu_prop_integrity",        "ksu_abi",    0, HB_ISO_IN_PROC, kDepSnap,               hb_probe_d3_prop_integrity },
    { HB_P_D6,  "D6",  "ksu_jailbreak_chronometer", "ksu_abi",    0, HB_ISO_IN_PROC, kDepNone,               hb_probe_d6_jailbreak_chronometer },
    /* Phase 0b (still phase 0, runs after 0a snapshot freeze so disk mmap cannot pollute smaps) */
    { HB_P_B5,  "B5",  "zygisk_elf_got_text",       "zygisk_elf", 0, HB_ISO_IN_PROC, kDepSnap,               hb_probe_b5_elf_got_text_env },

    /* Phase 1: Consolidated bounded RO VFS walk consumers */
    { HB_P_C1,  "C1",  "ksu_erofs_statx",           "ksu_vfs",    1, HB_ISO_IN_PROC, kDepSnap | kDepVfsWalk, hb_probe_c1_erofs_statx },
    { HB_P_C3,  "C3",  "ksu_erofs_dirent",          "ksu_vfs",    1, HB_ISO_IN_PROC, kDepSnap | kDepVfsWalk, hb_probe_c3_erofs_dirent },
    { HB_P_C5,  "C5",  "ksu_mount_topo",            "ksu_vfs",    1, HB_ISO_IN_PROC, kDepSnap | kDepVfsWalk, hb_probe_c5_mount_matrix },
    { HB_P_C7,  "C7",  "ksu_fdinfo_oracle",         "ksu_vfs",    1, HB_ISO_IN_PROC, kDepSnap | kDepVfsWalk, hb_probe_c7_fdinfo_oracle },
    { HB_P_C8,  "C8",  "kasumi_dir_lseek",          "ksu_vfs",    1, HB_ISO_IN_PROC, kDepSnap,               hb_probe_c8_kasumi_dir_lseek },

    /* Phase 3: Segmented low/medium side-effect active checks */
    { HB_P_C2,  "C2",  "ksu_vfs_mmap_w_ok",         "ksu_vfs",    3, HB_ISO_FORK,    kDepSnap | kDepVfsWalk, hb_probe_c2_vfs_mmap_w_ok },
    { HB_P_C4,  "C4",  "ksu_renameat2_tmpfs",       "ksu_vfs",    3, HB_ISO_IN_PROC, kDepSnap | kDepVfsWalk, hb_probe_c4_renameat2_tmpfs },
    { HB_P_C9,  "C9",  "kasumi_inotify_fdinfo",     "ksu_vfs",    3, HB_ISO_IN_PROC, kDepSnap | kDepVfsWalk, hb_probe_c9_kasumi_inotify_fdinfo },
    { HB_P_B6,  "B6",  "ksu_priority_inline",       "ksu_abi",    3, HB_ISO_IN_PROC, kDepNone,               hb_probe_b6_priority_inline },
    { HB_P_B11, "B11", "lsp_dex2oat_oracle",        "zygisk_mem", 3, HB_ISO_IN_PROC, kDepNone,               hb_probe_b11_lsp_dex2oat_oracle },
    { HB_P_D2S, "D2S", "ksu_selinux",               "ksu_abi",    3, HB_ISO_IN_PROC, kDepSnap,               hb_probe_d2s_selinux_active },

    /* Phase 4: Segmented high side-effect disposable fork() children */
    { HB_P_D4,  "D4",  "ksu_kernel_anchor",         "ksu_abi",    4, HB_ISO_FORK,    kDepSnap,               hb_probe_d4_kernel_anchor },
    { HB_P_D1A, "D1A", "ksu_abi_oracle",            "ksu_abi",    4, HB_ISO_FORK,    kDepSnap,               hb_probe_d1a_abi_oracle },
    { HB_P_D5,  "D5",  "ksu_apatch_truncate",       "ksu_abi",    4, HB_ISO_FORK,    kDepSnap,               hb_probe_d5_apatch_truncate },
    { HB_P_B14, "B14", "tosya_find_user_step",      "ksu_abi",    4, HB_ISO_FORK,    kDepNone,               hb_probe_b14_tosya_find_user_step },
};

constexpr size_t kProbeCount = sizeof(kProbes) / sizeof(kProbes[0]);

class ScopedMallocChar {
public:
    ScopedMallocChar() noexcept = default;
    ~ScopedMallocChar() noexcept { free(ptr_); }
    ScopedMallocChar(const ScopedMallocChar &) = delete;
    ScopedMallocChar &operator=(const ScopedMallocChar &) = delete;

    char **addr() noexcept { return &ptr_; }
    char *get() noexcept { return ptr_; }
    explicit operator bool() const noexcept { return ptr_ != nullptr; }

private:
    char *ptr_ = nullptr;
};

int append_raw_arena(hb_native_report_t *rep, const char *raw_json,
                     size_t *out_off, size_t *out_len) noexcept {
    if (!rep || !raw_json || !raw_json[0]) return 0;
    const size_t n = strlen(raw_json);
    size_t need = 0;
    if (__builtin_add_overflow(rep->raw_arena_len, n, &need) ||
        __builtin_add_overflow(need, static_cast<size_t>(1), &need) ||
        need > hb::kMaxOwnedBufBytes) {
        return -1;
    }
    if (need > rep->raw_arena_cap) {
        size_t ncap = rep->raw_arena_cap ? rep->raw_arena_cap : 8192u;
        while (ncap < need) {
            size_t doubled = 0;
            if (__builtin_mul_overflow(ncap, static_cast<size_t>(2), &doubled) ||
                doubled > hb::kMaxOwnedBufBytes) {
                ncap = need;
                break;
            }
            ncap = doubled;
        }
        char *na = static_cast<char *>(realloc(rep->raw_arena, ncap));
        if (!na) return -1;
        rep->raw_arena = na;
        rep->raw_arena_cap = ncap;
    }
    *out_off = rep->raw_arena_len;
    *out_len = n;
    memcpy(rep->raw_arena + rep->raw_arena_len, raw_json, n);
    rep->raw_arena_len += n;
    rep->raw_arena[rep->raw_arena_len] = '\0';
    return 0;
}

void read_proc_identity(hb_native_report_t *rep) noexcept {
    rep->pid = static_cast<int>(getpid());
    rep->ppid = static_cast<int>(getppid());
    rep->uid = static_cast<int>(getuid());
    rep->user_id = rep->uid / 100000;
    rep->seccomp_mode = -1;
    rep->seccomp_filters = -1;
    rep->tracer_pid = 0;

    {
        ScopedMallocChar sbuf;
        if (hb_raw_read_file("/proc/self/status", sbuf.addr(), nullptr, nullptr) == 0 && sbuf) {
            char *line = sbuf.get();
            while (line && *line) {
                char *nl = strchr(line, '\n');
                if (nl) *nl = '\0';
                if (strncmp(line, "Seccomp:", 8) == 0) rep->seccomp_mode = atoi(line + 8);
                else if (strncmp(line, "Seccomp_filters:", 16) == 0) rep->seccomp_filters = atoi(line + 16);
                else if (strncmp(line, "TracerPid:", 10) == 0) rep->tracer_pid = atoi(line + 10);
                line = nl ? (nl + 1) : nullptr;
            }
        }
    }

    {
        ScopedMallocChar cbuf;
        size_t clen = 0;
        if (hb_raw_read_file("/proc/self/attr/current", cbuf.addr(), &clen, nullptr) == 0 && cbuf) {
            char *p = cbuf.get();
            while (clen > 0 && (p[clen - 1] == '\n' || p[clen - 1] == '\0')) p[--clen] = '\0';
            snprintf(rep->selinux_ctx, sizeof(rep->selinux_ctx), "%s", p);
        }
    }

    struct utsname u;
    if (uname(&u) == 0) {
        snprintf(rep->uname_release, sizeof(rep->uname_release), "%s", u.release);
        snprintf(rep->uname_version, sizeof(rep->uname_version), "%s", u.version);
    }
}

} // namespace

extern "C" {

int hb_add_finding_ex(
    hb_native_report_t *rep,
    const char *code,
    const char *id,
    const char *domain,
    const char *title,
    int tier,
    int score,
    int phase,
    hb_iso_mode_t iso_mode,
    uint64_t duration_us,
    hb_verdict_t verdict,
    const char *summary,
    const char *evidence,
    const char *raw_json
) {
    if (!rep || rep->finding_count >= HB_MAX_FINDINGS) return -1;
    int idx = rep->finding_count++;
    hb_finding_t *f = &rep->findings[idx];
    memset(f, 0, sizeof(*f));
    snprintf(f->code, sizeof(f->code), "%s", code ? code : "");
    snprintf(f->id, sizeof(f->id), "%s", id ? id : "");
    snprintf(f->domain, sizeof(f->domain), "%s", domain ? domain : "");
    snprintf(f->title, sizeof(f->title), "%s", title ? title : "");
    f->tier = tier;
    f->score = score;
    f->phase = phase;
    f->iso_mode = iso_mode;
    f->duration_us = duration_us;
    f->verdict = verdict;
    snprintf(f->summary, sizeof(f->summary), "%s", summary ? summary : "");
    snprintf(f->evidence, sizeof(f->evidence), "%s", evidence ? evidence : "");

    if (raw_json && raw_json[0]) {
        (void)append_raw_arena(rep, raw_json, &f->raw_off, &f->raw_len);
    }

    const bool is_ksu = (strncmp(f->domain, "ksu_", 4) == 0);
    const bool is_zyg = (strncmp(f->domain, "zygisk_", 7) == 0);

    if (verdict == HB_VERDICT_DETECTED && tier == 1) {
        rep->total_tier1_hits++;
        if (is_ksu) rep->ksu_tier1_hits++;
        if (is_zyg) rep->zygisk_tier1_hits++;
    }
    if (verdict == HB_VERDICT_DETECTED || verdict == HB_VERDICT_SUSPICIOUS) {
        rep->total_score += score;
        if (rep->total_score > 100) rep->total_score = 100;
        if (is_ksu) {
            rep->ksu_score += score;
            if (rep->ksu_score > 100) rep->ksu_score = 100;
        }
        if (is_zyg) {
            rep->zygisk_score += score;
            if (rep->zygisk_score > 100) rep->zygisk_score = 100;
        }
    }
    return idx;
}

void hb_add_finding(
    hb_native_report_t *rep,
    const char *id,
    const char *domain,
    const char *title,
    int tier,
    int score,
    hb_verdict_t verdict,
    const char *summary,
    const char *evidence
) {
    (void)hb_add_finding_ex(rep, "", id, domain, title, tier, score, 0, HB_ISO_IN_PROC, 0,
                            verdict, summary, evidence, nullptr);
}

void hb_report_free(hb_native_report_t *rep) {
    if (!rep) return;
    free(rep->raw_arena);
    rep->raw_arena = nullptr;
    rep->raw_arena_len = 0;
    rep->raw_arena_cap = 0;
}

int hb_parse_probe_csv(const char *csv, uint32_t *out_mask) {
    if (!out_mask) return -1;
    *out_mask = 0;
    if (!csv || !csv[0] || strcasecmp(csv, "ALL") == 0) {
        *out_mask = HB_P_ALL_NATIVE;
        return 0;
    }

    hb::OwnedBuf copy;
    if (!copy.append_cstr(csv)) return -1;

    int matched = 0;
    char *saveptr = nullptr;
    for (char *tok = strtok_r(copy.data(), ",; ", &saveptr); tok;
         tok = strtok_r(nullptr, ",; ", &saveptr)) {
        bool found = false;
        for (size_t i = 0; i < kProbeCount; i++) {
            if (strcasecmp(tok, kProbes[i].code) == 0 || strcasecmp(tok, kProbes[i].id) == 0) {
                *out_mask |= kProbes[i].bit;
                found = true;
                matched++;
                break;
            }
        }
        if (!found) return -1;
    }
    return matched > 0 ? 0 : -1;
}

char *hb_list_probes_json_alloc(void) {
    hb::OwnedBuf out;
    if (!out.reserve(4096u)) return nullptr;
    if (!out.append_cstr("[\n")) return nullptr;
    for (size_t i = 0; i < kProbeCount; i++) {
        const ProbeDesc *p = &kProbes[i];
        const char *iso = (p->iso_mode == HB_ISO_FORK) ? "fork_child" : "in_proc";
        if (!out.append_fmt(
                "  {\"code\":\"%s\",\"id\":\"%s\",\"domain\":\"%s\",\"phase\":%d,\"isolation\":\"%s\",\"deps\":%u}%s\n",
                p->code, p->id, p->domain, p->phase, iso, p->deps,
                (i + 1 < kProbeCount) ? "," : "")) {
            return nullptr;
        }
    }
    if (!out.append_cstr("]\n")) return nullptr;
    return out.release_c_str();
}

int hb_run_native_scan_ex(const hb_scan_options_t *opts, hb_native_report_t *out) {
    if (!out) return -1;
    memset(out, 0, sizeof(*out));
    read_proc_identity(out);

    hb_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.rep = out;
    if (opts) {
        ctx.opts = *opts;
    }
    if (ctx.opts.probe_mask == 0) ctx.opts.probe_mask = HB_P_ALL_NATIVE;
    if (ctx.opts.phase_mask == 0) ctx.opts.phase_mask = 0x3fu;

    /* Compute union of minimal dependencies for selected probes */
    uint32_t active_bits = 0;
    uint32_t needed_deps = 0;
    for (size_t i = 0; i < kProbeCount; i++) {
        const ProbeDesc *p = &kProbes[i];
        if (!(ctx.opts.probe_mask & p->bit)) continue;
        if (!(ctx.opts.phase_mask & (1u << p->phase))) continue;
        active_bits |= p->bit;
        needed_deps |= p->deps;
    }

    /* Phase 0a: Freeze zero-pollution process snapshot BEFORE any active work */
    if (needed_deps & kDepSnap) {
        hb_snapshot_init(&ctx);
    }

    /* Execute selected probes strictly ordered by phase 0 -> 5 */
    for (int phase = 0; phase <= 5; phase++) {
        if (phase == 1 && (needed_deps & kDepVfsWalk)) {
            hb_vfs_walk_init(&ctx);
        }
        for (size_t i = 0; i < kProbeCount; i++) {
            const ProbeDesc *p = &kProbes[i];
            if (p->phase != phase) continue;
            if (!(active_bits & p->bit)) continue;
            if ((p->deps & kDepVfsWalk) && !ctx.vfs.initialized) {
                hb_vfs_walk_init(&ctx);
            }
            p->fn(&ctx);
        }
    }

    hb_snapshot_free(&ctx.snap);

    /* Domain rollups */
    if (out->ksu_tier1_hits > 0 || out->ksu_score >= 50) {
        out->ksu_verdict = HB_VERDICT_DETECTED;
        snprintf(out->ksu_summary, sizeof(out->ksu_summary),
                 "DETECTED (T1=%d, score=%d/100): erofs=%d hidden=%d dirent=%d rename=%d prop=%d abi=%d",
                 out->ksu_tier1_hits, out->ksu_score,
                 out->erofs_redirect_hits, out->hidden_mount_hits, out->dirent_anomaly_hits,
                 out->renameat2_hits, out->prop_diff_hits, out->abi_oracle_anomalies);
    } else if (out->ksu_score >= 15) {
        out->ksu_verdict = HB_VERDICT_SUSPICIOUS;
        snprintf(out->ksu_summary, sizeof(out->ksu_summary),
                 "SUSPICIOUS (score=%d/100): heuristic kernel/mount anomaly", out->ksu_score);
    } else {
        out->ksu_verdict = HB_VERDICT_CLEAN;
        snprintf(out->ksu_summary, sizeof(out->ksu_summary),
                 "CLEAN (0 T1 breaks across %d RO files / %d dirs / %d mounts)",
                 out->ro_files_scanned, out->ro_dirs_scanned, out->mountinfo_lines);
    }

    if (out->zygisk_tier1_hits > 0 || out->zygisk_score >= 50) {
        out->zygisk_verdict = HB_VERDICT_DETECTED;
        snprintf(out->zygisk_summary, sizeof(out->zygisk_summary),
                 "DETECTED (T1=%d, score=%d/100): text=%d got=%d relro=%d bti=%d atexit=%d anon_x=%d",
                 out->zygisk_tier1_hits, out->zygisk_score,
                 out->elf_text_tamper_hits, out->elf_got_hook_hits,
                 out->smaps_relro_cow_hits, out->smaps_bti_missing_hits,
                 out->atexit_anomaly_hits, out->smaps_anon_exec_hits);
    } else if (out->zygisk_score >= 15) {
        out->zygisk_verdict = HB_VERDICT_SUSPICIOUS;
        snprintf(out->zygisk_summary, sizeof(out->zygisk_summary),
                 "SUSPICIOUS (score=%d/100)", out->zygisk_score);
    } else {
        out->zygisk_verdict = HB_VERDICT_CLEAN;
        snprintf(out->zygisk_summary, sizeof(out->zygisk_summary),
                 "CLEAN (%d ELFs verified: .text/GOT/RELRO/BTI/atexit/VMA intact)", out->elf_libs_checked);
    }

    if (out->total_tier1_hits > 0 || out->total_score >= 50) {
        out->overall_verdict = HB_VERDICT_DETECTED;
        snprintf(out->overall_summary, sizeof(out->overall_summary),
                 "ANOMALY DETECTED | Native T1=%d, Score=%d/100 (KSU=%d, Zygisk=%d)",
                 out->total_tier1_hits, out->total_score, out->ksu_tier1_hits, out->zygisk_tier1_hits);
    } else if (out->total_score >= 15) {
        out->overall_verdict = HB_VERDICT_SUSPICIOUS;
        snprintf(out->overall_summary, sizeof(out->overall_summary),
                 "SUSPICIOUS | Native heuristic score=%d/100", out->total_score);
    } else {
        out->overall_verdict = HB_VERDICT_CLEAN;
        snprintf(out->overall_summary, sizeof(out->overall_summary),
                 "CLEAN | No native KSU/VFS/ABI or Zygisk/ELF/Bionic invariants broken");
    }

    return 0;
}

int hb_run_native_scan(hb_native_report_t *out) {
    return hb_run_native_scan_ex(nullptr, out);
}

} // extern "C"
