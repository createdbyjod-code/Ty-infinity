#include "hb_internal.h"
#include "hb_raii.hpp"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

const char *verdict_str(hb_verdict_t v) noexcept {
    switch (v) {
        case HB_VERDICT_CLEAN:      return "CLEAN";
        case HB_VERDICT_SUSPICIOUS: return "SUSPICIOUS";
        case HB_VERDICT_DETECTED:   return "DETECTED";
        default:                    return "UNAVAILABLE";
    }
}

const char *iso_str(hb_iso_mode_t m) noexcept {
    switch (m) {
        case HB_ISO_IN_PROC:  return "in_proc";
        case HB_ISO_FORK:     return "fork_child";
        case HB_ISO_PROC_SVC: return "isolated_svc";
        case HB_ISO_LATCHED:  return "latched";
        default:              return "in_proc";
    }
}

} // namespace

extern "C" {

/* Strict RFC 8259 + Modified UTF-8 safe JSON string escaping (without outer quotes).
 * Uses bounded UTF-8 decoding from hb::SafeJsonWriter to guarantee pure-ASCII output
 * and prevent ART NewStringUTF SIGABRT on invalid/truncated UTF-8 sequences. */
void hb_json_escape_str(const char *src, char *dst, size_t dst_cap) {
    if (!dst || dst_cap == 0) return;
    size_t j = 0;
    if (src) {
        const unsigned char *p = reinterpret_cast<const unsigned char *>(src);
        const size_t slen = strlen(src);
        size_t pos = 0;
        while (pos < slen && j + 1 < dst_cap) {
            uint32_t cp = 0;
            size_t adv = hb::SafeJsonWriter::decode_utf8_cp_bounded(p + pos, slen - pos, &cp);
            if (adv == 0) break;
            if (adv == 1 && cp < 0x80u) {
                if (cp == '"' || cp == '\\') {
                    if (j + 2 >= dst_cap) break;
                    dst[j++] = '\\';
                    dst[j++] = static_cast<char>(cp);
                } else if (cp == '\n') {
                    if (j + 2 >= dst_cap) break;
                    dst[j++] = '\\';
                    dst[j++] = 'n';
                } else if (cp == '\r') {
                    if (j + 2 >= dst_cap) break;
                    dst[j++] = '\\';
                    dst[j++] = 'r';
                } else if (cp == '\t') {
                    if (j + 2 >= dst_cap) break;
                    dst[j++] = '\\';
                    dst[j++] = 't';
                } else if (cp == '\b') {
                    if (j + 2 >= dst_cap) break;
                    dst[j++] = '\\';
                    dst[j++] = 'b';
                } else if (cp == '\f') {
                    if (j + 2 >= dst_cap) break;
                    dst[j++] = '\\';
                    dst[j++] = 'f';
                } else if (cp >= 0x20u && cp < 0x7fu) {
                    dst[j++] = static_cast<char>(cp);
                } else {
                    if (j + 6 >= dst_cap) break;
                    snprintf(dst + j, dst_cap - j, "\\u%04x", static_cast<unsigned>(cp));
                    j += 6;
                }
            } else if (cp <= 0xFFFFu) {
                if (j + 6 >= dst_cap) break;
                snprintf(dst + j, dst_cap - j, "\\u%04x", static_cast<unsigned>(cp));
                j += 6;
            } else {
                if (j + 12 >= dst_cap) break;
                uint32_t v = cp - 0x10000u;
                unsigned hi = 0xD800u + (v >> 10);
                unsigned lo = 0xDC00u + (v & 0x3FFu);
                snprintf(dst + j, dst_cap - j, "\\u%04x\\u%04x", hi, lo);
                j += 12;
            }
            pos += adv;
        }
    }
    dst[j] = '\0';
}

char *hb_native_report_to_json_alloc(const hb_native_report_t *rep) {
    if (!rep) return nullptr;

    hb::SafeJsonWriter w(16384u);
    if (!w.ok()) return nullptr;

    w.raw_cstr("{\n  \"process\": ");
    w.begin_obj();
    w.kv_str("abi", hb::arch::kAbiName, false);
    w.kv_i64("pid", rep->pid, true);
    w.kv_i64("ppid", rep->ppid, true);
    w.kv_i64("uid", rep->uid, true);
    w.kv_i64("userId", rep->user_id, true);
    w.kv_i64("seccompMode", rep->seccomp_mode, true);
    w.kv_i64("seccompFilters", rep->seccomp_filters, true);
    w.kv_i64("tracerPid", rep->tracer_pid, true);
    w.kv_u64("pageSize", static_cast<uint64_t>(rep->page_size), true);
    w.kv_i64("kernelMajor", rep->kernel_major, true);
    w.kv_i64("kernelMinor", rep->kernel_minor, true);
    w.kv_bool("hasPaca", rep->has_paca != 0, true);
    w.kv_bool("hasBti", rep->has_bti != 0, true);
    w.kv_bool("hasMte", rep->has_mte != 0, true);
    w.kv_bool("hasGpuOrWebview", rep->has_gpu_or_webview != 0, true);
    w.kv_str("selinuxCtx", rep->selinux_ctx, true);
    w.kv_str("unameRelease", rep->uname_release, true);
    w.end_obj();

    char ro_hash_buf[16];
    snprintf(ro_hash_buf, sizeof(ro_hash_buf), "0x%08x", rep->ro_mount_hash);

    w.raw_cstr(",\n  \"metrics\": {\n    ");
    w.kv_i64("mountinfoLines", rep->mountinfo_lines, false);
    w.kv_i64("mountsLines", rep->mounts_lines, true);
    w.kv_i64("mountstatsLines", rep->mountstats_lines, true);
    w.kv_i64("mountstatsErrno", rep->mountstats_errno, true);
    w.kv_i64("roMountLines", rep->ro_mount_lines, true);
    w.kv_str("roMountHash", ro_hash_buf, true);
    w.kv_i64("mountOrphans", rep->mount_orphans, true);
    w.kv_i64("mountHoles", rep->mount_holes, true);
    w.raw_cstr(",\n    ");
    w.kv_i64("roFilesScanned", rep->ro_files_scanned, false);
    w.kv_i64("roDirsScanned", rep->ro_dirs_scanned, true);
    w.kv_i64("hiddenMountHits", rep->hidden_mount_hits, true);
    w.kv_i64("erofsRedirectHits", rep->erofs_redirect_hits, true);
    w.kv_i64("dpathLeakHits", rep->dpath_leak_hits, true);
    w.kv_i64("direntAnomalyHits", rep->dirent_anomaly_hits, true);
    w.kv_i64("renameat2Hits", rep->renameat2_hits, true);
    w.kv_i64("mmapWOkHits", rep->mmap_w_ok_hits, true);
    w.kv_i64("propDiffHits", rep->prop_diff_hits, true);
    w.raw_cstr(",\n    ");
    w.kv_i64("abiOracleAnomalies", rep->abi_oracle_anomalies, false);
    w.kv_i64("prioSysVisible", rep->prio_sys_visible, true);
    w.kv_i64("prioAppVisible", rep->prio_app_visible, true);
    w.kv_bool("selinuxEnforcing", rep->selinux_enforcing_verified != 0, true);
    w.raw_cstr(",\n    ");
    w.kv_i64("elfLibsChecked", rep->elf_libs_checked, false);
    w.kv_i64("elfTextTamper", rep->elf_text_tamper_hits, true);
    w.kv_i64("elfGotHook", rep->elf_got_hook_hits, true);
    w.raw_cstr(",\n    ");
    w.kv_i64("smapsRxDirty", rep->smaps_rx_dirty_hits, false);
    w.kv_i64("smapsRelroCow", rep->smaps_relro_cow_hits, true);
    w.kv_i64("smapsBtiMissing", rep->smaps_bti_missing_hits, true);
    w.kv_i64("smapsAnonExec", rep->smaps_anon_exec_hits, true);
    w.kv_i64("smapsVmaSplits", rep->smaps_vma_split_hits, true);
    w.kv_i64("atexitAnomalies", rep->atexit_anomaly_hits, true);
    w.kv_i64("suspFd", rep->suspicious_fd_hits, true);
    w.kv_i64("suspThreads", rep->suspicious_thread_hits, true);
    w.raw_cstr("\n  },\n");

    w.raw_cstr("  \"domains\": {\n    \"ksu\": ");
    w.begin_obj();
    w.kv_str("verdict", verdict_str(rep->ksu_verdict), false);
    w.kv_i64("tier1Hits", rep->ksu_tier1_hits, true);
    w.kv_i64("score", rep->ksu_score, true);
    w.kv_str("summary", rep->ksu_summary, true);
    w.end_obj();
    w.raw_cstr(",\n    \"zygisk\": ");
    w.begin_obj();
    w.kv_str("verdict", verdict_str(rep->zygisk_verdict), false);
    w.kv_i64("tier1Hits", rep->zygisk_tier1_hits, true);
    w.kv_i64("score", rep->zygisk_score, true);
    w.kv_str("summary", rep->zygisk_summary, true);
    w.end_obj();
    w.raw_cstr("\n  },\n");

    w.raw_cstr("  \"findings\": [\n");
    int count = rep->finding_count;
    if (count < 0) count = 0;
    if (count > HB_MAX_FINDINGS) count = HB_MAX_FINDINGS;
    for (int i = 0; i < count; i++) {
        const hb_finding_t *f = &rep->findings[i];
        w.raw_cstr("    ");
        w.begin_obj();
        w.kv_str("code", f->code, false);
        w.kv_str("id", f->id, true);
        w.kv_str("domain", f->domain, true);
        w.kv_str("title", f->title, true);
        w.kv_i64("tier", f->tier, true);
        w.kv_i64("score", f->score, true);
        w.kv_i64("phase", f->phase, true);
        w.kv_str("isolation", iso_str(f->iso_mode), true);
        w.kv_u64("durationUs", f->duration_us, true);
        w.kv_str("verdict", verdict_str(f->verdict), true);
        w.kv_str("summary", f->summary, true);
        w.kv_str("evidence", f->evidence, true);
        if (f->raw_len > 0 && rep->raw_arena &&
            f->raw_off <= rep->raw_arena_len &&
            f->raw_len <= rep->raw_arena_len - f->raw_off) {
            w.key("rawEvidence", true);
            w.raw(rep->raw_arena + f->raw_off, f->raw_len);
        }
        w.end_obj();
        w.raw_cstr((i + 1 < count) ? ",\n" : "\n");
    }
    w.raw_cstr("  ],\n");

    w.raw_cstr("  \"overall\": ");
    w.begin_obj();
    w.kv_str("verdict", verdict_str(rep->overall_verdict), false);
    w.kv_i64("tier1Hits", rep->total_tier1_hits, true);
    w.kv_i64("score", rep->total_score, true);
    w.kv_str("summary", rep->overall_summary, true);
    w.end_obj();
    w.raw_cstr("\n}\n");

    return w.release_c_str();
}

int hb_native_report_to_json(const hb_native_report_t *rep, char *buf, size_t buf_size) {
    if (!rep || !buf || buf_size == 0) return -1;
    char *dyn = hb_native_report_to_json_alloc(rep);
    if (!dyn) {
        buf[0] = '\0';
        return -1;
    }
    size_t n = strlen(dyn);
    if (n >= buf_size) n = buf_size - 1;
    memcpy(buf, dyn, n);
    buf[n] = '\0';
    free(dyn);
    return static_cast<int>(n);
}

} // extern "C"
