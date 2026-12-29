#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "hb_internal.h"
#include "hb_raii.hpp"

#include <android/api-level.h>
#include <ctype.h>
#include <dirent.h>
#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/system_properties.h>
#include <sys/un.h>
#include <sys/vfs.h>
#include <sys/xattr.h>
#include <unistd.h>

#ifndef F_SEAL_SHRINK
#define F_SEAL_SHRINK 0x0002
#endif
#ifndef F_SEAL_GROW
#define F_SEAL_GROW   0x0004
#endif
#ifndef F_SEAL_WRITE
#define F_SEAL_WRITE  0x0008
#endif
#ifndef DF_TEXTREL
#define DF_TEXTREL    0x00000004
#endif

namespace {

/* ============================================================================
 * Multi-ABI ELF Helpers (LP64 ARM64/x86_64 + ILP32 ARM32)
 * ============================================================================ */
static bool is_core_elf_multiabi(const char *path) noexcept {
    /* AUD-07: Delegate strictly to hb_is_preloaded_core_elf() (which validates both
     * 32-bit and 64-bit /system/|/apex/|/system_ext/ paths without basename-only bypass). */
    return hb_is_preloaded_core_elf(path) != 0;
}

static bool add_uintptr_checked(uintptr_t a, uintptr_t b, uintptr_t *out) noexcept {
    return !__builtin_add_overflow(a, b, out);
}

static bool page_align_up_checked(uintptr_t addr, size_t pg, uintptr_t *out) noexcept {
    uintptr_t tmp = 0;
    if (__builtin_add_overflow(addr, static_cast<uintptr_t>(pg - 1u), &tmp)) return false;
    *out = tmp & ~static_cast<uintptr_t>(pg - 1u);
    return true;
}

/* Safely inspect PT_DYNAMIC for DT_TEXTREL / DF_TEXTREL (ARM32 text relocation guard). */
static bool elf_has_textrel_dyn(const hb_proc_snap_t *snap, const struct dl_phdr_info *info) noexcept {
    if (!snap || !info || !info->dlpi_phdr) return false;
    for (int i = 0; i < info->dlpi_phnum; ++i) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        if (ph->p_type != PT_DYNAMIC || ph->p_memsz < sizeof(ElfW(Dyn))) continue;
        uintptr_t daddr = 0;
        if (!add_uintptr_checked(static_cast<uintptr_t>(info->dlpi_addr),
                                 static_cast<uintptr_t>(ph->p_vaddr), &daddr)) {
            return false;
        }
        size_t max_dyn = static_cast<size_t>(ph->p_memsz) / sizeof(ElfW(Dyn));
        if (max_dyn > 4096u) max_dyn = 4096u;
        size_t bytes = max_dyn * sizeof(ElfW(Dyn));
        if (!hb_is_range_readable(snap, daddr, bytes)) return false;

        ElfW(Dyn) chunk[64];
        size_t idx = 0;
        while (idx < max_dyn) {
            size_t n = max_dyn - idx;
            if (n > 64u) n = 64u;
            if (hb_safe_copy_from_self(reinterpret_cast<const void *>(daddr + idx * sizeof(ElfW(Dyn))),
                                       chunk, n * sizeof(ElfW(Dyn))) != 0) {
                return false;
            }
            for (size_t k = 0; k < n; ++k) {
                if (chunk[k].d_tag == DT_NULL) return false;
                if (chunk[k].d_tag == DT_TEXTREL) return true;
                if (chunk[k].d_tag == DT_FLAGS && (chunk[k].d_un.d_val & DF_TEXTREL)) return true;
            }
            idx += n;
        }
        return false;
    }
    return false;
}

struct core_elf_info_t {
    char name[256];
    uintptr_t base;
    uintptr_t relro_start;
    uintptr_t relro_end;
    size_t min_load_align;
    int exec_load_segs;
    bool has_textrel;
};

struct core_elf_list_t {
    core_elf_info_t items[16];
    int count;
    size_t page_size;
    const hb_proc_snap_t *snap;
};

static int collect_core_elfs_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    auto *list = static_cast<core_elf_list_t *>(data);
    if (!info->dlpi_name || info->dlpi_name[0] != '/') return 0;
    if (!is_core_elf_multiabi(info->dlpi_name)) return 0;
    if (list->count >= 16) return 0;

    core_elf_info_t *it = &list->items[list->count++];
    memset(it, 0, sizeof(*it));
    snprintf(it->name, sizeof(it->name), "%s", info->dlpi_name);
    it->base = static_cast<uintptr_t>(info->dlpi_addr);
    it->min_load_align = static_cast<size_t>(-1);
    if (!hb::arch::kIs64Bit) {
        it->has_textrel = elf_has_textrel_dyn(list->snap, info);
    }

    size_t pg = list->page_size ? list->page_size : 4096u;
    for (int i = 0; i < info->dlpi_phnum; ++i) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        if (ph->p_type == PT_LOAD) {
            if (ph->p_align > 0 && static_cast<size_t>(ph->p_align) < it->min_load_align) {
                it->min_load_align = static_cast<size_t>(ph->p_align);
            }
            if (ph->p_flags & PF_X) it->exec_load_segs++;
        } else if (ph->p_type == PT_GNU_RELRO && ph->p_memsz > 0) {
            /* Bionic protects ONLY full pages [PAGE_START(vaddr), PAGE_START(vaddr + memsz)) as r--p.
             * Never round relro_end UP into the trailing writable .data page! */
            uintptr_t s = 0, e = 0;
            if (add_uintptr_checked(static_cast<uintptr_t>(info->dlpi_addr),
                                    static_cast<uintptr_t>(ph->p_vaddr), &s) &&
                add_uintptr_checked(s, static_cast<uintptr_t>(ph->p_memsz), &e)) {
                uintptr_t rs = s & ~static_cast<uintptr_t>(pg - 1u);
                uintptr_t re = e & ~static_cast<uintptr_t>(pg - 1u);
                if (re > rs) {
                    it->relro_start = rs;
                    it->relro_end   = re;
                } else {
                    it->relro_start = 0;
                    it->relro_end   = 0;
                }
            }
        }
    }
    return 0;
}

/* ZN-4 + 16KB compat + ARM32 DT_TEXTREL: dynamic list of ALL loaded file-backed ELFs (no 128/512 cap!) */
struct relro_lib_t {
    uintptr_t min_addr;
    uintptr_t max_addr;
    uintptr_t relro_start;
    uintptr_t relro_end;
    size_t min_load_align;
    bool has_textrel;
    char name[256];
};

struct relro_lib_list_t {
    hb::OwnedArray<relro_lib_t> libs;
    size_t page_size;
    const hb_proc_snap_t *snap;
    bool oom;
};

static int collect_all_relro_libs_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    auto *rl = static_cast<relro_lib_list_t *>(data);
    if (rl->oom) return 1;
    if (!info->dlpi_name || info->dlpi_name[0] != '/') return 0;

    uintptr_t min_a = static_cast<uintptr_t>(-1), max_a = 0;
    uintptr_t rs = 0, re = 0;
    size_t min_al = static_cast<size_t>(-1);
    size_t pg = rl->page_size ? rl->page_size : 4096u;

    for (int i = 0; i < info->dlpi_phnum; ++i) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        if (ph->p_type == PT_LOAD && ph->p_memsz > 0) {
            if (ph->p_align > 0 && static_cast<size_t>(ph->p_align) < min_al) {
                min_al = static_cast<size_t>(ph->p_align);
            }
            uintptr_t s_raw = 0, e_raw = 0, e_al = 0;
            if (add_uintptr_checked(static_cast<uintptr_t>(info->dlpi_addr),
                                    static_cast<uintptr_t>(ph->p_vaddr), &s_raw) &&
                add_uintptr_checked(s_raw, static_cast<uintptr_t>(ph->p_memsz), &e_raw) &&
                page_align_up_checked(e_raw, pg, &e_al)) {
                uintptr_t s_al = s_raw & ~static_cast<uintptr_t>(pg - 1u);
                if (s_al < min_a) min_a = s_al;
                if (e_al > max_a) max_a = e_al;
            }
        } else if (ph->p_type == PT_GNU_RELRO && ph->p_memsz > 0) {
            uintptr_t s = 0, e = 0;
            if (add_uintptr_checked(static_cast<uintptr_t>(info->dlpi_addr),
                                    static_cast<uintptr_t>(ph->p_vaddr), &s) &&
                add_uintptr_checked(s, static_cast<uintptr_t>(ph->p_memsz), &e)) {
                rs = s & ~static_cast<uintptr_t>(pg - 1u);
                re = e & ~static_cast<uintptr_t>(pg - 1u);
            }
        }
    }

    bool textrel = (!hb::arch::kIs64Bit) ? elf_has_textrel_dyn(rl->snap, info) : false;
    if (max_a > min_a || min_al < pg || textrel) {
        relro_lib_t it;
        memset(&it, 0, sizeof(it));
        it.min_addr = (max_a > min_a) ? min_a : 0;
        it.max_addr = (max_a > min_a) ? max_a : 0;
        it.relro_start = (re > rs && min_al >= pg) ? rs : 0;
        it.relro_end   = (re > rs && min_al >= pg) ? re : 0;
        it.min_load_align = min_al;
        it.has_textrel = textrel;
        snprintf(it.name, sizeof(it.name), "%s", info->dlpi_name);
        if (!rl->libs.push_back(it)) {
            rl->oom = true;
            return 1;
        }
    }
    return 0;
}

static bool is_rx_dirty_exempt_lib(const relro_lib_list_t &rl, const char *path) noexcept {
    if (!path) return false;
    for (size_t i = 0; i < rl.libs.size(); ++i) {
        const relro_lib_t &lib = rl.libs[i];
        if (strcmp(lib.name, path) != 0) continue;
        if (lib.min_load_align < rl.page_size) return true;
        if (!hb::arch::kIs64Bit && lib.has_textrel) return true;
    }
    return false;
}

static bool is_in_dl_exec_segs(const hb_proc_snap_t *snap, uintptr_t addr) noexcept {
    for (int i = 0; i < snap->dl_seg_count; ++i) {
        if (addr >= snap->dl_segs[i].start && addr < snap->dl_segs[i].end) return true;
    }
    return false;
}

/* ============================================================================
 * [B3] Bionic AtexitArray Types & ELF .symtab Lookup Helpers
 * ============================================================================ */
struct hb_atexit_entry_t {
    uintptr_t fn;
    uintptr_t arg;
    uintptr_t dso;
};

/* Upstream bionic/libc/stdlib/atexit.cpp AtexitArray ABI:
 *   LP64 (ARM64/x86_64): { ptr(8), size(8), extracted(8), capacity(8), total_appends(8) } = 40B
 *   ILP32 (ARM32 EABI):  { ptr(4), size(4), extracted(4), capacity(4), total_appends(8) } = 24B */
struct hb_atexit_array_raw_t {
    uintptr_t array_ptr;
    size_t f1;
    size_t f2;
    size_t f3;
    uint64_t total_appends;
};
static_assert(sizeof(hb_atexit_array_raw_t) == (HB_ARCH_IS_64BIT ? 40u : 24u),
              "AtexitArray ABI layout mismatch");

static inline uint64_t atexit_page_end_of_index(uint64_t idx, size_t pg) noexcept {
    uint64_t p = static_cast<uint64_t>(pg ? pg : 4096u);
    uint64_t bytes = idx * static_cast<uint64_t>(sizeof(hb_atexit_entry_t));
    return (bytes + (p - 1u)) & ~(p - 1u);
}

struct dl_load_range_t {
    uintptr_t start;
    uintptr_t end;
};

struct dl_load_list_t {
    hb::OwnedArray<dl_load_range_t> ranges;
    size_t page_size;
    bool oom;
};

static int collect_all_load_ranges_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    auto *ll = static_cast<dl_load_list_t *>(data);
    if (ll->oom) return 1;
    size_t pg = ll->page_size ? ll->page_size : 4096u;
    for (int i = 0; i < info->dlpi_phnum; ++i) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        if (ph->p_type != PT_LOAD || ph->p_memsz == 0) continue;
        if (ll->ranges.size() >= 16384u) break;
        uintptr_t s = 0, e = 0, e_al = 0;
        if (!add_uintptr_checked(static_cast<uintptr_t>(info->dlpi_addr),
                                 static_cast<uintptr_t>(ph->p_vaddr), &s) ||
            !add_uintptr_checked(s, static_cast<uintptr_t>(ph->p_memsz), &e) ||
            !page_align_up_checked(e, pg, &e_al)) {
            continue;
        }
        dl_load_range_t rng{ s & ~static_cast<uintptr_t>(pg - 1u), e_al };
        if (!ll->ranges.push_back(rng)) {
            ll->oom = true;
            return 1;
        }
    }
    return 0;
}

static bool is_in_dl_load_ranges(const dl_load_list_t &ll, uintptr_t addr) noexcept {
    for (size_t i = 0; i < ll.ranges.size(); ++i) {
        if (addr >= ll.ranges[i].start && addr < ll.ranges[i].end) return true;
    }
    return false;
}

/* Resolves monolithic _ZL7g_array OR Clang LTO-split _ZL7g_array.0 .. _ZL7g_array.4 */
struct garray_syms_t {
    int found_mono;
    uintptr_t mono_addr;
    int found_split_mask;
    uintptr_t split_addr[5];
};

static int find_libc_garray_syms(const char *libc_path, uintptr_t libc_base, garray_syms_t *out) noexcept {
    memset(out, 0, sizeof(*out));
    hb::ScopedFd fd(static_cast<int>(hb::sys::openat(AT_FDCWD, libc_path, O_RDONLY | O_CLOEXEC, 0)));
    if (!fd) return -1;

    struct stat st;
    if (fstat(fd.get(), &st) != 0 ||
        st.st_size < static_cast<off_t>(sizeof(ElfW(Ehdr))) ||
        static_cast<uint64_t>(st.st_size) > 256ULL * 1024ULL * 1024ULL) {
        return -1;
    }

    size_t fsz = static_cast<size_t>(st.st_size);
    hb::ScopedMmap mapped = hb::ScopedMmap::map(nullptr, fsz, PROT_READ, MAP_PRIVATE, fd.get(), 0);
    fd.reset();
    if (!mapped) return -1;

    hb::CheckedSpan span(mapped.bytes(), mapped.size());
    ElfW(Ehdr) eh;
    if (!span.read(0, &eh)) return -1;
    if (memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 ||
        eh.e_ident[EI_CLASS] != HB_ARCH_ELF_CLASS ||
        eh.e_machine != HB_ARCH_ELF_MACHINE ||
        eh.e_shentsize != sizeof(ElfW(Shdr)) ||
        eh.e_shoff == 0 || eh.e_shnum == 0 || eh.e_shnum >= 1024u) {
        return -1;
    }

    size_t sht_bytes = 0;
    if (__builtin_mul_overflow(static_cast<size_t>(eh.e_shnum),
                               static_cast<size_t>(eh.e_shentsize), &sht_bytes) ||
        !span.in_bounds(static_cast<size_t>(eh.e_shoff), sht_bytes)) {
        return -1;
    }

    for (uint16_t i = 0; i < eh.e_shnum; ++i) {
        ElfW(Shdr) sh;
        if (!span.read(static_cast<size_t>(eh.e_shoff) + static_cast<size_t>(i) * sizeof(ElfW(Shdr)), &sh)) {
            continue;
        }
        if (sh.sh_type != SHT_SYMTAB || sh.sh_link >= eh.e_shnum) continue;

        ElfW(Shdr) str_sh;
        if (!span.read(static_cast<size_t>(eh.e_shoff) + static_cast<size_t>(sh.sh_link) * sizeof(ElfW(Shdr)),
                       &str_sh)) {
            continue;
        }
        if (!span.in_bounds(static_cast<size_t>(sh.sh_offset), static_cast<size_t>(sh.sh_size)) ||
            !span.in_bounds(static_cast<size_t>(str_sh.sh_offset), static_cast<size_t>(str_sh.sh_size))) {
            continue;
        }

        hb::CheckedSpan sym_span = span.subspan(static_cast<size_t>(sh.sh_offset), static_cast<size_t>(sh.sh_size));
        hb::CheckedSpan str_span = span.subspan(static_cast<size_t>(str_sh.sh_offset), static_cast<size_t>(str_sh.sh_size));
        size_t nsyms = sym_span.size() / sizeof(ElfW(Sym));
        for (size_t j = 0; j < nsyms; ++j) {
            ElfW(Sym) sym;
            if (!sym_span.read(j * sizeof(ElfW(Sym)), &sym)) break;
            if (sym.st_value == 0) continue;
            size_t nlen = 0;
            if (!str_span.cstr_len(static_cast<size_t>(sym.st_name), &nlen)) continue;
            const char *nm = reinterpret_cast<const char *>(str_span.data() + sym.st_name);
            uintptr_t addr = 0;
            if (!add_uintptr_checked(libc_base, static_cast<uintptr_t>(sym.st_value), &addr)) continue;
            if (strcmp(nm, "_ZL7g_array") == 0) {
                /* AUD-04: Require full 5-field AtexitArray size to prevent OOB read on Android 9-13 4-field ABI. */
                if (sym.st_size >= sizeof(hb_atexit_array_raw_t)) {
                    out->found_mono = 1;
                    out->mono_addr = addr;
                }
            } else if (nlen == 13u && strncmp(nm, "_ZL7g_array.", 12) == 0 &&
                       nm[12] >= '0' && nm[12] <= '4') {
                int idx = nm[12] - '0';
                if (idx == 4 && sym.st_size != sizeof(uint64_t)) continue;
                out->found_split_mask |= (1 << idx);
                out->split_addr[idx] = addr;
            }
        }
        break;
    }

    return (out->found_mono || out->found_split_mask == 0x1f) ? 0 : -1;
}

struct libc_loc_t {
    char path[256];
    uintptr_t base;
};

static int find_libc_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    auto *loc = static_cast<libc_loc_t *>(data);
    if (info->dlpi_name && strstr(info->dlpi_name, "/libc.so") != nullptr) {
        snprintf(loc->path, sizeof(loc->path), "%s", info->dlpi_name);
        loc->base = static_cast<uintptr_t>(info->dlpi_addr);
        return 1;
    }
    return 0;
}

/* ============================================================================
 * [B4] Helper
 * ============================================================================ */
static bool is_legit_file_exec_non_so(const char *path) noexcept {
    if (!path || path[0] != '/') return false;
    if (strstr(path, "(deleted)") != nullptr) return false;
    if (strncmp(path, "/memfd:", 7) == 0) return false;
    if (strstr(path, "/data/adb") != nullptr || strstr(path, "/data/local/tmp") != nullptr) return false;
    if (strstr(path, ".odex") || strstr(path, ".oat") || strstr(path, ".vdex") ||
        strstr(path, ".apk") || strstr(path, ".dex") || strstr(path, "/bin/")) {
        return true;
    }
    return false;
}

/* ============================================================================
 * [B5] Full dl_iterate_phdr GOT (DT_RELA + DT_REL) + .text + Env Helpers
 * ============================================================================ */
struct b5_elf_ctx_t {
    const hb_proc_snap_t *snap;
    int total_libs_got;
    int core_libs_text;
    int text_tamper_hits;
    int got_hook_hits;
    char text_ev[340];
    char got_ev[340];
};

static bool is_legit_got_target(const hb_proc_snap_t *snap, uintptr_t raw_target) noexcept {
    uintptr_t target = hb::arch::strip_code_ptr(raw_target);
    const hb_vma_t *v = hb_find_vma(snap, target, 1);
    if (!v || !v->x) return false;
    if (v->path[0] != '/') return false;
    if (strncmp(v->path, "/memfd:", 7) == 0) return false;
    if (strstr(v->path, "(deleted)") != nullptr) return false;
    if (strstr(v->path, "/data/adb") != nullptr || strstr(v->path, "/data/local/tmp") != nullptr) return false;
    if (!is_in_dl_exec_segs(snap, target)) return false;
    return true;
}

static bool b5_is_critical_sym(const char *sym_name) noexcept {
    if (!sym_name) return false;
    static const char *const k_crit[] = {
        "openat", "statx", "faccessat", "newfstatat", "dlopen", "prctl",
        "fork", "AIBinder_transact", "__system_property_read_callback"
    };
    for (size_t i = 0; i < sizeof(k_crit) / sizeof(k_crit[0]); ++i) {
        if (strcmp(sym_name, k_crit[i]) == 0) return true;
    }
    return false;
}

static bool b5_read_sym_safe(const hb_proc_snap_t *snap, uintptr_t symtab, uint32_t sidx,
                             ElfW(Sym) *out_sym) noexcept {
    if (symtab == 0 || !out_sym) return false;
    size_t byte_off = 0;
    if (__builtin_mul_overflow(static_cast<size_t>(sidx), sizeof(ElfW(Sym)), &byte_off)) return false;
    uintptr_t sym_addr = 0;
    if (!add_uintptr_checked(symtab, byte_off, &sym_addr)) return false;
    if (!hb_is_range_readable(snap, sym_addr, sizeof(ElfW(Sym)))) return false;
    return hb_safe_copy_from_self(reinterpret_cast<const void *>(sym_addr), out_sym, sizeof(ElfW(Sym))) == 0;
}

static void b5_read_sym_name_safe(const hb_proc_snap_t *snap, uintptr_t symtab,
                                  const char *strs, size_t strsz, uint32_t sidx,
                                  char *out_buf, size_t out_cap) noexcept {
    if (!out_buf || out_cap == 0) return;
    snprintf(out_buf, out_cap, "?");
    if (symtab == 0 || !strs || strsz == 0 || out_cap < 2u) return;

    ElfW(Sym) sym;
    if (!b5_read_sym_safe(snap, symtab, sidx, &sym)) return;
    size_t noff = static_cast<size_t>(sym.st_name);
    if (noff >= strsz) return;

    /* AUD-05: Copy bounded window via hb_safe_copy_from_self FIRST, then scan locally with memchr
     * for NUL (ZERO raw dereference of strs + noff before safe pipe copy!). */
    size_t avail = strsz - noff;
    size_t to_copy = (avail < out_cap - 1u) ? avail : (out_cap - 1u);
    if (to_copy == 0) return;

    if (hb_safe_copy_from_self(strs + noff, out_buf, to_copy) != 0) {
        snprintf(out_buf, out_cap, "?");
        return;
    }
    const void *nul = memchr(out_buf, '\0', to_copy);
    if (!nul) {
        if (to_copy == avail) {
            snprintf(out_buf, out_cap, "?");
            return;
        }
        out_buf[to_copy] = '\0';
    } else {
        out_buf[to_copy] = '\0';
    }
}

static void b5_check_rel_slot(const struct dl_phdr_info *info, b5_elf_ctx_t *ctx,
                              uintptr_t r_offset, uint32_t sidx,
                              uintptr_t symtab, const char *strs, size_t strsz,
                              const char *kind) noexcept {
    uintptr_t slot_addr = 0;
    if (!add_uintptr_checked(static_cast<uintptr_t>(info->dlpi_addr), r_offset, &slot_addr)) return;
    if (!hb_is_range_readable(ctx->snap, slot_addr, sizeof(uintptr_t))) return;

    uintptr_t target = 0;
    if (hb_safe_copy_from_self(reinterpret_cast<const void *>(slot_addr), &target, sizeof(target)) != 0 ||
        target == 0) {
        return;
    }

    char sym_name[128];
    b5_read_sym_name_safe(ctx->snap, symtab, strs, strsz, sidx, sym_name, sizeof(sym_name));

    uintptr_t clean_t = hb::arch::strip_code_ptr(target);
    if (!is_legit_got_target(ctx->snap, target)) {
        Dl_info dli;
        const hb_vma_t *tv = hb_find_vma(ctx->snap, clean_t, 1);
        if (dladdr(reinterpret_cast<void *>(clean_t), &dli) != 0 && dli.dli_fname &&
            dli.dli_fname[0] == '/' && tv && tv->x && tv->path[0] == '/' &&
            strstr(tv->path, "(deleted)") == nullptr && strstr(tv->path, "/data/adb") == nullptr) {
            return;
        }
        ctx->got_hook_hits++;
        if (ctx->got_ev[0] == '\0') {
            const char *base = strrchr(info->dlpi_name, '/');
            snprintf(ctx->got_ev, sizeof(ctx->got_ev), "%s!%s[%s] -> 0x%lx (%s)",
                     base ? base + 1 : info->dlpi_name, kind, sym_name,
                     static_cast<unsigned long>(clean_t),
                     (tv && tv->path[0]) ? tv->path : "<anon/unregistered>");
        }
    } else if (b5_is_critical_sym(sym_name)) {
        /* B5+: Block mid-function gadget redirection inside legitimate .so on critical wrappers */
        Dl_info dli;
        if (dladdr(reinterpret_cast<void *>(clean_t), &dli) != 0 && dli.dli_saddr != nullptr &&
            hb::arch::strip_code_ptr(reinterpret_cast<uintptr_t>(dli.dli_saddr)) != clean_t) {
            ctx->got_hook_hits++;
            if (ctx->got_ev[0] == '\0') {
                const char *base = strrchr(info->dlpi_name, '/');
                snprintf(ctx->got_ev, sizeof(ctx->got_ev),
                         "%s!%s[%s] -> mid-func gadget 0x%lx != %s(0x%lx)",
                         base ? base + 1 : info->dlpi_name, kind, sym_name,
                         static_cast<unsigned long>(clean_t), dli.dli_sname ? dli.dli_sname : "?",
                         static_cast<unsigned long>(hb::arch::strip_code_ptr(reinterpret_cast<uintptr_t>(dli.dli_saddr))));
            }
        }
    }
}

template <typename RelT>
static void b5_scan_rel_table(const struct dl_phdr_info *info, b5_elf_ctx_t *ctx,
                              uintptr_t tbl_addr, size_t tbl_bytes,
                              uintptr_t symtab, const char *strs, size_t strsz,
                              uint32_t want_type, bool require_stt_func, const char *kind) noexcept {
    if (tbl_addr == 0 || tbl_bytes < sizeof(RelT)) return;
    if (!hb_is_range_readable(ctx->snap, tbl_addr, tbl_bytes)) return;
    size_t n_rel = tbl_bytes / sizeof(RelT);
    if (n_rel > 65536u) n_rel = 65536u;

    RelT chunk[128];
    size_t idx = 0;
    while (idx < n_rel) {
        size_t batch = n_rel - idx;
        if (batch > 128u) batch = 128u;
        uintptr_t src_addr = 0;
        if (!add_uintptr_checked(tbl_addr, idx * sizeof(RelT), &src_addr)) break;
        if (hb_safe_copy_from_self(reinterpret_cast<const void *>(src_addr),
                                   chunk, batch * sizeof(RelT)) != 0) {
            break;
        }
        for (size_t k = 0; k < batch; ++k) {
            uint32_t rtype = static_cast<uint32_t>(HB_ELF_R_TYPE(chunk[k].r_info));
            if (rtype != want_type) continue;
            uint32_t sidx = static_cast<uint32_t>(HB_ELF_R_SYM(chunk[k].r_info));
            if (require_stt_func) {
                ElfW(Sym) sym;
                if (!b5_read_sym_safe(ctx->snap, symtab, sidx, &sym)) continue;
                if (HB_ELF_ST_TYPE(sym.st_info) != STT_FUNC) continue;
            }
            b5_check_rel_slot(info, ctx, static_cast<uintptr_t>(chunk[k].r_offset),
                              sidx, symtab, strs, strsz, kind);
        }
        idx += batch;
    }
}

static void b5_audit_got(const struct dl_phdr_info *info, b5_elf_ctx_t *ctx) noexcept {
    uintptr_t dyn_addr = 0;
    size_t dyn_memsz = 0;
    for (int i = 0; i < info->dlpi_phnum; ++i) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        if (ph->p_type == PT_DYNAMIC && ph->p_memsz >= sizeof(ElfW(Dyn))) {
            uintptr_t daddr = 0;
            if (add_uintptr_checked(static_cast<uintptr_t>(info->dlpi_addr),
                                    static_cast<uintptr_t>(ph->p_vaddr), &daddr) &&
                hb_is_range_readable(ctx->snap, daddr, static_cast<size_t>(ph->p_memsz))) {
                dyn_addr = daddr;
                dyn_memsz = static_cast<size_t>(ph->p_memsz);
            }
            break;
        }
    }
    if (dyn_addr == 0) return;

    /* Strictly bound PT_DYNAMIC traversal by p_memsz / sizeof(ElfW(Dyn)) and read via hb_safe_copy_from_self */
    size_t max_dyn = dyn_memsz / sizeof(ElfW(Dyn));
    if (max_dyn > 4096u) max_dyn = 4096u;
    hb::OwnedArray<ElfW(Dyn)> dyns;
    if (!dyns.alloc_zeroed(max_dyn)) return;
    if (hb_safe_copy_from_self(reinterpret_cast<const void *>(dyn_addr),
                               dyns.data(), max_dyn * sizeof(ElfW(Dyn))) != 0) {
        return;
    }

    uintptr_t jmprel = 0, rela = 0, rel = 0, symtab = 0, strtab = 0;
    size_t pltrelsz = 0, relasz = 0, relsz = 0, strsz = 0;
    int pltrel_type = 0;

    for (size_t i = 0; i < max_dyn; ++i) {
        const ElfW(Dyn) &d = dyns[i];
        if (d.d_tag == DT_NULL) break;
        switch (d.d_tag) {
            case DT_JMPREL:   jmprel = static_cast<uintptr_t>(d.d_un.d_ptr); break;
            case DT_PLTRELSZ: pltrelsz = static_cast<size_t>(d.d_un.d_val); break;
            case DT_PLTREL:   pltrel_type = static_cast<int>(d.d_un.d_val); break;
            case DT_RELA:     rela = static_cast<uintptr_t>(d.d_un.d_ptr); break;
            case DT_RELASZ:   relasz = static_cast<size_t>(d.d_un.d_val); break;
            case DT_REL:      rel = static_cast<uintptr_t>(d.d_un.d_ptr); break;
            case DT_RELSZ:    relsz = static_cast<size_t>(d.d_un.d_val); break;
            case DT_SYMTAB:   symtab = static_cast<uintptr_t>(d.d_un.d_ptr); break;
            case DT_STRTAB:   strtab = static_cast<uintptr_t>(d.d_un.d_ptr); break;
            case DT_STRSZ:    strsz = static_cast<size_t>(d.d_un.d_val); break;
            default: break;
        }
    }

    uintptr_t base = static_cast<uintptr_t>(info->dlpi_addr);
    if (jmprel && jmprel < base) jmprel += base;
    if (rela && rela < base) rela += base;
    if (rel && rel < base) rel += base;
    if (symtab && symtab < base) symtab += base;
    if (strtab && strtab < base) strtab += base;

    uintptr_t valid_symtab = (symtab && hb_is_range_readable(ctx->snap, symtab, sizeof(ElfW(Sym)))) ? symtab : 0;
    const char *strs = (strtab && strsz > 0 && hb_is_range_readable(ctx->snap, strtab, strsz))
                           ? reinterpret_cast<const char *>(strtab) : nullptr;

    /* 1. DT_JMPREL (JUMP_SLOT) — supports BOTH DT_RELA (ARM64/x86_64) AND DT_REL (ARM32) */
    if (jmprel != 0 && pltrelsz != 0) {
        if (pltrel_type == DT_RELA) {
            b5_scan_rel_table<ElfW(Rela)>(info, ctx, jmprel, pltrelsz, valid_symtab, strs, strsz,
                                          HB_R_JUMP_SLOT, false, "GOT");
        } else if (pltrel_type == DT_REL) {
            b5_scan_rel_table<ElfW(Rel)>(info, ctx, jmprel, pltrelsz, valid_symtab, strs, strsz,
                                         HB_R_JUMP_SLOT, false, "GOT");
        }
    }

    /* 2. B5+: DT_RELA / DT_REL (GLOB_DAT on STT_FUNC — catches -fno-plt across all ABIs) */
    if (rela != 0 && relasz != 0 && valid_symtab != 0) {
        b5_scan_rel_table<ElfW(Rela)>(info, ctx, rela, relasz, valid_symtab, strs, strsz,
                                      HB_R_GLOB_DAT, true, "GLOB_DAT");
    }
    if (rel != 0 && relsz != 0 && valid_symtab != 0) {
        b5_scan_rel_table<ElfW(Rel)>(info, ctx, rel, relsz, valid_symtab, strs, strsz,
                                     HB_R_GLOB_DAT, true, "GLOB_DAT");
    }
}

static void b5_audit_text(const struct dl_phdr_info *info, b5_elf_ctx_t *ctx) noexcept {
    /* On ARM32, skip disk-vs-mem .text match if the library legitimately carries DT_TEXTREL. */
    if (!hb::arch::kIs64Bit && elf_has_textrel_dyn(ctx->snap, info)) return;

    hb::ScopedFd fd(static_cast<int>(hb::sys::openat(AT_FDCWD, info->dlpi_name, O_RDONLY | O_CLOEXEC, 0)));
    if (!fd) return;

    struct stat st;
    if (fstat(fd.get(), &st) != 0 || st.st_size <= 0 ||
        static_cast<uint64_t>(st.st_size) > 256ULL * 1024ULL * 1024ULL) {
        return;
    }
    size_t fsz = static_cast<size_t>(st.st_size);

    hb::ScopedMmap disk_map = hb::ScopedMmap::map(nullptr, fsz, PROT_READ, MAP_PRIVATE, fd.get(), 0);
    fd.reset();
    if (!disk_map) return;

    hb::CheckedSpan disk_span(disk_map.bytes(), disk_map.size());

    /* AUD-05: Compare .text in 64 KiB chunks copied via hb_safe_copy_from_self so
     * XOM (--x) or concurrent munmap skips safely without SIGSEGV! */
    constexpr size_t kChunkBytes = 64u * 1024u;
    hb::OwnedArray<uint8_t> mem_chunk;
    if (!mem_chunk.alloc_zeroed(kChunkBytes)) return;

    for (int i = 0; i < info->dlpi_phnum; ++i) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        if (ph->p_type != PT_LOAD || !(ph->p_flags & PF_X) || ph->p_filesz == 0) continue;
        if (ph->p_align > 0 && static_cast<size_t>(ph->p_align) < ctx->snap->page_size) continue;
        if (!disk_span.in_bounds(static_cast<size_t>(ph->p_offset), static_cast<size_t>(ph->p_filesz))) {
            continue;
        }

        uintptr_t mem_addr = 0;
        if (!add_uintptr_checked(static_cast<uintptr_t>(info->dlpi_addr),
                                 static_cast<uintptr_t>(ph->p_vaddr), &mem_addr)) {
            continue;
        }
        size_t cmp_len = static_cast<size_t>(ph->p_filesz);
        /* B5+: Raise cap to 32MB so full libart.so .text is compared byte-for-byte */
        if (cmp_len > 32u * 1024u * 1024u) cmp_len = 32u * 1024u * 1024u;
        if (!hb_is_range_readable(ctx->snap, mem_addr, cmp_len)) continue;

        const uint8_t *ref = disk_span.data() + ph->p_offset;
        bool seg_tampered = false;
        for (size_t chunk_off = 0; chunk_off < cmp_len; chunk_off += kChunkBytes) {
            size_t chunk_len = cmp_len - chunk_off;
            if (chunk_len > kChunkBytes) chunk_len = kChunkBytes;
            if (hb_safe_copy_from_self(reinterpret_cast<const void *>(mem_addr + chunk_off),
                                       mem_chunk.data(), chunk_len) != 0) {
                break;
            }
            if (memcmp(mem_chunk.data(), ref + chunk_off, chunk_len) != 0) {
                size_t rel = 0;
                while (rel + 4u <= chunk_len &&
                       memcmp(mem_chunk.data() + rel, ref + chunk_off + rel, 4u) == 0) {
                    rel += 4u;
                }
                uint32_t insn_mem = 0, insn_ref = 0;
                if (rel + 4u <= chunk_len) {
                    memcpy(&insn_mem, mem_chunk.data() + rel, 4u);
                    memcpy(&insn_ref, ref + chunk_off + rel, 4u);
                }
                size_t off = chunk_off + rel;
                ctx->text_tamper_hits++;
                if (ctx->text_ev[0] == '\0') {
                    const char *base = strrchr(info->dlpi_name, '/');
                    snprintf(ctx->text_ev, sizeof(ctx->text_ev),
                             "%s .text+0x%zx modified: mem=0x%08x disk=0x%08x",
                             base ? base + 1 : info->dlpi_name, off, insn_mem, insn_ref);
                }
                seg_tampered = true;
                break;
            }
        }
        if (seg_tampered) break;
    }
}

static int b5_dl_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    auto *ctx = static_cast<b5_elf_ctx_t *>(data);
    if (!info->dlpi_name || info->dlpi_name[0] != '/') return 0;

    /* AUD-14: Raised from 256 to 2048 so heavy Compose/WebView processes & libhbprobe.so are audited. */
    if (ctx->total_libs_got < 2048) {
        ctx->total_libs_got++;
        b5_audit_got(info, ctx);
    }

    const char *base = strrchr(info->dlpi_name, '/');
    base = base ? (base + 1) : info->dlpi_name;
    if (is_core_elf_multiabi(info->dlpi_name) ||
        strcmp(base, "libnativehelper.so") == 0 ||
        strcmp(base, "libdl.so") == 0) {
        ctx->core_libs_text++;
        b5_audit_text(info, ctx);
    }
    return 0;
}

static bool is_legit_non_exec_memfd_name(const char *t) noexcept {
    static const char *const k_ok[] = {
        "jit", "ashmem", "gralloc", "dmabuf", "CursorWindow", "SurfaceFlinger",
        "hwui", "skia", "SharedMemory", "binder", "perfetto", "audio", "aaudio",
        "webview", "v8", "dalvik", "oplus", "miui", "compose", "font", "vulkan",
        "egl", "gles", "parcel", "InputChannel", "BLAST",
        /* P2-5: Samsung & Huawei/Honor OEM memfd prefixes */
        "sem", "knox", "sec", "huawei", "emui", "hisi", "honor"
    };
    for (size_t i = 0; i < sizeof(k_ok) / sizeof(k_ok[0]); ++i) {
        if (strcasestr(t, k_ok[i]) != nullptr) return true;
    }
    return false;
}

/* ============================================================================
 * [B10] CFI Shadow Helpers (LP64-only)
 * ============================================================================ */
#if HB_ARCH_IS_64BIT
struct dl_env_t {
    uint64_t start;
    uint64_t end;
};

struct dl_env_list_t {
    hb::OwnedArray<dl_env_t> items;
    size_t page_size;
    bool oom;
};

static int collect_dl_envelopes_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    auto *el = static_cast<dl_env_list_t *>(data);
    if (el->oom) return 1;
    if (el->items.size() >= 8190u) return 0;
    size_t pg = el->page_size ? el->page_size : 4096u;
    uintptr_t min_a = static_cast<uintptr_t>(-1), max_a = 0;
    for (int i = 0; i < info->dlpi_phnum; ++i) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        if (ph->p_type != PT_LOAD || ph->p_memsz == 0) continue;
        uintptr_t s_raw = 0, e_raw = 0, e_al = 0;
        if (!add_uintptr_checked(static_cast<uintptr_t>(info->dlpi_addr),
                                 static_cast<uintptr_t>(ph->p_vaddr), &s_raw) ||
            !add_uintptr_checked(s_raw, static_cast<uintptr_t>(ph->p_memsz), &e_raw) ||
            !page_align_up_checked(e_raw, pg, &e_al)) {
            continue;
        }
        uintptr_t s_al = s_raw & ~static_cast<uintptr_t>(pg - 1u);
        if (s_al < min_a) min_a = s_al;
        if (e_al > max_a) max_a = e_al;
    }
    if (max_a > min_a) {
        dl_env_t env{ static_cast<uint64_t>(min_a), static_cast<uint64_t>(max_a) };
        if (!el->items.push_back(env)) {
            el->oom = true;
            return 1;
        }
    }
    return 0;
}
#endif

/* ============================================================================
 * [B11] LSP-B1/B3 Abstract UNIX Socket Helpers
 * ============================================================================ */
static int build_lsp_dex2oat_sockname(const char *path, char out[41], int *out_err) noexcept {
    if (out_err) *out_err = 0;
    uint64_t fields[5] = { 0, 0, 0, 0, 0 };

    if (android_get_device_api_level() >= 30) {
        hb_statx_t stx;
        long rc = hb_raw_statx(AT_FDCWD, path, 0, HB_STATX_BASIC_STATS, &stx);
        if (rc < 0) {
            if (out_err) *out_err = static_cast<int>(-rc);
            return -1;
        }
        fields[0] = stx.stx_ino;
        fields[1] = static_cast<uint64_t>(makedev(stx.stx_dev_major, stx.stx_dev_minor));
        fields[2] = static_cast<uint64_t>(stx.stx_mtime.tv_nsec);
        fields[3] = static_cast<uint64_t>(stx.stx_mtime.tv_sec);
        fields[4] = stx.stx_size;
    } else {
        struct stat st;
        if (stat(path, &st) != 0) {
            if (out_err) *out_err = errno;
            return -1;
        }
        fields[0] = static_cast<uint64_t>(st.st_ino);
        fields[1] = static_cast<uint64_t>(st.st_dev);
        fields[2] = static_cast<uint64_t>(st.st_mtim.tv_nsec);
        fields[3] = static_cast<uint64_t>(st.st_mtim.tv_sec);
        fields[4] = static_cast<uint64_t>(st.st_size);
    }

    static const char k_hex[] = "0123456789abcdef";
    memcpy(out, "lsp_dex2oat", 11);
    size_t len = 11u;
    int idx = 0;
    uint64_t cur = 0;
    while (len < 40u) {
        if (cur == 0) {
            if (idx >= 5) break;
            cur = fields[idx++];
            continue;
        }
        out[len++] = k_hex[cur & 0xfU];
        cur >>= 4;
    }
    out[len] = '\0';
    return static_cast<int>(len);
}

static int probe_abstract_unix_connect(const char *name, size_t len) noexcept {
    hb::ScopedFd fd(socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
    if (!fd) return -errno;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    addr.sun_path[0] = '\0';
    if (len > sizeof(addr.sun_path) - 2u) len = sizeof(addr.sun_path) - 2u;
    memcpy(addr.sun_path + 1, name, len);
    socklen_t alen = static_cast<socklen_t>(offsetof(struct sockaddr_un, sun_path) + 1u + len);
    int rc = connect(fd.get(), reinterpret_cast<struct sockaddr *>(&addr), alen);
    return (rc == 0) ? 0 : errno;
}

/* ============================================================================
 * [B12] Signal Handler Ownership Verification Helper
 * ============================================================================ */
static bool verify_sig_handler_ptr(const hb_proc_snap_t *snap, uintptr_t hptr,
                                   const hb_vma_t **out_vma) noexcept {
    const hb_vma_t *hv = hb_find_vma(snap, hptr, 1);
    if (out_vma) *out_vma = hv;
    bool ok = (hv && hv->x && hv->path[0] == '/' &&
               strncmp(hv->path, "/memfd:", 7) != 0 &&
               strstr(hv->path, "(deleted)") == nullptr &&
               strstr(hv->path, "/data/adb") == nullptr &&
               is_in_dl_exec_segs(snap, hptr));
    if (!ok) {
        Dl_info dli;
        if (dladdr(reinterpret_cast<void *>(hptr), &dli) != 0 &&
            dli.dli_fname && dli.dli_fname[0] == '/' &&
            hv && hv->x && hv->path[0] == '/' &&
            strncmp(hv->path, "/memfd:", 7) != 0 &&
            strstr(hv->path, "(deleted)") == nullptr &&
            strstr(hv->path, "/data/adb") == nullptr) {
            ok = true;
        }
    }
    return ok;
}

} // namespace

extern "C" {

/* ============================================================================
 * [B1] Core ELF smaps 3D Physical Invariant (r-xp Dirty + RELRO CoW + ARMv9 BTI)
 * ============================================================================ */
void hb_probe_b1_smaps_relro_bti(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_proc_snap_t *snap = &ctx->snap;
    hb_native_report_t *rep = ctx->rep;

    if (!snap->smaps_ok) {
        hb_add_finding_ex(rep, "B1", "zygisk_smaps", "zygisk_mem",
                          "核心共享库脏页、RELRO 与 BTI 完整性",
                          1, 0, 0, HB_ISO_IN_PROC, hb_monotonic_us() - t0,
                          HB_VERDICT_UNAVAILABLE, "Cannot read /proc/self/smaps",
                          "permission denied or unavailable", nullptr);
        return;
    }

    core_elf_list_t cores;
    memset(&cores, 0, sizeof(cores));
    cores.page_size = snap->page_size;
    cores.snap = snap;
    dl_iterate_phdr(collect_core_elfs_cb, &cores);

    relro_lib_list_t all_relro{};
    all_relro.page_size = snap->page_size;
    all_relro.snap = snap;
    all_relro.oom = false;
    dl_iterate_phdr(collect_all_relro_libs_cb, &all_relro);

    if (all_relro.oom) {
        hb_add_finding_ex(rep, "B1", "zygisk_smaps", "zygisk_mem",
                          "核心共享库脏页、RELRO 与 BTI 完整性",
                          1, 0, 0, HB_ISO_IN_PROC, hb_monotonic_us() - t0,
                          HB_VERDICT_UNAVAILABLE,
                          "Out of memory while indexing ELF RELRO/alignment metadata",
                          "gracefully degraded to UNAVAILABLE", nullptr);
        return;
    }

    /* Identify Zygote-hosted runtime processes (both app_process64 and app_process32) */
    bool is_zygote_proc = false;
    for (int c = 0; c < cores.count; ++c) {
        if (strstr(cores.items[c].name, "app_process") != nullptr ||
            strstr(cores.items[c].name, "libandroid_runtime.so") != nullptr) {
            is_zygote_proc = true;
            break;
        }
    }

    /* P0-5 GrapheneOS exec_spawning baseline check:
     * Require >= 2 core ELFs to exhibit Shared_Dirty > 0 on PT_GNU_RELRO before asserting
     * Zygote-forked Private_Dirty == 0 on RELRO. If all checked core ELFs have
     * Private_Dirty > 0 && Shared_Dirty == 0, classify as exec_spawning baseline rather than FP! */
    int core_relro_checked = 0;
    int core_relro_with_sd = 0;
    int core_relro_all_pd_no_sd = 0;
    if (is_zygote_proc) {
        for (int c = 0; c < cores.count; ++c) {
            const core_elf_info_t &ce = cores.items[c];
            if (ce.min_load_align < snap->page_size || ce.relro_end <= ce.relro_start) continue;
            bool saw_vma = false;
            bool has_sd = false;
            bool has_pd = false;
            for (int i = 0; i < snap->vma_count; ++i) {
                const hb_vma_t *v = &snap->vmas[i];
                if (strcmp(v->path, ce.name) != 0) continue;
                if (!(v->r && !v->w && !v->x)) continue;
                if (v->start < ce.relro_end && v->end > ce.relro_start) {
                    saw_vma = true;
                    if (v->shared_dirty_kb > 0) has_sd = true;
                    if (v->private_dirty_kb > 0) has_pd = true;
                }
            }
            if (saw_vma) {
                core_relro_checked++;
                if (has_sd) core_relro_with_sd++;
                if (has_pd && !has_sd) core_relro_all_pd_no_sd++;
            }
        }
    }
    const bool zygote_relro_baseline = (is_zygote_proc && core_relro_with_sd >= 2);
    const bool exec_spawning = (is_zygote_proc && core_relro_checked > 0 &&
                                core_relro_with_sd == 0 &&
                                core_relro_all_pd_no_sd == core_relro_checked);

    int rx_dirty = 0, rx_shared_dirty = 0, relro_cow = 0, bti_missing = 0;
    int vma_splits = 0, deleted_so = 0;
    int core_rx_cnt[16] = {0};
    char ev[350] = "";

#if defined(__aarch64__)
    const bool check_bti = (snap->has_bti && snap->libc_has_bt);
#else
    const bool check_bti = false;
#endif

    for (int i = 0; i < snap->vma_count; ++i) {
        const hb_vma_t *v = &snap->vmas[i];

        /* 1. Deleted .so mapped in process */
        if (strstr(v->path, ".so") && strstr(v->path, "(deleted)")) {
            deleted_so++;
            if (ev[0] == '\0') snprintf(ev, sizeof(ev), "deleted .so mapped: %s", v->path);
        }

        /* 2. Any file-backed .so r-xp with Private_Dirty > 0 (exempt 16KB compat & ARM32 DT_TEXTREL) */
        if (v->x && v->path[0] == '/' && strstr(v->path, ".so") && v->private_dirty_kb > 0 &&
            !is_rx_dirty_exempt_lib(all_relro, v->path)) {
            rx_dirty++;
            if (ev[0] == '\0') {
                snprintf(ev, sizeof(ev), "r-xp Private_Dirty=%ldkB on %s", v->private_dirty_kb, v->path);
            }
        }

        /* 3. Strict Zygote-preloaded core ELF invariants */
        for (int c = 0; c < cores.count; ++c) {
            const core_elf_info_t &ce = cores.items[c];
            if (strcmp(v->path, ce.name) != 0) continue;

            if (ce.min_load_align < snap->page_size) continue;

            if (v->x) {
                core_rx_cnt[c]++;
                const bool skip_textrel = (!hb::arch::kIs64Bit && ce.has_textrel);
                if (!skip_textrel &&
                    (v->private_dirty_kb > 0 || v->shared_dirty_kb > 0 || v->anon_kb > 0)) {
                    if (v->private_dirty_kb > 0) rx_dirty++;
                    else rx_shared_dirty++;
                    if (ev[0] == '\0') {
                        snprintf(ev, sizeof(ev), "core r-xp dirty(pd=%ld sd=%ld anon=%ld kB) on %s",
                                 v->private_dirty_kb, v->shared_dirty_kb, v->anon_kb, ce.name);
                    }
                }
#if defined(__aarch64__)
                if (check_bti && !v->has_bt) {
                    int disk_bti = hb_elf_has_bti_note(ce.name);
                    if (disk_bti == 1) {
                        bti_missing++;
                        if (ev[0] == '\0') {
                            snprintf(ev, sizeof(ev), "ARMv9 BTI scar: disk PT_NOTE=BTI yet VmFlags lacks 'bt' on %s",
                                     ce.name);
                        }
                    }
                }
#endif
            } else if (zygote_relro_baseline && v->r && !v->w && !v->x && ce.relro_end > ce.relro_start) {
                if (v->start < ce.relro_end && v->end > ce.relro_start && v->private_dirty_kb > 0) {
                    relro_cow++;
                    if (ev[0] == '\0') {
                        snprintf(ev, sizeof(ev), "core PT_GNU_RELRO CoW Private_Dirty=%ldkB on %s (0x%lx-0x%lx)",
                                 v->private_dirty_kb, ce.name,
                                 static_cast<unsigned long>(v->start),
                                 static_cast<unsigned long>(v->end));
                    }
                }
            }
        }
    }

    for (int c = 0; c < cores.count; ++c) {
        if (cores.items[c].exec_load_segs > 0 && core_rx_cnt[c] > cores.items[c].exec_load_segs) {
            vma_splits++;
            if (ev[0] == '\0') {
                snprintf(ev, sizeof(ev), "core r-xp VMA split on %s (vmas=%d expected=%d)",
                         cores.items[c].name, core_rx_cnt[c], cores.items[c].exec_load_segs);
            }
        }
    }

    /* ZN-4: PT_GNU_RELRO anonymization + orphan PROT_NONE (---p) same-inode shadow backup VMA */
    int relro_anon = 0, relro_shadow = 0;
    for (size_t k = 0; k < all_relro.libs.size(); ++k) {
        const relro_lib_t &rl = all_relro.libs[k];
        if (rl.relro_end <= rl.relro_start) continue;

        unsigned int l_maj = 0, l_min = 0;
        uint64_t l_ino = 0;
        for (int vi = 0; vi < snap->vma_count; ++vi) {
            const hb_vma_t *v = &snap->vmas[vi];
            if (v->start >= rl.min_addr && v->end <= rl.max_addr && v->x && v->inode != 0) {
                l_maj = v->dev_major;
                l_min = v->dev_minor;
                l_ino = v->inode;
                break;
            }
        }

        const hb_vma_t *rv = hb_find_vma(snap, rl.relro_start, 0);
        if (rv && l_ino != 0) {
            /* AUD-07: Do NOT gate on rv->end <= rl.relro_end so vma_merge() with adjacent .data (rw-p) cannot evade! */
            bool anon_or_rw = (rv->w != 0) || (rv->dev_major == 0 && rv->dev_minor == 0 && rv->inode == 0);
            if (anon_or_rw) {
                relro_anon++;
                if (ev[0] == '\0') {
                    snprintf(ev, sizeof(ev), "ZN-4 PT_GNU_RELRO anonymized/rw on %s (0x%lx %c%c%c%c ino=%llu)",
                             rl.name, static_cast<unsigned long>(rv->start),
                             rv->r ? 'r' : '-', rv->w ? 'w' : '-', rv->x ? 'x' : '-', rv->s ? 's' : 'p',
                             static_cast<unsigned long long>(rv->inode));
                }
            }
        }

        if (l_ino != 0) {
            for (int vi = 0; vi < snap->vma_count; ++vi) {
                const hb_vma_t *v = &snap->vmas[vi];
                if (!v->r && !v->w && !v->x &&
                    v->dev_major == l_maj && v->dev_minor == l_min && v->inode == l_ino &&
                    (v->end <= rl.min_addr || v->start >= rl.max_addr)) {
                    bool in_any_lib = false;
                    for (size_t m = 0; m < all_relro.libs.size(); ++m) {
                        if (all_relro.libs[m].max_addr > all_relro.libs[m].min_addr &&
                            v->start >= all_relro.libs[m].min_addr &&
                            v->end <= all_relro.libs[m].max_addr) {
                            in_any_lib = true;
                            break;
                        }
                    }
                    if (in_any_lib) continue;
                    relro_shadow++;
                    if (ev[0] == '\0') {
                        snprintf(ev, sizeof(ev), "ZN-4 orphan ---p shadow backup of %s at 0x%lx (ino=%llu)",
                                 rl.name, static_cast<unsigned long>(v->start),
                                 static_cast<unsigned long long>(l_ino));
                    }
                    break;
                }
            }
        }
    }

    rep->smaps_rx_dirty_hits    = rx_dirty + rx_shared_dirty;
    rep->smaps_relro_cow_hits   = relro_cow + relro_anon + relro_shadow;
    rep->smaps_bti_missing_hits = bti_missing;
    rep->smaps_vma_split_hits   = vma_splits;

    hb::SafeJsonWriter jw(512);
    const char *raw_ptr = nullptr;
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        jw.begin_obj();
        jw.kv_i64("coreElfs", cores.count, false);
        jw.kv_u64("pageSize", snap->page_size, true);
        jw.kv_bool("btiCheckActive", check_bti, true);
        jw.kv_bool("libcHasBt", snap->libc_has_bt != 0, true);
        jw.kv_bool("zygoteRelroBaseline", zygote_relro_baseline, true);
        jw.kv_bool("execSpawning", exec_spawning, true);
        jw.kv_i64("coreRelroSharedDirtyLibs", core_relro_with_sd, true);
        jw.kv_i64("rxPrivDirty", rx_dirty, true);
        jw.kv_i64("rxSharedDirty", rx_shared_dirty, true);
        jw.kv_i64("relroCow", relro_cow, true);
        jw.kv_i64("relroAnon", relro_anon, true);
        jw.kv_i64("relroShadow", relro_shadow, true);
        jw.kv_i64("btiMissing", bti_missing, true);
        jw.kv_i64("vmaSplits", vma_splits, true);
        jw.kv_i64("deletedSo", deleted_so, true);
        jw.end_obj();
        if (jw.ok()) raw_ptr = jw.c_str();
    }

    int hard = rx_dirty + rx_shared_dirty + relro_cow + relro_anon + relro_shadow +
               bti_missing + vma_splits + deleted_so;
    uint64_t dur = hb_monotonic_us() - t0;
    if (hard > 0) {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "Core smaps invariant break: rx_dirty=%d relro(cow=%d,anon=%d,shd=%d) bti=%d splits=%d del=%d",
                 rx_dirty + rx_shared_dirty, relro_cow, relro_anon, relro_shadow,
                 bti_missing, vma_splits, deleted_so);
        hb_add_finding_ex(rep, "B1", "zygisk_smaps", "zygisk_mem",
                          "核心共享库脏页、RELRO 与 BTI 完整性",
                          1, 65, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_DETECTED, sum, ev, raw_ptr);
    } else {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "%d preloaded core ELFs clean (0 RELRO CoW%s, 0 .text dirty, BTI=%s, 0 splits)",
                 cores.count,
                 exec_spawning ? " [exec_spawning]" : "",
                 check_bti ? "verified" : "n/a");
        hb_add_finding_ex(rep, "B1", "zygisk_smaps", "zygisk_mem",
                          "核心共享库脏页、RELRO 与 BTI 完整性",
                          1, 0, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_CLEAN, sum,
                          exec_spawning
                              ? "exec_spawning non-Zygote-forked RELRO baseline; r-xp & ZN-4 RELRO invariants intact"
                              : "all Zygote-preloaded ELF PT_GNU_RELRO & r-xp segments intact",
                          raw_ptr);
    }
}

/* Live dl_iterate_phdr lookup for B3 concurrent-dlopen race re-verification
 * (e.g., RenderThread / HwUI loading graphics HAL .so after Phase 0a snapshot freeze). */
struct b3_live_dl_query_t {
    uintptr_t addr;
    size_t page_size;
    bool require_exec;
    bool found;
};

static int b3_live_dl_check_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    auto *q = static_cast<b3_live_dl_query_t *>(data);
    if (!q || !info || !info->dlpi_name || info->dlpi_name[0] != '/') return 0;
    /* AUD-06: Reject /memfd:, (deleted), /data/adb, /data/local/tmp and phantom dlpi_names */
    if (strncmp(info->dlpi_name, "/memfd:", 7) == 0 ||
        strstr(info->dlpi_name, "(deleted)") != nullptr ||
        strstr(info->dlpi_name, "/data/adb") != nullptr ||
        strstr(info->dlpi_name, "/data/local/tmp") != nullptr) {
        return 0;
    }
    const size_t pg = q->page_size ? q->page_size : 4096u;
    for (int i = 0; i < info->dlpi_phnum; ++i) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        if (ph->p_type != PT_LOAD || ph->p_memsz == 0) continue;
        if (q->require_exec && !(ph->p_flags & PF_X)) continue;
        uintptr_t s_raw = 0, e_raw = 0, end = 0;
        if (!add_uintptr_checked(static_cast<uintptr_t>(info->dlpi_addr),
                                 static_cast<uintptr_t>(ph->p_vaddr), &s_raw) ||
            !add_uintptr_checked(s_raw, static_cast<uintptr_t>(ph->p_memsz), &e_raw) ||
            !page_align_up_checked(e_raw, pg, &end)) {
            continue;
        }
        uintptr_t start = s_raw & ~static_cast<uintptr_t>(pg - 1u);
        if (q->addr >= start && q->addr < end) {
            if (hb::sys::faccessat(AT_FDCWD, info->dlpi_name, F_OK) == 0) {
                q->found = true;
                return 1;
            }
            return 0;
        }
    }
    return 0;
}

static bool b3_addr_in_live_registered_so(uintptr_t addr, size_t pg, bool require_exec) {
    b3_live_dl_query_t q{addr, pg, require_exec, false};
    dl_iterate_phdr(b3_live_dl_check_cb, &q);
    return q.found;
}

/* ============================================================================
 * [B3] Bionic [anon:atexit handlers] Pointer Legality + _ZL7g_array Invariant
 * ============================================================================ */
void hb_probe_b3_atexit_audit(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_proc_snap_t *snap = &ctx->snap;
    hb_native_report_t *rep = ctx->rep;
    size_t pg = snap->page_size ? snap->page_size : 4096u;

    dl_load_list_t all_loads{};
    all_loads.page_size = pg;
    all_loads.oom = false;
    dl_iterate_phdr(collect_all_load_ranges_cb, &all_loads);

    if (all_loads.oom) {
        hb_add_finding_ex(rep, "B3", "zygisk_atexit", "zygisk_mem",
                          "进程退出回调表指针合法性与重压实代数",
                          1, 0, 0, HB_ISO_IN_PROC, hb_monotonic_us() - t0,
                          HB_VERDICT_UNAVAILABLE,
                          "Out of memory collecting PT_LOAD ranges",
                          "gracefully degraded to UNAVAILABLE", nullptr);
        return;
    }

    int atexit_vmas = 0, entries_checked = 0, bad_fn = 0, bad_dso = 0;
    int garray_verified = 0, garray_algebra_hit = 0;
    uint64_t ga_size = 0, ga_ext = 0, ga_cap = 0, ga_tot = 0;
    uintptr_t primary_vma_start = 0, primary_vma_end = 0;
    char ev[350] = "";

    for (int i = 0; i < snap->vma_count; ++i) {
        const hb_vma_t *v = &snap->vmas[i];
        if (strcmp(v->path, "[anon:atexit handlers]") != 0) continue;
        if (!v->r || v->end <= v->start) continue;
        atexit_vmas++;
        if (primary_vma_start == 0 || (v->end - v->start) > (primary_vma_end - primary_vma_start)) {
            primary_vma_start = v->start;
            primary_vma_end = v->end;
        }

        size_t len = static_cast<size_t>(v->end - v->start);
        if (len > 2u * 1024u * 1024u) len = 2u * 1024u * 1024u;
        hb_atexit_entry_t chunk_arr[170];
        size_t off_b = 0;
        size_t s_global = 0;
        while (off_b + sizeof(hb_atexit_entry_t) <= len) {
            size_t want_slots = (len - off_b) / sizeof(hb_atexit_entry_t);
            if (want_slots > 170u) want_slots = 170u;
            size_t want_bytes = want_slots * sizeof(hb_atexit_entry_t);
            if (hb_safe_copy_from_self(reinterpret_cast<const void *>(v->start + off_b),
                                       chunk_arr, want_bytes) != 0) {
                break;
            }
            for (size_t s = 0; s < want_slots; ++s, ++s_global) {
                uintptr_t raw_fn = chunk_arr[s].fn;
                if (raw_fn == 0) continue;
                entries_checked++;

                uintptr_t fn = hb::arch::strip_code_ptr(raw_fn);
                const hb_vma_t *fv = hb_find_vma(snap, fn, 1);
                bool fn_ok = (fv && fv->x && fv->path[0] == '/' &&
                              strncmp(fv->path, "/memfd:", 7) != 0 &&
                              strstr(fv->path, "(deleted)") == nullptr &&
                              strstr(fv->path, "/data/adb") == nullptr &&
                              strstr(fv->path, "/data/local/tmp") == nullptr &&
                              is_in_dl_exec_segs(snap, fn));
                /* AUD-06: Only consult live dl_iterate_phdr when genuinely absent from Phase 0a snapshot (fv == nullptr). */
                if (!fn_ok && fv == nullptr && b3_addr_in_live_registered_so(fn, pg, true)) {
                    fn_ok = true;
                }
                if (!fn_ok) {
                    bad_fn++;
                    if (ev[0] == '\0') {
                        snprintf(ev, sizeof(ev), "atexit[%zu].fn=0x%lx -> %s (not in registered file-backed .so)",
                                 s_global, static_cast<unsigned long>(fn),
                                 (fv && fv->path[0]) ? fv->path : "<anon/unmapped>");
                    }
                }

                if (chunk_arr[s].dso != 0) {
                    uintptr_t dso = hb::arch::strip_data_ptr(chunk_arr[s].dso);
                    const hb_vma_t *dv = hb_find_vma(snap, dso, 0);
                    bool dso_ok = (dv && dv->r &&
                                   strncmp(dv->path, "/memfd:", 7) != 0 &&
                                   strstr(dv->path, "(deleted)") == nullptr &&
                                   strstr(dv->path, "/data/adb") == nullptr &&
                                   strstr(dv->path, "/data/local/tmp") == nullptr &&
                                   is_in_dl_load_ranges(all_loads, dso));
                    /* AUD-06: Only consult live dl_iterate_phdr when genuinely absent from Phase 0a snapshot (dv == nullptr). */
                    if (!dso_ok && dv == nullptr && b3_addr_in_live_registered_so(dso, pg, false)) {
                        dso_ok = true;
                    }
                    if (!dso_ok) {
                        bad_dso++;
                        if (ev[0] == '\0') {
                            snprintf(ev, sizeof(ev), "atexit[%zu].dso=0x%lx -> %s (outside registered PT_LOAD)",
                                     s_global, static_cast<unsigned long>(dso),
                                     (dv && dv->path[0]) ? dv->path : "<anon/unmapped>");
                        }
                    }
                }
            }
            off_b += want_bytes;
        }
    }

    /* Optional _ZL7g_array (monolithic OR LTO-split .0..4) ABI-aware algebraic invariant */
    if (primary_vma_start != 0) {
        libc_loc_t loc;
        memset(&loc, 0, sizeof(loc));
        dl_iterate_phdr(find_libc_cb, &loc);
        garray_syms_t gsyms;
        if (loc.path[0] && find_libc_garray_syms(loc.path, loc.base, &gsyms) == 0) {
            hb_atexit_array_raw_t raw_ga;
            memset(&raw_ga, 0, sizeof(raw_ga));
            bool ga_ready = false;

            if (gsyms.found_mono && hb_is_range_readable(snap, gsyms.mono_addr, sizeof(raw_ga))) {
                if (hb_safe_copy_from_self(reinterpret_cast<const void *>(gsyms.mono_addr),
                                           &raw_ga, sizeof(raw_ga)) == 0) {
                    ga_ready = true;
                }
            } else if (gsyms.found_split_mask == 0x1f) {
                /* LTO pieces: .0 is uintptr_t, .1..3 are size_t (4B on ILP32 / 8B on LP64), .4 is uint64_t (8B) */
                bool ok0 = hb_is_range_readable(snap, gsyms.split_addr[0], sizeof(uintptr_t)) &&
                           hb_safe_copy_from_self(reinterpret_cast<const void *>(gsyms.split_addr[0]),
                                                  &raw_ga.array_ptr, sizeof(raw_ga.array_ptr)) == 0;
                bool ok1 = hb_is_range_readable(snap, gsyms.split_addr[1], sizeof(size_t)) &&
                           hb_safe_copy_from_self(reinterpret_cast<const void *>(gsyms.split_addr[1]),
                                                  &raw_ga.f1, sizeof(raw_ga.f1)) == 0;
                bool ok2 = hb_is_range_readable(snap, gsyms.split_addr[2], sizeof(size_t)) &&
                           hb_safe_copy_from_self(reinterpret_cast<const void *>(gsyms.split_addr[2]),
                                                  &raw_ga.f2, sizeof(raw_ga.f2)) == 0;
                bool ok3 = hb_is_range_readable(snap, gsyms.split_addr[3], sizeof(size_t)) &&
                           hb_safe_copy_from_self(reinterpret_cast<const void *>(gsyms.split_addr[3]),
                                                  &raw_ga.f3, sizeof(raw_ga.f3)) == 0;
                bool ok4 = hb_is_range_readable(snap, gsyms.split_addr[4], sizeof(uint64_t)) &&
                           hb_safe_copy_from_self(reinterpret_cast<const void *>(gsyms.split_addr[4]),
                                                  &raw_ga.total_appends, sizeof(raw_ga.total_appends)) == 0;
                ga_ready = (ok0 && ok1 && ok2 && ok3 && ok4);
            }

            if (ga_ready) {
                uintptr_t aptr = hb::arch::strip_data_ptr(raw_ga.array_ptr);
                bool ptr_matches = false;
                size_t matched_vma_len = 0;
                for (int i = 0; i < snap->vma_count; ++i) {
                    if (strcmp(snap->vmas[i].path, "[anon:atexit handlers]") == 0 &&
                        snap->vmas[i].start == aptr) {
                        ptr_matches = true;
                        matched_vma_len = static_cast<size_t>(snap->vmas[i].end - snap->vmas[i].start);
                        break;
                    }
                }
                if (ptr_matches && matched_vma_len >= sizeof(hb_atexit_entry_t)) {
                    uint64_t max_slots = matched_vma_len / sizeof(hb_atexit_entry_t);
                    uint64_t q1 = static_cast<uint64_t>(raw_ga.f1);
                    uint64_t q2 = static_cast<uint64_t>(raw_ga.f2);
                    uint64_t q3 = static_cast<uint64_t>(raw_ga.f3);
                    uint64_t q4 = raw_ga.total_appends;
                    if (q1 <= q3 && q3 > 0 && q3 <= max_slots && q2 <= q3 && q4 >= q1) {
                        garray_verified = 1;
                        ga_size = q1; ga_ext = q2; ga_cap = q3; ga_tot = q4;
                    } else if (q1 <= q2 && q2 > 0 && q2 <= max_slots && q3 <= q2 && q4 >= q1) {
                        garray_verified = 1;
                        ga_size = q1; ga_cap = q2; ga_ext = q3; ga_tot = q4;
                    }
                }
                if (garray_verified) {
                    /* Upstream Bionic needs_recompaction():
                     *   page_end_of_index(size_ - extracted_count_) < page_end_of_index(size_)
                     * Legitimate dlclose() CAN compact even when (ga_tot - ga_size) == 1 if
                     * ga_size and ga_tot straddle a page boundary! Only flag impossible recompaction
                     * when BOTH reside on the exact same page (page_end_of_index equal) AND
                     * ga_tot > ga_size && ga_ext == 0. */
                    uint64_t pe_size = atexit_page_end_of_index(ga_size, pg);
                    uint64_t pe_tot  = atexit_page_end_of_index(ga_tot, pg);
                    if (ga_size > 0 && ga_tot > ga_size && ga_tot <= ga_cap &&
                        ga_ext == 0 && pe_size == pe_tot) {
                        garray_algebra_hit = 1;
                        if (ev[0] == '\0') {
                            snprintf(ev, sizeof(ev),
                                     "AtexitArray scrubbed: total_appends=%llu > size=%llu (same page_end=%llu) with extracted=0",
                                     static_cast<unsigned long long>(ga_tot),
                                     static_cast<unsigned long long>(ga_size),
                                     static_cast<unsigned long long>(pe_size));
                        }
                    }
                }
            }
        }
    }

    rep->atexit_anomaly_hits = bad_fn + bad_dso + garray_algebra_hit;

    hb::SafeJsonWriter jw(384);
    const char *raw_ptr = nullptr;
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        jw.begin_obj();
        jw.kv_i64("atexitVmas", atexit_vmas, false);
        jw.kv_i64("entriesChecked", entries_checked, true);
        jw.kv_i64("badFn", bad_fn, true);
        jw.kv_i64("badDso", bad_dso, true);
        jw.kv_bool("gArrayVerified", garray_verified != 0, true);
        jw.kv_u64("size", ga_size, true);
        jw.kv_u64("extracted", ga_ext, true);
        jw.kv_u64("capacity", ga_cap, true);
        jw.kv_u64("totalAppends", ga_tot, true);
        jw.kv_u64("slotsPerPage", pg / sizeof(hb_atexit_entry_t), true);
        jw.kv_i64("algebraHit", garray_algebra_hit, true);
        jw.end_obj();
        if (jw.ok()) raw_ptr = jw.c_str();
    }

    uint64_t dur = hb_monotonic_us() - t0;
    if (atexit_vmas == 0) {
        hb_add_finding_ex(rep, "B3", "zygisk_atexit", "zygisk_mem",
                          "进程退出回调表指针合法性与重压实代数",
                          1, 0, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_UNAVAILABLE,
                          "No [anon:atexit handlers] VMA found in process",
                          "gracefully skipped (possible ROM/version difference)", raw_ptr);
    } else if (bad_fn > 0 || bad_dso > 0 || garray_algebra_hit > 0) {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "Bionic atexit anomaly: bad_fn=%d bad_dso=%d scrub_algebra=%d (%d entries checked)",
                 bad_fn, bad_dso, garray_algebra_hit, entries_checked);
        hb_add_finding_ex(rep, "B3", "zygisk_atexit", "zygisk_mem",
                          "进程退出回调表指针合法性与重压实代数",
                          1, 65, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_DETECTED, sum, ev, raw_ptr);
    } else {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "%d atexit callbacks verified in registered .so (g_array=%s)",
                 entries_checked, garray_verified ? "consistent" : "fallback-scan");
        hb_add_finding_ex(rep, "B3", "zygisk_atexit", "zygisk_mem",
                          "进程退出回调表指针合法性与重压实代数",
                          1, 0, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_CLEAN, sum,
                          "all non-null fn/dso resolve inside registered file-backed ELFs", raw_ptr);
    }
}

/* ============================================================================
 * [B4] VMA <-> dl_iterate_phdr 3-Way Closed Loop + Anti-Spoof JIT + Anon ELF
 * ============================================================================ */
void hb_probe_b4_vma_closed_loop(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_proc_snap_t *snap = &ctx->snap;
    hb_native_report_t *rep = ctx->rep;

    int anon_elf_hits = 0;       /* Confirmed native-ABI \x7fELF header in anon/unnamed VMA */
    int anon_topo_hits = 0;      /* Wiped-header anonymous ELF 3-seg topology */
    int dl_anon_backing = 0;     /* dl_iterate_phdr module backed by dev=00:00 ino=0 */
    int dl_phantom_hits = 0;     /* ZN-5: dlpi_name == "/jit-cache" or non-existent disk path */
    int zn_alloc_hits = 0;       /* ZN-3: [anon:zn_tls_alloc]/[anon:zn_alloc_*] or unnamed "LMA\x01" page */
    int lsp_mlock_tramp = 0;     /* LSP-A2a: unregistered 1-page .so r-xp Private_Dirty + mlock */
    int lsp_fault_trap = 0;      /* LSP-A2b: unnamed 4*page_size ---p VMA with Private_Dirty >= 2*page_size */
    int unknown_exec_hard = 0;
    int unknown_exec_soft = 0;
    int rwx_hits = 0;
    size_t pg = snap->page_size ? snap->page_size : 4096u;
    char ev[350] = "";

    /* Closed Loop A */
    for (int i = 0; i < snap->vma_count; ++i) {
        const hb_vma_t *v = &snap->vmas[i];
        size_t vlen = (v->end > v->start) ? static_cast<size_t>(v->end - v->start) : 0u;

        /* ZN-3a: Exact ZNAllocator / zn_tls_alloc VMA names */
        if (strcmp(v->path, "[anon:zn_tls_alloc]") == 0 ||
            strcmp(v->path, "[anon:zn_alloc_small_objects]") == 0 ||
            strcmp(v->path, "[anon:zn_alloc_lob]") == 0) {
            zn_alloc_hits++;
            if (ev[0] == '\0') {
                snprintf(ev, sizeof(ev), "ZN-3 allocator VMA %s at 0x%lx (%ldkB)",
                         v->path, static_cast<unsigned long>(v->start), v->size_kb);
            }
        }

        /* ZN-3b: Unnamed rw-p ZNAllocator page with "LMA\x01" (0x01414d4c) ABI-aware header offsets */
        if (v->path[0] == '\0' && v->r && v->w && !v->x && !v->s &&
            vlen >= pg && vlen <= 256u * 1024u && (vlen % pg) == 0) {
            unsigned char mc = 0;
            uint8_t hdr24[24];
            if (hb::sys::mincore(reinterpret_cast<void *>(v->start), pg, &mc) == 0 && (mc & 1u) &&
                hb_safe_copy_from_self(reinterpret_cast<const void *>(v->start), hdr24, sizeof(hdr24)) == 0) {
                hb::CheckedSpan hspan(hdr24, sizeof(hdr24));
                uint32_t magic = 0, w1 = 0;
                if (hspan.read(0, &magic) && hspan.read(4, &w1) && magic == 0x01414d4cU) {
                    bool matched_zn = false;
                    if (vlen == pg) {
                        if (w1 >= 16u && w1 <= static_cast<uint32_t>(pg / 2u) && (w1 & (w1 - 1u)) == 0) {
                            uintptr_t nxt = 0;
                            /* SmallPageHeader: { uint32 magic, uint32 obj_sz, void* free_list, void* next } */
                            if (hspan.read(8u + sizeof(uintptr_t), &nxt)) {
                                if (nxt == 0) {
                                    matched_zn = true;
                                } else {
                                    const hb_vma_t *nv = hb_find_vma(snap, nxt, 0);
                                    uint32_t nmagic = 0;
                                    if (nv && nv->path[0] == '\0' && nv->r && nv->w && !nv->x &&
                                        hb_safe_copy_from_self(reinterpret_cast<const void *>(nxt),
                                                               &nmagic, sizeof(nmagic)) == 0 &&
                                        nmagic == 0x01414d4cU) {
                                        matched_zn = true;
                                    }
                                }
                            }
                        }
                    } else if (w1 == 0x0000006fU) {
                        /* LobPageHeader: { uint32 magic, uint32 'o', size_t vma_len } */
                        size_t lob_sz = 0;
                        if (hspan.read(8u, &lob_sz) && lob_sz == vlen) matched_zn = true;
                    }
                    if (matched_zn) {
                        zn_alloc_hits++;
                        if (ev[0] == '\0') {
                            snprintf(ev, sizeof(ev), "ZN-3 unnamed LMA_01 ZNAllocator page at 0x%lx (%zu B)",
                                     static_cast<unsigned long>(v->start), vlen);
                        }
                    }
                }
            }
        }

        /* LSP-A2b: LSPlant v2.2.3 4*page_size unnamed ---p fault trap VMA with Private_Dirty >= 2*page_size */
        if (v->path[0] == '\0' && !v->r && !v->w && !v->x && !v->s &&
            vlen == 4u * pg && v->private_dirty_kb * 1024L >= static_cast<long>(2u * pg)) {
            lsp_fault_trap++;
            if (ev[0] == '\0') {
                snprintf(ev, sizeof(ev), "LSP-A2b 4-page dirty ---p fault trap at 0x%lx (pd=%ldkB, pg=%zu)",
                         static_cast<unsigned long>(v->start), v->private_dirty_kb, pg);
            }
        }

        /* 1. Hidden in-memory native-ABI ELF header scan */
        if (v->r && vlen >= sizeof(ElfW(Ehdr))) {
            bool is_unnamed = (v->path[0] == '\0');
            bool is_anon_x  = (v->x && (strncmp(v->path, "[anon:", 6) == 0 ||
                                        strncmp(v->path, "[anon_shmem:", 12) == 0 ||
                                        strncmp(v->path, "/memfd:", 7) == 0));
            if ((is_unnamed || is_anon_x) && v->start != snap->auxv.at_sysinfo_ehdr) {
                unsigned char mc = 0;
                ElfW(Ehdr) eh;
                if (hb::sys::mincore(reinterpret_cast<void *>(v->start), pg, &mc) == 0 && (mc & 1u) &&
                    hb_safe_copy_from_self(reinterpret_cast<const void *>(v->start), &eh, sizeof(eh)) == 0 &&
                    eh.e_ident[0] == 0x7f && eh.e_ident[1] == 'E' &&
                    eh.e_ident[2] == 'L' && eh.e_ident[3] == 'F' &&
                    eh.e_ident[EI_CLASS] == HB_ARCH_ELF_CLASS &&
                    eh.e_machine == HB_ARCH_ELF_MACHINE) {
                    anon_elf_hits++;
                    if (ev[0] == '\0') {
                        snprintf(ev, sizeof(ev), "%s ELF in anon VMA 0x%lx (%ldkB %c%c%c%c) %s",
                                 hb::arch::kAbiName, static_cast<unsigned long>(v->start), v->size_kb,
                                 v->r ? 'r' : '-', v->w ? 'w' : '-', v->x ? 'x' : '-', v->s ? 's' : 'p',
                                 v->path[0] ? v->path : "<unnamed>");
                    }
                }
            }
        }

        if (!v->x) continue;
        if (strcmp(v->path, "[vdso]") == 0 ||
            strcmp(v->path, "[vsyscall]") == 0 ||
            strcmp(v->path, "[vectors]") == 0 ||
            v->start == snap->auxv.at_sysinfo_ehdr) continue;
        if (hb_is_verified_art_jit(snap, v)) continue;
        if (is_in_dl_exec_segs(snap, v->start)) continue;
        if (is_legit_file_exec_non_so(v->path)) continue;

        /* LSP-A2a: Disguised unloaded /system/lib{64,}/lib*.so 1-page r-xp + Private_Dirty + mlock(lo) trampoline */
        bool is_sys_lib = (strncmp(v->path, "/system/lib64/lib", 17) == 0 ||
                           strncmp(v->path, "/system_ext/lib64/lib", 21) == 0 ||
                           strncmp(v->path, "/system/lib/lib", 15) == 0 ||
                           strncmp(v->path, "/system_ext/lib/lib", 19) == 0);
        if (is_sys_lib &&
            strstr(v->path, ".so") != nullptr &&
            vlen == pg &&
            v->private_dirty_kb * 1024L >= static_cast<long>(pg) &&
            (v->locked_kb * 1024L >= static_cast<long>(pg) || v->has_lo)) {
            lsp_mlock_tramp++;
            if (ev[0] == '\0') {
                snprintf(ev, sizeof(ev), "LSP-A2a disguised unloaded .so mlock trampoline %s at 0x%lx (pd=%ldkB lo=%ldkB)",
                         v->path, static_cast<unsigned long>(v->start), v->private_dirty_kb, v->locked_kb);
            }
            continue;
        }

        /* Wiped-header anonymous ELF 3-segment topology */
        bool is_anon_vma = (v->path[0] == '\0' || strncmp(v->path, "[anon:", 6) == 0 ||
                            strncmp(v->path, "[anon_shmem:", 12) == 0 ||
                            strncmp(v->path, "/memfd:", 7) == 0);
        bool has_adj_relro = false, has_adj_rw = false;
        if (is_anon_vma) {
            for (int j = (i > 3 ? i - 3 : 0); j < snap->vma_count && j <= i + 3; ++j) {
                if (j == i) continue;
                const hb_vma_t *n = &snap->vmas[j];
                uintptr_t gap = (n->start >= v->end) ? (n->start - v->end)
                                : (v->start >= n->end ? (v->start - n->end) : 0);
                if (gap > 65536u) continue;
                bool n_anon = (n->path[0] == '\0' || strncmp(n->path, "[anon:", 6) == 0 ||
                               strncmp(n->path, "/memfd:", 7) == 0);
                if (!n_anon) continue;
                if (n->r && !n->w && !n->x && n->private_dirty_kb > 0) has_adj_relro = true;
                if (n->r && n->w && !n->x) has_adj_rw = true;
            }
        }

        if (has_adj_relro && has_adj_rw) {
            anon_topo_hits++;
            if (ev[0] == '\0') {
                snprintf(ev, sizeof(ev), "wiped-ELF anon 3-seg topology (r-xp+RELRO+rw-p) at 0x%lx (%ldkB) %s",
                         static_cast<unsigned long>(v->start), v->size_kb,
                         v->path[0] ? v->path : "<unnamed>");
            }
        } else if (v->w) {
            rwx_hits++;
            if (ev[0] == '\0') {
                snprintf(ev, sizeof(ev), "non-JIT RWX VMA at 0x%lx (%ldkB) %s",
                         static_cast<unsigned long>(v->start), v->size_kb,
                         v->path[0] ? v->path : "<unnamed>");
            }
        } else if (!snap->has_gpu_or_webview) {
            unknown_exec_hard++;
            if (ev[0] == '\0') {
                snprintf(ev, sizeof(ev), "unregistered exec VMA at 0x%lx (%ldkB %c%c%c%c) %s",
                         static_cast<unsigned long>(v->start), v->size_kb,
                         v->r ? 'r' : '-', v->w ? 'w' : '-', v->x ? 'x' : '-', v->s ? 's' : 'p',
                         v->path[0] ? v->path : "<unnamed>");
            }
        } else {
            unknown_exec_soft++;
        }
    }

    /* Closed Loop B */
    for (int i = 0; i < snap->dl_seg_count; ++i) {
        const hb_dl_exec_seg_t *seg = &snap->dl_segs[i];
        if (seg->base == snap->auxv.at_sysinfo_ehdr) continue;
        if (strstr(seg->name, "vdso") != nullptr) continue;
        if (strcmp(seg->name, "/jit-cache") == 0) {
            dl_phantom_hits++;
            if (ev[0] == '\0') snprintf(ev, sizeof(ev), "ZN-5 dl_iterate_phdr spoofed name '/jit-cache'");
        } else if (seg->name[0] == '/' && strstr(seg->name, "!/") == nullptr) {
            long acc = hb::sys::faccessat(AT_FDCWD, seg->name, F_OK);
            if (acc == -ENOENT) {
                dl_phantom_hits++;
                if (ev[0] == '\0') {
                    snprintf(ev, sizeof(ev), "ZN-5 dl_iterate_phdr phantom path '%s' (ENOENT on disk)", seg->name);
                }
            }
        }
        const hb_vma_t *v = hb_find_vma(snap, seg->start, 1);
        if (v && v->dev_major == 0 && v->dev_minor == 0 && v->inode == 0 &&
            strcmp(v->path, "[vdso]") != 0) {
            dl_anon_backing++;
            if (ev[0] == '\0') {
                snprintf(ev, sizeof(ev), "dl_iterate_phdr module '%s' backed by anon VMA (00:00 ino=0)",
                         seg->name[0] ? seg->name : "<unnamed>");
            }
        }
    }

    rep->smaps_anon_exec_hits = anon_elf_hits + anon_topo_hits + dl_anon_backing + dl_phantom_hits +
                                zn_alloc_hits + lsp_mlock_tramp + lsp_fault_trap + unknown_exec_hard + rwx_hits;

    hb::SafeJsonWriter jw(512);
    const char *raw_ptr = nullptr;
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        jw.begin_obj();
        jw.kv_i64("vmaCount", snap->vma_count, false);
        jw.kv_i64("dlExecSegs", snap->dl_seg_count, true);
        jw.kv_bool("smapsOk", snap->smaps_ok != 0, true);
        jw.kv_bool("hasGpuOrWebview", snap->has_gpu_or_webview != 0, true);
        jw.kv_i64("anonElfHits", anon_elf_hits, true);
        jw.kv_i64("anon3SegTopoHits", anon_topo_hits, true);
        jw.kv_i64("dlAnonBacking", dl_anon_backing, true);
        jw.kv_i64("dlPhantomHits", dl_phantom_hits, true);
        jw.kv_i64("znAllocHits", zn_alloc_hits, true);
        jw.kv_i64("lspMlockTramp", lsp_mlock_tramp, true);
        jw.kv_i64("lspFaultTrap", lsp_fault_trap, true);
        jw.kv_i64("unknownExecHard", unknown_exec_hard, true);
        jw.kv_i64("unknownExecSoft", unknown_exec_soft, true);
        jw.kv_i64("rwxHits", rwx_hits, true);
        jw.end_obj();
        if (jw.ok()) raw_ptr = jw.c_str();
    }

    uint64_t dur = hb_monotonic_us() - t0;
    int hard = anon_elf_hits + anon_topo_hits + dl_anon_backing + dl_phantom_hits +
               zn_alloc_hits + lsp_mlock_tramp + lsp_fault_trap + unknown_exec_hard +
               (!snap->has_gpu_or_webview ? rwx_hits : 0);
    if (hard > 0) {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "VMA/linker break: elf=%d topo=%d dl_anon=%d phant=%d zn_alloc=%d lsp(tr=%d,fp=%d) unk=%d",
                 anon_elf_hits, anon_topo_hits, dl_anon_backing, dl_phantom_hits,
                 zn_alloc_hits, lsp_mlock_tramp, lsp_fault_trap, unknown_exec_hard);
        hb_add_finding_ex(rep, "B4", "zygisk_anon_elf", "zygisk_mem",
                          "内存映射与链接器闭环及隐身镜像审计",
                          1, 70, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_DETECTED, sum, ev, raw_ptr);
    } else if (unknown_exec_soft > 0 || (snap->has_gpu_or_webview && rwx_hits > 0)) {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "Unregistered exec VMAs present alongside GPU/WebView (soft=%d rwx=%d, 0 \\x7fELF)",
                 unknown_exec_soft, rwx_hits);
        hb_add_finding_ex(rep, "B4", "zygisk_anon_elf", "zygisk_mem",
                          "内存映射与链接器闭环及隐身镜像审计",
                          2, 10, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_CLEAN, sum,
                          "GPU/WebView JIT tolerance applied; no native \\x7fELF or 3-seg RELRO topology",
                          raw_ptr);
    } else {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "VMA<->dl_iterate_phdr closed loop intact (%d VMAs, %d registered exec segs)",
                 snap->vma_count, snap->dl_seg_count);
        hb_add_finding_ex(rep, "B4", "zygisk_anon_elf", "zygisk_mem",
                          "内存映射与链接器闭环及隐身镜像审计",
                          1, 0, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_CLEAN, sum,
                          "0 hidden ELFs, 0 wiped-header 3-seg clusters, verified ART JIT only", raw_ptr);
    }
}

/* ============================================================================
 * [B5] Full dl_iterate_phdr GOT + Phase 0b .text Byte Match + Sealed memfd/Env
 * ============================================================================ */
void hb_probe_b5_elf_got_text_env(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_proc_snap_t *snap = &ctx->snap;
    hb_native_report_t *rep = ctx->rep;

    b5_elf_ctx_t ectx;
    memset(&ectx, 0, sizeof(ectx));
    ectx.snap = snap;
    dl_iterate_phdr(b5_dl_cb, &ectx);

    rep->elf_libs_checked     = ectx.total_libs_got;
    rep->elf_text_tamper_hits = ectx.text_tamper_hits;
    rep->elf_got_hook_hits    = ectx.got_hook_hits;

    uint64_t dur_elf = hb_monotonic_us() - t0;

    hb::SafeJsonWriter jw_text(128), jw_got(128);
    const char *raw_text_ptr = nullptr, *raw_got_ptr = nullptr;
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        jw_text.begin_obj();
        jw_text.kv_i64("coreLibsTextChecked", ectx.core_libs_text, false);
        jw_text.kv_i64("textTamperHits", ectx.text_tamper_hits, true);
        jw_text.end_obj();
        if (jw_text.ok()) raw_text_ptr = jw_text.c_str();

        jw_got.begin_obj();
        jw_got.kv_i64("totalLibsGotChecked", ectx.total_libs_got, false);
        jw_got.kv_i64("gotHookHits", ectx.got_hook_hits, true);
        jw_got.end_obj();
        if (jw_got.ok()) raw_got_ptr = jw_got.c_str();
    }

    if (ectx.text_tamper_hits > 0) {
        char sum[200];
        snprintf(sum, sizeof(sum), "%d core ELF .text segment(s) modified vs on-disk image",
                 ectx.text_tamper_hits);
        hb_add_finding_ex(rep, "B5", "zygisk_elf_text", "zygisk_elf",
                          "核心共享库代码段磁盘与内存一致性",
                          1, 70, 0, HB_ISO_IN_PROC, dur_elf, HB_VERDICT_DETECTED,
                          sum, ectx.text_ev, raw_text_ptr);
    } else {
        char sum[200];
        snprintf(sum, sizeof(sum), "%d core ELF .text segments match on-disk images byte-for-byte",
                 ectx.core_libs_text);
        hb_add_finding_ex(rep, "B5", "zygisk_elf_text", "zygisk_elf",
                          "核心共享库代码段磁盘与内存一致性",
                          1, 0, 0, HB_ISO_IN_PROC, dur_elf, HB_VERDICT_CLEAN,
                          sum, "app_process/libc/libart/libandroid_runtime/libbinder/linker intact",
                          raw_text_ptr);
    }

    if (ectx.got_hook_hits > 0) {
        char sum[200];
        snprintf(sum, sizeof(sum), "%d PLT/GOT slot(s) redirected outside registered file-backed .so",
                 ectx.got_hook_hits);
        hb_add_finding_ex(rep, "B5", "zygisk_elf_got", "zygisk_elf",
                          "全量符号跳转表与全局偏移表归属审计",
                          1, 70, 0, HB_ISO_IN_PROC, dur_elf, HB_VERDICT_DETECTED,
                          sum, ectx.got_ev, raw_got_ptr);
    } else {
        char sum[200];
        snprintf(sum, sizeof(sum), "All PLT/GOT slots across %d loaded ELFs resolve to registered file-backed .so",
                 ectx.total_libs_got);
        hb_add_finding_ex(rep, "B5", "zygisk_elf_got", "zygisk_elf",
                          "全量符号跳转表与全局偏移表归属审计",
                          1, 0, 0, HB_ISO_IN_PROC, dur_elf, HB_VERDICT_CLEAN,
                          sum, "Multi-ABI TBI/MTE-safe full dl_iterate_phdr GOT audit passed",
                          raw_got_ptr);
    }

    /* Name-agnostic sealed memfd / wrapped anon_inode FD / SO_PEERCRED uid==0 / threads / NativeBridge audit */
    uint64_t t1 = hb_monotonic_us();
    int fd_hits = 0, wrapped_fd_hits = 0, sealed_memfd = 0, root_sock_hits = 0, small_ros_memfd = 0, thr_hits = 0;
    char env_ev[340] = "";

    for (int i = 0; i < snap->fd_count; ++i) {
        const hb_fd_entry_t *fe = &snap->fds[i];
        if (strstr(fe->target, "/data/adb") || strstr(fe->target, "zygisk") ||
            strstr(fe->target, "lspd") || strstr(fe->target, "lsposed") ||
            strstr(fe->target, "riru") || strstr(fe->target, "frida") ||
            strstr(fe->target, "[ksu_driver") || strstr(fe->target, "[ksu_fdwrapper]") ||
            strstr(fe->target, "[ksu_sulog]") || strstr(fe->target, "[ksu_uid_policy]")) {
            fd_hits++;
            if (env_ev[0] == '\0') snprintf(env_ev, sizeof(env_ev), "fd=%d -> %s", fe->fd_num, fe->target);
            continue;
        }
        /* Deterministic wrapped-FD / fake-TTY check: readlink shows real '/...' path yet fstatfs == ANON_INODE_FS_MAGIC */
        if (fe->target[0] == '/' && fe->fd_num >= 0) {
            struct statfs sfs;
            if (fstatfs(fe->fd_num, &sfs) == 0 &&
                static_cast<unsigned long>(sfs.f_type) == 0x09041934UL /* ANON_INODE_FS_MAGIC */) {
                char cur_link[160] = "";
                char fdp[48];
                snprintf(fdp, sizeof(fdp), "/proc/self/fd/%d", fe->fd_num);
                long rl = hb::sys::readlinkat(AT_FDCWD, fdp, cur_link, sizeof(cur_link) - 1u);
                if (rl > 0 && cur_link[0] == '/') {
                    cur_link[rl] = '\0';
                    struct stat fst;
                    int chr_rdev0 = (fstat(fe->fd_num, &fst) == 0 && S_ISCHR(fst.st_mode) && fst.st_rdev == 0) ? 1 : 0;
                    char se_lbl[96] = "";
                    ssize_t xl = fgetxattr(fe->fd_num, "security.selinux", se_lbl, sizeof(se_lbl) - 1u);
                    if (xl > 0) se_lbl[xl] = '\0';
                    wrapped_fd_hits++;
                    fd_hits++;
                    if (env_ev[0] == '\0') {
                        snprintf(env_ev, sizeof(env_ev),
                                 "wrapped anon_inode fd=%d spoofed_path=%s chr_rdev0=%d se=%s",
                                 fe->fd_num, cur_link, chr_rdev0, se_lbl[0] ? se_lbl : "n/a");
                    }
                    continue;
                }
            }
        }
        if (fe->seals >= 0 && strstr(fe->target, "jit") == nullptr &&
            !is_legit_non_exec_memfd_name(fe->target)) {
            bool ro_sealed = ((fe->seals & (F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW)) ==
                              (F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW));
            if (ro_sealed) {
                sealed_memfd++;
                if (env_ev[0] == '\0') {
                    snprintf(env_ev, sizeof(env_ev), "sealed non-JIT memfd fd=%d seals=0x%x target=%s",
                             fe->fd_num, fe->seals, fe->target);
                }
            }
        }
        if (fe->peer_uid == 0 && rep->uid != 0) {
            bool is_std_dev_sock = (strncmp(fe->peer_addr, "/dev/socket/", 12) == 0);
            if (!is_std_dev_sock && fe->peer_addr[0] != '\0') {
                root_sock_hits++;
                if (env_ev[0] == '\0') {
                    snprintf(env_ev, sizeof(env_ev), "root-peer UNIX socket fd=%d peer_pid=%d addr=%s",
                             fe->fd_num, fe->peer_pid, fe->peer_addr);
                }
            }
        }
    }

    for (int i = 0; i < snap->vma_count; ++i) {
        const hb_vma_t *v = &snap->vmas[i];
        if (strncmp(v->path, "/memfd:", 7) != 0) continue;
        if (v->r && !v->w && !v->x && v->s && v->size_kb >= 4 && v->size_kb <= 256) {
            if (!is_legit_non_exec_memfd_name(v->path)) {
                small_ros_memfd++;
                if (env_ev[0] == '\0') {
                    snprintf(env_ev, sizeof(env_ev), "unknown small r--s memfd (%ldkB) %s",
                             v->size_kb, v->path);
                }
            }
        }
    }

    DIR *dt = opendir("/proc/self/task");
    if (dt) {
        struct dirent *de;
        while ((de = readdir(dt)) != nullptr) {
            if (!isdigit(static_cast<unsigned char>(de->d_name[0]))) continue;
            int tid = atoi(de->d_name);
            if (ctx->opts.worker_tid > 0 && tid == ctx->opts.worker_tid) continue;
            char p[64], comm[64] = "";
            snprintf(p, sizeof(p), "/proc/self/task/%s/comm", de->d_name);
            char *cb = nullptr;
            if (hb_raw_read_file(p, &cb, nullptr, nullptr) == 0 && cb) {
                snprintf(comm, sizeof(comm), "%s", cb);
                free(cb);
                size_t l = strlen(comm);
                while (l > 0 && (comm[l - 1] == '\n' || comm[l - 1] == '\r')) comm[--l] = '\0';
                if (strstr(comm, "gum-js") || strstr(comm, "gmain") ||
                    strstr(comm, "frida") || strstr(comm, "zygisk") ||
                    strstr(comm, "lspd") || strstr(comm, "xposed")) {
                    thr_hits++;
                    if (env_ev[0] == '\0') {
                        snprintf(env_ev, sizeof(env_ev), "suspicious thread tid=%d comm=%s", tid, comm);
                    }
                }
            }
        }
        closedir(dt);
    }

    char nb[PROP_VALUE_MAX] = "";
    __system_property_get("ro.dalvik.vm.native.bridge", nb);
    bool nb_susp = (nb[0] != '\0' && strcmp(nb, "0") != 0 &&
                    strcmp(nb, "libhoudini.so") != 0 && strcmp(nb, "libndk_translation.so") != 0);

    rep->suspicious_fd_hits = fd_hits + sealed_memfd + root_sock_hits;
    rep->suspicious_thread_hits = thr_hits;

    hb::SafeJsonWriter jw_env(384);
    const char *raw_env_ptr = nullptr;
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        jw_env.begin_obj();
        jw_env.kv_i64("fdsScanned", snap->fd_count, false);
        jw_env.kv_i64("fdHits", fd_hits, true);
        jw_env.kv_i64("wrappedFdHits", wrapped_fd_hits, true);
        jw_env.kv_i64("sealedMemfd", sealed_memfd, true);
        jw_env.kv_i64("rootSockHits", root_sock_hits, true);
        jw_env.kv_i64("smallRosMemfd", small_ros_memfd, true);
        jw_env.kv_i64("threadHits", thr_hits, true);
        jw_env.kv_i64("tracerPid", rep->tracer_pid, true);
        jw_env.kv_str("nativeBridge", nb[0] ? nb : "0", true);
        jw_env.end_obj();
        if (jw_env.ok()) raw_env_ptr = jw_env.c_str();
    }

    uint64_t dur_env = hb_monotonic_us() - t1;
    if (fd_hits > 0 || thr_hits > 0 || rep->tracer_pid > 0) {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "Process injection artifacts: fd=%d thr=%d tracer=%d (sealed=%d root_sock=%d)",
                 fd_hits, thr_hits, rep->tracer_pid, sealed_memfd, root_sock_hits);
        hb_add_finding_ex(rep, "B5", "zygisk_env", "zygisk_mem",
                          "进程句柄、匿名内存文件与套接字环境",
                          1, 60, 0, HB_ISO_IN_PROC, dur_env, HB_VERDICT_DETECTED,
                          sum, env_ev[0] ? env_ev : "TracerPid != 0", raw_env_ptr);
    } else if (sealed_memfd > 0 || root_sock_hits > 0 || nb_susp || small_ros_memfd > 0) {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "Heuristic env signal: sealed_memfd=%d root_sock=%d small_ros=%d nativeBridge=%s",
                 sealed_memfd, root_sock_hits, small_ros_memfd, nb[0] ? nb : "0");
        hb_add_finding_ex(rep, "B5", "zygisk_env", "zygisk_mem",
                          "进程句柄、匿名内存文件与套接字环境",
                          2, 25, 0, HB_ISO_IN_PROC, dur_env, HB_VERDICT_SUSPICIOUS,
                          sum, env_ev[0] ? env_ev : nb, raw_env_ptr);
    } else {
        char cev[200];
        snprintf(cev, sizeof(cev), "fds=%d tracerPid=0 nativeBridge=%s sealed_memfd=0 root_sock=0",
                 snap->fd_count, nb[0] ? nb : "0");
        hb_add_finding_ex(rep, "B5", "zygisk_env", "zygisk_mem",
                          "进程句柄、匿名内存文件与套接字环境",
                          2, 0, 0, HB_ISO_IN_PROC, dur_env, HB_VERDICT_CLEAN,
                          "Process FDs, sealed memfd, peer sockets & threads clean",
                          cev, raw_env_ptr);
    }
}

/* ============================================================================
 * [B10] ZN-2: [anon:cfi shadow] <-> dl_iterate_phdr Zero-Residue Audit
 * ============================================================================ */
void hb_probe_b10_cfi_shadow(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_proc_snap_t *snap = &ctx->snap;
    hb_native_report_t *rep = ctx->rep;

#if !HB_ARCH_IS_64BIT
    (void)snap;
    hb::SafeJsonWriter jw(128);
    jw.begin_obj();
    jw.kv_bool("shadowFound", false, false);
    jw.kv_str("reason", "ilp32_unsupported", true);
    jw.end_obj();
    hb_add_finding_ex(rep, "B10", "zygisk_cfi_shadow", "zygisk_mem",
                      "控制流完整性影子页零残影校验",
                      1, 0, 0, HB_ISO_IN_PROC, hb_monotonic_us() - t0,
                      HB_VERDICT_UNAVAILABLE,
                      "Bionic 48-bit CFI shadow is LP64-only; skipped on 32-bit ABI",
                      "gracefully skipped on ILP32",
                      jw.ok() ? jw.c_str() : nullptr);
#else
    size_t pg = snap->page_size ? snap->page_size : 4096u;

    uintptr_t true_shadow_base = static_cast<uintptr_t>(-1);
    uintptr_t true_shadow_end = 0;
    int readable_slices = 0;
    for (int i = 0; i < snap->vma_count; ++i) {
        if (strcmp(snap->vmas[i].path, "[anon:cfi shadow]") == 0) {
            if (snap->vmas[i].start < true_shadow_base) true_shadow_base = snap->vmas[i].start;
            if (snap->vmas[i].end > true_shadow_end) true_shadow_end = snap->vmas[i].end;
            if (snap->vmas[i].r) readable_slices++;
        }
    }

    if (true_shadow_base == static_cast<uintptr_t>(-1) ||
        true_shadow_end <= true_shadow_base || readable_slices == 0) {
        hb::SafeJsonWriter jw(64);
        jw.begin_obj();
        jw.kv_bool("shadowFound", false, false);
        jw.end_obj();
        hb_add_finding_ex(rep, "B10", "zygisk_cfi_shadow", "zygisk_mem",
                          "控制流完整性影子页零残影校验",
                          1, 0, 0, HB_ISO_IN_PROC, hb_monotonic_us() - t0,
                          HB_VERDICT_UNAVAILABLE,
                          "No readable [anon:cfi shadow] VMA present in process",
                          "gracefully skipped (CFI shadow not initialized)",
                          jw.ok() ? jw.c_str() : nullptr);
        return;
    }

    dl_env_list_t envs{};
    envs.page_size = pg;
    envs.oom = false;
    dl_iterate_phdr(collect_dl_envelopes_cb, &envs);
    if (!envs.oom && snap->auxv.at_sysinfo_ehdr != 0) {
        dl_env_t vdso_env{
            static_cast<uint64_t>(snap->auxv.at_sysinfo_ehdr),
            static_cast<uint64_t>(snap->auxv.at_sysinfo_ehdr) + static_cast<uint64_t>(pg) * 4ULL
        };
        if (!envs.items.push_back(vdso_env)) envs.oom = true;
    }

    hb::OwnedArray<uint16_t> page_copy;
    if (envs.oom || !page_copy.alloc_zeroed(pg / sizeof(uint16_t))) {
        hb::SafeJsonWriter jw(96);
        jw.begin_obj();
        jw.kv_bool("shadowFound", true, false);
        jw.kv_str("reason", "oom", true);
        jw.end_obj();
        hb_add_finding_ex(rep, "B10", "zygisk_cfi_shadow", "zygisk_mem",
                          "控制流完整性影子页零残影校验",
                          1, 0, 0, HB_ISO_IN_PROC, hb_monotonic_us() - t0,
                          HB_VERDICT_UNAVAILABLE,
                          "Out of memory while preparing CFI shadow audit buffers",
                          "gracefully degraded to UNAVAILABLE",
                          jw.ok() ? jw.c_str() : nullptr);
        return;
    }

    unsigned char vec[1024];
    bool dl_refreshed = false;
    size_t resident_pages = 0;
    int unchecked_granules = 0;
    int orphan_unmapped = 0;
    int orphan_mapped = 0;
    char ev[350] = "";

    for (int sv = 0; sv < snap->vma_count; ++sv) {
        const hb_vma_t *sh = &snap->vmas[sv];
        if (strcmp(sh->path, "[anon:cfi shadow]") != 0 || !sh->r || sh->end <= sh->start) continue;

        for (uintptr_t cur = sh->start; cur < sh->end; ) {
            size_t rem_pages = static_cast<size_t>((sh->end - cur) / pg);
            size_t chunk_pages = (rem_pages > 1024u) ? 1024u : rem_pages;
            size_t chunk_bytes = chunk_pages * pg;

            if (hb::sys::mincore(reinterpret_cast<void *>(cur), chunk_bytes, vec) == 0) {
                for (size_t p = 0; p < chunk_pages; ++p) {
                    if (!(vec[p] & 1u)) continue;
                    resident_pages++;
                    if (hb_safe_copy_from_self(reinterpret_cast<const void *>(cur + p * pg),
                                               page_copy.data(), pg) != 0) {
                        continue;
                    }
                    const uint16_t *slots = page_copy.data();
                    size_t n_slots = pg / sizeof(uint16_t);
                    uint64_t base_slot_idx =
                        static_cast<uint64_t>(cur + p * pg - true_shadow_base) / sizeof(uint16_t);
                    for (size_t si = 0; si < n_slots; ++si) {
                        if (slots[si] != 0x0001U) continue; /* CFIShadow::kUncheckedShadow == 1 */
                        unchecked_granules++;
                        uint64_t g_start = (base_slot_idx + static_cast<uint64_t>(si)) << 18;
                        uint64_t g_end   = g_start + (1ULL << 18);

                        bool intersects_dl = false;
                        for (size_t k = 0; k < envs.items.size(); ++k) {
                            if (g_start < envs.items[k].end && g_end > envs.items[k].start) {
                                intersects_dl = true;
                                break;
                            }
                        }
                        if (!intersects_dl && !dl_refreshed) {
                            dl_refreshed = true;
                            dl_env_list_t fresh{};
                            fresh.page_size = pg;
                            fresh.oom = false;
                            dl_iterate_phdr(collect_dl_envelopes_cb, &fresh);
                            if (!fresh.oom && snap->auxv.at_sysinfo_ehdr != 0) {
                                dl_env_t vdso_env{
                                    static_cast<uint64_t>(snap->auxv.at_sysinfo_ehdr),
                                    static_cast<uint64_t>(snap->auxv.at_sysinfo_ehdr) + static_cast<uint64_t>(pg) * 4ULL
                                };
                                if (!fresh.items.push_back(vdso_env)) fresh.oom = true;
                            }
                            if (!fresh.oom) {
                                envs.items = static_cast<hb::OwnedArray<dl_env_t> &&>(fresh.items);
                            }
                            for (size_t k = 0; k < envs.items.size(); ++k) {
                                if (g_start < envs.items[k].end && g_end > envs.items[k].start) {
                                    intersects_dl = true;
                                    break;
                                }
                            }
                        }
                        if (!intersects_dl) {
                            bool has_vma = false;
                            const char *vname = "<unmapped>";
                            for (int vi = 0; vi < snap->vma_count; ++vi) {
                                if (static_cast<uint64_t>(snap->vmas[vi].start) < g_end &&
                                    static_cast<uint64_t>(snap->vmas[vi].end) > g_start) {
                                    has_vma = true;
                                    vname = snap->vmas[vi].path[0] ? snap->vmas[vi].path : "<unnamed>";
                                    break;
                                }
                            }
                            if (has_vma) orphan_mapped++;
                            else orphan_unmapped++;
                            if (ev[0] == '\0') {
                                snprintf(ev, sizeof(ev),
                                         "CFI kUncheckedShadow(0x0001) orphan granule 0x%llx-0x%llx (%s, 0 dl_iterate_phdr overlap)",
                                         static_cast<unsigned long long>(g_start),
                                         static_cast<unsigned long long>(g_end), vname);
                            }
                        }
                    }
                }
            }
            cur += chunk_bytes;
        }
    }

    uint64_t shadow_mb = static_cast<uint64_t>(true_shadow_end - true_shadow_base) / (1024ULL * 1024ULL);
    hb::SafeJsonWriter jw(384);
    const char *raw_ptr = nullptr;
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        jw.begin_obj();
        jw.kv_bool("shadowFound", true, false);
        jw.kv_u64("shadowSizeMb", shadow_mb, true);
        jw.kv_i64("readableSlices", readable_slices, true);
        jw.kv_u64("residentPages", resident_pages, true);
        jw.kv_i64("uncheckedGranules", unchecked_granules, true);
        jw.kv_i64("orphanUnmapped", orphan_unmapped, true);
        jw.kv_i64("orphanMapped", orphan_mapped, true);
        jw.end_obj();
        if (jw.ok()) raw_ptr = jw.c_str();
    }

    uint64_t dur = hb_monotonic_us() - t0;
    if (orphan_unmapped > 0 || orphan_mapped > 0) {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "CFI shadow residue detected: orphan_unmapped=%d orphan_mapped=%d (total 0x0001=%d)",
                 orphan_unmapped, orphan_mapped, unchecked_granules);
        hb_add_finding_ex(rep, "B10", "zygisk_cfi_shadow", "zygisk_mem",
                          "控制流完整性影子页零残影校验",
                          1, 70, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_DETECTED,
                          sum, ev, raw_ptr);
    } else {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "CFI shadow intact (%zu resident pages, %d unchecked granules all match registered DSOs)",
                 resident_pages, unchecked_granules);
        hb_add_finding_ex(rep, "B10", "zygisk_cfi_shadow", "zygisk_mem",
                          "控制流完整性影子页零残影校验",
                          1, 0, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_CLEAN, sum,
                          "0 orphan kUncheckedShadow(0x0001) granules outside dl_iterate_phdr envelopes",
                          raw_ptr);
    }
#endif
}

/* ============================================================================
 * [B11] LSP-B1/B3: @lsp_dex2oat<stat_hex> Abstract UNIX Socket Kernel Oracle
 * ============================================================================ */
void hb_probe_b11_lsp_dex2oat_oracle(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_native_report_t *rep = ctx->rep;

    /* 1. Negative calibration control: MUST return ECONNREFUSED (111) */
    char ctrl_name[48];
    int ctrl_len = snprintf(ctrl_name, sizeof(ctrl_name), "lsp_dex2oat_ctrl_%d", static_cast<int>(getpid()));
    int ctrl_err = EINVAL;
    if (ctrl_len > 0 && static_cast<size_t>(ctrl_len) < sizeof(ctrl_name)) {
        ctrl_err = probe_abstract_unix_connect(ctrl_name, static_cast<size_t>(ctrl_len));
    }
    const bool ctrl_valid = (ctrl_err == ECONNREFUSED);

    static const char *const k_targets[] = {
        "/apex/com.android.art/bin/dex2oat64",
        "/apex/com.android.art/bin/dex2oat32",
        "/apex/com.android.art/bin/dex2oatd64",
        "/apex/com.android.art/bin/dex2oatd32",
        "/apex/com.android.runtime/bin/dex2oat"
    };

    int probed_cnt = 0;
    int first_stat_err = 0;
    int sock_hits = 0;
    int bind_mount_hits = 0;
    char hit_ev[350] = "";
    char first_sock[48] = "";
    int first_err = -1;

    for (size_t i = 0; i < sizeof(k_targets) / sizeof(k_targets[0]); ++i) {
        char sname[41];
        int serr = 0;
        int slen = build_lsp_dex2oat_sockname(k_targets[i], sname, &serr);
        if (slen <= 0) {
            if (first_stat_err == 0) first_stat_err = serr;
            continue;
        }
        probed_cnt++;

        int err = probe_abstract_unix_connect(sname, static_cast<size_t>(slen));
        if (first_sock[0] == '\0') {
            snprintf(first_sock, sizeof(first_sock), "%s", sname);
            first_err = err;
        }
        if (ctrl_valid && (err == EACCES || err == 0 || err == EAGAIN)) {
            sock_hits++;
            if (hit_ev[0] == '\0') {
                snprintf(hit_ev, sizeof(hit_ev),
                         "LSP-B1 active @%s for %s (connect err=%d vs ctrl ECONNREFUSED)",
                         sname, k_targets[i], err);
            }
        }

        /* LSP-B3 Tier-2 check: /apex/.../dex2oat* must reside on a read-only filesystem */
        long wr = hb::sys::faccessat(AT_FDCWD, k_targets[i], W_OK);
        if (wr != -EROFS) {
            struct statfs sfs;
            if (statfs(k_targets[i], &sfs) == 0 && !(sfs.f_flags & ST_RDONLY)) {
                bind_mount_hits++;
                if (hit_ev[0] == '\0') {
                    snprintf(hit_ev, sizeof(hit_ev),
                             "LSP-B3 writable/bind-mounted %s (W_OK=%ld, f_flags=0x%lx)",
                             k_targets[i], wr, static_cast<unsigned long>(sfs.f_flags));
                }
            }
        }
    }

    /* LSP-B3 Tier-3 check: dalvik.vm.dex2oat-flags=--inline-max-code-units=0 */
    char dflags[PROP_VALUE_MAX] = "";
    __system_property_get("dalvik.vm.dex2oat-flags", dflags);
    int prop_noinline = (strstr(dflags, "--inline-max-code-units=0") != nullptr) ? 1 : 0;
    if (prop_noinline && hit_ev[0] == '\0') {
        snprintf(hit_ev, sizeof(hit_ev),
                 "LSP-B3 dalvik.vm.dex2oat-flags='%s' (global no-inline resetprop!)", dflags);
    }

    hb::SafeJsonWriter jw(512);
    const char *raw_ptr = nullptr;
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        char first_sock_at[56];
        snprintf(first_sock_at, sizeof(first_sock_at), "@%s", first_sock);
        jw.begin_obj();
        jw.kv_i64("ctrlErr", ctrl_err, false);
        jw.kv_bool("ctrlValid", ctrl_valid, true);
        jw.kv_i64("targetsProbed", probed_cnt, true);
        jw.kv_i64("firstStatErr", first_stat_err, true);
        jw.kv_str("firstSock", first_sock_at, true);
        jw.kv_i64("firstErr", first_err, true);
        jw.kv_i64("sockHits", sock_hits, true);
        jw.kv_i64("bindMountHits", bind_mount_hits, true);
        jw.kv_str("dex2oatFlags", dflags, true);
        jw.kv_i64("propNoInline", prop_noinline, true);
        jw.end_obj();
        if (jw.ok()) raw_ptr = jw.c_str();
    }

    uint64_t dur = hb_monotonic_us() - t0;
    if (sock_hits > 0 || bind_mount_hits > 0 || prop_noinline > 0) {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "Dex2Oat abstract socket or compiler wrapper anomaly: sock=%d bind=%d prop_noinline=%d (ctrl=ECONNREFUSED)",
                 sock_hits, bind_mount_hits, prop_noinline);
        hb_add_finding_ex(rep, "B11", "lsp_dex2oat_oracle", "zygisk_mem",
                          "编译守护抽象套接字与编译参数异常",
                          1, 70, 3, HB_ISO_IN_PROC, dur, HB_VERDICT_DETECTED,
                          sum, hit_ev, raw_ptr);
    } else if (probed_cnt == 0) {
        char uev[220];
        snprintf(uev, sizeof(uev), "stat(dex2oat_exec) blocked by SELinux (errno=%d); ctrl=%d flags='%s'",
                 first_stat_err, ctrl_err, dflags);
        hb_add_finding_ex(rep, "B11", "lsp_dex2oat_oracle", "zygisk_mem",
                          "编译守护抽象套接字与编译参数异常",
                          1, 0, 3, HB_ISO_IN_PROC, dur, HB_VERDICT_UNAVAILABLE,
                          "SELinux denies stat(dex2oat_exec) in untrusted_app sandbox; fallback flags clean",
                          uev, raw_ptr);
    } else if (!ctrl_valid) {
        hb_add_finding_ex(rep, "B11", "lsp_dex2oat_oracle", "zygisk_mem",
                          "编译守护抽象套接字与编译参数异常",
                          1, 0, 3, HB_ISO_IN_PROC, dur, HB_VERDICT_UNAVAILABLE,
                          "Abstract UNIX socket negative control did not return ECONNREFUSED",
                          "skipped safely to prevent false positive", raw_ptr);
    } else {
        char cev[220];
        snprintf(cev, sizeof(cev), "probed=%d ctrl=ECONNREFUSED(111) first=@%s(err=%d) flags='%s'",
                 probed_cnt, first_sock, first_err, dflags);
        hb_add_finding_ex(rep, "B11", "lsp_dex2oat_oracle", "zygisk_mem",
                          "编译守护抽象套接字与编译参数异常",
                          1, 0, 3, HB_ISO_IN_PROC, dur, HB_VERDICT_CLEAN,
                          "No @lsp_dex2oat abstract socket or dex2oat wrapper detected",
                          cev, raw_ptr);
    }
}

/* ============================================================================
 * [B12] Dual-Layer sigaction() + Raw Kernel rt_sigaction & sigaltstack Audit
 * Closes libsigchain bypass blind spot via __NR_rt_sigaction (sigsetsize=8).
 * ============================================================================ */
void hb_probe_b12_sigaction_audit(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_proc_snap_t *snap = &ctx->snap;
    hb_native_report_t *rep = ctx->rep;

    static const int k_sigs[5] = { SIGSEGV, SIGBUS, SIGILL, SIGTRAP, SIGABRT };
    static const char *const k_names[5] = { "SIGSEGV", "SIGBUS", "SIGILL", "SIGTRAP", "SIGABRT" };

    int handlers_active = 0;
    int bad_handlers = 0;
    int kernel_handlers_active = 0;
    int bad_kernel_handlers = 0;
    int altstack_bad = 0;
    char ev[350] = "";
    char desc[256] = "";
    char kdesc[256] = "";
    size_t dlen = 0;
    size_t kdlen = 0;

    for (int i = 0; i < 5; ++i) {
        /* Layer 1: Userspace sigaction() (typically routed via libsigchain) */
        struct sigaction old;
        memset(&old, 0, sizeof(old));
        if (sigaction(k_sigs[i], nullptr, &old) == 0) {
            uintptr_t raw_h = (old.sa_flags & SA_SIGINFO)
                                  ? reinterpret_cast<uintptr_t>(old.sa_sigaction)
                                  : reinterpret_cast<uintptr_t>(old.sa_handler);
            if (raw_h == reinterpret_cast<uintptr_t>(SIG_DFL) ||
                raw_h == reinterpret_cast<uintptr_t>(SIG_IGN) || raw_h == 0) {
                dlen = hb_sb_appendf(desc, sizeof(desc), dlen, "%s=DFL ", k_names[i]);
            } else {
                handlers_active++;
                uintptr_t hptr = hb::arch::strip_code_ptr(raw_h);
                const hb_vma_t *hv = nullptr;
                bool ok = verify_sig_handler_ptr(snap, hptr, &hv);
                const char *bn = (hv && hv->path[0]) ? strrchr(hv->path, '/') : nullptr;
                const char *sname = bn ? (bn + 1) : ((hv && hv->path[0]) ? hv->path : "<anon>");
                dlen = hb_sb_appendf(desc, sizeof(desc), dlen, "%s=%s ", k_names[i], sname);

                if (!ok) {
                    bad_handlers++;
                    if (ev[0] == '\0') {
                        snprintf(ev, sizeof(ev),
                                 "%s handler=0x%lx -> %s (outside registered file-backed .so!)",
                                 k_names[i], static_cast<unsigned long>(hptr),
                                 (hv && hv->path[0]) ? hv->path : "<anon/unmapped>");
                    }
                }
            }
        }

        /* Layer 2: Raw kernel __NR_rt_sigaction (pierces libsigchain hook/bypass!) */
        hb_kernel_sigaction_t kold;
        memset(&kold, 0, sizeof(kold));
        if (hb::sys::rt_sigaction_raw(k_sigs[i], nullptr, &kold) == 0) {
            uintptr_t kraw_h = reinterpret_cast<uintptr_t>(kold.sa_handler_fn);
            if (kraw_h == reinterpret_cast<uintptr_t>(SIG_DFL) ||
                kraw_h == reinterpret_cast<uintptr_t>(SIG_IGN) || kraw_h == 0) {
                kdlen = hb_sb_appendf(kdesc, sizeof(kdesc), kdlen, "%s=DFL ", k_names[i]);
            } else {
                kernel_handlers_active++;
                uintptr_t khptr = hb::arch::strip_code_ptr(kraw_h);
                const hb_vma_t *khv = nullptr;
                bool kok = verify_sig_handler_ptr(snap, khptr, &khv);
                const char *bn = (khv && khv->path[0]) ? strrchr(khv->path, '/') : nullptr;
                const char *sname = bn ? (bn + 1) : ((khv && khv->path[0]) ? khv->path : "<anon>");
                kdlen = hb_sb_appendf(kdesc, sizeof(kdesc), kdlen, "%s=%s ", k_names[i], sname);

                if (!kok) {
                    bad_kernel_handlers++;
                    if (ev[0] == '\0') {
                        snprintf(ev, sizeof(ev),
                                 "%s raw kernel rt_sigaction=0x%lx -> %s (libsigchain bypass / unregistered .so!)",
                                 k_names[i], static_cast<unsigned long>(khptr),
                                 (khv && khv->path[0]) ? khv->path : "<anon/unmapped>");
                    }
                }
            }
        }
    }

    stack_t oss;
    memset(&oss, 0, sizeof(oss));
    int alt_active = 0;
    if (sigaltstack(nullptr, &oss) == 0 && oss.ss_sp != nullptr && !(oss.ss_flags & SS_DISABLE)) {
        alt_active = 1;
        uintptr_t sp = hb::arch::strip_data_ptr(reinterpret_cast<uintptr_t>(oss.ss_sp));
        const hb_vma_t *sv = hb_find_vma(snap, sp, 0);
        if (sv && (sv->x || strstr(sv->path, "(deleted)") != nullptr ||
                   strncmp(sv->path, "/memfd:", 7) == 0)) {
            altstack_bad = 1;
            if (ev[0] == '\0') {
                snprintf(ev, sizeof(ev), "sigaltstack ss_sp=0x%lx in exec/deleted VMA (%s)",
                         static_cast<unsigned long>(sp), sv->path[0] ? sv->path : "<unnamed>");
            }
        }
    }

    hb::SafeJsonWriter jw(512);
    const char *raw_ptr = nullptr;
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        jw.begin_obj();
        jw.kv_i64("handlersActive", handlers_active, false);
        jw.kv_i64("badHandlers", bad_handlers, true);
        jw.kv_i64("kernelHandlersActive", kernel_handlers_active, true);
        jw.kv_i64("badKernelHandlers", bad_kernel_handlers, true);
        jw.kv_i64("altStackActive", alt_active, true);
        jw.kv_i64("altStackBad", altstack_bad, true);
        jw.kv_str("handlers", desc, true);
        jw.kv_str("kernelHandlers", kdesc, true);
        jw.end_obj();
        if (jw.ok()) raw_ptr = jw.c_str();
    }

    int total_bad = bad_handlers + bad_kernel_handlers;
    uint64_t dur = hb_monotonic_us() - t0;
    if (total_bad > 0 || altstack_bad > 0) {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "Signal handler ownership break: user_bad=%d kernel_bad=%d altstack_bad=%d (active=%d/%d)",
                 bad_handlers, bad_kernel_handlers, altstack_bad, handlers_active, kernel_handlers_active);
        hb_add_finding_ex(rep, "B12", "zygisk_sigaction", "zygisk_mem",
                          "信号处理器归属与备用信号栈闭环",
                          1, 70, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_DETECTED,
                          sum, ev, raw_ptr);
    } else {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "All %d user / %d kernel signal handlers & sigaltstack resolve inside registered .so",
                 handlers_active, kernel_handlers_active);
        hb_add_finding_ex(rep, "B12", "zygisk_sigaction", "zygisk_mem",
                          "信号处理器归属与备用信号栈闭环",
                          1, 0, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_CLEAN,
                          sum, desc[0] ? desc : "all 5 fatal signals default", raw_ptr);
    }
}

} // extern "C"
