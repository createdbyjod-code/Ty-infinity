package tybuilds.two.ui.i18n

import android.content.res.Configuration
import tybuilds.two.HoneyBadgerFinding

/**
 * Provides clean, simple, original English names and summaries for every check in Ty infinity
 * (Trust, Memory, Kernel, Deep Mechanisms T1–T11, and Root Audit S1–S7).
 */
object ProbeLocalizer {

    fun isChinese(config: Configuration): Boolean {
        val locales = config.locales
        if (locales.isEmpty) return false
        return locales[0]?.language.equals("zh", ignoreCase = true) == true
    }

    private val englishTitles: Map<String, String> = mapOf(
        // Trust & Verification
        "att_chain_root" to "Certificate Chain & Root Trust",
        "att_multikey_matrix" to "Hardware Key Consistency",
        "att_attest_key_split" to "Signing Key Separation",
        "att_der_structure" to "Certificate Format Check",
        "att_device_props_gpu" to "Device Identity & GPU Match",
        "att_binder_aidl" to "Key Service Interface",
        "att_rot_vbmeta" to "Boot Lock & Patch Dates",
        "att_sentinel_immutability" to "Saved Security Anchor",
        "att_keymint_bounds" to "Key Rules & Usage Limits",
        "att_strongbox_limits" to "Secure Chip Algorithm Rules",
        "att_rkp_crl_egreen" to "Cloud Key & Boot Status",
        "att_omk_binder_oracle" to "Key Session Behavior",
        "att_vts_char_wrap_diff" to "Key Import Consistency",
        "att_soter_protocol_audit" to "Biometric Key Protection",

        // Memory & App Runtime
        "zygisk_smaps" to "System Library Memory",
        "zygisk_atexit" to "App Exit Callbacks",
        "zygisk_anon_elf" to "Hidden Executable Code",
        "zygisk_elf_text" to "Library File vs Memory Match",
        "zygisk_elf_got" to "Function Pointer Integrity",
        "zygisk_env" to "Open Files & Active Threads",
        "zygisk_linker_lifo" to "Isolated Process Memory",
        "hma_settings_install_src" to "Debug & Installer Check",
        "hma_multiservice_matrix" to "App Visibility Consistency",
        "zygisk_art_method" to "Framework Method Integrity",
        "zygisk_binder_proxy" to "System Service Proxies",
        "zygisk_art_loader" to "Class Loader & Stack Check",
        "zn_lsp_sepolicy_oracle" to "Security Policy Rules",
        "zygisk_cfi_shadow" to "Control-Flow Shield",
        "lsp_dex2oat_oracle" to "Compiler Socket & Flags",
        "zygisk_sigaction" to "Signal Handler Ownership",
        "ksu_priority_inline" to "Priority Call Consistency",
        "hma_prio_anchors" to "System Process Priority",
        "tosya_kernel_hiding" to "Isolated Profile Mirror",
        "tosya_find_user_step" to "User ID Boundary Check",
        "early_io_accounting" to "Startup Activity Baseline",
        "pkg_installer_oracle" to "Sideloaded Manager Scan",

        // Kernel & Storage
        "ksu_erofs_statx" to "System Partition Metadata",
        "ksu_vfs_mmap_w_ok" to "Read-Only Write Lock",
        "ksu_erofs_dirent" to "System Folder Layout",
        "ksu_renameat2_tmpfs" to "Cross-Mount Rename Guard",
        "ksu_mount_topo" to "Mount Table & Overlays",
        "ksu_global_residue" to "Leftover Mount Traces",
        "ksu_fdinfo_oracle" to "File Handle Mount Match",
        "kasumi_dir_lseek" to "Directory Cursor Behavior",
        "kasumi_inotify_fdinfo" to "File Watcher Consistency",
        "ksu_appzygote_selinux" to "AppZygote Policy State",
        "ksu_cross_process_diff" to "Cross-Process File View",
        "ksu_prop_integrity" to "System Property Memory",
        "ksu_kernel_anchor" to "Kernel & CPU Identity",
        "ksu_abi_oracle" to "System Call Behavior",
        "ksu_selinux" to "SELinux Enforcing Mode",
        "ksu_apatch_truncate" to "Boundary Truncate Check",
        "ksu_jailbreak_chronometer" to "Policy Timestamp & Restart",
        "native_engine_error" to "Core Engine Status",

        // Deep Mechanisms (T1–T11)
        "ty_soft_reboot" to "Soft Reboot & Restart Check",
        "ty_tmp_exec_files" to "Executables in /data/local/tmp",
        "ty_modules_dir" to "Module Folders & Boot Hooks",
        "ty_kernelsu_framework" to "KernelSU & Root Framework Check",
        "ty_usage_stats_cleaner" to "Usage, Battery & AppOps Wipe",
        "ty_exposed_files" to "Directory Listing (/tmp & Modules)",
        "ty_zygote_restart" to "Zygote Restart Triggers",
        "ty_purge_scripts" to "Anti-Forensics & Purge Scripts",
        "ty_lkm_driver_loader" to "Kernel Driver & Module Loaders",
        "ty_watchdog_ipc" to "Watchdog, OOM Pinning & FIFO IPC",
        "ty_local_control_server" to "Localhost WebUI Control Server",

        // Native scan.sh Audit (S1–S7)
        "ty_scan_boot_props" to "Boot & Build Property Audit",
        "ty_scan_su_bins" to "SU Binary Path Sweep",
        "ty_scan_root_dirs" to "Magisk / KSU / APatch / FolkPatch Dirs",
        "ty_scan_kernel_traces" to "Sysfs, Kallsyms & Dmesg Traces",
        "ty_scan_mounts_audit" to "PID 1 & Overlay Mount Audit",
        "ty_scan_ps_pkg" to "Hidden Daemons & Root Packages",
        "ty_scan_xposed_runtime" to "Xposed, Zygisk & SELinux Audit",
    )

    private val englishCleanSummaries: Map<String, String> = mapOf(
        "att_chain_root" to "Certificate chain is genuine and anchored to an official root.",
        "att_multikey_matrix" to "Hardware key tests returned matching, trusted results.",
        "att_attest_key_split" to "Signing keys behaved properly across security levels.",
        "att_der_structure" to "Certificate formatting and extensions match Android rules.",
        "att_device_props_gpu" to "Device identity matches the physical graphics processor.",
        "att_binder_aidl" to "Keystore service matches expected system interfaces.",
        "att_rot_vbmeta" to "Boot lock state, boot hash, and patch dates align.",
        "att_sentinel_immutability" to "Saved security anchor key is intact and verified.",
        "att_keymint_bounds" to "Keystore enforced all size and single-use limits properly.",
        "att_strongbox_limits" to "Secure chip blocked unsupported algorithms cleanly.",
        "att_rkp_crl_egreen" to "Cloud key status, revocation list, and boot state passed.",
        "att_omk_binder_oracle" to "Key session handles match genuine hardware behavior.",
        "att_vts_char_wrap_diff" to "Hardware key import behavior is fully consistent.",
        "att_soter_protocol_audit" to "Biometric key service behaved within normal limits.",
        "zygisk_smaps" to "Loaded system libraries show no memory tampering.",
        "zygisk_atexit" to "All exit callbacks point to genuine system libraries.",
        "zygisk_anon_elf" to "No hidden executable libraries found in app memory.",
        "zygisk_elf_text" to "Library code in memory matches original files on disk.",
        "zygisk_elf_got" to "All library function pointers look clean and valid.",
        "zygisk_env" to "Open files, memory segments, and threads look normal.",
        "zygisk_linker_lifo" to "Isolated process memory layout is clean.",
        "hma_settings_install_src" to "Debug settings and installer records look stock.",
        "hma_multiservice_matrix" to "System services agree on installed app visibility.",
        "hma_prio_anchors" to "Core system processes responded normally.",
        "zygisk_art_method" to "No framework methods appear hooked or replaced.",
        "zygisk_binder_proxy" to "System service proxies are unmodified.",
        "zygisk_art_loader" to "App class loader and call stack are clean.",
        "zn_lsp_sepolicy_oracle" to "No custom or risky SELinux rules were detected.",
        "zygisk_cfi_shadow" to "Control-flow protection tables are completely intact.",
        "lsp_dex2oat_oracle" to "No modified compiler sockets or flags detected.",
        "zygisk_sigaction" to "All signal handlers point to trusted system code.",
        "ksu_priority_inline" to "Priority system call behavior is consistent.",
        "tosya_kernel_hiding" to "No selective app hiding detected in isolated checks.",
        "tosya_find_user_step" to "User ID lookup responses look completely normal.",
        "early_io_accounting" to "Startup process activity stayed within stock bounds.",
        "pkg_installer_oracle" to "No high-risk root or injection manager apps matched.",
        "ksu_erofs_statx" to "Read-only system partition metadata looks genuine.",
        "ksu_vfs_mmap_w_ok" to "Read-only partitions blocked write attempts normally.",
        "ksu_erofs_dirent" to "System directory layout matches real partition structure.",
        "ksu_renameat2_tmpfs" to "Cross-mount rename guards work normally.",
        "ksu_mount_topo" to "Mount table and overlays match stock layout.",
        "ksu_global_residue" to "No hidden debug mounts or leftover root files found.",
        "ksu_fdinfo_oracle" to "Open file mount IDs match actual disk metadata.",
        "kasumi_dir_lseek" to "Directory reading cursor behavior is stock.",
        "kasumi_inotify_fdinfo" to "File watcher records match genuine system files.",
        "ksu_appzygote_selinux" to "Isolated SELinux policy status passed cleanly.",
        "ksu_cross_process_diff" to "All three process views see identical system files.",
        "ksu_prop_integrity" to "Shared system property memory is intact.",
        "ksu_kernel_anchor" to "Kernel version and CPU details are consistent.",
        "ksu_abi_oracle" to "Kernel system calls followed standard behavior.",
        "ksu_selinux" to "SELinux enforcing mode is active and blocking access.",
        "ksu_apatch_truncate" to "Boundary truncate calls behaved normally.",
        "ksu_jailbreak_chronometer" to "Policy timestamps match a normal cold boot.",
        "ty_soft_reboot" to "Boot timing and system services match a clean cold start.",
        "ty_tmp_exec_files" to "No runnable binaries, scripts, or drivers in /data/local/tmp.",
        "ty_modules_dir" to "No modules found in /data/adb/modules or /data/and/modules.",
        "ty_kernelsu_framework" to "No KernelSU, APatch, FolkPatch, SukiSU, or Magisk traces found.",
        "ty_usage_stats_cleaner" to "Usage stats (system/CE/DE), batterystats, and appops look intact.",
        "ty_exposed_files" to "No suspicious files found in the scanned directories.",
        "ty_zygote_restart" to "No Zygote restart triggers or timing shifts found.",
        "ty_purge_scripts" to "No ID-reset, uninstall, or bulk cleanup scripts detected.",
        "ty_lkm_driver_loader" to "No external kernel module loaders or custom /dev nodes found.",
        "ty_watchdog_ipc" to "No watchdog loops, OOM pinning, cgroup escapes, or FIFO pipes.",
        "ty_local_control_server" to "No local WebUI control servers or token artifacts found.",
        "ty_scan_boot_props" to "Boot state, lock status, build tags, and security props look stock.",
        "ty_scan_su_bins" to "No su binaries found across all 10 standard root paths.",
        "ty_scan_root_dirs" to "No Magisk, KSU, APatch, FolkPatch, LSPosed, or Riru folders found.",
        "ty_scan_kernel_traces" to "No root symbols found in sysfs, kallsyms, or dmesg.",
        "ty_scan_mounts_audit" to "No root mounts or suspicious /system overlays detected.",
        "ty_scan_ps_pkg" to "No hidden root daemons or hook packages matched.",
        "ty_scan_xposed_runtime" to "No XposedBridge, permissive SELinux, or hide modules found.",
    )

    private val neutralDisplayIds: Map<String, String> = mapOf(
        "att_omk_binder_oracle" to "key_session",
        "att_vts_char_wrap_diff" to "key_import",
        "att_soter_protocol_audit" to "biometric_key",
        "hma_settings_install_src" to "debug_installer",
        "hma_multiservice_matrix" to "app_visibility",
        "hma_prio_anchors" to "proc_priority",
        "zn_lsp_sepolicy_oracle" to "policy_rules",
        "lsp_dex2oat_oracle" to "compiler_socket",
        "tosya_kernel_hiding" to "profile_mirror",
        "tosya_find_user_step" to "uid_boundary",
        "kasumi_dir_lseek" to "dir_cursor",
        "kasumi_inotify_fdinfo" to "file_watcher",
        "ksu_apatch_truncate" to "truncate_guard",
        "ksu_jailbreak_chronometer" to "policy_clock",
        "ksu_erofs_statx" to "ro_metadata",
        "ksu_erofs_dirent" to "ro_layout",
        "ksu_vfs_mmap_w_ok" to "ro_writelock",
        "ksu_renameat2_tmpfs" to "rename_guard",
        "ksu_mount_topo" to "mount_table",
        "ksu_global_residue" to "mount_traces",
        "ksu_fdinfo_oracle" to "fd_mount",
        "ksu_appzygote_selinux" to "iso_selinux",
        "ksu_cross_process_diff" to "proc_view_diff",
        "ksu_prop_integrity" to "prop_memory",
        "ksu_kernel_anchor" to "kernel_cpu",
        "ksu_abi_oracle" to "syscall_check",
        "ksu_selinux" to "selinux_mode",
        "ksu_priority_inline" to "prio_syscall",
        "zygisk_smaps" to "lib_memory",
        "zygisk_atexit" to "exit_hooks",
        "zygisk_anon_elf" to "hidden_exec",
        "zygisk_elf_text" to "lib_code",
        "zygisk_elf_got" to "fn_pointers",
        "zygisk_env" to "proc_env",
        "zygisk_linker_lifo" to "iso_memory",
        "zygisk_cfi_shadow" to "cfi_shield",
        "zygisk_sigaction" to "sig_handlers",
        "zygisk_art_method" to "method_check",
        "zygisk_binder_proxy" to "service_proxy",
        "zygisk_art_loader" to "classloader",
        "pkg_installer_oracle" to "sideload_scan",
    )

    fun displayId(finding: HoneyBadgerFinding): String =
        neutralDisplayIds[finding.id] ?: finding.id

    private fun containsCjk(text: String): Boolean = text.any { ch ->
        ch in '\u4E00'..'\u9FFF' || ch in '\u3400'..'\u4DBF'
    }

    fun title(finding: HoneyBadgerFinding, isZh: Boolean): String =
        englishTitles[finding.id] ?: finding.title

    private fun extractEnglishEvidenceHint(finding: HoneyBadgerFinding): String {
        val ev = finding.evidence.replace("\r", " ").replace("\n", " ").trim()
        return when (finding.id) {
            "pkg_installer_oracle" -> {
                val hits = Regex("([a-z][a-z0-9_]*\\.[a-z0-9_.]+)").findAll(ev)
                    .map { it.value }
                    .filter { it.contains('.') && !it.startsWith("android.") && it != "tybuilds.two" }
                    .distinct().take(3).toList()
                if (hits.isNotEmpty()) {
                    "Flagged sideloaded management/root package(s): ${hits.joinToString(", ")}."
                } else {
                    "Detected suspicious sideloaded installer session or privileged package traits."
                }
            }
            "att_chain_root" -> "Hardware certificate chain did not match an official trusted root."
            "att_rot_vbmeta" -> "Boot lock state or security patch level mismatch detected."
            "ksu_mount_topo" -> "Suspicious mount gap or overlay filesystem detected."
            "ksu_selinux" -> "SELinux enforcing check returned unexpected access or permissive status."
            "ksu_jailbreak_chronometer" -> "Policy timestamp or boot service counter suggests a soft reboot."
            else -> {
                if (ev.isNotBlank() && !containsCjk(ev)) {
                    ev.take(120)
                } else {
                    "Anomaly flagged by ${title(finding, false)} (+${finding.score} risk). Expand for raw details."
                }
            }
        }
    }

    fun summary(finding: HoneyBadgerFinding, isZh: Boolean): String {
        val raw = finding.summary
        if (!containsCjk(raw)) {
            if (finding.verdict == "CLEAN" && raw.length > 125) {
                return englishCleanSummaries[finding.id] ?: raw
            }
            if (finding.verdict == "CLEAN" && finding.id in englishCleanSummaries && (raw == "ok" || raw.isBlank())) {
                return englishCleanSummaries[finding.id] ?: raw
            }
            return raw
        }
        return when (finding.verdict) {
            "CLEAN" -> when {
                finding.id == "att_sentinel_immutability" && raw.contains("初始化") ->
                    "Security anchor key created. Future scans will confirm it has not changed."
                finding.id == "att_rkp_crl_egreen" && raw.contains("SPOOFED_GREEN") ->
                    "Cloud checks passed locally, but another trust check failed — marked SPOOFED_GREEN."
                finding.id == "att_rkp_crl_egreen" && raw.contains("UNPINNED_OEM_ROOT") ->
                    "Cloud checks passed, using an unpinned manufacturer root (UNPINNED_OEM_ROOT)."
                finding.id == "att_rkp_crl_egreen" && raw.contains("其他探针触发硬性破绽") ->
                    "Cloud checks passed locally, but another security check flagged a critical issue."
                finding.id == "att_rot_vbmeta" && raw.contains("SELF_SIGNED_YELLOW") ->
                    "Bootloader locked with a custom key (SELF_SIGNED_YELLOW). Boot details match."
                finding.id == "tosya_kernel_hiding" &&
                    (raw.contains("全局同级 UID 优先级阻断") || raw.contains("已由 B6 负责检出")) ->
                    "No single-app hiding found (blanket priority blocking noted in B6 check)."
                else -> englishCleanSummaries[finding.id] ?: "Passed with no issues."
            }
            "UNAVAILABLE" -> when {
                finding.id == "att_chain_root" && raw.contains("UNPINNED_OEM_ROOT") ->
                    "Chain is valid, but this manufacturer's root key is not pinned yet (UNPINNED_OEM_ROOT)."
                finding.id == "att_rkp_crl_egreen" && raw.contains("UNPINNED_OEM_ROOT") ->
                    "Root key is unpinned (UNPINNED_OEM_ROOT); full cloud check skipped."
                else -> "Not available on this device or requires optional Root Deep-Scan."
            }
            else -> extractEnglishEvidenceHint(finding)
        }
    }
}
