package tybuilds.two.ui.i18n

import android.content.res.Configuration
import tybuilds.two.HoneyBadgerFinding

/**
 * Provides clear, simple, professional English titles and summaries for every detection check
 * (including the 7 Ty infinity extra checks) while keeping raw technical evidence intact.
 */
object ProbeLocalizer {

    fun isChinese(config: Configuration): Boolean {
        val locales = config.locales
        if (locales.isEmpty) return false
        return locales[0]?.language.equals("zh", ignoreCase = true) == true
    }

    private val englishTitles: Map<String, String> = mapOf(
        // Domain A: Hardware Security & Key Verification
        "att_chain_root" to "Key Certificate Chain & Official Root Check",
        "att_multikey_matrix" to "Multi-Key Hardware Security Check",
        "att_attest_key_split" to "Attestation Key Consistency Check",
        "att_der_structure" to "Certificate Format & Extension Audit",
        "att_device_props_gpu" to "Device Info & Hardware GPU Match",
        "att_binder_aidl" to "Keystore System Service Check",
        "att_rot_vbmeta" to "Boot Lock & Security Patch Match",
        "att_sentinel_immutability" to "Saved Security Key Consistency",
        "att_keymint_bounds" to "Key Storage Rule & Limit Check",
        "att_strongbox_limits" to "StrongBox Hardware Rule Check",
        "att_rkp_crl_egreen" to "Remote Key Check & Boot Status",
        "att_omk_binder_oracle" to "Keystore Session & Error Handling",
        "att_vts_char_wrap_diff" to "Hardware Key Behavior Comparison",
        "att_soter_protocol_audit" to "Biometric Key Service Check",

        // Domain B: App Runtime, Memory & Services
        "zygisk_smaps" to "System Library Memory Integrity",
        "zygisk_atexit" to "Process Exit Handler Check",
        "zygisk_anon_elf" to "Hidden Executable Memory Scan",
        "zygisk_elf_text" to "System Library Code Comparison",
        "zygisk_elf_got" to "Library Function Pointer Audit",
        "zygisk_env" to "Open Files, Memory & Threads Check",
        "zygisk_linker_lifo" to "Isolated Process Memory Allocator",
        "hma_settings_install_src" to "Debug Settings & App Installer Check",
        "hma_multiservice_matrix" to "App Visibility Across System Services",
        "zygisk_art_method" to "Android Runtime Method Integrity",
        "zygisk_binder_proxy" to "System Service Proxy Integrity",
        "zygisk_art_loader" to "Class Loader & Call Stack Audit",
        "zn_lsp_sepolicy_oracle" to "SELinux Policy Rules Audit",
        "zygisk_cfi_shadow" to "Control-Flow Protection Check",
        "lsp_dex2oat_oracle" to "App Compiler Socket & Flags Check",
        "zygisk_sigaction" to "Process Signal Handler Audit",
        "ksu_priority_inline" to "User Priority System Call Check",
        "hma_prio_anchors" to "System App Priority Response",
        "tosya_kernel_hiding" to "Isolated Profile & Process Check",
        "tosya_find_user_step" to "User Boundary Response Check",
        "early_io_accounting" to "Startup Process Activity Check",
        "pkg_installer_oracle" to "Installer Session & Sideload Audit",

        // Domain C: Storage Mounts & File System
        "ksu_erofs_statx" to "Read-Only Partition Metadata",
        "ksu_vfs_mmap_w_ok" to "Read-Only Partition Write Protection",
        "ksu_erofs_dirent" to "System Directory Layout Check",
        "ksu_renameat2_tmpfs" to "Cross-Mount File Boundary Check",
        "ksu_mount_topo" to "Mount Table & Overlay Check",
        "ksu_global_residue" to "Leftover Mount & File Residue",
        "ksu_fdinfo_oracle" to "Open File Mount ID Consistency",
        "kasumi_dir_lseek" to "System Directory Reading Consistency",
        "kasumi_inotify_fdinfo" to "File Watcher Metadata Check",

        // Domain D: Kernel, SELinux & System State
        "ksu_appzygote_selinux" to "AppZygote SELinux Policy Check",
        "ksu_cross_process_diff" to "Cross-Process System View Comparison",
        "ksu_prop_integrity" to "System Property Memory Integrity",
        "ksu_kernel_anchor" to "Kernel Version & CPU Identity Check",
        "ksu_abi_oracle" to "Kernel System Call Behavior Check",
        "ksu_selinux" to "SELinux Enforcing Status Check",
        "ksu_apatch_truncate" to "Kernel Truncate Call Boundary Check",
        "ksu_jailbreak_chronometer" to "Policy Timestamp & Soft-Reboot Check",
        "native_engine_error" to "Native Scan Engine Status",

        // Domain Ty Deep Checks (T1–T11)
        "ty_soft_reboot" to "Soft Reboot & Userspace Restart",
        "ty_tmp_exec_files" to "Dropped Executables in /data/local/tmp",
        "ty_modules_dir" to "Module Folders (/data/adb & /data/and)",
        "ty_kernelsu_framework" to "KernelSU & Root Framework Check",
        "ty_usage_stats_cleaner" to "Usage, Battery & AppOps Wipe Check",
        "ty_exposed_files" to "Directory Dump (/tmp & Modules)",
        "ty_zygote_restart" to "Zygote Restart Triggers",
        "ty_purge_scripts" to "Anti-Forensics & Purge Scripts",
        "ty_lkm_driver_loader" to "Kernel Driver & Module Loaders",
        "ty_watchdog_ipc" to "Detached Watchdog, OOM & FIFO IPC",
        "ty_local_control_server" to "Localhost WebUI Control Server",
    )

    private val englishCleanSummaries: Map<String, String> = mapOf(
        "att_chain_root" to "The hardware key certificate chain is valid and signed by an official root key.",
        "att_multikey_matrix" to "All hardware key tests (EC, RSA, and StrongBox) returned consistent results.",
        "att_attest_key_split" to "Attestation keys behaved consistently across both security levels.",
        "att_der_structure" to "The certificate structure and extension fields follow standard Android rules.",
        "att_device_props_gpu" to "Reported device details match the physical graphics hardware.",
        "att_binder_aidl" to "The Keystore system service matches expected Android security interfaces.",
        "att_rot_vbmeta" to "Verified boot state, boot hash, and security patch dates all match properly.",
        "att_sentinel_immutability" to "The saved security test key is unchanged and signed normally.",
        "att_keymint_bounds" to "Keystore correctly enforced all key size and single-use limits.",
        "att_strongbox_limits" to "StrongBox properly blocked unsupported algorithms as expected.",
        "att_rkp_crl_egreen" to "Remote key status, Google revocation list, and boot state passed verification.",
        "att_omk_binder_oracle" to "Keystore session handles and error responses match genuine hardware behavior.",
        "att_vts_char_wrap_diff" to "Hardware key properties and wrapped-key handling are fully consistent.",
        "att_soter_protocol_audit" to "Biometric key signing and security boundaries behaved normally.",
        "zygisk_smaps" to "Core system libraries in memory show no signs of modification or tampering.",
        "zygisk_atexit" to "All process exit callbacks belong to trusted system libraries.",
        "zygisk_anon_elf" to "No hidden or unbacked executable libraries were found in memory.",
        "zygisk_elf_text" to "Loaded system library code matches the original files on disk byte for byte.",
        "zygisk_elf_got" to "All library function pointers lead to valid, trusted system locations.",
        "zygisk_env" to "Open files, memory files, sockets, and threads look completely normal.",
        "zygisk_linker_lifo" to "Isolated process memory layout is clean with no unexpected code regions.",
        "hma_settings_install_src" to "Debug settings and app installer records match expected device state.",
        "hma_multiservice_matrix" to "Different system services agree on installed apps and visibility.",
        "hma_prio_anchors" to "Core system processes responded normally to priority queries.",
        "zygisk_art_method" to "No Android framework methods showed signs of hooking or modification.",
        "zygisk_binder_proxy" to "Core system service proxies are unmodified and match stock Android.",
        "zygisk_art_loader" to "App class loaders and call stack contain no injected code or modules.",
        "zn_lsp_sepolicy_oracle" to "No unexpected or custom SELinux rules were detected in system policy.",
        "zygisk_cfi_shadow" to "Memory control-flow protection tables are clean and intact.",
        "lsp_dex2oat_oracle" to "No suspicious compiler sockets, wrappers, or modified flags were found.",
        "zygisk_sigaction" to "All active signal handlers point to valid system library code.",
        "ksu_priority_inline" to "System call responses for user priorities are consistent.",
        "tosya_kernel_hiding" to "No selective app hiding was found in isolated process checks.",
        "tosya_find_user_step" to "User ID lookup responses showed no abnormal boundary hiding.",
        "early_io_accounting" to "Startup process read/write activity stayed within normal limits.",
        "pkg_installer_oracle" to "Package installer records passed cleanly with no high-risk management tools found.",
        "ksu_erofs_statx" to "Read-only system partition metadata looks genuine and unaltered.",
        "ksu_vfs_mmap_w_ok" to "Read-only system files properly blocked write attempts.",
        "ksu_erofs_dirent" to "System directory layout and real file paths are completely consistent.",
        "ksu_renameat2_tmpfs" to "Cross-mount file rename protection works normally with no leftover tmpfs overlays.",
        "ksu_mount_topo" to "Mount table structure and read-only overlays look clean and stock.",
        "ksu_global_residue" to "No hidden debug mounts, shadowed folders, or leftover root files were detected.",
        "ksu_fdinfo_oracle" to "Open system file mount IDs and file metadata match properly.",
        "kasumi_dir_lseek" to "System directory reading and cursor positions behaved normally.",
        "kasumi_inotify_fdinfo" to "File watcher records match genuine underlying system files.",
        "ksu_appzygote_selinux" to "AppZygote SELinux status and policy checks passed with no anomalies.",
        "ksu_cross_process_diff" to "All three isolated processes see the exact same system files and mounts.",
        "ksu_prop_integrity" to "Shared system property memory is intact with no suspicious changes.",
        "ksu_kernel_anchor" to "Kernel version info and CPU identity match normal values.",
        "ksu_abi_oracle" to "Kernel system call handling matched standard Android behavior.",
        "ksu_selinux" to "SELinux enforcing protection is active and blocking restricted access.",
        "ksu_apatch_truncate" to "Kernel handled boundary truncate calls normally with no supercall signs.",
        "ksu_jailbreak_chronometer" to "Security policy timestamps and boot counters match a normal cold boot.",
        "ty_soft_reboot" to "Boot timing and system services match a clean hardware startup.",
        "ty_tmp_exec_files" to "No scripts, drivers, or executable binaries were found in /data/local/tmp.",
        "ty_modules_dir" to "No modules were found in /data/adb/modules or /data/and/modules.",
        "ty_kernelsu_framework" to "No KernelSU, APatch, SukiSU, or resetprop framework signs were found.",
        "ty_usage_stats_cleaner" to "Usage stats (system/CE/DE), batterystats, and appops records look intact.",
        "ty_exposed_files" to "No suspicious files were exposed in the scanned directories.",
        "ty_zygote_restart" to "No Zygote restart commands were found and Zygote timing matches cold boot.",
        "ty_purge_scripts" to "No self-elevation, device-ID reset, or bulk storage-wipe script patterns were found.",
        "ty_lkm_driver_loader" to "No external kernel module loaders, parameter hooks, or unusual /dev nodes were found.",
        "ty_watchdog_ipc" to "No detached watchdog loops, OOM pinning, cgroup escapes, or FIFO pipes were found.",
        "ty_local_control_server" to "No local HTTP control servers or module token artifacts were detected.",
    )

    private val neutralDisplayIds: Map<String, String> = mapOf(
        "att_omk_binder_oracle" to "keystore_session_check",
        "att_vts_char_wrap_diff" to "key_behavior_diff",
        "att_soter_protocol_audit" to "biometric_key_check",
        "hma_settings_install_src" to "debug_installer_check",
        "hma_multiservice_matrix" to "service_visibility_check",
        "hma_prio_anchors" to "system_prio_anchors",
        "zn_lsp_sepolicy_oracle" to "sepolicy_rules_audit",
        "lsp_dex2oat_oracle" to "compiler_socket_check",
        "tosya_kernel_hiding" to "isolated_profile_check",
        "tosya_find_user_step" to "user_boundary_check",
        "kasumi_dir_lseek" to "dir_seek_check",
        "kasumi_inotify_fdinfo" to "file_watcher_check",
        "ksu_apatch_truncate" to "truncate_boundary_check",
        "ksu_jailbreak_chronometer" to "policy_time_softreboot",
        "ksu_erofs_statx" to "ro_partition_metadata",
        "ksu_erofs_dirent" to "ro_directory_layout",
        "ksu_vfs_mmap_w_ok" to "ro_write_protection",
        "ksu_renameat2_tmpfs" to "rename_boundary_check",
        "ksu_mount_topo" to "mount_topology_check",
        "ksu_global_residue" to "mount_residue_check",
        "ksu_fdinfo_oracle" to "fd_mount_consistency",
        "ksu_appzygote_selinux" to "appzygote_selinux",
        "ksu_cross_process_diff" to "cross_process_diff",
        "ksu_prop_integrity" to "system_props_check",
        "ksu_kernel_anchor" to "kernel_cpu_identity",
        "ksu_abi_oracle" to "kernel_syscall_check",
        "ksu_selinux" to "selinux_status",
        "ksu_priority_inline" to "user_prio_syscall",
        "zygisk_smaps" to "library_memory_check",
        "zygisk_atexit" to "exit_handler_check",
        "zygisk_anon_elf" to "hidden_memory_scan",
        "zygisk_elf_text" to "library_code_check",
        "zygisk_elf_got" to "function_pointer_check",
        "zygisk_env" to "process_env_check",
        "zygisk_linker_lifo" to "isolated_memory_check",
        "zygisk_cfi_shadow" to "control_flow_check",
        "zygisk_sigaction" to "signal_handler_check",
        "zygisk_art_method" to "runtime_method_check",
        "zygisk_binder_proxy" to "service_proxy_check",
        "zygisk_art_loader" to "classloader_stack_check",
    )

    fun displayId(finding: HoneyBadgerFinding): String =
        neutralDisplayIds[finding.id] ?: finding.id

    private fun containsCjk(text: String): Boolean = text.any { ch ->
        ch in '\u4E00'..'\u9FFF' || ch in '\u3400'..'\u4DBF'
    }

    fun title(finding: HoneyBadgerFinding, isZh: Boolean): String {
        return englishTitles[finding.id] ?: finding.title
    }

    fun summary(finding: HoneyBadgerFinding, isZh: Boolean): String {
        val raw = finding.summary
        if (!containsCjk(raw)) {
            if (finding.verdict == "CLEAN" && raw.length > 130) {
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
                    "Security test key saved successfully. Future scans will verify it has not been altered."
                finding.id == "att_rkp_crl_egreen" && raw.contains("SPOOFED_GREEN") ->
                    "Remote key checks passed locally, but another security check failed — status downgraded to SPOOFED_GREEN."
                finding.id == "att_rkp_crl_egreen" && raw.contains("UNPINNED_OEM_ROOT") ->
                    "Remote key checks passed, but this device uses an unpinned OEM root certificate (UNPINNED_OEM_ROOT)."
                finding.id == "att_rkp_crl_egreen" && raw.contains("其他探针触发硬性破绽") ->
                    "Remote key checks passed locally, but another security check reported a critical issue."
                finding.id == "att_rot_vbmeta" && raw.contains("SELF_SIGNED_YELLOW") ->
                    "Bootloader is locked with a custom signing key (SELF_SIGNED_YELLOW). Boot details and patch dates match."
                finding.id == "tosya_kernel_hiding" &&
                    (raw.contains("全局同级 UID 优先级阻断") || raw.contains("已由 B6 负责检出")) ->
                    "No single-app hiding found (blanket user priority blocking was seen and is reported by check B6)."
                else -> englishCleanSummaries[finding.id] ?: "This security check passed without any issues."
            }
            "UNAVAILABLE" -> when {
                finding.id == "att_chain_root" && raw.contains("UNPINNED_OEM_ROOT") ->
                    "The certificate chain is valid, but this manufacturer's root key is not pinned yet (UNPINNED_OEM_ROOT)."
                finding.id == "att_rkp_crl_egreen" && raw.contains("UNPINNED_OEM_ROOT") ->
                    "Root key is unpinned (UNPINNED_OEM_ROOT), so full remote verification could not be completed."
                else -> "This check is not supported or was skipped on this device. Expand for technical details."
            }
            "SUSPICIOUS" -> "A warning signal was found (+${finding.score} risk). Expand below to see simple details and evidence."
            else -> "An issue was detected (+${finding.score} risk). Expand below to inspect the exact evidence."
        }
    }
}
