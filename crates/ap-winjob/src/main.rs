//! Zero-race, zero-dependency native Win32 Job Object sandbox & process-tree runner.
//!
//! Launches a child process with `CREATE_SUSPENDED`, attaches it to an unnamed Win32 Job Object
//! configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (no breakaway), optional RAM/CPU kernel
//! caps, pre-spawn NTFS reparse-point traversal guards (`--no-reparse-cwd`, `--check-dir`),
//! ephemeral injection/secret environment scrubbing (`--clean-env`, `--keep-env`, `--sanitize-env`),
//! atomic process-tree timeout reaping (`--timeout-sec`), and compact JSON receipts
//! (`--json-receipt`).
//!
//! v0.4.0 adds Windows-sandbox hardening primitives (0 external crates, pure Win32 FFI):
//! `--restricted-token` (`CreateRestrictedToken(DISABLE_MAX_PRIVILEGE)` + `CreateProcessAsUserW`,
//! fail-closed, still `CREATE_SUSPENDED` -> Job assign -> `ResumeThread`), `--ui-restrictions`
//! (`JobObjectBasicUIRestrictions`: desktop/clipboard/sysparams/exitwindows/atoms/handles) and
//! `--max-processes <N>` (`JOB_OBJECT_LIMIT_ACTIVE_PROCESS` fork-bomb ceiling).
//!
//! v0.5.0 adds fail-closed unprivileged offline blackholing: `--no-net` (with loopback allowed by
//! default or `--allow-loopback`, or fully blackholed via `--no-net --no-loopback`), injecting
//! RFC 863 discard proxy env vars (`127.0.0.1:9`) and offline package-manager flags inside the
//! child environment block without requiring elevated WFP admin.
//!
//! v0.6.0 adds Windows kernel Mandatory Integrity Control (`--low-integrity`, lowering the child
//! primary token to Low Mandatory Level `S-1-16-4096` fail-closed via pure Win32 FFI, blocking
//! writes to Medium/High Integrity objects), an output-bomb DoS cage (`--max-output-bytes <N>`,
//! capping forwarded/captured stdout and stderr per stream via concurrently drained pipes while
//! discarding excess cleanly without deadlocking the child), and smooth-desktop anti-lag defaults
//! (`BELOW_NORMAL_PRIORITY_CLASS`, fail-soft Win32 EcoQoS `ProcessPowerThrottling`, and
//! `CARGO_BUILD_JOBS`/`RAYON_NUM_THREADS` <= 6 caps, opt-out via `--normal-priority`).
//!
//! v0.8.0 adds native Win32 kernel-level Low Memory Priority (`SetProcessInformation` with
//! `ProcessMemoryPriority=0`, `MemoryPriority=2`) and Low I/O Priority (dynamically resolved
//! `ntdll.dll!NtSetInformationProcess` with `ProcessIoPriority=33`, `IoPriorityLow=1`), enabled by
//! default in smooth-desktop mode, disabled by `--normal-priority`, and force-enabled via `--io-low`.

#[cfg(windows)]
mod win_impl {
    use std::collections::{BTreeMap, BTreeSet};
    use std::env;
    use std::ffi::{c_void, OsStr, OsString};
    use std::fs;
    use std::io::{self, Write};
    use std::mem::size_of;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::path::{Component, Path, PathBuf};
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

    /// Serializes `CreatePipe(bInheritHandle=1)` + `CreateProcess*(bInheritHandles=1)` + parent
    /// write-end closure so concurrent in-process callers never leak inheritable pipe write
    /// handles into sibling child process trees.
    static SPAWN_INHERIT_LOCK: Mutex<()> = Mutex::new(());

    const BIN_NAME: &str = env!("CARGO_PKG_NAME");
    const VERSION: &str = env!("CARGO_PKG_VERSION");

    type Handle = *mut c_void;
    type Bool = i32;

    const CREATE_SUSPENDED: u32 = 0x0000_0004;
    const CREATE_UNICODE_ENVIRONMENT: u32 = 0x0000_0400;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const NORMAL_PRIORITY_CLASS: u32 = 0x0000_0020;
    const BELOW_NORMAL_PRIORITY_CLASS: u32 = 0x0000_4000;
    const THREAD_PRIORITY_HIGHEST: i32 = 2;
    const STARTF_USESTDHANDLES: u32 = 0x0000_0100;

    const PROCESS_POWER_THROTTLING: i32 = 4;
    const PROCESS_POWER_THROTTLING_CURRENT_VERSION: u32 = 1;
    const PROCESS_POWER_THROTTLING_EXECUTION_SPEED: u32 = 0x0000_0001;
    const PROCESS_MEMORY_PRIORITY: i32 = 0;
    const MEMORY_PRIORITY_LOW: u32 = 2;
    const PROCESS_IO_PRIORITY: u32 = 33;
    const IO_PRIORITY_LOW: u32 = 1;
    const SMOOTH_DESKTOP_MAX_THREADS: u32 = 6;
    const PRIORITY_CLASS_BELOW_NORMAL: &str = "below_normal";
    const PRIORITY_CLASS_NORMAL: &str = "normal";

    const JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION: i32 = 1;
    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: i32 = 9;
    const JOB_OBJECT_CPU_RATE_CONTROL_INFORMATION: i32 = 15;
    const JOB_OBJECT_BASIC_UI_RESTRICTIONS: i32 = 4;
    const JOB_OBJECT_LIMIT_ACTIVE_PROCESS: u32 = 0x0000_0008;
    const JOB_OBJECT_LIMIT_JOB_MEMORY: u32 = 0x0000_0200;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
    const JOB_OBJECT_CPU_RATE_CONTROL_ENABLE: u32 = 0x0000_0001;
    const JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP: u32 = 0x0000_0004;

    /// UI restriction mask applied by `--ui-restrictions`: HANDLES | READCLIPBOARD | WRITECLIPBOARD |
    /// SYSTEMPARAMETERS | GLOBALATOMS | DESKTOP | EXITWINDOWS.
    const JOB_OBJECT_UILIMIT_HANDLES: u32 = 0x0000_0001;
    const JOB_OBJECT_UILIMIT_READCLIPBOARD: u32 = 0x0000_0002;
    const JOB_OBJECT_UILIMIT_WRITECLIPBOARD: u32 = 0x0000_0004;
    const JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS: u32 = 0x0000_0008;
    const JOB_OBJECT_UILIMIT_GLOBALATOMS: u32 = 0x0000_0020;
    const JOB_OBJECT_UILIMIT_DESKTOP: u32 = 0x0000_0040;
    const JOB_OBJECT_UILIMIT_EXITWINDOWS: u32 = 0x0000_0080;
    const UI_RESTRICTIONS_MASK: u32 = JOB_OBJECT_UILIMIT_HANDLES
        | JOB_OBJECT_UILIMIT_READCLIPBOARD
        | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
        | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
        | JOB_OBJECT_UILIMIT_GLOBALATOMS
        | JOB_OBJECT_UILIMIT_DESKTOP
        | JOB_OBJECT_UILIMIT_EXITWINDOWS;

    const TOKEN_ASSIGN_PRIMARY: u32 = 0x0001;
    const TOKEN_DUPLICATE: u32 = 0x0002;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ADJUST_DEFAULT: u32 = 0x0080;
    const DISABLE_MAX_PRIVILEGE: u32 = 0x0000_0001;
    const TOKEN_INTEGRITY_LEVEL: u32 = 25;
    const SE_GROUP_INTEGRITY: u32 = 0x0000_0020;
    const SECURITY_IMPERSONATION: u32 = 2;
    const TOKEN_PRIMARY: u32 = 1;
    const LOW_INTEGRITY_SID_STR: &str = "S-1-16-4096";

    const WAIT_OBJECT_0: u32 = 0x0000_0000;
    const WAIT_TIMEOUT: u32 = 0x0000_0102;
    const INFINITE: u32 = 0xFFFF_FFFF;

    const INVALID_FILE_ATTRIBUTES: u32 = 0xFFFF_FFFF;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
    const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
    const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;
    const PIPE_ACCESS_INBOUND: u32 = 0x0000_0001;
    const PIPE_TYPE_BYTE: u32 = 0x0000_0000;
    const PIPE_READMODE_BYTE: u32 = 0x0000_0000;
    const PIPE_WAIT: u32 = 0x0000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const OPEN_EXISTING: u32 = 3;
    const ERROR_ACCESS_DENIED: u32 = 5;
    const ERROR_PIPE_BUSY: u32 = 231;
    const ERROR_PIPE_CONNECTED: u32 = 535;
    const ERROR_IO_PENDING: u32 = 997;

    #[repr(C)]
    #[derive(Default)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        h_event: Handle,
    }

    const STD_INPUT_HANDLE: u32 = (-10i32) as u32;
    const TIMEOUT_EXIT_CODE: u32 = 124;
    const REPARSE_BLOCKED_EXIT_CODE: u32 = 126;

    /// RFC 863 discard-port loopback blackhole values injected by `--no-net`.
    const NO_NET_HTTP_PROXY: &str = "http://127.0.0.1:9";
    const NO_NET_ALL_PROXY: &str = "socks5://127.0.0.1:9";
    const NO_NET_LOOPBACK_NO_PROXY: &str = "127.0.0.1,localhost";

    /// Injection vectors and credential environment variables scrubbed by `--clean-env`.
    const CLEAN_ENV_SCRUB_KEYS: &[&str] = &[
        "NODE_OPTIONS",
        "ELECTRON_RUN_AS_NODE",
        "PYTHONSTARTUP",
        "PYTHONPATH",
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "DEEPSEEK_API_KEY",
    ];

    #[repr(C)]
    #[derive(Default)]
    struct JobObjectBasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[repr(C)]
    #[derive(Default)]
    struct JobObjectExtendedLimitInformation {
        basic_limit_information: JobObjectBasicLimitInformation,
        io_info: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    #[repr(C)]
    #[derive(Default)]
    struct JobObjectBasicAccountingInformation {
        total_user_time: i64,
        total_kernel_time: i64,
        this_period_total_user_time: i64,
        this_period_total_kernel_time: i64,
        total_page_fault_count: u32,
        total_processes: u32,
        active_processes: u32,
        total_terminated_processes: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct JobObjectCpuRateControlInformation {
        control_flags: u32,
        cpu_rate: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct JobObjectBasicUiRestrictions {
        ui_restrictions_class: u32,
    }

    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        lp_security_descriptor: *mut c_void,
        b_inherit_handle: Bool,
    }

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }

    #[repr(C)]
    struct TokenMandatoryLabel {
        label: SidAndAttributes,
    }

    #[repr(C)]
    struct ProcessPowerThrottlingState {
        version: u32,
        control_mask: u32,
        state_mask: u32,
    }

    #[repr(C)]
    struct MemoryPriorityInformation {
        memory_priority: u32,
    }

    #[repr(C)]
    struct StartupInfoW {
        cb: u32,
        lp_reserved: *mut u16,
        lp_desktop: *mut u16,
        lp_title: *mut u16,
        dw_x: u32,
        dw_y: u32,
        dw_x_size: u32,
        dw_y_size: u32,
        dw_x_count_chars: u32,
        dw_y_count_chars: u32,
        dw_fill_attribute: u32,
        dw_flags: u32,
        w_show_window: u16,
        cb_reserved2: u16,
        lp_reserved2: *mut u8,
        h_std_input: Handle,
        h_std_output: Handle,
        h_std_error: Handle,
    }

    impl Default for StartupInfoW {
        fn default() -> Self {
            Self {
                cb: size_of::<Self>() as u32,
                lp_reserved: null_mut(),
                lp_desktop: null_mut(),
                lp_title: null_mut(),
                dw_x: 0,
                dw_y: 0,
                dw_x_size: 0,
                dw_y_size: 0,
                dw_x_count_chars: 0,
                dw_y_count_chars: 0,
                dw_fill_attribute: 0,
                dw_flags: 0,
                w_show_window: 0,
                cb_reserved2: 0,
                lp_reserved2: null_mut(),
                h_std_input: null_mut(),
                h_std_output: null_mut(),
                h_std_error: null_mut(),
            }
        }
    }

    #[repr(C)]
    struct ProcessInformation {
        h_process: Handle,
        h_thread: Handle,
        dw_process_id: u32,
        dw_thread_id: u32,
    }

    impl Default for ProcessInformation {
        fn default() -> Self {
            Self {
                h_process: null_mut(),
                h_thread: null_mut(),
                dw_process_id: 0,
                dw_thread_id: 0,
            }
        }
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateJobObjectW(lp_job_attributes: *const c_void, lp_name: *const u16) -> Handle;
        fn SetInformationJobObject(
            h_job: Handle,
            info_class: i32,
            lp_info: *const c_void,
            cb_info_len: u32,
        ) -> Bool;
        fn QueryInformationJobObject(
            h_job: Handle,
            info_class: i32,
            lp_info: *mut c_void,
            cb_info_len: u32,
            lp_return_len: *mut u32,
        ) -> Bool;
        fn AssignProcessToJobObject(h_job: Handle, h_process: Handle) -> Bool;
        fn TerminateJobObject(h_job: Handle, u_exit_code: u32) -> Bool;
        fn CreateProcessW(
            lp_application_name: *const u16,
            lp_command_line: *mut u16,
            lp_process_attributes: *const c_void,
            lp_thread_attributes: *const c_void,
            b_inherit_handles: Bool,
            dw_creation_flags: u32,
            lp_environment: *const c_void,
            lp_current_directory: *const u16,
            lp_startup_info: *const StartupInfoW,
            lp_process_information: *mut ProcessInformation,
        ) -> Bool;
        fn GetCurrentProcess() -> Handle;
        fn SetPriorityClass(h_process: Handle, dw_priority_class: u32) -> Bool;
        fn SetThreadPriority(h_thread: Handle, n_priority: i32) -> Bool;
        fn ResumeThread(h_thread: Handle) -> u32;
        fn TerminateProcess(h_process: Handle, u_exit_code: u32) -> Bool;
        fn WaitForSingleObject(h_handle: Handle, dw_milliseconds: u32) -> u32;
        fn WaitForMultipleObjects(
            n_count: u32,
            lp_handles: *const Handle,
            b_wait_all: Bool,
            dw_milliseconds: u32,
        ) -> u32;
        fn GetExitCodeProcess(h_process: Handle, lp_exit_code: *mut u32) -> Bool;
        fn CreateNamedPipeW(
            lp_name: *const u16,
            dw_open_mode: u32,
            dw_pipe_mode: u32,
            n_max_instances: u32,
            n_out_buffer_size: u32,
            n_in_buffer_size: u32,
            n_default_time_out: u32,
            lp_security_attributes: *const SecurityAttributes,
        ) -> Handle;
        fn ConnectNamedPipe(h_named_pipe: Handle, lp_overlapped: *mut c_void) -> Bool;
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *const SecurityAttributes,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: Handle,
        ) -> Handle;
        fn CreateEventW(
            lp_event_attributes: *const c_void,
            b_manual_reset: Bool,
            b_initial_state: Bool,
            lp_name: *const u16,
        ) -> Handle;
        fn SetEvent(h_event: Handle) -> Bool;
        fn ResetEvent(h_event: Handle) -> Bool;
        fn GetOverlappedResult(
            h_file: Handle,
            lp_overlapped: *mut c_void,
            lp_number_of_bytes_transferred: *mut u32,
            b_wait: Bool,
        ) -> Bool;
        fn CancelIoEx(h_file: Handle, lp_overlapped: *mut c_void) -> Bool;
        fn PeekNamedPipe(
            h_named_pipe: Handle,
            lp_buffer: *mut u8,
            n_buffer_size: u32,
            lp_bytes_read: *mut u32,
            lp_total_bytes_avail: *mut u32,
            lp_bytes_left_this_message: *mut u32,
        ) -> Bool;
        fn ReadFile(
            h_file: Handle,
            lp_buffer: *mut u8,
            n_number_of_bytes_to_read: u32,
            lp_number_of_bytes_read: *mut u32,
            lp_overlapped: *mut c_void,
        ) -> Bool;
        fn GetStdHandle(n_std_handle: u32) -> Handle;
        fn GetFileAttributesW(lp_file_name: *const u16) -> u32;
        fn GetFullPathNameW(
            lp_file_name: *const u16,
            n_buffer_length: u32,
            lp_buffer: *mut u16,
            lp_file_part: *mut *mut u16,
        ) -> u32;
        fn CloseHandle(h_object: Handle) -> Bool;
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
        fn SetProcessInformation(
            h_process: Handle,
            process_information_class: i32,
            process_information: *const c_void,
            process_information_size: u32,
        ) -> Bool;
        fn GetModuleHandleW(lp_module_name: *const u16) -> Handle;
        fn GetProcAddress(h_module: Handle, lp_proc_name: *const u8) -> *const c_void;
        fn GetLastError() -> u32;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(
            process_handle: Handle,
            desired_access: u32,
            token_handle: *mut Handle,
        ) -> Bool;
        fn DuplicateTokenEx(
            h_existing_token: Handle,
            dw_desired_access: u32,
            lp_token_attributes: *const c_void,
            impersonation_level: u32,
            token_type: u32,
            ph_new_token: *mut Handle,
        ) -> Bool;
        fn CreateRestrictedToken(
            existing_token_handle: Handle,
            flags: u32,
            disable_sid_count: u32,
            sids_to_disable: *const c_void,
            delete_privilege_count: u32,
            privileges_to_delete: *const c_void,
            restricted_sid_count: u32,
            sids_to_restrict: *const c_void,
            new_token_handle: *mut Handle,
        ) -> Bool;
        fn ConvertStringSidToSidW(string_sid: *const u16, sid: *mut *mut c_void) -> Bool;
        fn GetLengthSid(p_sid: *mut c_void) -> u32;
        fn SetTokenInformation(
            token_handle: Handle,
            token_information_class: u32,
            token_information: *const c_void,
            token_information_length: u32,
        ) -> Bool;
        fn CreateProcessAsUserW(
            h_token: Handle,
            lp_application_name: *const u16,
            lp_command_line: *mut u16,
            lp_process_attributes: *const c_void,
            lp_thread_attributes: *const c_void,
            b_inherit_handles: Bool,
            dw_creation_flags: u32,
            lp_environment: *const c_void,
            lp_current_directory: *const u16,
            lp_startup_info: *const StartupInfoW,
            lp_process_information: *mut ProcessInformation,
        ) -> Bool;
    }

    struct OwnedHandle(Handle);

    // Win32 kernel handles are process-global opaque pointers; Kernel32 pipe/I/O operations
    // (ReadFile/PeekNamedPipe/CancelIoEx) and refcounted Drop (CloseHandle once strong_count==0)
    // are safe across threads.
    unsafe impl Send for OwnedHandle {}
    unsafe impl Sync for OwnedHandle {}

    impl OwnedHandle {
        fn new(raw: Handle) -> Option<Self> {
            if raw.is_null() {
                None
            } else {
                Some(Self(raw))
            }
        }

        fn raw(&self) -> Handle {
            self.0
        }
    }

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseHandle(self.0);
                }
                self.0 = null_mut();
            }
        }
    }

    struct WinJob {
        handle: OwnedHandle,
    }

    /// Kernel limits applied to the job object at creation time.
    #[derive(Debug, Clone, Copy, Default)]
    struct JobOptions {
        memory_limit_mb: Option<u64>,
        cpu_rate_pct: Option<u32>,
        max_processes: Option<u32>,
        ui_restrictions: bool,
    }

    struct JobStats {
        total_processes: u32,
        active_processes: u32,
        peak_job_memory_bytes: usize,
    }

    impl WinJob {
        fn create(opts: &JobOptions) -> Result<Self, String> {
            let JobOptions {
                memory_limit_mb,
                cpu_rate_pct,
                max_processes,
                ui_restrictions,
            } = *opts;
            let raw = unsafe { CreateJobObjectW(null(), null()) };
            let handle = OwnedHandle::new(raw)
                .ok_or_else(|| format!("CreateJobObjectW failed (win32={})", last_error()))?;
            let mut limits = JobObjectExtendedLimitInformation::default();
            limits.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if let Some(mb) = memory_limit_mb {
                let bytes = mb
                    .checked_mul(1024 * 1024)
                    .and_then(|v| usize::try_from(v).ok())
                    .ok_or_else(|| format!("--memory-limit-mb {mb} overflows address space"))?;
                limits.basic_limit_information.limit_flags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
                limits.job_memory_limit = bytes;
            }
            if let Some(n) = max_processes {
                limits.basic_limit_information.limit_flags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
                limits.basic_limit_information.active_process_limit = n;
            }
            let ok = unsafe {
                SetInformationJobObject(
                    handle.raw(),
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                    (&limits as *const JobObjectExtendedLimitInformation).cast::<c_void>(),
                    size_of::<JobObjectExtendedLimitInformation>() as u32,
                )
            };
            if ok == 0 {
                return Err(format!(
                    "SetInformationJobObject(ExtendedLimit) failed (win32={})",
                    last_error()
                ));
            }

            if let Some(pct) = cpu_rate_pct {
                let cpu_info = JobObjectCpuRateControlInformation {
                    control_flags: JOB_OBJECT_CPU_RATE_CONTROL_ENABLE
                        | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
                    cpu_rate: pct.saturating_mul(100),
                };
                let ok_cpu = unsafe {
                    SetInformationJobObject(
                        handle.raw(),
                        JOB_OBJECT_CPU_RATE_CONTROL_INFORMATION,
                        (&cpu_info as *const JobObjectCpuRateControlInformation).cast::<c_void>(),
                        size_of::<JobObjectCpuRateControlInformation>() as u32,
                    )
                };
                if ok_cpu == 0 {
                    return Err(format!(
                        "SetInformationJobObject(CpuRateControl) failed (win32={})",
                        last_error()
                    ));
                }
            }

            if ui_restrictions {
                let ui = JobObjectBasicUiRestrictions {
                    ui_restrictions_class: UI_RESTRICTIONS_MASK,
                };
                let ok_ui = unsafe {
                    SetInformationJobObject(
                        handle.raw(),
                        JOB_OBJECT_BASIC_UI_RESTRICTIONS,
                        (&ui as *const JobObjectBasicUiRestrictions).cast::<c_void>(),
                        size_of::<JobObjectBasicUiRestrictions>() as u32,
                    )
                };
                if ok_ui == 0 {
                    return Err(format!(
                        "SetInformationJobObject(BasicUIRestrictions) failed (win32={})",
                        last_error()
                    ));
                }
            }

            Ok(Self { handle })
        }

        /// Read back the live `JobObjectBasicUIRestrictions` class mask.
        #[cfg(test)]
        fn query_ui_restrictions(&self) -> Result<u32, String> {
            let mut ui = JobObjectBasicUiRestrictions::default();
            let ok = unsafe {
                QueryInformationJobObject(
                    self.handle.raw(),
                    JOB_OBJECT_BASIC_UI_RESTRICTIONS,
                    (&mut ui as *mut JobObjectBasicUiRestrictions).cast::<c_void>(),
                    size_of::<JobObjectBasicUiRestrictions>() as u32,
                    null_mut(),
                )
            };
            if ok == 0 {
                return Err(format!(
                    "QueryInformationJobObject(BasicUIRestrictions) failed (win32={})",
                    last_error()
                ));
            }
            Ok(ui.ui_restrictions_class)
        }

        /// Read back live `(limit_flags, active_process_limit)` from the job.
        #[cfg(test)]
        fn query_basic_limits(&self) -> Result<(u32, u32), String> {
            let mut ext = JobObjectExtendedLimitInformation::default();
            let ok = unsafe {
                QueryInformationJobObject(
                    self.handle.raw(),
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                    (&mut ext as *mut JobObjectExtendedLimitInformation).cast::<c_void>(),
                    size_of::<JobObjectExtendedLimitInformation>() as u32,
                    null_mut(),
                )
            };
            if ok == 0 {
                return Err(format!(
                    "QueryInformationJobObject(ExtendedLimit) failed (win32={})",
                    last_error()
                ));
            }
            Ok((
                ext.basic_limit_information.limit_flags,
                ext.basic_limit_information.active_process_limit,
            ))
        }

        fn assign(&self, process_handle: Handle) -> Result<(), String> {
            let ok = unsafe { AssignProcessToJobObject(self.handle.raw(), process_handle) };
            if ok == 0 {
                return Err(format!(
                    "AssignProcessToJobObject failed (win32={})",
                    last_error()
                ));
            }
            Ok(())
        }

        fn query_accounting(&self) -> Result<JobObjectBasicAccountingInformation, String> {
            let mut acct = JobObjectBasicAccountingInformation::default();
            let ok = unsafe {
                QueryInformationJobObject(
                    self.handle.raw(),
                    JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION,
                    (&mut acct as *mut JobObjectBasicAccountingInformation).cast::<c_void>(),
                    size_of::<JobObjectBasicAccountingInformation>() as u32,
                    null_mut(),
                )
            };
            if ok == 0 {
                return Err(format!(
                    "QueryInformationJobObject(Accounting) failed (win32={})",
                    last_error()
                ));
            }
            Ok(acct)
        }

        fn active_processes(&self) -> Result<u32, String> {
            Ok(self.query_accounting()?.active_processes)
        }

        fn query_stats(&self) -> JobStats {
            let acct = self.query_accounting().unwrap_or_default();
            let mut ext = JobObjectExtendedLimitInformation::default();
            let ok_ext = unsafe {
                QueryInformationJobObject(
                    self.handle.raw(),
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                    (&mut ext as *mut JobObjectExtendedLimitInformation).cast::<c_void>(),
                    size_of::<JobObjectExtendedLimitInformation>() as u32,
                    null_mut(),
                )
            };
            let peak_bytes = if ok_ext != 0 {
                ext.peak_job_memory_used.max(ext.peak_process_memory_used)
            } else {
                0
            };
            JobStats {
                total_processes: acct.total_processes,
                active_processes: acct.active_processes,
                peak_job_memory_bytes: peak_bytes,
            }
        }

        fn terminate_and_wait(&self, exit_code: u32, max_wait: Duration) -> Result<u32, String> {
            let ok = unsafe { TerminateJobObject(self.handle.raw(), exit_code) };
            if ok == 0 {
                return Err(format!(
                    "TerminateJobObject failed (win32={})",
                    last_error()
                ));
            }
            let deadline = Instant::now() + max_wait;
            loop {
                let active = self.active_processes()?;
                if active == 0 {
                    return Ok(0);
                }
                if Instant::now() >= deadline {
                    return Ok(active);
                }
                thread::sleep(Duration::from_millis(2));
            }
        }
    }

    fn last_error() -> u32 {
        unsafe { GetLastError() }
    }

    /// Duplicate `source` into a primary token with every privilege except `SeChangeNotifyPrivilege`
    /// removed (`DISABLE_MAX_PRIVILEGE`). Fail-closed: any error is returned, never downgraded.
    fn restricted_token_from(source: Handle) -> Result<OwnedHandle, String> {
        let mut restricted: Handle = null_mut();
        let ok = unsafe {
            CreateRestrictedToken(
                source,
                DISABLE_MAX_PRIVILEGE,
                0,
                null(),
                0,
                null(),
                0,
                null(),
                &mut restricted,
            )
        };
        if ok == 0 {
            return Err(format!(
                "--restricted-token fail-closed: CreateRestrictedToken failed (win32={})",
                last_error()
            ));
        }
        OwnedHandle::new(restricted).ok_or_else(|| {
            "--restricted-token fail-closed: CreateRestrictedToken returned null token".to_string()
        })
    }

    /// Duplicate `source` into a fresh primary token preserving `source` access rights.
    /// Fail-closed: any error is returned, never downgraded.
    fn duplicate_primary_token(source: Handle) -> Result<OwnedHandle, String> {
        let mut dup: Handle = null_mut();
        let ok = unsafe {
            DuplicateTokenEx(
                source,
                0, // preserve existing token access (includes TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT)
                null(),
                SECURITY_IMPERSONATION,
                TOKEN_PRIMARY,
                &mut dup,
            )
        };
        if ok == 0 {
            return Err(format!(
                "--low-integrity fail-closed: DuplicateTokenEx failed (win32={})",
                last_error()
            ));
        }
        OwnedHandle::new(dup).ok_or_else(|| {
            "--low-integrity fail-closed: DuplicateTokenEx returned null token".to_string()
        })
    }

    struct LocalSid(*mut c_void);

    impl Drop for LocalSid {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
                self.0 = null_mut();
            }
        }
    }

    /// Lower a primary token's Mandatory Integrity Level to Low (`S-1-16-4096`).
    /// Fail-closed: any error aborts process creation; never silently downgrades to Medium.
    fn set_token_low_integrity(token: Handle) -> Result<(), String> {
        let sid_wide = to_wide_nul(OsStr::new(LOW_INTEGRITY_SID_STR));
        let mut sid_raw: *mut c_void = null_mut();
        let ok_sid = unsafe { ConvertStringSidToSidW(sid_wide.as_ptr(), &mut sid_raw) };
        if ok_sid == 0 || sid_raw.is_null() {
            return Err(format!(
                "--low-integrity fail-closed: ConvertStringSidToSidW({LOW_INTEGRITY_SID_STR}) failed (win32={})",
                last_error()
            ));
        }
        let sid = LocalSid(sid_raw);
        let sid_len = unsafe { GetLengthSid(sid.0) };
        let label = TokenMandatoryLabel {
            label: SidAndAttributes {
                sid: sid.0,
                attributes: SE_GROUP_INTEGRITY,
            },
        };
        let info_len = (size_of::<TokenMandatoryLabel>() as u32).saturating_add(sid_len);
        let ok_set = unsafe {
            SetTokenInformation(
                token,
                TOKEN_INTEGRITY_LEVEL,
                (&label as *const TokenMandatoryLabel).cast::<c_void>(),
                info_len,
            )
        };
        if ok_set == 0 {
            return Err(format!(
                "--low-integrity fail-closed: SetTokenInformation(TokenIntegrityLevel) failed (win32={})",
                last_error()
            ));
        }
        Ok(())
    }

    /// Build a primary token for `CreateProcessAsUserW` when `--restricted-token` and/or
    /// `--low-integrity` is requested. Fail-closed: never silently downgrades to an unrestricted or
    /// Medium-Integrity spawn.
    fn build_spawn_token(
        restricted_token: bool,
        low_integrity: bool,
    ) -> Result<Option<OwnedHandle>, String> {
        if !restricted_token && !low_integrity {
            return Ok(None);
        }
        let mut cur: Handle = null_mut();
        let access = TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT;
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), access, &mut cur) };
        if ok == 0 {
            let flag = if low_integrity && !restricted_token {
                "--low-integrity"
            } else {
                "--restricted-token"
            };
            return Err(format!(
                "{flag} fail-closed: OpenProcessToken failed (win32={})",
                last_error()
            ));
        }
        let cur_owned = OwnedHandle::new(cur).ok_or_else(|| {
            "token isolation fail-closed: OpenProcessToken returned null token".to_string()
        })?;

        let token = if restricted_token {
            restricted_token_from(cur_owned.raw())?
        } else {
            duplicate_primary_token(cur_owned.raw())?
        };

        if low_integrity {
            set_token_low_integrity(token.raw())?;
        }
        Ok(Some(token))
    }

    fn to_wide_nul(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    /// Lexically resolve a Windows path using `GetFullPathNameW` (does NOT follow reparse points).
    fn win32_full_path_lexical(path: &Path) -> Result<PathBuf, String> {
        let wide = to_wide_nul(path.as_os_str());
        let required = unsafe { GetFullPathNameW(wide.as_ptr(), 0, null_mut(), null_mut()) };
        if required == 0 {
            return Err(format!(
                "GetFullPathNameW('{}') failed (win32={})",
                path.display(),
                last_error()
            ));
        }
        let mut buf = vec![0u16; required as usize];
        let written = unsafe {
            GetFullPathNameW(
                wide.as_ptr(),
                buf.len() as u32,
                buf.as_mut_ptr(),
                null_mut(),
            )
        };
        if written == 0 || written as usize >= buf.len() {
            return Err(format!(
                "GetFullPathNameW('{}') failed (win32={})",
                path.display(),
                last_error()
            ));
        }
        Ok(PathBuf::from(OsString::from_wide(&buf[..written as usize])))
    }

    #[derive(Debug, PartialEq)]
    enum ReparseCheckError {
        ReparseDetected(PathBuf),
        AttributesFailed { path: PathBuf, win32_err: u32 },
    }

    impl ReparseCheckError {
        fn message(&self) -> String {
            match self {
                Self::ReparseDetected(p) => format!(
                    "reparse point blocked (junction/symlink escape detected): {}",
                    p.display()
                ),
                Self::AttributesFailed { path, win32_err } => format!(
                    "reparse guard fail-closed: GetFileAttributesW('{}') failed (win32={win32_err})",
                    path.display()
                ),
            }
        }
    }

    fn check_single_path_attrs(p: &Path) -> Result<(), ReparseCheckError> {
        let wide = to_wide_nul(p.as_os_str());
        let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
        if attrs == INVALID_FILE_ATTRIBUTES {
            return Err(ReparseCheckError::AttributesFailed {
                path: p.to_path_buf(),
                win32_err: last_error(),
            });
        }
        if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(ReparseCheckError::ReparseDetected(p.to_path_buf()));
        }
        Ok(())
    }

    fn expand_path_for_reparse_walk(target: &Path, base_cwd: &Path) -> Result<PathBuf, String> {
        if target.is_absolute() {
            return Ok(target.to_path_buf());
        }
        match target.components().next() {
            Some(Component::Prefix(_)) | Some(Component::RootDir) => {
                win32_full_path_lexical(target)
            }
            _ => Ok(base_cwd.join(target)),
        }
    }

    /// Walk every component of `target` from root down using `GetFileAttributesW`, rejecting any
    /// component carrying `FILE_ATTRIBUTE_REPARSE_POINT` (0x0400) or failing attribute inspection.
    /// Does NOT call `fs::canonicalize`, ensuring intermediate junctions/symlinks and `junction\..`
    /// traversals are caught fail-closed before spawning any child process.
    fn check_path_no_reparse(target: &Path, base_cwd: &Path) -> Result<(), ReparseCheckError> {
        let full = expand_path_for_reparse_walk(target, base_cwd).map_err(|_| {
            ReparseCheckError::AttributesFailed {
                path: target.to_path_buf(),
                win32_err: last_error(),
            }
        })?;
        let mut acc = PathBuf::new();
        let mut checked_any = false;

        for comp in full.components() {
            match comp {
                Component::Prefix(prefix) => {
                    acc.push(prefix.as_os_str());
                }
                Component::RootDir => {
                    acc.push(Component::RootDir.as_os_str());
                    check_single_path_attrs(&acc)?;
                    checked_any = true;
                }
                Component::CurDir => {}
                Component::ParentDir => {
                    acc.push("..");
                    check_single_path_attrs(&acc)?;
                    checked_any = true;
                }
                Component::Normal(seg) => {
                    acc.push(seg);
                    check_single_path_attrs(&acc)?;
                    checked_any = true;
                }
            }
        }

        if !checked_any {
            check_single_path_attrs(&full)?;
        }
        Ok(())
    }

    fn is_valid_handle(h: Handle) -> bool {
        !h.is_null() && h != (-1isize) as Handle
    }

    fn create_inheritable_pipe() -> Result<(OwnedHandle, OwnedHandle), String> {
        static PIPE_SEQ: AtomicU64 = AtomicU64::new(0);
        let sa = SecurityAttributes {
            n_length: size_of::<SecurityAttributes>() as u32,
            lp_security_descriptor: null_mut(),
            b_inherit_handle: 1,
        };
        let pid = std::process::id();
        for _ in 0..32 {
            let seq = PIPE_SEQ.fetch_add(1, Ordering::Relaxed);
            let name = format!(r"\\.\pipe\ap-winjob-{pid}-{seq}");
            let wide: Vec<u16> = OsStr::new(&name).encode_wide().chain(Some(0)).collect();
            let read_h = unsafe {
                CreateNamedPipeW(
                    wide.as_ptr(),
                    PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                    1,
                    65536,
                    65536,
                    0,
                    null(),
                )
            };
            if !is_valid_handle(read_h) {
                let err = last_error();
                if err == ERROR_ACCESS_DENIED || err == ERROR_PIPE_BUSY {
                    continue;
                }
                return Err(format!("CreateNamedPipeW failed (win32={err})"));
            }
            let read_owned =
                OwnedHandle::new(read_h).ok_or("CreateNamedPipeW returned null read handle")?;
            let connect_ev_h = unsafe { CreateEventW(null(), 1, 0, null()) };
            if !is_valid_handle(connect_ev_h) {
                return Err(format!("CreateEventW failed (win32={})", last_error()));
            }
            let connect_ev =
                OwnedHandle::new(connect_ev_h).ok_or("CreateEventW returned null connect event")?;
            let mut ov = Overlapped {
                h_event: connect_ev.raw(),
                ..Overlapped::default()
            };
            let conn_ok =
                unsafe { ConnectNamedPipe(read_owned.raw(), (&mut ov as *mut Overlapped).cast()) };
            let conn_err = if conn_ok == 0 { last_error() } else { 0 };
            if conn_ok == 0 && conn_err != ERROR_IO_PENDING && conn_err != ERROR_PIPE_CONNECTED {
                return Err(format!("ConnectNamedPipe failed (win32={conn_err})"));
            }
            let write_h = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    GENERIC_WRITE,
                    0,
                    &sa,
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL,
                    null_mut(),
                )
            };
            if !is_valid_handle(write_h) {
                if conn_ok == 0 && conn_err == ERROR_IO_PENDING {
                    unsafe {
                        CancelIoEx(read_owned.raw(), (&mut ov as *mut Overlapped).cast());
                        let mut dummy = 0u32;
                        let _ = GetOverlappedResult(
                            read_owned.raw(),
                            (&mut ov as *mut Overlapped).cast(),
                            &mut dummy,
                            1,
                        );
                    }
                }
                return Err(format!(
                    "CreateFileW pipe client failed (win32={})",
                    last_error()
                ));
            }
            let write_owned =
                OwnedHandle::new(write_h).ok_or("CreateFileW returned null write handle")?;
            if conn_ok == 0 && conn_err == ERROR_IO_PENDING {
                let mut dummy = 0u32;
                let got = unsafe {
                    GetOverlappedResult(
                        read_owned.raw(),
                        (&mut ov as *mut Overlapped).cast(),
                        &mut dummy,
                        1,
                    )
                };
                if got == 0 && last_error() != ERROR_PIPE_CONNECTED {
                    return Err(format!(
                        "GetOverlappedResult(ConnectNamedPipe) failed (win32={})",
                        last_error()
                    ));
                }
            }
            return Ok((read_owned, write_owned));
        }
        Err("CreateNamedPipeW failed after 32 unique pipe name attempts".to_string())
    }

    #[derive(Debug, Default)]
    struct PipeDrainResult {
        captured: Vec<u8>,
        total_bytes: u64,
        truncated: bool,
    }

    #[derive(Debug, Clone, Copy)]
    enum PipeMode {
        /// Capture child output into memory (for `--json`), optionally capped at `max_bytes` per stream.
        Capture { max_bytes: Option<usize> },
        /// Forward up to `max_bytes` bytes directly to parent stdout/stderr and discard excess cleanly.
        Forward { is_stderr: bool, max_bytes: usize },
    }

    /// Drain chunks from `read_chunk` until EOF (0 bytes), optionally forwarding up to `max_bytes`
    /// to `write_sink` or capturing into `capture_into`, and discarding any excess bytes so a noisy
    /// child can never deadlock on a full Win32 pipe buffer. Returns `(total_bytes_read, truncated)`.
    fn drain_stream<R, W>(
        mut read_chunk: R,
        mut write_sink: Option<W>,
        mut capture_into: Option<&mut Vec<u8>>,
        max_bytes: Option<usize>,
    ) -> (u64, bool)
    where
        R: FnMut(&mut [u8]) -> usize,
        W: Write,
    {
        let mut buf = [0u8; 8192];
        let mut total_bytes: u64 = 0;
        let mut kept: usize = 0;
        let mut truncated = false;
        loop {
            let n = read_chunk(&mut buf);
            if n == 0 {
                break;
            }
            total_bytes = total_bytes.saturating_add(n as u64);
            let take = match max_bytes {
                None => n,
                Some(cap) => {
                    let rem = cap.saturating_sub(kept);
                    if rem < n {
                        truncated = true;
                    }
                    rem.min(n)
                }
            };
            if take > 0 {
                if let Some(ref mut vec) = capture_into {
                    vec.extend_from_slice(&buf[..take]);
                }
                if let Some(ref mut sink) = write_sink {
                    let _ = sink.write_all(&buf[..take]);
                }
                kept = kept.saturating_add(take);
            }
        }
        if let Some(ref mut sink) = write_sink {
            let _ = sink.flush();
        }
        (total_bytes, truncated)
    }

    /// Default bounded wait (ms) after the root process exits for pipe readers to hit EOF before
    /// descendants still holding inherited pipe write-ends are cut (`--pipe-grace-ms`).
    const DEFAULT_PIPE_GRACE_MS: u32 = 150;
    /// Extra bounded wait (ms) after a forced job kill for already-written bytes to drain naturally.
    const POST_KILL_DRAIN_MS: u64 = 50;
    /// Hard ceiling (ms) on cancelling a blocked reader; past this the reader thread is detached.
    const CANCEL_CEILING_MS: u64 = 1000;

    /// Pipe reader thread using `FILE_FLAG_OVERLAPPED` I/O + manual-reset `abort_ev`.
    /// Because `WaitForMultipleObjects([read_ev, abort_ev])` is level-triggered on `abort_ev` and
    /// `CancelIoEx` is always followed by `GetOverlappedResult(..., TRUE)` before any follow-up read
    /// or exit, `finish_drainers` and `Drop` wait up to `CANCEL_CEILING_MS` and detach cleanly if
    /// an I/O cancellation ever fails to return within the hard ceiling.
    struct PipeDrainer {
        join: Option<thread::JoinHandle<PipeDrainResult>>,
        handle: Arc<OwnedHandle>,
        abort: Arc<AtomicBool>,
        abort_ev: Arc<OwnedHandle>,
        drain_entered: Arc<AtomicBool>,
    }

    impl PipeDrainer {
        fn is_finished(&self) -> bool {
            self.join
                .as_ref()
                .is_some_and(thread::JoinHandle::is_finished)
        }

        fn request_abort(&self) {
            self.abort.store(true, Ordering::SeqCst);
            unsafe {
                let _ = SetEvent(self.abort_ev.raw());
                let _ = CancelIoEx(self.handle.raw(), null_mut());
            }
        }

        fn collect(mut self) -> PipeDrainResult {
            if let Some(join) = self.join.take() {
                if join.is_finished() {
                    return join.join().unwrap_or_default();
                }
                // Exceeded cancellation ceiling: detach without blocking indefinitely.
                drop(join);
            }
            PipeDrainResult::default()
        }

        fn detach(mut self) {
            let _ = self.join.take();
        }
    }

    impl Drop for PipeDrainer {
        fn drop(&mut self) {
            if let Some(join) = self.join.take() {
                self.request_abort();
                let deadline = Instant::now() + Duration::from_millis(CANCEL_CEILING_MS);
                while !join.is_finished() && Instant::now() < deadline {
                    if !self.drain_entered.load(Ordering::SeqCst) {
                        unsafe {
                            let _ = CancelIoEx(self.handle.raw(), null_mut());
                        }
                    }
                    thread::sleep(Duration::from_millis(1));
                }
                if join.is_finished() {
                    let _ = join.join();
                }
            }
        }
    }

    /// Bounded drain of both pipe readers sharing one grace deadline AND one shared cancellation
    /// ceiling. Unfinished readers are aborted simultaneously and joined if completed within the
    /// ceiling, or detached past `CANCEL_CEILING_MS` so callers never block forever.
    fn finish_drainers(
        out: Option<PipeDrainer>,
        err: Option<PipeDrainer>,
        grace: Duration,
    ) -> (PipeDrainResult, PipeDrainResult, bool) {
        let deadline = Instant::now() + grace;
        let still_running = |d: &Option<PipeDrainer>| d.as_ref().is_some_and(|x| !x.is_finished());
        while (still_running(&out) || still_running(&err)) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(1));
        }
        let mut cut = false;
        let out_unfinished = still_running(&out);
        let err_unfinished = still_running(&err);
        if out_unfinished || err_unfinished {
            cut = true;
            if let Some(d) = out.as_ref() {
                if out_unfinished {
                    d.request_abort();
                }
            }
            if let Some(d) = err.as_ref() {
                if err_unfinished {
                    d.request_abort();
                }
            }
            let cancel_deadline = Instant::now() + Duration::from_millis(CANCEL_CEILING_MS);
            while (still_running(&out) || still_running(&err)) && Instant::now() < cancel_deadline {
                if let Some(d) = out
                    .as_ref()
                    .filter(|x| !x.is_finished() && !x.drain_entered.load(Ordering::SeqCst))
                {
                    unsafe {
                        let _ = CancelIoEx(d.handle.raw(), null_mut());
                    }
                }
                if let Some(d) = err
                    .as_ref()
                    .filter(|x| !x.is_finished() && !x.drain_entered.load(Ordering::SeqCst))
                {
                    unsafe {
                        let _ = CancelIoEx(d.handle.raw(), null_mut());
                    }
                }
                thread::sleep(Duration::from_millis(1));
            }
        }
        let finish_one = |d_opt: Option<PipeDrainer>| -> (PipeDrainResult, bool) {
            match d_opt {
                None => (PipeDrainResult::default(), false),
                Some(d) if d.is_finished() => (d.collect(), false),
                Some(d) => {
                    d.detach();
                    (PipeDrainResult::default(), true)
                }
            }
        };
        let (o, o_det) = finish_one(out);
        let (e, e_det) = finish_one(err);
        (o, e, cut || o_det || e_det)
    }

    fn spawn_pipe_drainer(read_handle: OwnedHandle, mode: PipeMode) -> PipeDrainer {
        let abort = Arc::new(AtomicBool::new(false));
        let abort_t = Arc::clone(&abort);
        let handle = Arc::new(read_handle);
        let handle_t = Arc::clone(&handle);
        let raw_abort_ev = unsafe { CreateEventW(null(), 1, 0, null()) };
        let abort_ev = Arc::new(
            OwnedHandle::new(raw_abort_ev).expect("CreateEventW failed for PipeDrainer abort_ev"),
        );
        let abort_ev_t = Arc::clone(&abort_ev);
        let drain_entered = Arc::new(AtomicBool::new(false));
        let drain_entered_t = Arc::clone(&drain_entered);
        let raw_read_ev = unsafe { CreateEventW(null(), 1, 0, null()) };
        let read_ev =
            OwnedHandle::new(raw_read_ev).expect("CreateEventW failed for PipeDrainer read_ev");
        let join = thread::spawn(move || {
            let _keep_read_ev = read_ev;
            let read_ev_raw = _keep_read_ev.raw();
            let mut post_abort_budget: Option<usize> = None;
            let mut read_chunk = move |buf: &mut [u8]| -> usize {
                let raw = handle_t.raw();
                if abort_t.load(Ordering::SeqCst) {
                    drain_entered_t.store(true, Ordering::SeqCst);
                    // Forced cut: snapshot buffered bytes once via PeekNamedPipe and drain boundedly.
                    let remaining = match post_abort_budget {
                        Some(0) => return 0,
                        Some(rem) => rem,
                        None => {
                            let mut avail: u32 = 0;
                            let pk = unsafe {
                                PeekNamedPipe(
                                    raw,
                                    null_mut(),
                                    0,
                                    null_mut(),
                                    &mut avail,
                                    null_mut(),
                                )
                            };
                            if pk == 0 || avail == 0 {
                                post_abort_budget = Some(0);
                                return 0;
                            }
                            let cap = (avail as usize).min(256 * 1024);
                            post_abort_budget = Some(cap);
                            cap
                        }
                    };
                    let to_read = remaining.min(buf.len()) as u32;
                    let _ = unsafe { ResetEvent(read_ev_raw) };
                    let mut ov = Overlapped {
                        h_event: read_ev_raw,
                        ..Overlapped::default()
                    };
                    let mut n_read: u32 = 0;
                    let ok = unsafe {
                        ReadFile(
                            raw,
                            buf.as_mut_ptr(),
                            to_read,
                            &mut n_read,
                            (&mut ov as *mut Overlapped).cast(),
                        )
                    };
                    if ok != 0 {
                        post_abort_budget = Some(remaining.saturating_sub(n_read as usize));
                        return n_read as usize;
                    }
                    if last_error() == ERROR_IO_PENDING {
                        let wr = unsafe { WaitForSingleObject(read_ev_raw, 5) };
                        if wr != WAIT_OBJECT_0 {
                            unsafe {
                                let _ = CancelIoEx(raw, (&mut ov as *mut Overlapped).cast());
                            }
                        }
                        let mut ov_read: u32 = 0;
                        let gor = unsafe {
                            GetOverlappedResult(
                                raw,
                                (&mut ov as *mut Overlapped).cast(),
                                &mut ov_read,
                                1,
                            )
                        };
                        if gor != 0 && ov_read > 0 {
                            post_abort_budget = Some(remaining.saturating_sub(ov_read as usize));
                            return ov_read as usize;
                        }
                    }
                    post_abort_budget = Some(0);
                    return 0;
                }
                let _ = unsafe { ResetEvent(read_ev_raw) };
                let mut ov = Overlapped {
                    h_event: read_ev_raw,
                    ..Overlapped::default()
                };
                let mut n_read: u32 = 0;
                let ok = unsafe {
                    ReadFile(
                        raw,
                        buf.as_mut_ptr(),
                        buf.len() as u32,
                        &mut n_read,
                        (&mut ov as *mut Overlapped).cast(),
                    )
                };
                if ok != 0 {
                    return n_read as usize;
                }
                if last_error() != ERROR_IO_PENDING {
                    return 0;
                }
                let wait_handles = [read_ev_raw, abort_ev_t.raw()];
                let wait_res =
                    unsafe { WaitForMultipleObjects(2, wait_handles.as_ptr(), 0, INFINITE) };
                if wait_res == WAIT_OBJECT_0 {
                    let mut ov_read: u32 = 0;
                    let gor = unsafe {
                        GetOverlappedResult(
                            raw,
                            (&mut ov as *mut Overlapped).cast(),
                            &mut ov_read,
                            1,
                        )
                    };
                    if gor != 0 {
                        ov_read as usize
                    } else {
                        0
                    }
                } else {
                    // Always cancel and conclusively collect `ov` via GetOverlappedResult(..., TRUE)
                    // before returning or performing any subsequent read.
                    unsafe {
                        let _ = CancelIoEx(raw, (&mut ov as *mut Overlapped).cast());
                        let mut ov_read: u32 = 0;
                        let gor = GetOverlappedResult(
                            raw,
                            (&mut ov as *mut Overlapped).cast(),
                            &mut ov_read,
                            1,
                        );
                        drain_entered_t.store(true, Ordering::SeqCst);
                        if gor != 0 && ov_read > 0 {
                            return ov_read as usize;
                        }
                    }
                    0
                }
            };
            match mode {
                PipeMode::Capture { max_bytes } => {
                    let mut captured = Vec::new();
                    let (total_bytes, truncated) = drain_stream::<_, io::Sink>(
                        &mut read_chunk,
                        None,
                        Some(&mut captured),
                        max_bytes,
                    );
                    PipeDrainResult {
                        captured,
                        total_bytes,
                        truncated,
                    }
                }
                PipeMode::Forward {
                    is_stderr: false,
                    max_bytes,
                } => {
                    let (total_bytes, truncated) =
                        drain_stream(&mut read_chunk, Some(io::stdout()), None, Some(max_bytes));
                    PipeDrainResult {
                        captured: Vec::new(),
                        total_bytes,
                        truncated,
                    }
                }
                PipeMode::Forward {
                    is_stderr: true,
                    max_bytes,
                } => {
                    let (total_bytes, truncated) =
                        drain_stream(&mut read_chunk, Some(io::stderr()), None, Some(max_bytes));
                    PipeDrainResult {
                        captured: Vec::new(),
                        total_bytes,
                        truncated,
                    }
                }
            }
        });
        PipeDrainer {
            join: Some(join),
            handle,
            abort,
            abort_ev,
            drain_entered,
        }
    }

    #[derive(Debug, Clone, PartialEq)]
    enum ReceiptTarget {
        Stderr,
        File(PathBuf),
    }

    #[derive(Debug, PartialEq)]
    #[allow(clippy::large_enum_variant)] // short-lived, constructed once per process
    enum CliAction {
        Version,
        Help,
        Run(RunConfig),
    }

    #[derive(Debug, Clone, PartialEq)]
    struct RunConfig {
        timeout_ms: Option<u32>,
        memory_limit_mb: Option<u64>,
        cpu_rate_pct: Option<u32>,
        cwd: Option<PathBuf>,
        no_reparse_cwd: bool,
        check_dirs: Vec<PathBuf>,
        sanitize_env: bool,
        clean_env: bool,
        scrub_secrets: bool,
        keep_env: BTreeSet<String>,
        restricted_token: bool,
        low_integrity: bool,
        ui_restrictions: bool,
        max_processes: Option<u32>,
        max_output_bytes: Option<usize>,
        no_net: bool,
        no_loopback: bool,
        normal_priority: bool,
        io_low: bool,
        pipe_grace_ms: u32,
        json: bool,
        json_receipt: Option<ReceiptTarget>,
        command: String,
        args: Vec<String>,
    }

    fn parse_timeout_ms(flag: &str, raw: &str) -> Result<Option<u32>, String> {
        let secs: f64 = raw
            .parse()
            .map_err(|_| format!("invalid {flag} value '{raw}'"))?;
        if !secs.is_finite() || secs < 0.0 {
            return Err(format!("{flag} must be >= 0, got '{raw}'"));
        }
        if secs > 0.0 {
            let ms = (secs * 1000.0).round();
            Ok(Some(ms.min((u32::MAX - 1) as f64) as u32))
        } else {
            Ok(None)
        }
    }

    fn parse_memory_limit_mb(raw: &str) -> Result<u64, String> {
        let mb: u64 = raw
            .parse()
            .map_err(|_| format!("invalid --memory-limit-mb value '{raw}'"))?;
        if mb == 0 {
            return Err("--memory-limit-mb must be >= 1".into());
        }
        Ok(mb)
    }

    fn parse_cpu_rate_pct(raw: &str) -> Result<u32, String> {
        let pct: u32 = raw
            .parse()
            .map_err(|_| format!("invalid --cpu-rate value '{raw}'"))?;
        if !(1..=100).contains(&pct) {
            return Err(format!("--cpu-rate must be between 1 and 100, got '{raw}'"));
        }
        Ok(pct)
    }

    fn parse_max_processes(raw: &str) -> Result<u32, String> {
        let n: u32 = raw
            .parse()
            .map_err(|_| format!("invalid --max-processes value '{raw}'"))?;
        if n == 0 {
            return Err("--max-processes must be >= 1".into());
        }
        Ok(n)
    }

    fn parse_max_output_bytes(raw: &str) -> Result<usize, String> {
        let n: usize = raw
            .parse()
            .map_err(|_| format!("invalid --max-output-bytes value '{raw}'"))?;
        if n == 0 {
            return Err("--max-output-bytes must be >= 1".into());
        }
        Ok(n)
    }

    fn parse_pipe_grace_ms(raw: &str) -> Result<u32, String> {
        let n: u32 = raw
            .trim()
            .parse()
            .map_err(|_| format!("invalid --pipe-grace-ms value '{raw}'"))?;
        if n > 60_000 {
            return Err("--pipe-grace-ms must be <= 60000".into());
        }
        Ok(n)
    }

    fn parse_keep_env_into(raw: &str, out: &mut BTreeSet<String>) -> Result<(), String> {
        let mut added = 0usize;
        for part in raw.split(',') {
            let trimmed = part.trim();
            if !trimmed.is_empty() {
                out.insert(trimmed.to_ascii_uppercase());
                added += 1;
            }
        }
        if added == 0 {
            return Err("--keep-env requires a non-empty environment variable name".into());
        }
        Ok(())
    }

    fn parse_receipt_target(raw: &str) -> Result<ReceiptTarget, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("--json-receipt requires 'stderr' or a non-empty file path".into());
        }
        if trimmed.eq_ignore_ascii_case("stderr") {
            Ok(ReceiptTarget::Stderr)
        } else {
            Ok(ReceiptTarget::File(PathBuf::from(trimmed)))
        }
    }

    fn parse_args<I>(iter: I) -> Result<CliAction, String>
    where
        I: IntoIterator<Item = String>,
    {
        let items: Vec<String> = iter.into_iter().collect();
        let mut timeout_ms: Option<u32> = None;
        let mut memory_limit_mb: Option<u64> = None;
        let mut cpu_rate_pct: Option<u32> = None;
        let mut cwd: Option<PathBuf> = None;
        let mut no_reparse_cwd = false;
        let mut check_dirs: Vec<PathBuf> = Vec::new();
        let mut sanitize_env = false;
        let mut clean_env = false;
        let mut scrub_secrets = false;
        let mut keep_env: BTreeSet<String> = BTreeSet::new();
        let mut restricted_token = false;
        let mut low_integrity = false;
        let mut ui_restrictions = false;
        let mut max_processes: Option<u32> = None;
        let mut max_output_bytes: Option<usize> = None;
        let mut no_net = false;
        let mut no_loopback = false;
        let mut normal_priority = false;
        let mut io_low = false;
        let mut pipe_grace_ms = DEFAULT_PIPE_GRACE_MS;
        let mut json = false;
        let mut json_receipt: Option<ReceiptTarget> = None;
        let mut cmd_parts: Vec<String> = Vec::new();

        let mut i = 0usize;
        while i < items.len() {
            let tok = &items[i];
            if tok == "--" {
                cmd_parts.extend(items[i + 1..].iter().cloned());
                break;
            }
            if !cmd_parts.is_empty() {
                cmd_parts.push(tok.clone());
                i += 1;
                continue;
            }
            match tok.as_str() {
                "--version" | "-V" => return Ok(CliAction::Version),
                "--help" | "-h" => return Ok(CliAction::Help),
                "--no-reparse-cwd" => {
                    no_reparse_cwd = true;
                    i += 1;
                }
                "--sanitize-env" => {
                    sanitize_env = true;
                    i += 1;
                }
                "--clean-env" => {
                    clean_env = true;
                    i += 1;
                }
                "--scrub-secrets" => {
                    scrub_secrets = true;
                    i += 1;
                }
                "--json" => {
                    json = true;
                    i += 1;
                }
                "--restricted-token" => {
                    restricted_token = true;
                    i += 1;
                }
                "--low-integrity" => {
                    low_integrity = true;
                    i += 1;
                }
                "--ui-restrictions" => {
                    ui_restrictions = true;
                    i += 1;
                }
                "--no-net" => {
                    no_net = true;
                    i += 1;
                }
                "--allow-loopback" => {
                    no_loopback = false;
                    i += 1;
                }
                "--no-loopback" => {
                    no_loopback = true;
                    i += 1;
                }
                "--normal-priority" => {
                    normal_priority = true;
                    i += 1;
                }
                "--io-low" => {
                    io_low = true;
                    i += 1;
                }
                "--max-processes" => {
                    let raw = items
                        .get(i + 1)
                        .ok_or_else(|| "missing value for --max-processes".to_string())?;
                    max_processes = Some(parse_max_processes(raw)?);
                    i += 2;
                }
                "--max-output-bytes" => {
                    let raw = items
                        .get(i + 1)
                        .ok_or_else(|| "missing value for --max-output-bytes".to_string())?;
                    max_output_bytes = Some(parse_max_output_bytes(raw)?);
                    i += 2;
                }
                "--timeout" | "--timeout-sec" => {
                    let raw = items
                        .get(i + 1)
                        .ok_or_else(|| format!("missing value for {tok}"))?;
                    timeout_ms = parse_timeout_ms(tok, raw)?;
                    i += 2;
                }
                "--memory-limit-mb" | "--max-mem-mb" | "--max-ram-mb" => {
                    let raw = items
                        .get(i + 1)
                        .ok_or_else(|| format!("missing value for {tok}"))?;
                    memory_limit_mb = Some(parse_memory_limit_mb(raw)?);
                    i += 2;
                }
                "--cpu-rate" => {
                    let raw = items
                        .get(i + 1)
                        .ok_or_else(|| "missing value for --cpu-rate".to_string())?;
                    cpu_rate_pct = Some(parse_cpu_rate_pct(raw)?);
                    i += 2;
                }
                "--cwd" => {
                    let raw = items
                        .get(i + 1)
                        .ok_or_else(|| "missing value for --cwd".to_string())?;
                    cwd = Some(PathBuf::from(raw));
                    i += 2;
                }
                "--check-dir" => {
                    let raw = items
                        .get(i + 1)
                        .ok_or_else(|| "missing value for --check-dir".to_string())?;
                    if raw.trim().is_empty() {
                        return Err("--check-dir requires a non-empty path".into());
                    }
                    check_dirs.push(PathBuf::from(raw));
                    i += 2;
                }
                "--keep-env" => {
                    let raw = items
                        .get(i + 1)
                        .ok_or_else(|| "missing value for --keep-env".to_string())?;
                    parse_keep_env_into(raw, &mut keep_env)?;
                    i += 2;
                }
                "--pipe-grace-ms" => {
                    let raw = items
                        .get(i + 1)
                        .ok_or_else(|| "missing value for --pipe-grace-ms".to_string())?;
                    pipe_grace_ms = parse_pipe_grace_ms(raw)?;
                    i += 2;
                }
                other if other.starts_with("--pipe-grace-ms=") => {
                    pipe_grace_ms = parse_pipe_grace_ms(&other["--pipe-grace-ms=".len()..])?;
                    i += 1;
                }
                "--json-receipt" => {
                    let raw = items
                        .get(i + 1)
                        .ok_or_else(|| "missing value for --json-receipt".to_string())?;
                    json_receipt = Some(parse_receipt_target(raw)?);
                    i += 2;
                }
                other if other.starts_with("--timeout=") => {
                    timeout_ms = parse_timeout_ms("--timeout", &other["--timeout=".len()..])?;
                    i += 1;
                }
                other if other.starts_with("--timeout-sec=") => {
                    timeout_ms =
                        parse_timeout_ms("--timeout-sec", &other["--timeout-sec=".len()..])?;
                    i += 1;
                }
                other if other.starts_with("--memory-limit-mb=") => {
                    memory_limit_mb =
                        Some(parse_memory_limit_mb(&other["--memory-limit-mb=".len()..])?);
                    i += 1;
                }
                other if other.starts_with("--max-mem-mb=") => {
                    memory_limit_mb = Some(parse_memory_limit_mb(&other["--max-mem-mb=".len()..])?);
                    i += 1;
                }
                other if other.starts_with("--max-ram-mb=") => {
                    memory_limit_mb = Some(parse_memory_limit_mb(&other["--max-ram-mb=".len()..])?);
                    i += 1;
                }
                other if other.starts_with("--max-processes=") => {
                    max_processes = Some(parse_max_processes(&other["--max-processes=".len()..])?);
                    i += 1;
                }
                other if other.starts_with("--max-output-bytes=") => {
                    max_output_bytes = Some(parse_max_output_bytes(
                        &other["--max-output-bytes=".len()..],
                    )?);
                    i += 1;
                }
                other if other.starts_with("--cpu-rate=") => {
                    cpu_rate_pct = Some(parse_cpu_rate_pct(&other["--cpu-rate=".len()..])?);
                    i += 1;
                }
                other if other.starts_with("--cwd=") => {
                    cwd = Some(PathBuf::from(&other["--cwd=".len()..]));
                    i += 1;
                }
                other if other.starts_with("--check-dir=") => {
                    let raw = &other["--check-dir=".len()..];
                    if raw.trim().is_empty() {
                        return Err("--check-dir requires a non-empty path".into());
                    }
                    check_dirs.push(PathBuf::from(raw));
                    i += 1;
                }
                other if other.starts_with("--keep-env=") => {
                    parse_keep_env_into(&other["--keep-env=".len()..], &mut keep_env)?;
                    i += 1;
                }
                other if other.starts_with("--json-receipt=") => {
                    json_receipt = Some(parse_receipt_target(&other["--json-receipt=".len()..])?);
                    i += 1;
                }
                other if other.starts_with('-') => {
                    return Err(format!(
                        "unknown option '{other}' (use '--' before child command flags)"
                    ));
                }
                _ => {
                    cmd_parts.push(tok.clone());
                    i += 1;
                }
            }
        }

        if no_loopback && !no_net {
            return Err("--no-loopback requires --no-net".into());
        }
        if cmd_parts.is_empty() {
            return Err(format!(
                "missing command to execute (usage: {BIN_NAME} [options] -- <cmd> [args...])"
            ));
        }
        let command = cmd_parts.remove(0);
        Ok(CliAction::Run(RunConfig {
            timeout_ms,
            memory_limit_mb,
            cpu_rate_pct,
            cwd,
            no_reparse_cwd,
            check_dirs,
            sanitize_env,
            clean_env,
            scrub_secrets,
            keep_env,
            restricted_token,
            low_integrity,
            ui_restrictions,
            max_processes,
            max_output_bytes,
            no_net,
            no_loopback,
            normal_priority,
            io_low,
            pipe_grace_ms,
            json,
            json_receipt,
            command,
            args: cmd_parts,
        }))
    }

    /// Quote a single argument according to Microsoft `CommandLineToArgvW` rules.
    fn quote_windows_arg(arg: &str) -> String {
        if !arg.is_empty()
            && !arg
                .chars()
                .any(|c| matches!(c, ' ' | '\t' | '\n' | '\r' | '"'))
        {
            return arg.to_string();
        }
        let mut out = String::with_capacity(arg.len() + 2);
        out.push('"');
        let mut backslashes = 0usize;
        for ch in arg.chars() {
            if ch == '\\' {
                backslashes += 1;
            } else if ch == '"' {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            } else {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
        for _ in 0..(backslashes * 2) {
            out.push('\\');
        }
        out.push('"');
        out
    }

    fn build_windows_command_line(program: &str, args: &[String]) -> String {
        let mut parts = Vec::with_capacity(args.len() + 1);
        parts.push(quote_windows_arg(program));
        for a in args {
            parts.push(quote_windows_arg(a));
        }
        parts.join(" ")
    }

    fn resolve_executable(cmd: &str) -> PathBuf {
        let direct = Path::new(cmd);
        if direct.components().count() > 1 || direct.is_absolute() {
            if direct.is_file() {
                return direct.to_path_buf();
            }
            if direct.extension().is_none() {
                for ext in ["exe", "cmd", "bat", "com"] {
                    let cand = direct.with_extension(ext);
                    if cand.is_file() {
                        return cand;
                    }
                }
            }
            return direct.to_path_buf();
        }

        let pathext_raw = env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".into());
        let exts: Vec<String> = pathext_raw
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        let has_ext = direct.extension().is_some();

        if let Some(path_var) = env::var_os("PATH") {
            for dir in env::split_paths(&path_var) {
                if has_ext {
                    let cand = dir.join(cmd);
                    if cand.is_file() {
                        return cand;
                    }
                } else {
                    for ext in &exts {
                        let cand = dir.join(format!("{cmd}{ext}"));
                        if cand.is_file() {
                            return cand;
                        }
                    }
                }
            }
        }
        direct.to_path_buf()
    }

    fn is_batch_script(path: &Path) -> bool {
        path.extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("cmd") || e.eq_ignore_ascii_case("bat"))
    }

    struct ChildEnvResult {
        map: BTreeMap<String, (String, String)>,
        scrubbed_env_count: usize,
    }

    /// Apply ephemeral child environment scrubbing, sanitization, and optional offline blackhole
    /// RFC #014 (FreeHand shellenv.py parity): case-insensitive wildcard secret check (`*KEY*`, `*SECRET*`, `*TOKEN*`).
    fn is_secret_env_name(upper_key: &str) -> bool {
        upper_key.contains("KEY") || upper_key.contains("SECRET") || upper_key.contains("TOKEN")
    }

    /// without mutating parent env.
    #[cfg(test)]
    fn build_child_env_map(
        base: impl IntoIterator<Item = (String, String)>,
        sanitize: bool,
        clean_env: bool,
        keep_env: &BTreeSet<String>,
        no_net: bool,
        no_loopback: bool,
    ) -> ChildEnvResult {
        build_child_env_map_full(
            base,
            sanitize,
            clean_env,
            false,
            keep_env,
            no_net,
            no_loopback,
        )
    }

    fn build_child_env_map_full(
        base: impl IntoIterator<Item = (String, String)>,
        sanitize: bool,
        clean_env: bool,
        scrub_secrets: bool,
        keep_env: &BTreeSet<String>,
        no_net: bool,
        no_loopback: bool,
    ) -> ChildEnvResult {
        let mut map: BTreeMap<String, (String, String)> = BTreeMap::new();
        for (k, v) in base {
            map.insert(k.to_ascii_uppercase(), (k, v));
        }

        let mut scrubbed_env_count = 0usize;

        if clean_env {
            for &key in CLEAN_ENV_SCRUB_KEYS {
                if !keep_env.contains(key) && map.remove(key).is_some() {
                    scrubbed_env_count += 1;
                }
            }
        }

        if scrub_secrets {
            let secret_keys: Vec<String> = map
                .keys()
                .filter(|k| is_secret_env_name(k) && !keep_env.contains(k.as_str()))
                .cloned()
                .collect();
            for key in secret_keys {
                if map.remove(&key).is_some() {
                    scrubbed_env_count += 1;
                }
            }
        }

        if sanitize {
            for key in ["NODE_OPTIONS", "ELECTRON_RUN_AS_NODE"] {
                if !keep_env.contains(key) && map.remove(key).is_some() {
                    scrubbed_env_count += 1;
                }
            }
            map.insert("PYTHONUTF8".into(), ("PYTHONUTF8".into(), "1".into()));
            map.insert(
                "PYTHONIOENCODING".into(),
                ("PYTHONIOENCODING".into(), "utf-8".into()),
            );

            let has_proxy = map
                .get("HTTP_PROXY")
                .is_some_and(|(_, v)| !v.trim().is_empty())
                || map
                    .get("HTTPS_PROXY")
                    .is_some_and(|(_, v)| !v.trim().is_empty());
            if has_proxy {
                let mut entries: Vec<String> = map
                    .get("NO_PROXY")
                    .map(|(_, v)| {
                        v.split(',')
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                for loop_host in ["127.0.0.1", "localhost", "::1"] {
                    if !entries.iter().any(|e| e.eq_ignore_ascii_case(loop_host)) {
                        entries.push(loop_host.into());
                    }
                }
                map.insert("NO_PROXY".into(), ("NO_PROXY".into(), entries.join(",")));
            }
        }

        if no_net {
            // Applied AFTER `--clean-env` and `--sanitize-env` so neither `--keep-env` nor
            // `--sanitize-env` can defeat the fail-closed offline proxy blackhole. Because `map`
            // is keyed by uppercase name (matching Windows case-insensitive Win32 env lookup),
            // inserting `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY` overwrites any inherited
            // `http_proxy`/`https_proxy`/`all_proxy`/`no_proxy` without duplicate block keys.
            map.insert(
                "HTTP_PROXY".into(),
                ("HTTP_PROXY".into(), NO_NET_HTTP_PROXY.into()),
            );
            map.insert(
                "HTTPS_PROXY".into(),
                ("HTTPS_PROXY".into(), NO_NET_HTTP_PROXY.into()),
            );
            map.insert(
                "ALL_PROXY".into(),
                ("ALL_PROXY".into(), NO_NET_ALL_PROXY.into()),
            );
            let no_proxy_val = if no_loopback {
                String::new()
            } else {
                NO_NET_LOOPBACK_NO_PROXY.into()
            };
            map.insert("NO_PROXY".into(), ("NO_PROXY".into(), no_proxy_val));
            map.insert(
                "AGENT_OS_NO_NET".into(),
                ("AGENT_OS_NO_NET".into(), "1".into()),
            );
            map.insert("PIP_NO_INDEX".into(), ("PIP_NO_INDEX".into(), "1".into()));
            map.insert(
                "NPM_CONFIG_OFFLINE".into(),
                ("NPM_CONFIG_OFFLINE".into(), "true".into()),
            );
            map.insert(
                "CARGO_NET_OFFLINE".into(),
                ("CARGO_NET_OFFLINE".into(), "true".into()),
            );
        }

        ChildEnvResult {
            map,
            scrubbed_env_count,
        }
    }

    /// RFC #008 Anti-Lag smooth-desktop cap: inject `CARGO_BUILD_JOBS=6` and `RAYON_NUM_THREADS=6`
    /// unless caller already set a valid positive numeric value <= 6.
    fn apply_smooth_thread_caps(map: &mut BTreeMap<String, (String, String)>) {
        let cap_str = SMOOTH_DESKTOP_MAX_THREADS.to_string();
        for key in ["CARGO_BUILD_JOBS", "RAYON_NUM_THREADS"] {
            let keep_lower = map
                .get(key)
                .and_then(|(_, v)| v.trim().parse::<u32>().ok())
                .is_some_and(|n| (1..=SMOOTH_DESKTOP_MAX_THREADS).contains(&n));
            if !keep_lower {
                map.insert(key.into(), (key.into(), cap_str.clone()));
            }
        }
    }

    /// Fail-soft Windows 11 EcoQoS (`ProcessPowerThrottling` = `EXECUTION_SPEED`) on the suspended child.
    fn enable_process_eco_qos(process_handle: Handle) -> bool {
        let state = ProcessPowerThrottlingState {
            version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
            control_mask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
            state_mask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
        };
        let ok = unsafe {
            SetProcessInformation(
                process_handle,
                PROCESS_POWER_THROTTLING,
                (&state as *const ProcessPowerThrottlingState).cast::<c_void>(),
                size_of::<ProcessPowerThrottlingState>() as u32,
            )
        };
        ok != 0
    }

    /// Fail-open Windows kernel Low Memory Priority (`ProcessMemoryPriority=0`, `MemoryPriority=2`).
    fn enable_process_low_memory_priority(process_handle: Handle) -> bool {
        let info = MemoryPriorityInformation {
            memory_priority: MEMORY_PRIORITY_LOW,
        };
        let ok = unsafe {
            SetProcessInformation(
                process_handle,
                PROCESS_MEMORY_PRIORITY,
                (&info as *const MemoryPriorityInformation).cast::<c_void>(),
                size_of::<MemoryPriorityInformation>() as u32,
            )
        };
        ok != 0
    }

    /// Fail-open Windows kernel Low I/O Priority via `ntdll.dll!NtSetInformationProcess`
    /// (`ProcessIoPriority=33`, `IoPriorityLow=1`).
    fn enable_process_low_io_priority(process_handle: Handle) -> bool {
        type NtSetInformationProcessFn = unsafe extern "system" fn(
            process_handle: Handle,
            process_information_class: u32,
            process_information: *const c_void,
            process_information_length: u32,
        ) -> i32;

        let ntdll_wide = to_wide_nul(OsStr::new("ntdll.dll"));
        let h_ntdll = unsafe { GetModuleHandleW(ntdll_wide.as_ptr()) };
        if h_ntdll.is_null() {
            return false;
        }
        let proc_addr =
            unsafe { GetProcAddress(h_ntdll, c"NtSetInformationProcess".as_ptr().cast::<u8>()) };
        if proc_addr.is_null() {
            return false;
        }
        let nt_set_info: NtSetInformationProcessFn = unsafe { std::mem::transmute(proc_addr) };
        let io_prio: u32 = IO_PRIORITY_LOW;
        let status = unsafe {
            nt_set_info(
                process_handle,
                PROCESS_IO_PRIORITY,
                (&io_prio as *const u32).cast::<c_void>(),
                size_of::<u32>() as u32,
            )
        };
        status >= 0
    }

    fn encode_unicode_env_block(env_map: &BTreeMap<String, (String, String)>) -> Vec<u16> {
        let mut block: Vec<u16> = Vec::new();
        for (orig_k, v) in env_map.values() {
            block.extend(OsStr::new(orig_k).encode_wide());
            block.push('=' as u16);
            block.extend(OsStr::new(v).encode_wide());
            block.push(0);
        }
        block.push(0);
        block
    }

    #[derive(Debug)]
    struct RunOutcome {
        file_path: String,
        working_directory: String,
        root_pid: u32,
        exit_code: u32,
        timed_out: bool,
        reaped: bool,
        job_terminated: bool,
        reparse_blocked: bool,
        remaining_active: u32,
        total_processes: u32,
        peak_job_memory_mb: f64,
        memory_limit_mb: Option<u64>,
        cpu_rate_pct: Option<u32>,
        sanitized_env: bool,
        clean_env: bool,
        no_reparse_cwd: bool,
        restricted_token: bool,
        low_integrity: bool,
        ui_restrictions: bool,
        max_processes: Option<u32>,
        max_output_bytes: Option<usize>,
        no_net: bool,
        no_loopback: bool,
        priority_class: &'static str,
        eco_qos: bool,
        io_priority_low: bool,
        memory_priority_low: bool,
        scrubbed_env_count: usize,
        elapsed_ms: f64,
        reap_ms: f64,
        pipe_grace_ms: u32,
        pipe_cut: bool,
        post_exit_ms: f64,
        stdout_bytes: u64,
        stderr_bytes: u64,
        output_truncated: bool,
        stdout: String,
        stderr: String,
    }

    #[derive(Debug, Clone, PartialEq)]
    struct JsonReceipt {
        version: &'static str,
        exit_code: u32,
        elapsed_ms: f64,
        timed_out: bool,
        peak_memory_mb: f64,
        reparse_blocked: bool,
        scrubbed_env_count: usize,
        job_terminated: bool,
        restricted_token: bool,
        low_integrity: bool,
        ui_restrictions: bool,
        max_processes: Option<u32>,
        max_output_bytes: Option<usize>,
        no_net: bool,
        no_loopback: bool,
        priority_class: &'static str,
        eco_qos: bool,
        io_priority_low: bool,
        memory_priority_low: bool,
        stdout_bytes: u64,
        stderr_bytes: u64,
        output_truncated: bool,
    }

    impl JsonReceipt {
        fn with_cfg(mut self, cfg: &RunConfig) -> Self {
            self.restricted_token = cfg.restricted_token;
            self.low_integrity = cfg.low_integrity;
            self.ui_restrictions = cfg.ui_restrictions;
            self.max_processes = cfg.max_processes;
            self.max_output_bytes = cfg.max_output_bytes;
            self.no_net = cfg.no_net;
            self.no_loopback = cfg.no_loopback;
            self.priority_class = if cfg.normal_priority {
                PRIORITY_CLASS_NORMAL
            } else {
                PRIORITY_CLASS_BELOW_NORMAL
            };
            self
        }
    }

    impl RunOutcome {
        fn to_receipt(&self) -> JsonReceipt {
            JsonReceipt {
                version: VERSION,
                exit_code: self.exit_code,
                elapsed_ms: self.elapsed_ms,
                timed_out: self.timed_out,
                peak_memory_mb: self.peak_job_memory_mb,
                reparse_blocked: self.reparse_blocked,
                scrubbed_env_count: self.scrubbed_env_count,
                job_terminated: self.job_terminated,
                restricted_token: self.restricted_token,
                low_integrity: self.low_integrity,
                ui_restrictions: self.ui_restrictions,
                max_processes: self.max_processes,
                max_output_bytes: self.max_output_bytes,
                no_net: self.no_net,
                no_loopback: self.no_loopback,
                priority_class: self.priority_class,
                eco_qos: self.eco_qos,
                io_priority_low: self.io_priority_low,
                memory_priority_low: self.memory_priority_low,
                stdout_bytes: self.stdout_bytes,
                stderr_bytes: self.stderr_bytes,
                output_truncated: self.output_truncated,
            }
        }
    }

    #[derive(Debug)]
    enum RunError {
        ReparseBlocked {
            message: String,
            elapsed_ms: f64,
        },
        Failed {
            message: String,
            elapsed_ms: f64,
            scrubbed_env_count: usize,
        },
    }

    impl RunError {
        fn exit_code(&self) -> u32 {
            match self {
                Self::ReparseBlocked { .. } => REPARSE_BLOCKED_EXIT_CODE,
                Self::Failed { .. } => 1,
            }
        }

        fn message(&self) -> &str {
            match self {
                Self::ReparseBlocked { message, .. } | Self::Failed { message, .. } => message,
            }
        }

        fn to_receipt(&self) -> JsonReceipt {
            match self {
                Self::ReparseBlocked { elapsed_ms, .. } => JsonReceipt {
                    version: VERSION,
                    exit_code: REPARSE_BLOCKED_EXIT_CODE,
                    elapsed_ms: *elapsed_ms,
                    timed_out: false,
                    peak_memory_mb: 0.0,
                    reparse_blocked: true,
                    scrubbed_env_count: 0,
                    job_terminated: false,
                    restricted_token: false,
                    low_integrity: false,
                    ui_restrictions: false,
                    max_processes: None,
                    max_output_bytes: None,
                    no_net: false,
                    no_loopback: false,
                    priority_class: PRIORITY_CLASS_BELOW_NORMAL,
                    eco_qos: false,
                    io_priority_low: false,
                    memory_priority_low: false,
                    stdout_bytes: 0,
                    stderr_bytes: 0,
                    output_truncated: false,
                },
                Self::Failed {
                    elapsed_ms,
                    scrubbed_env_count,
                    ..
                } => JsonReceipt {
                    version: VERSION,
                    exit_code: 1,
                    elapsed_ms: *elapsed_ms,
                    timed_out: false,
                    peak_memory_mb: 0.0,
                    reparse_blocked: false,
                    scrubbed_env_count: *scrubbed_env_count,
                    job_terminated: false,
                    restricted_token: false,
                    low_integrity: false,
                    ui_restrictions: false,
                    max_processes: None,
                    max_output_bytes: None,
                    no_net: false,
                    no_loopback: false,
                    priority_class: PRIORITY_CLASS_BELOW_NORMAL,
                    eco_qos: false,
                    io_priority_low: false,
                    memory_priority_low: false,
                    stdout_bytes: 0,
                    stderr_bytes: 0,
                    output_truncated: false,
                },
            }
        }
    }

    fn round2(ms: f64) -> f64 {
        (ms * 100.0).round() / 100.0
    }

    fn run_in_job(cfg: &RunConfig) -> Result<RunOutcome, RunError> {
        run_in_job_with_env(cfg, env::vars())
    }

    fn run_in_job_with_env<E>(cfg: &RunConfig, base_env: E) -> Result<RunOutcome, RunError>
    where
        E: IntoIterator<Item = (String, String)>,
    {
        let total_sw = Instant::now();
        let proc_cwd = env::current_dir().map_err(|e| RunError::Failed {
            message: format!("failed to get cwd: {e}"),
            elapsed_ms: round2(total_sw.elapsed().as_secs_f64() * 1000.0),
            scrubbed_env_count: 0,
        })?;

        let cwd_path = match &cfg.cwd {
            Some(dir) => dir.clone(),
            None => proc_cwd.clone(),
        };

        // Pre-spawn reparse-point guard runs BEFORE `is_dir()` so even dangling junctions/symlinks
        // fail closed with exit code 126.
        if cfg.no_reparse_cwd {
            if let Err(err) = check_path_no_reparse(&cwd_path, &proc_cwd) {
                return Err(RunError::ReparseBlocked {
                    message: err.message(),
                    elapsed_ms: round2(total_sw.elapsed().as_secs_f64() * 1000.0),
                });
            }
        }
        for check_dir in &cfg.check_dirs {
            if let Err(err) = check_path_no_reparse(check_dir, &proc_cwd) {
                return Err(RunError::ReparseBlocked {
                    message: err.message(),
                    elapsed_ms: round2(total_sw.elapsed().as_secs_f64() * 1000.0),
                });
            }
        }

        if cfg.cwd.is_some() && !cwd_path.is_dir() {
            return Err(RunError::Failed {
                message: format!("working directory does not exist: {}", cwd_path.display()),
                elapsed_ms: round2(total_sw.elapsed().as_secs_f64() * 1000.0),
                scrubbed_env_count: 0,
            });
        }

        let resolved_path = resolve_executable(&cfg.command);
        let resolved_str = resolved_path.to_string_lossy().into_owned();
        let cwd_str = cwd_path.to_string_lossy().into_owned();
        let cwd_wide = to_wide_nul(cwd_path.as_os_str());

        let (app_name_wide, cmd_line_str) = if is_batch_script(&resolved_path) {
            let cmd_exe = resolve_executable("cmd.exe");
            let inner = build_windows_command_line(&resolved_str, &cfg.args);
            let full_cmd = format!(
                "{} /d /s /c \"{}\"",
                quote_windows_arg(&cmd_exe.to_string_lossy()),
                inner
            );
            (to_wide_nul(cmd_exe.as_os_str()), full_cmd)
        } else {
            let full_cmd = build_windows_command_line(&resolved_str, &cfg.args);
            let app_wide = if resolved_path.is_file() {
                to_wide_nul(resolved_path.as_os_str())
            } else {
                Vec::new()
            };
            (app_wide, full_cmd)
        };
        let mut cmd_wide = to_wide_nul(OsStr::new(&cmd_line_str));

        let mut env_res = build_child_env_map_full(
            base_env,
            cfg.sanitize_env,
            cfg.clean_env,
            cfg.scrub_secrets,
            &cfg.keep_env,
            cfg.no_net,
            cfg.no_loopback,
        );
        if !cfg.normal_priority {
            apply_smooth_thread_caps(&mut env_res.map);
        }
        let scrubbed_env_count = env_res.scrubbed_env_count;
        let env_block = encode_unicode_env_block(&env_res.map);

        let fail = |message: String| RunError::Failed {
            message,
            elapsed_ms: round2(total_sw.elapsed().as_secs_f64() * 1000.0),
            scrubbed_env_count,
        };

        // Fail-closed: build the restricted and/or Low-Integrity primary token BEFORE any process
        // exists; never fall back to an unrestricted or Medium-Integrity spawn.
        let spawn_token =
            build_spawn_token(cfg.restricted_token, cfg.low_integrity).map_err(fail)?;

        let job = WinJob::create(&JobOptions {
            memory_limit_mb: cfg.memory_limit_mb,
            cpu_rate_pct: cfg.cpu_rate_pct,
            max_processes: cfg.max_processes,
            ui_restrictions: cfg.ui_restrictions,
        })
        .map_err(fail)?;

        let mut si = StartupInfoW::default();
        let mut stdout_read_pipe: Option<OwnedHandle> = None;
        let mut stderr_read_pipe: Option<OwnedHandle> = None;
        let mut child_stdout_write: Option<OwnedHandle> = None;
        let mut child_stderr_write: Option<OwnedHandle> = None;

        // Create suspended at NORMAL_PRIORITY_CLASS first so CSRSS/headless console setup does
        // not stall under 100% Priority-8 host CPU saturation, then lower Process PriorityClass to
        // BELOW_NORMAL_PRIORITY_CLASS before ResumeThread (unless --normal-priority).
        let mut creation_flags =
            CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | NORMAL_PRIORITY_CLASS;
        let use_pipes = cfg.json || cfg.max_output_bytes.is_some();
        let spawn_inherit_guard = SPAWN_INHERIT_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if use_pipes {
            let (out_r, out_w) = create_inheritable_pipe().map_err(fail)?;
            let (err_r, err_w) = create_inheritable_pipe().map_err(fail)?;
            si.dw_flags = STARTF_USESTDHANDLES;
            si.h_std_input = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
            si.h_std_output = out_w.raw();
            si.h_std_error = err_w.raw();
            stdout_read_pipe = Some(out_r);
            stderr_read_pipe = Some(err_r);
            child_stdout_write = Some(out_w);
            child_stderr_write = Some(err_w);
            creation_flags |= CREATE_NO_WINDOW;
        }

        let mut pi = ProcessInformation::default();
        let app_ptr = if app_name_wide.is_empty() {
            null()
        } else {
            app_name_wide.as_ptr()
        };

        let started = unsafe {
            match &spawn_token {
                Some(tok) => CreateProcessAsUserW(
                    tok.raw(),
                    app_ptr,
                    cmd_wide.as_mut_ptr(),
                    null(),
                    null(),
                    1, // inherit handles
                    creation_flags,
                    env_block.as_ptr().cast::<c_void>(),
                    cwd_wide.as_ptr(),
                    &si,
                    &mut pi,
                ),
                None => CreateProcessW(
                    app_ptr,
                    cmd_wide.as_mut_ptr(),
                    null(),
                    null(),
                    1, // inherit handles
                    creation_flags,
                    env_block.as_ptr().cast::<c_void>(),
                    cwd_wide.as_ptr(),
                    &si,
                    &mut pi,
                ),
            }
        };
        // Close parent's write ends immediately after process creation (before releasing the
        // spawn-inherit lock) so neither this process nor concurrent sibling spawns retain write
        // handles that would delay pipe reader EOF.
        drop(child_stdout_write);
        drop(child_stderr_write);
        drop(spawn_inherit_guard);

        if started == 0 {
            let api = if spawn_token.is_some() {
                "CreateProcessAsUserW"
            } else {
                "CreateProcessW"
            };
            return Err(fail(format!(
                "{api}('{}') failed (win32={})",
                resolved_str,
                last_error()
            )));
        }

        let proc_handle = OwnedHandle::new(pi.h_process)
            .ok_or_else(|| fail("CreateProcessW returned null process handle".into()))?;
        let thread_handle = OwnedHandle::new(pi.h_thread)
            .ok_or_else(|| fail("CreateProcessW returned null thread handle".into()))?;
        let root_pid = pi.dw_process_id;

        // ZERO-RACE ASSIGNMENT: child primary thread is suspended (0 instructions executed).
        if let Err(e) = job.assign(proc_handle.raw()) {
            unsafe {
                TerminateProcess(proc_handle.raw(), 1);
            }
            return Err(fail(e));
        }

        // RFC #008 / v0.8.0 Anti-Lag: lower process to BELOW_NORMAL_PRIORITY_CLASS while boosting
        // only the suspended root thread's relative priority (+2 -> Base Priority 8 within
        // BELOW_NORMAL_PRIORITY_CLASS, still strictly below AboveNormal UI Priority 10 while worker
        // threads/children default to Base Priority 6) so LdrInitializeThunk never starves >30s
        // under 100% multi-agent CPU saturation, plus fail-open EcoQoS, Low Memory, and Low I/O.
        let priority_class = if cfg.normal_priority {
            PRIORITY_CLASS_NORMAL
        } else {
            let prio_ok =
                unsafe { SetPriorityClass(proc_handle.raw(), BELOW_NORMAL_PRIORITY_CLASS) };
            if prio_ok == 0 {
                // SetPriorityClass did not alter the process; it remains at its initial
                // NORMAL_PRIORITY_CLASS (Base Priority 8, immune to Priority-6 startup stall).
                PRIORITY_CLASS_NORMAL
            } else {
                let boost_ok =
                    unsafe { SetThreadPriority(thread_handle.raw(), THREAD_PRIORITY_HIGHEST) };
                if boost_ok != 0 {
                    PRIORITY_CLASS_BELOW_NORMAL
                } else {
                    // Root-thread anti-starvation boost failed: restore NORMAL_PRIORITY_CLASS
                    // before ResumeThread so child startup cannot stall >30s under 100% load.
                    // If restoration also fails, fail closed before resuming instruction 0.
                    let restore_err = last_error();
                    let restored =
                        unsafe { SetPriorityClass(proc_handle.raw(), NORMAL_PRIORITY_CLASS) };
                    if restored != 0 {
                        PRIORITY_CLASS_NORMAL
                    } else {
                        let fallback_err = last_error();
                        unsafe {
                            TerminateProcess(proc_handle.raw(), 1);
                        }
                        return Err(fail(format!(
                            "SetThreadPriority failed (win32={restore_err}) and NORMAL_PRIORITY_CLASS restore failed (win32={fallback_err})"
                        )));
                    }
                }
            }
        };
        let eco_qos = if cfg.normal_priority {
            false
        } else {
            enable_process_eco_qos(proc_handle.raw())
        };
        let memory_priority_low = if cfg.normal_priority {
            false
        } else {
            enable_process_low_memory_priority(proc_handle.raw())
        };
        let io_priority_low = if !cfg.normal_priority || cfg.io_low {
            enable_process_low_io_priority(proc_handle.raw())
        } else {
            false
        };

        // Start pipe drainers BEFORE resuming child so readers are ready from instruction 0.
        let (out_mode, err_mode) = if cfg.json {
            (
                PipeMode::Capture {
                    max_bytes: cfg.max_output_bytes,
                },
                PipeMode::Capture {
                    max_bytes: cfg.max_output_bytes,
                },
            )
        } else {
            let cap = cfg.max_output_bytes.unwrap_or(usize::MAX);
            (
                PipeMode::Forward {
                    is_stderr: false,
                    max_bytes: cap,
                },
                PipeMode::Forward {
                    is_stderr: true,
                    max_bytes: cap,
                },
            )
        };
        let stdout_reader = stdout_read_pipe.map(|h| spawn_pipe_drainer(h, out_mode));
        let stderr_reader = stderr_read_pipe.map(|h| spawn_pipe_drainer(h, err_mode));

        let prev_suspend = unsafe { ResumeThread(thread_handle.raw()) };
        if prev_suspend == u32::MAX {
            unsafe {
                TerminateProcess(proc_handle.raw(), 1);
            }
            drop(proc_handle);
            drop(job);
            let _ = finish_drainers(
                stdout_reader,
                stderr_reader,
                Duration::from_millis(u64::from(cfg.pipe_grace_ms)),
            );
            return Err(fail(format!(
                "ResumeThread failed (win32={})",
                last_error()
            )));
        }
        drop(thread_handle);

        let wait_ms = cfg.timeout_ms.unwrap_or(INFINITE);
        let wait_res = unsafe { WaitForSingleObject(proc_handle.raw(), wait_ms) };
        let exit_sw = Instant::now();

        let mut timed_out = false;
        let mut reaped = false;
        let mut job_terminated = false;
        let mut remaining_active = 0u32;
        let mut reap_ms = 0.0f64;
        let exit_code: u32;

        if wait_res == WAIT_TIMEOUT {
            timed_out = true;
            reaped = true;
            job_terminated = true;
            exit_code = TIMEOUT_EXIT_CODE;
            let reap_sw = Instant::now();
            remaining_active = job
                .terminate_and_wait(TIMEOUT_EXIT_CODE, Duration::from_secs(3))
                .map_err(fail)?;
            reap_ms = round2(reap_sw.elapsed().as_secs_f64() * 1000.0);
        } else if wait_res == WAIT_OBJECT_0 {
            let mut raw_code: u32 = 0;
            let ok = unsafe { GetExitCodeProcess(proc_handle.raw(), &mut raw_code) };
            exit_code = if ok != 0 { raw_code } else { 1 };
            // `--pipe-grace-ms` (default 150): after the root exits, give descendants up to the
            // grace window to finish (job accounting teardown, e.g. conhost.exe) AND for stdout/stderr
            // readers to hit EOF; anything still alive or still holding inherited pipe write-ends
            // past the grace is a lingering orphan and is cut. 0 = immediate cut.
            let settle_deadline =
                Instant::now() + Duration::from_millis(u64::from(cfg.pipe_grace_ms));
            let readers_open = |o: &Option<PipeDrainer>, e: &Option<PipeDrainer>| {
                o.as_ref().is_some_and(|d| !d.is_finished())
                    || e.as_ref().is_some_and(|d| !d.is_finished())
            };
            // Accounting query failure => assume still alive (fail-closed: cut the tree).
            let mut active_left = job.active_processes().unwrap_or(1);
            while (active_left > 0 || readers_open(&stdout_reader, &stderr_reader))
                && Instant::now() < settle_deadline
            {
                thread::sleep(Duration::from_millis(1));
                active_left = job.active_processes().unwrap_or(1);
            }
            if active_left > 0 {
                reaped = true;
                job_terminated = true;
                let reap_sw = Instant::now();
                remaining_active = job
                    .terminate_and_wait(exit_code, Duration::from_secs(2))
                    .map_err(fail)?;
                reap_ms = round2(reap_sw.elapsed().as_secs_f64() * 1000.0);
            }
        } else {
            let _ = job.terminate_and_wait(1, Duration::from_secs(2));
            return Err(fail(format!(
                "WaitForSingleObject returned 0x{wait_res:08x} (win32={})",
                last_error()
            )));
        }

        // Capture lifetime job accounting + peak tree RAM strictly BEFORE closing job handle.
        let stats = job.query_stats();
        if stats.active_processes > remaining_active {
            remaining_active = stats.active_processes;
        }
        let peak_job_memory_mb = round2(stats.peak_job_memory_bytes as f64 / (1024.0 * 1024.0));

        drop(proc_handle);
        drop(job);

        let post_kill = if timed_out || job_terminated {
            Duration::from_millis(POST_KILL_DRAIN_MS)
        } else {
            // Natural exit: readers were already waited on during the grace window; any reader
            // still open now is held by an orphan outside the job -> cut it immediately.
            Duration::ZERO
        };
        let (stdout_res, stderr_res, pipe_cut) =
            finish_drainers(stdout_reader, stderr_reader, post_kill);
        let output_truncated = stdout_res.truncated || stderr_res.truncated;

        Ok(RunOutcome {
            file_path: resolved_str,
            working_directory: cwd_str,
            root_pid,
            exit_code,
            timed_out,
            reaped,
            job_terminated,
            reparse_blocked: false,
            remaining_active,
            total_processes: stats.total_processes,
            peak_job_memory_mb,
            memory_limit_mb: cfg.memory_limit_mb,
            cpu_rate_pct: cfg.cpu_rate_pct,
            sanitized_env: cfg.sanitize_env,
            clean_env: cfg.clean_env,
            no_reparse_cwd: cfg.no_reparse_cwd,
            restricted_token: cfg.restricted_token,
            low_integrity: cfg.low_integrity,
            ui_restrictions: cfg.ui_restrictions,
            max_processes: cfg.max_processes,
            max_output_bytes: cfg.max_output_bytes,
            no_net: cfg.no_net,
            no_loopback: cfg.no_loopback,
            priority_class,
            eco_qos,
            io_priority_low,
            memory_priority_low,
            scrubbed_env_count,
            elapsed_ms: round2(total_sw.elapsed().as_secs_f64() * 1000.0),
            reap_ms,
            pipe_grace_ms: cfg.pipe_grace_ms,
            pipe_cut,
            post_exit_ms: round2(exit_sw.elapsed().as_secs_f64() * 1000.0),
            stdout_bytes: stdout_res.total_bytes,
            stderr_bytes: stderr_res.total_bytes,
            output_truncated,
            stdout: String::from_utf8_lossy(&stdout_res.captured).into_owned(),
            stderr: String::from_utf8_lossy(&stderr_res.captured).into_owned(),
        })
    }

    fn json_opt_u64(v: Option<u64>) -> String {
        match v {
            Some(n) => n.to_string(),
            None => "null".into(),
        }
    }

    fn json_opt_u32(v: Option<u32>) -> String {
        match v {
            Some(n) => n.to_string(),
            None => "null".into(),
        }
    }

    fn json_opt_usize(v: Option<usize>) -> String {
        match v {
            Some(n) => n.to_string(),
            None => "null".into(),
        }
    }

    fn json_escape(s: &str) -> String {
        let mut out = String::with_capacity(s.len() + 2);
        out.push('"');
        for ch in s.chars() {
            match ch {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                '\u{08}' => out.push_str("\\b"),
                '\u{0C}' => out.push_str("\\f"),
                c if (c as u32) < 0x20 => {
                    out.push_str(&format!("\\u{:04x}", c as u32));
                }
                c => out.push(c),
            }
        }
        out.push('"');
        out
    }

    fn format_receipt_json(r: &JsonReceipt) -> String {
        format!(
            "{{\"version\":{},\"exit_code\":{},\"elapsed_ms\":{:.2},\"timed_out\":{},\"peak_memory_mb\":{:.2},\"reparse_blocked\":{},\"scrubbed_env_count\":{},\"job_terminated\":{},\"restricted_token\":{},\"low_integrity\":{},\"ui_restrictions\":{},\"max_processes\":{},\"max_output_bytes\":{},\"no_net\":{},\"no_loopback\":{},\"priority_class\":{},\"eco_qos\":{},\"io_priority_low\":{},\"memory_priority_low\":{},\"stdout_bytes\":{},\"stderr_bytes\":{},\"output_truncated\":{}}}",
            json_escape(r.version),
            r.exit_code,
            r.elapsed_ms,
            r.timed_out,
            r.peak_memory_mb,
            r.reparse_blocked,
            r.scrubbed_env_count,
            r.job_terminated,
            r.restricted_token,
            r.low_integrity,
            r.ui_restrictions,
            json_opt_u32(r.max_processes),
            json_opt_usize(r.max_output_bytes),
            r.no_net,
            r.no_loopback,
            json_escape(r.priority_class),
            r.eco_qos,
            r.io_priority_low,
            r.memory_priority_low,
            r.stdout_bytes,
            r.stderr_bytes,
            r.output_truncated,
        )
    }

    fn emit_json_receipt(target: &ReceiptTarget, receipt: &JsonReceipt) -> Result<(), String> {
        let line = format!("{}\n", format_receipt_json(receipt));
        match target {
            ReceiptTarget::Stderr => {
                io::stderr()
                    .write_all(line.as_bytes())
                    .map_err(|e| format!("failed to write --json-receipt to stderr: {e}"))?;
                Ok(())
            }
            ReceiptTarget::File(path) => {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent).map_err(|e| {
                            format!(
                                "failed to create parent directory for --json-receipt '{}': {e}",
                                path.display()
                            )
                        })?;
                    }
                }
                fs::write(path, line.as_bytes()).map_err(|e| {
                    format!(
                        "failed to write --json-receipt file '{}': {e}",
                        path.display()
                    )
                })
            }
        }
    }

    fn format_outcome_json(o: &RunOutcome) -> String {
        let ok = !o.timed_out && !o.reparse_blocked && o.exit_code == 0 && o.remaining_active == 0;
        format!(
            "{{\"ok\":{},\"version\":{},\"file_path\":{},\"working_directory\":{},\"root_pid\":{},\"exit_code\":{},\"timed_out\":{},\"reaped\":{},\"job_terminated\":{},\"reparse_blocked\":{},\"remaining_active\":{},\"total_processes\":{},\"peak_job_memory_mb\":{:.2},\"memory_limit_mb\":{},\"cpu_rate_pct\":{},\"sanitized_env\":{},\"clean_env\":{},\"no_reparse_cwd\":{},\"restricted_token\":{},\"low_integrity\":{},\"ui_restrictions\":{},\"max_processes\":{},\"max_output_bytes\":{},\"no_net\":{},\"no_loopback\":{},\"priority_class\":{},\"eco_qos\":{},\"io_priority_low\":{},\"memory_priority_low\":{},\"scrubbed_env_count\":{},\"elapsed_ms\":{:.2},\"reap_ms\":{:.2},\"pipe_grace_ms\":{},\"pipe_cut\":{},\"post_exit_ms\":{:.2},\"stdout_bytes\":{},\"stderr_bytes\":{},\"output_truncated\":{},\"stdout\":{},\"stderr\":{}}}",
            ok,
            json_escape(VERSION),
            json_escape(&o.file_path),
            json_escape(&o.working_directory),
            o.root_pid,
            o.exit_code,
            o.timed_out,
            o.reaped,
            o.job_terminated,
            o.reparse_blocked,
            o.remaining_active,
            o.total_processes,
            o.peak_job_memory_mb,
            json_opt_u64(o.memory_limit_mb),
            json_opt_u32(o.cpu_rate_pct),
            o.sanitized_env,
            o.clean_env,
            o.no_reparse_cwd,
            o.restricted_token,
            o.low_integrity,
            o.ui_restrictions,
            json_opt_u32(o.max_processes),
            json_opt_usize(o.max_output_bytes),
            o.no_net,
            o.no_loopback,
            json_escape(o.priority_class),
            o.eco_qos,
            o.io_priority_low,
            o.memory_priority_low,
            o.scrubbed_env_count,
            o.elapsed_ms,
            o.reap_ms,
            o.pipe_grace_ms,
            o.pipe_cut,
            o.post_exit_ms,
            o.stdout_bytes,
            o.stderr_bytes,
            o.output_truncated,
            json_escape(&o.stdout),
            json_escape(&o.stderr),
        )
    }

    fn print_help() {
        println!(
            "{BIN_NAME} {VERSION} — Zero-race Win32 Job Object sandbox & process-tree runner\n\
             \n\
             Usage:\n\
             \x20 {BIN_NAME} [options] -- <cmd> [args...]\n\
             \x20 {BIN_NAME} --version\n\
             \n\
             Options:\n\
             \x20 --timeout-sec <sec>        Hard wall-clock timeout in seconds (alias: --timeout; 0 = unlimited; exit 124)\n\
             \x20 --memory-limit-mb <N>      Hard Win32 Job Object RAM ceiling across the entire process tree (MB; aliases: --max-mem-mb, --max-ram-mb)\n\
             \x20 --cpu-rate <1..100>        Hard Win32 Job Object CPU percentage cap (1..100%)\n\
             \x20 --cwd <dir>                Working directory for child process\n\
             \x20 --no-reparse-cwd           Fail-closed (exit 126) if any component of CWD is an NTFS reparse point\n\
             \x20 --check-dir <path>         Additional directory path to guard against reparse points (repeatable)\n\
             \x20 --clean-env                Scrub injection & secret env vars from child unless whitelisted via --keep-env\n\
             \x20 --scrub-secrets            Wildcard-scrub *KEY*/*SECRET*/*TOKEN* env vars from child (honors --keep-env)\n\
             \x20 --keep-env <KEY>           Whitelist an env var from scrubbing (repeatable or comma-separated)\n\
             \x20 --sanitize-env             Scrub NODE_OPTIONS/ELECTRON_RUN_AS_NODE, enforce PYTHONUTF8=1 & loopback NO_PROXY\n\
             \x20 --restricted-token         Run child under CreateRestrictedToken(DISABLE_MAX_PRIVILEGE) (fail-closed)\n\
             \x20 --low-integrity            Lower child primary token to Low Mandatory Integrity (S-1-16-4096, fail-closed)\n\
             \x20 --ui-restrictions          Job UI limits: no clipboard/desktop switch/sysparams/ExitWindows/global atoms/foreign handles\n\
             \x20 --max-processes <N>        Job ActiveProcessLimit (fork-bomb ceiling; N >= 1, root counts as 1)\n\
             \x20 --max-output-bytes <N>     Output-bomb cage: cap forwarded/captured stdout and stderr at N bytes per stream\n\
             \x20 --no-net                   Inject fail-closed offline proxy blackhole env vars (127.0.0.1:9 + offline pkg flags)\n\
             \x20 --allow-loopback           With --no-net, keep NO_PROXY=127.0.0.1,localhost (default when --no-net is set)\n\
             \x20 --no-loopback              With --no-net, clear NO_PROXY=\"\" to blackhole loopback too\n\
             \x20 --normal-priority          Opt out of default BELOW_NORMAL + EcoQoS + Low Memory/I/O + CARGO_BUILD_JOBS/RAYON_NUM_THREADS<=6 smooth-desktop mode\n\
             \x20 --io-low                   Force kernel Low I/O Priority (even when --normal-priority is set)\n\
             \x20 --pipe-grace-ms <ms>       After root exit wait up to <ms> (default 150; 0 = immediate cut) for stdout/stderr EOF, then kill the job tree and cancel orphan-held pipe reads\n\
             \x20 --json                     Capture stdout/stderr and emit full structured JSON summary\n\
             \x20 --json-receipt <target>    Write compact JSON receipt to 'stderr' or a file path\n\
             \x20 --version, -V              Print version and exit\n\
             \x20 --help, -h                 Print this help message"
        );
    }

    pub fn run_main() {
        let action = match parse_args(env::args().skip(1)) {
            Ok(a) => a,
            Err(msg) => {
                let _ = writeln!(io::stderr(), "{BIN_NAME}: {msg}");
                std::process::exit(2);
            }
        };

        match action {
            CliAction::Version => {
                println!("{BIN_NAME} {VERSION}");
            }
            CliAction::Help => {
                print_help();
            }
            CliAction::Run(cfg) => match run_in_job(&cfg) {
                Ok(outcome) => {
                    if let Some(target) = &cfg.json_receipt {
                        if let Err(e) = emit_json_receipt(target, &outcome.to_receipt()) {
                            let _ = writeln!(io::stderr(), "{BIN_NAME}: {e}");
                        }
                    }
                    if cfg.json {
                        println!("{}", format_outcome_json(&outcome));
                    }
                    std::process::exit(outcome.exit_code as i32);
                }
                Err(err) => {
                    let receipt = err.to_receipt().with_cfg(&cfg);
                    if let Some(target) = &cfg.json_receipt {
                        if let Err(e) = emit_json_receipt(target, &receipt) {
                            let _ = writeln!(io::stderr(), "{BIN_NAME}: {e}");
                        }
                    }
                    let ec = err.exit_code();
                    if cfg.json {
                        println!(
                            "{{\"ok\":false,\"version\":{},\"exit_code\":{},\"timed_out\":false,\"reaped\":false,\"job_terminated\":false,\"reparse_blocked\":{},\"remaining_active\":0,\"restricted_token\":{},\"low_integrity\":{},\"ui_restrictions\":{},\"max_processes\":{},\"max_output_bytes\":{},\"no_net\":{},\"no_loopback\":{},\"scrubbed_env_count\":{},\"elapsed_ms\":{:.2},\"stdout_bytes\":0,\"stderr_bytes\":0,\"output_truncated\":false,\"error\":{}}}",
                            json_escape(VERSION),
                            ec,
                            receipt.reparse_blocked,
                            receipt.restricted_token,
                            receipt.low_integrity,
                            receipt.ui_restrictions,
                            json_opt_u32(receipt.max_processes),
                            json_opt_usize(receipt.max_output_bytes),
                            receipt.no_net,
                            receipt.no_loopback,
                            receipt.scrubbed_env_count,
                            receipt.elapsed_ms,
                            json_escape(err.message())
                        );
                    } else {
                        let _ = writeln!(io::stderr(), "{BIN_NAME}: {}", err.message());
                    }
                    std::process::exit(ec as i32);
                }
            },
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::process::Command;
        use std::sync::atomic::{AtomicU64, Ordering};

        static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

        struct TempSandboxDir {
            root: PathBuf,
            junctions: Vec<PathBuf>,
        }

        impl TempSandboxDir {
            fn new(prefix: &str) -> Self {
                let base = env::var_os("WINJOB_TEST_TMPDIR")
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
                    .unwrap_or_else(env::temp_dir);
                let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
                let pid = std::process::id();
                let root = base.join(format!("winjob_v030_test_{prefix}_{pid}_{seq}"));
                fs::create_dir_all(&root).expect("failed to create temp test root");
                Self {
                    root,
                    junctions: Vec::new(),
                }
            }

            fn create_junction(&mut self, link_name: &str, target: &Path) -> PathBuf {
                let link_path = self.root.join(link_name);
                let status = Command::new("cmd.exe")
                    .args([
                        "/d",
                        "/c",
                        "mklink",
                        "/J",
                        &link_path.to_string_lossy(),
                        &target.to_string_lossy(),
                    ])
                    .output()
                    .expect("failed to invoke cmd.exe mklink /J");
                assert!(
                    status.status.success(),
                    "mklink /J failed: stdout={} stderr={}",
                    String::from_utf8_lossy(&status.stdout),
                    String::from_utf8_lossy(&status.stderr)
                );
                self.junctions.push(link_path.clone());
                link_path
            }
        }

        impl Drop for TempSandboxDir {
            fn drop(&mut self) {
                // Remove junctions safely first (remove_dir unlinks a junction without deleting target)
                for j in self.junctions.drain(..) {
                    let _ = fs::remove_dir(&j);
                }
                let _ = fs::remove_dir_all(&self.root);
            }
        }

        fn default_test_cfg(command: &str, args: Vec<&str>) -> RunConfig {
            RunConfig {
                timeout_ms: Some(15_000),
                memory_limit_mb: None,
                cpu_rate_pct: None,
                cwd: None,
                no_reparse_cwd: false,
                check_dirs: Vec::new(),
                sanitize_env: false,
                clean_env: false,
                scrub_secrets: false,
                keep_env: BTreeSet::new(),
                restricted_token: false,
                low_integrity: false,
                ui_restrictions: false,
                max_processes: None,
                max_output_bytes: None,
                no_net: false,
                no_loopback: false,
                normal_priority: true,
                io_low: false,
                pipe_grace_ms: DEFAULT_PIPE_GRACE_MS,
                json: true,
                json_receipt: None,
                command: command.into(),
                args: args.into_iter().map(str::to_string).collect(),
            }
        }

        #[test]
        fn test_win32_struct_sizes_x64() {
            assert_eq!(size_of::<JobObjectBasicLimitInformation>(), 64);
            assert_eq!(size_of::<IoCounters>(), 48);
            assert_eq!(size_of::<JobObjectExtendedLimitInformation>(), 144);
            assert_eq!(size_of::<JobObjectBasicAccountingInformation>(), 48);
            assert_eq!(size_of::<JobObjectCpuRateControlInformation>(), 8);
            assert_eq!(size_of::<StartupInfoW>(), 104);
            assert_eq!(size_of::<SidAndAttributes>(), 16);
            assert_eq!(size_of::<TokenMandatoryLabel>(), 16);
        }

        #[test]
        fn test_parse_cli_args_v02_compat() {
            let act = parse_args(vec![
                "--timeout".into(),
                "2.5".into(),
                "--memory-limit-mb".into(),
                "512".into(),
                "--cpu-rate".into(),
                "25".into(),
                "--cwd".into(),
                ".".into(),
                "--sanitize-env".into(),
                "--json".into(),
                "--".into(),
                "cmd.exe".into(),
                "/c".into(),
                "--version".into(),
            ])
            .unwrap();
            assert_eq!(
                act,
                CliAction::Run(RunConfig {
                    timeout_ms: Some(2500),
                    memory_limit_mb: Some(512),
                    cpu_rate_pct: Some(25),
                    cwd: Some(PathBuf::from(".")),
                    no_reparse_cwd: false,
                    check_dirs: Vec::new(),
                    sanitize_env: true,
                    clean_env: false,
                    scrub_secrets: false,
                    keep_env: BTreeSet::new(),
                    restricted_token: false,
                    low_integrity: false,
                    ui_restrictions: false,
                    max_processes: None,
                    max_output_bytes: None,
                    no_net: false,
                    no_loopback: false,
                    normal_priority: false,
                    io_low: false,
                    pipe_grace_ms: DEFAULT_PIPE_GRACE_MS,
                    json: true,
                    json_receipt: None,
                    command: "cmd.exe".into(),
                    args: vec!["/c".into(), "--version".into()],
                })
            );
            assert_eq!(
                parse_args(vec!["--version".into()]).unwrap(),
                CliAction::Version
            );
            assert!(parse_args(vec![]).is_err());
            assert!(parse_args(vec![
                "--timeout".into(),
                "-1".into(),
                "--".into(),
                "cmd".into()
            ])
            .is_err());
            assert!(parse_args(vec![
                "--memory-limit-mb".into(),
                "0".into(),
                "--".into(),
                "cmd".into()
            ])
            .is_err());
            assert!(parse_args(vec![
                "--cpu-rate".into(),
                "0".into(),
                "--".into(),
                "cmd".into()
            ])
            .is_err());
            assert!(parse_args(vec![
                "--cpu-rate".into(),
                "101".into(),
                "--".into(),
                "cmd".into()
            ])
            .is_err());
            assert!(parse_args(vec!["--unknown".into(), "cmd".into()]).is_err());
        }

        #[test]
        fn test_parse_cli_args_v03_flags() {
            let act = parse_args(vec![
                "--timeout-sec".into(),
                "12".into(),
                "--no-reparse-cwd".into(),
                "--check-dir".into(),
                "dir_a".into(),
                "--check-dir=dir_b".into(),
                "--clean-env".into(),
                "--keep-env".into(),
                "gh_token".into(),
                "--keep-env=PYTHONPATH,DEEPSEEK_API_KEY".into(),
                "--json-receipt".into(),
                "stderr".into(),
                "--".into(),
                "cmd.exe".into(),
                "/c".into(),
                "echo".into(),
                "ok".into(),
            ])
            .unwrap();
            let expected_keep: BTreeSet<String> = [
                "GH_TOKEN".into(),
                "PYTHONPATH".into(),
                "DEEPSEEK_API_KEY".into(),
            ]
            .into_iter()
            .collect();
            assert_eq!(
                act,
                CliAction::Run(RunConfig {
                    timeout_ms: Some(12_000),
                    memory_limit_mb: None,
                    cpu_rate_pct: None,
                    cwd: None,
                    no_reparse_cwd: true,
                    check_dirs: vec![PathBuf::from("dir_a"), PathBuf::from("dir_b")],
                    sanitize_env: false,
                    clean_env: true,
                    scrub_secrets: false,
                    keep_env: expected_keep,
                    restricted_token: false,
                    low_integrity: false,
                    ui_restrictions: false,
                    max_processes: None,
                    max_output_bytes: None,
                    no_net: false,
                    no_loopback: false,
                    normal_priority: false,
                    io_low: false,
                    pipe_grace_ms: DEFAULT_PIPE_GRACE_MS,
                    json: false,
                    json_receipt: Some(ReceiptTarget::Stderr),
                    command: "cmd.exe".into(),
                    args: vec!["/c".into(), "echo".into(), "ok".into()],
                })
            );

            // File receipt + `--timeout-sec=` form
            let act2 = parse_args(vec![
                "--timeout-sec=3.5".into(),
                "--json-receipt=receipt.json".into(),
                "--".into(),
                "cmd.exe".into(),
            ])
            .unwrap();
            match act2 {
                CliAction::Run(cfg) => {
                    assert_eq!(cfg.timeout_ms, Some(3500));
                    assert_eq!(
                        cfg.json_receipt,
                        Some(ReceiptTarget::File(PathBuf::from("receipt.json")))
                    );
                }
                other => panic!("expected Run, got {other:?}"),
            }

            assert!(parse_args(vec![
                "--timeout-sec".into(),
                "-2".into(),
                "--".into(),
                "cmd".into()
            ])
            .is_err());
            assert!(parse_args(vec![
                "--keep-env".into(),
                "  ".into(),
                "--".into(),
                "cmd".into()
            ])
            .is_err());
            assert!(parse_args(vec![
                "--check-dir".into(),
                "".into(),
                "--".into(),
                "cmd".into()
            ])
            .is_err());
            assert!(parse_args(vec![
                "--json-receipt".into(),
                " ".into(),
                "--".into(),
                "cmd".into()
            ])
            .is_err());
        }

        #[test]
        fn test_windows_command_line_quoting() {
            assert_eq!(quote_windows_arg("simple"), "simple");
            assert_eq!(quote_windows_arg("with space"), "\"with space\"");
            assert_eq!(quote_windows_arg("a\"b"), "\"a\\\"b\"");
            assert_eq!(
                quote_windows_arg(r"C:\dir with space\"),
                "\"C:\\dir with space\\\\\""
            );
            assert_eq!(quote_windows_arg(""), "\"\"");
        }

        #[test]
        fn test_sanitize_child_env_v02_compat() {
            let base = vec![
                ("node_options".into(), "--inspect=9229".into()),
                ("ELECTRON_RUN_AS_NODE".into(), "1".into()),
                ("HTTP_PROXY".into(), "http://127.0.0.1:8080".into()),
                ("NO_PROXY".into(), "corp.internal,localhost".into()),
                ("KEEP_ME".into(), "ok".into()),
            ];
            let keep = BTreeSet::new();
            let san = build_child_env_map(base.clone(), true, false, &keep, false, false);
            assert!(!san.map.contains_key("NODE_OPTIONS"));
            assert!(!san.map.contains_key("ELECTRON_RUN_AS_NODE"));
            assert_eq!(san.scrubbed_env_count, 2);
            assert_eq!(san.map.get("PYTHONUTF8").unwrap().1, "1");
            assert_eq!(san.map.get("PYTHONIOENCODING").unwrap().1, "utf-8");
            assert_eq!(
                san.map.get("NO_PROXY").unwrap().1,
                "corp.internal,localhost,127.0.0.1,::1"
            );
            assert_eq!(san.map.get("KEEP_ME").unwrap().1, "ok");

            let raw = build_child_env_map(base, false, false, &keep, false, false);
            assert!(raw.map.contains_key("NODE_OPTIONS"));
            assert!(raw.map.contains_key("ELECTRON_RUN_AS_NODE"));
            assert_eq!(raw.scrubbed_env_count, 0);
            assert!(!raw.map.contains_key("PYTHONUTF8"));
        }

        #[test]
        fn test_clean_env_scrubs_all_14_vars_and_respects_keep_env() {
            let mut base: Vec<(String, String)> = CLEAN_ENV_SCRUB_KEYS
                .iter()
                .enumerate()
                .map(|(idx, &k)| {
                    // Mix lowercase and uppercase to test case-insensitive Windows env scrubbing.
                    let key = if idx % 2 == 0 {
                        k.to_ascii_lowercase()
                    } else {
                        k.to_string()
                    };
                    (key, format!("secret_{idx}"))
                })
                .collect();
            base.push(("SAFE_APP_VAR".into(), "visible".into()));
            assert_eq!(CLEAN_ENV_SCRUB_KEYS.len(), 14);

            // Scrub all 14 with empty keep_env
            let empty_keep = BTreeSet::new();
            let all_scrubbed =
                build_child_env_map(base.clone(), false, true, &empty_keep, false, false);
            assert_eq!(all_scrubbed.scrubbed_env_count, 14);
            for &k in CLEAN_ENV_SCRUB_KEYS {
                assert!(!all_scrubbed.map.contains_key(k), "{k} should be scrubbed");
            }
            assert_eq!(all_scrubbed.map.get("SAFE_APP_VAR").unwrap().1, "visible");

            // Combined --clean-env + --sanitize-env must NOT double-count NODE_OPTIONS/ELECTRON_RUN_AS_NODE
            let combined = build_child_env_map(base.clone(), true, true, &empty_keep, false, false);
            assert_eq!(combined.scrubbed_env_count, 14);
            assert_eq!(combined.map.get("PYTHONUTF8").unwrap().1, "1");

            // Whitelist 2 vars via --keep-env
            let keep: BTreeSet<String> = ["GH_TOKEN".into(), "PYTHONPATH".into()]
                .into_iter()
                .collect();
            let partial = build_child_env_map(base, false, true, &keep, false, false);
            assert_eq!(partial.scrubbed_env_count, 12);
            assert!(partial.map.contains_key("GH_TOKEN"));
            assert!(partial.map.contains_key("PYTHONPATH"));
            assert!(!partial.map.contains_key("OPENAI_API_KEY"));
            assert!(!partial.map.contains_key("DEEPSEEK_API_KEY"));
            assert!(!partial.map.contains_key("AWS_SECRET_ACCESS_KEY"));
            assert!(!partial.map.contains_key("LD_PRELOAD"));
            assert!(!partial.map.contains_key("DYLD_INSERT_LIBRARIES"));
        }

        #[test]
        fn test_json_escape_and_receipt_format() {
            assert_eq!(json_escape("a\"b\\c\nd"), "\"a\\\"b\\\\c\\nd\"");
            let r = JsonReceipt {
                version: VERSION,
                exit_code: 124,
                elapsed_ms: 412.5,
                timed_out: true,
                peak_memory_mb: 18.25,
                reparse_blocked: false,
                scrubbed_env_count: 3,
                job_terminated: true,
                restricted_token: true,
                low_integrity: true,
                ui_restrictions: false,
                max_processes: Some(8),
                max_output_bytes: Some(4096),
                no_net: false,
                no_loopback: false,
                priority_class: PRIORITY_CLASS_BELOW_NORMAL,
                eco_qos: true,
                io_priority_low: true,
                memory_priority_low: true,
                stdout_bytes: 8192,
                stderr_bytes: 12,
                output_truncated: true,
            };
            let json = format_receipt_json(&r);
            assert_eq!(
                json,
                format!(
                    "{{\"version\":\"{VERSION}\",\"exit_code\":124,\"elapsed_ms\":412.50,\"timed_out\":true,\"peak_memory_mb\":18.25,\"reparse_blocked\":false,\"scrubbed_env_count\":3,\"job_terminated\":true,\"restricted_token\":true,\"low_integrity\":true,\"ui_restrictions\":false,\"max_processes\":8,\"max_output_bytes\":4096,\"no_net\":false,\"no_loopback\":false,\"priority_class\":\"below_normal\",\"eco_qos\":true,\"io_priority_low\":true,\"memory_priority_low\":true,\"stdout_bytes\":8192,\"stderr_bytes\":12,\"output_truncated\":true}}"
                )
            );
        }

        #[test]
        fn test_live_fast_command_and_sanitize_env() {
            let mut cfg = default_test_cfg(
                "cmd.exe",
                vec![
                    "/c",
                    "echo PY8=%PYTHONUTF8% IO=%PYTHONIOENCODING% NODE=%NODE_OPTIONS% ELEC=%ELECTRON_RUN_AS_NODE%",
                ],
            );
            cfg.sanitize_env = true;
            let out = run_in_job(&cfg).expect("cmd.exe run_in_job failed");
            assert_eq!(out.exit_code, 0);
            assert!(!out.timed_out);
            assert!(!out.job_terminated);
            assert!(!out.reparse_blocked);
            assert_eq!(out.remaining_active, 0);
            assert!(out.total_processes >= 1);
            assert!(out.stdout.contains("PY8=1"), "stdout={}", out.stdout);
            assert!(out.stdout.contains("IO=utf-8"), "stdout={}", out.stdout);
            let j = format_outcome_json(&out);
            assert!(j.starts_with("{\"ok\":true,"));
            assert!(j.contains(&format!("\"version\":\"{VERSION}\"")));
            assert!(j.contains("\"remaining_active\":0"));
            assert!(j.contains("\"memory_limit_mb\":null"));
            assert!(j.contains("\"cpu_rate_pct\":null"));
        }

        #[test]
        fn test_live_memory_limit_and_cpu_rate_cage() {
            let mut cfg = default_test_cfg("cmd.exe", vec!["/c", "echo caged_ok"]);
            cfg.memory_limit_mb = Some(256);
            cfg.cpu_rate_pct = Some(25);
            cfg.sanitize_env = true;
            let out = run_in_job(&cfg).expect("memory+cpu caged run_in_job failed");
            assert_eq!(out.exit_code, 0);
            assert!(!out.timed_out);
            assert_eq!(out.remaining_active, 0);
            assert!(out.total_processes >= 1);
            assert!(
                out.peak_job_memory_mb > 0.0,
                "expected peak_job_memory_mb > 0"
            );
            assert_eq!(out.memory_limit_mb, Some(256));
            assert_eq!(out.cpu_rate_pct, Some(25));
            assert!(out.stdout.contains("caged_ok"), "stdout={}", out.stdout);
            let j = format_outcome_json(&out);
            assert!(j.contains("\"memory_limit_mb\":256"), "json={j}");
            assert!(j.contains("\"cpu_rate_pct\":25"), "json={j}");
            assert!(j.contains("\"total_processes\":"), "json={j}");
            assert!(j.contains("\"peak_job_memory_mb\":"), "json={j}");
        }

        #[test]
        fn test_live_three_level_nested_tree_timeout_exit_124_zero_orphans() {
            // 3-level nested tree: L1 cmd.exe -> L2 cmd.exe -> L3 ping.exe sleeping 30s.
            let mut cfg = default_test_cfg(
                "cmd.exe",
                vec!["/d", "/c", "cmd.exe /d /c ping -n 30 127.0.0.1 >nul"],
            );
            cfg.timeout_ms = Some(3000);
            cfg.memory_limit_mb = Some(256);
            cfg.cpu_rate_pct = Some(25);
            cfg.sanitize_env = true;

            let out = run_in_job(&cfg).expect("3-level timeout job test failed");
            assert!(out.timed_out, "expected timed_out=true");
            assert!(out.reaped, "expected reaped=true");
            assert!(out.job_terminated, "expected job_terminated=true");
            assert_eq!(out.exit_code, TIMEOUT_EXIT_CODE);
            assert_eq!(out.remaining_active, 0, "must leave 0 active job processes");
            assert!(
                out.total_processes >= 3,
                "expected >=3 procs in 3-level tree, got {}",
                out.total_processes
            );
            assert!(
                out.reap_ms < 1500.0,
                "expected atomic reap <1500ms, got {}ms",
                out.reap_ms
            );
        }

        #[test]
        fn test_live_lingering_descendant_reaped_on_root_exit() {
            // Root cmd.exe spawns a detached background ping.exe and exits immediately.
            let mut cfg = default_test_cfg(
                "cmd.exe",
                vec!["/d", "/c", "start /b ping -n 20 127.0.0.1 >nul & exit /b 0"],
            );
            cfg.timeout_ms = Some(15_000);
            let out = run_in_job(&cfg).expect("lingering descendant reap test failed");
            assert!(!out.timed_out);
            assert_eq!(out.exit_code, 0);
            assert!(out.reaped, "expected lingering descendant to be reaped");
            assert!(out.job_terminated, "expected job_terminated=true");
            assert_eq!(out.remaining_active, 0, "must leave 0 orphans");
            assert!(
                out.total_processes >= 2,
                "expected >=2 processes, got {}",
                out.total_processes
            );
        }

        #[test]
        fn test_live_clean_env_and_keep_env_child_isolation() {
            let mut base: Vec<(String, String)> = env::vars().collect();
            base.push(("OPENAI_API_KEY".into(), "sk-test-scrub-me".into()));
            base.push(("DEEPSEEK_API_KEY".into(), "ds-test-scrub-me".into()));
            base.push(("GH_TOKEN".into(), "ghp-keep-me-explicit".into()));
            base.push(("NODE_OPTIONS".into(), "--max-old-space-size=1234".into()));

            let mut cfg = default_test_cfg(
                "cmd.exe",
                vec![
                    "/d",
                    "/c",
                    "if defined OPENAI_API_KEY (echo OAI=LEAK) else (echo OAI=SCRUBBED) & if defined DEEPSEEK_API_KEY (echo DS=LEAK) else (echo DS=SCRUBBED) & if defined NODE_OPTIONS (echo NO=LEAK) else (echo NO=SCRUBBED) & echo GH=[%GH_TOKEN%]",
                ],
            );
            cfg.clean_env = true;
            cfg.keep_env.insert("GH_TOKEN".into());

            let out = run_in_job_with_env(&cfg, base).expect("clean-env live test failed");
            assert_eq!(out.exit_code, 0);
            assert!(out.clean_env);
            assert!(
                out.scrubbed_env_count >= 3,
                "expected >=3 scrubbed vars, got {}",
                out.scrubbed_env_count
            );
            assert!(
                out.stdout.contains("OAI=SCRUBBED") && !out.stdout.contains("sk-test-scrub-me"),
                "OPENAI_API_KEY leaked: {}",
                out.stdout
            );
            assert!(
                out.stdout.contains("DS=SCRUBBED") && !out.stdout.contains("ds-test-scrub-me"),
                "DEEPSEEK_API_KEY leaked: {}",
                out.stdout
            );
            assert!(
                out.stdout.contains("NO=SCRUBBED") && !out.stdout.contains("max-old-space-size"),
                "NODE_OPTIONS leaked: {}",
                out.stdout
            );
            assert!(
                out.stdout.contains("GH=[ghp-keep-me-explicit]"),
                "whitelisted GH_TOKEN missing: {}",
                out.stdout
            );
        }

        #[test]
        fn test_live_no_reparse_cwd_blocks_junction_and_nested_subdir() {
            let mut sandbox = TempSandboxDir::new("reparse_cwd");
            let real_target = sandbox.root.join("real_target");
            let nested_real = real_target.join("nested_inside");
            fs::create_dir_all(&nested_real).expect("failed to create nested target");
            let junction = sandbox.create_junction("junc_escape", &real_target);
            let nested_via_junc = junction.join("nested_inside");
            assert!(nested_via_junc.is_dir());

            // 1. Direct junction CWD must fail closed with exit 126
            let mut cfg_junc = default_test_cfg("cmd.exe", vec!["/c", "echo SHOULD_NOT_RUN"]);
            cfg_junc.cwd = Some(junction.clone());
            cfg_junc.no_reparse_cwd = true;
            let err1 = run_in_job(&cfg_junc).expect_err("junction CWD must be blocked");
            assert_eq!(err1.exit_code(), REPARSE_BLOCKED_EXIT_CODE);
            assert!(err1.to_receipt().reparse_blocked);
            assert!(
                err1.message().contains("reparse"),
                "unexpected err1: {}",
                err1.message()
            );

            // 2. Nested child directory inside the junction must ALSO be caught by component walk
            let mut cfg_nested = default_test_cfg("cmd.exe", vec!["/c", "echo SHOULD_NOT_RUN"]);
            cfg_nested.cwd = Some(nested_via_junc);
            cfg_nested.no_reparse_cwd = true;
            let err2 = run_in_job(&cfg_nested).expect_err("nested junction CWD must be blocked");
            assert_eq!(err2.exit_code(), REPARSE_BLOCKED_EXIT_CODE);
            assert!(err2.to_receipt().reparse_blocked);

            // 3. Clean real directory without reparse points must succeed
            let mut cfg_clean = default_test_cfg("cmd.exe", vec!["/c", "echo clean_cwd_ok"]);
            cfg_clean.cwd = Some(nested_real);
            cfg_clean.no_reparse_cwd = true;
            let ok_out =
                run_in_job(&cfg_clean).expect("clean real dir should pass --no-reparse-cwd");
            assert_eq!(ok_out.exit_code, 0);
            assert!(!ok_out.reparse_blocked);
            assert!(ok_out.stdout.contains("clean_cwd_ok"));
        }

        #[test]
        fn test_live_check_dir_blocks_junction_with_clean_cwd() {
            let mut sandbox = TempSandboxDir::new("check_dir");
            let clean_cwd = sandbox.root.join("clean_cwd");
            let real_target = sandbox.root.join("real_target");
            fs::create_dir_all(&clean_cwd).expect("failed to create clean_cwd");
            fs::create_dir_all(&real_target).expect("failed to create real_target");
            let junction = sandbox.create_junction("extra_junc", &real_target);

            let mut cfg = default_test_cfg("cmd.exe", vec!["/c", "echo SHOULD_NOT_RUN"]);
            cfg.cwd = Some(clean_cwd);
            cfg.no_reparse_cwd = true;
            cfg.check_dirs = vec![junction];

            let err = run_in_job(&cfg).expect_err("--check-dir junction must fail closed");
            assert_eq!(err.exit_code(), REPARSE_BLOCKED_EXIT_CODE);
            assert!(err.to_receipt().reparse_blocked);
        }

        #[test]
        fn test_live_json_receipt_file_and_peak_memory_mb() {
            let sandbox = TempSandboxDir::new("receipt_ok");
            let receipt_path = sandbox.root.join("nested_out").join("receipt.json");

            let mut base: Vec<(String, String)> = env::vars().collect();
            base.push(("GEMINI_API_KEY".into(), "gm-scrub-test".into()));

            let mut cfg = default_test_cfg("cmd.exe", vec!["/c", "echo receipt_live_ok"]);
            cfg.clean_env = true;
            cfg.no_reparse_cwd = true;
            cfg.cwd = Some(sandbox.root.clone());
            cfg.json_receipt = Some(ReceiptTarget::File(receipt_path.clone()));

            let outcome = run_in_job_with_env(&cfg, base).expect("receipt run failed");
            let receipt = outcome.to_receipt();
            emit_json_receipt(cfg.json_receipt.as_ref().unwrap(), &receipt)
                .expect("emit_json_receipt failed");

            let raw = fs::read_to_string(&receipt_path).expect("failed to read receipt file");
            assert!(
                raw.contains(&format!("\"version\":\"{VERSION}\"")),
                "raw={raw}"
            );
            assert!(raw.contains("\"exit_code\":0"), "raw={raw}");
            assert!(raw.contains("\"timed_out\":false"), "raw={raw}");
            assert!(raw.contains("\"reparse_blocked\":false"), "raw={raw}");
            assert!(raw.contains("\"job_terminated\":false"), "raw={raw}");
            assert!(raw.contains("\"elapsed_ms\":"), "raw={raw}");
            assert!(raw.contains("\"peak_memory_mb\":"), "raw={raw}");
            assert!(
                receipt.peak_memory_mb > 0.0,
                "expected peak_memory_mb > 0, got {}",
                receipt.peak_memory_mb
            );
            assert!(
                receipt.scrubbed_env_count >= 1,
                "expected scrubbed_env_count >= 1"
            );
        }

        #[test]
        fn test_v040_win32_struct_sizes_and_ui_mask() {
            assert_eq!(size_of::<JobObjectBasicUiRestrictions>(), 4);
            assert_eq!(UI_RESTRICTIONS_MASK, 0x0000_00ef);
            // DISPLAYSETTINGS (0x10) is intentionally NOT part of the mask.
            assert_eq!(UI_RESTRICTIONS_MASK & 0x10, 0);
        }

        #[test]
        fn test_parse_cli_args_v040_flags() {
            let act = parse_args(
                [
                    "--restricted-token",
                    "--ui-restrictions",
                    "--max-processes",
                    "16",
                    "--",
                    "cmd.exe",
                    "/c",
                    "echo",
                ]
                .into_iter()
                .map(str::to_string),
            )
            .unwrap();
            match act {
                CliAction::Run(cfg) => {
                    assert!(cfg.restricted_token);
                    assert!(cfg.ui_restrictions);
                    assert_eq!(cfg.max_processes, Some(16));
                    assert_eq!(cfg.command, "cmd.exe");
                }
                other => panic!("expected Run, got {other:?}"),
            }
            match parse_args(
                ["--max-processes=3", "--", "cmd.exe"]
                    .into_iter()
                    .map(str::to_string),
            )
            .unwrap()
            {
                CliAction::Run(cfg) => {
                    assert_eq!(cfg.max_processes, Some(3));
                    assert!(!cfg.restricted_token && !cfg.ui_restrictions);
                }
                other => panic!("expected Run, got {other:?}"),
            }
        }

        #[test]
        fn test_parse_cli_args_v040_rejects_bad_max_processes() {
            for bad in [
                ["--max-processes", "0"],
                ["--max-processes", "abc"],
                ["--max-processes", "-1"],
            ] {
                let mut v: Vec<String> = bad.iter().map(|s| s.to_string()).collect();
                v.extend(["--".to_string(), "cmd".to_string()]);
                assert!(parse_args(v).is_err(), "expected error for {bad:?}");
            }
            assert!(parse_args(vec!["--max-processes".into()]).is_err());
            assert!(
                parse_args(vec!["--max-processes=0".into(), "--".into(), "cmd".into()]).is_err()
            );
        }

        #[test]
        fn test_restricted_token_fail_closed_on_invalid_source() {
            // A null source token must produce a clean fail-closed error, never an unrestricted token.
            let err = match restricted_token_from(null_mut()) {
                Ok(_) => panic!("CreateRestrictedToken(null) unexpectedly succeeded"),
                Err(e) => e,
            };
            assert!(err.contains("fail-closed"), "err={err}");
            assert!(err.contains("CreateRestrictedToken"), "err={err}");
        }

        #[test]
        fn test_live_ui_restrictions_job_flags_set() {
            let job = WinJob::create(&JobOptions {
                ui_restrictions: true,
                ..JobOptions::default()
            })
            .expect("job with ui restrictions");
            let class = job.query_ui_restrictions().expect("query ui restrictions");
            assert_eq!(class, UI_RESTRICTIONS_MASK, "class=0x{class:x}");
            for flag in [
                JOB_OBJECT_UILIMIT_DESKTOP,
                JOB_OBJECT_UILIMIT_READCLIPBOARD,
                JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
                JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS,
                JOB_OBJECT_UILIMIT_EXITWINDOWS,
                JOB_OBJECT_UILIMIT_GLOBALATOMS,
                JOB_OBJECT_UILIMIT_HANDLES,
            ] {
                assert_ne!(class & flag, 0, "missing flag 0x{flag:x}");
            }
            let plain = WinJob::create(&JobOptions::default()).expect("plain job");
            assert_eq!(plain.query_ui_restrictions().unwrap(), 0);
        }

        #[test]
        fn test_live_max_processes_flag_set_on_job() {
            let job = WinJob::create(&JobOptions {
                max_processes: Some(7),
                ..JobOptions::default()
            })
            .expect("job with active process limit");
            let (flags, limit) = job.query_basic_limits().expect("query limits");
            assert_ne!(
                flags & JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
                0,
                "flags=0x{flags:x}"
            );
            assert_ne!(flags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, 0);
            assert_eq!(limit, 7);
        }

        #[test]
        fn test_live_ui_restrictions_child_runs_and_receipt_reports() {
            let mut cfg = default_test_cfg("cmd.exe", vec!["/c", "echo ui_caged_ok"]);
            cfg.ui_restrictions = true;
            let out = run_in_job(&cfg).expect("ui-restricted run failed");
            assert_eq!(out.exit_code, 0);
            assert!(out.stdout.contains("ui_caged_ok"), "stdout={}", out.stdout);
            assert!(out.ui_restrictions && !out.restricted_token);
            let j = format_outcome_json(&out);
            assert!(j.contains("\"ui_restrictions\":true"), "json={j}");
            assert!(j.contains("\"restricted_token\":false"), "json={j}");
            assert!(j.contains("\"max_processes\":null"), "json={j}");
        }

        #[test]
        fn test_live_restricted_token_real_non_elevated_spawn_strips_privileges() {
            let mut cfg = default_test_cfg("whoami.exe", vec!["/priv"]);
            cfg.restricted_token = true;
            let out = run_in_job(&cfg).expect("restricted-token spawn failed");
            assert_eq!(
                out.exit_code, 0,
                "stdout={} stderr={}",
                out.stdout, out.stderr
            );
            assert!(out.restricted_token);
            assert_eq!(out.remaining_active, 0);
            for gone in [
                "SeShutdownPrivilege",
                "SeTimeZonePrivilege",
                "SeIncreaseWorkingSetPrivilege",
                "SeDebugPrivilege",
                "SeBackupPrivilege",
            ] {
                assert!(
                    !out.stdout.contains(gone),
                    "{gone} still present: {}",
                    out.stdout
                );
            }
            assert!(
                out.stdout.contains("SeChangeNotifyPrivilege"),
                "stdout={}",
                out.stdout
            );
            let j = format_outcome_json(&out);
            assert!(j.contains("\"restricted_token\":true"), "json={j}");
        }

        #[test]
        fn test_live_restricted_token_with_job_caps_and_timeout_reaps_tree() {
            let mut cfg = default_test_cfg("cmd.exe", vec!["/c", "ping -n 30 127.0.0.1 >nul"]);
            cfg.restricted_token = true;
            cfg.ui_restrictions = true;
            cfg.memory_limit_mb = Some(512);
            cfg.timeout_ms = Some(600);
            let out = run_in_job(&cfg).expect("restricted+caged run failed");
            assert!(out.timed_out);
            assert_eq!(out.exit_code, TIMEOUT_EXIT_CODE);
            assert_eq!(
                out.remaining_active, 0,
                "orphans left under restricted token"
            );
        }

        #[test]
        fn test_live_max_processes_one_blocks_nested_child_spawn() {
            let mut cfg = default_test_cfg(
                "cmd.exe",
                vec!["/d", "/c", "echo ROOT_OK&cmd.exe /d /c echo NESTED_OK"],
            );
            cfg.max_processes = Some(1);
            let out = run_in_job(&cfg).expect("max-processes=1 run failed");
            assert!(out.stdout.contains("ROOT_OK"), "stdout={}", out.stdout);
            assert!(
                !out.stdout.contains("NESTED_OK"),
                "nested child escaped ActiveProcessLimit=1: stdout={} stderr={}",
                out.stdout,
                out.stderr
            );
            assert_eq!(out.max_processes, Some(1));
            assert_eq!(out.remaining_active, 0);
        }

        #[test]
        fn test_live_max_processes_generous_limit_allows_nested_child() {
            let mut cfg = default_test_cfg(
                "cmd.exe",
                vec!["/d", "/c", "echo ROOT_OK&cmd.exe /d /c echo NESTED_OK"],
            );
            cfg.max_processes = Some(8);
            let out = run_in_job(&cfg).expect("max-processes=8 run failed");
            assert_eq!(out.exit_code, 0, "stderr={}", out.stderr);
            assert!(out.stdout.contains("NESTED_OK"), "stdout={}", out.stdout);
            assert!(out.total_processes >= 2, "total={}", out.total_processes);
        }

        #[test]
        fn test_live_json_receipt_v040_fields() {
            let sandbox = TempSandboxDir::new("receipt_v040");
            let receipt_path = sandbox.root.join("receipt_v040.json");
            let mut cfg = default_test_cfg("cmd.exe", vec!["/c", "echo v040_receipt"]);
            cfg.restricted_token = true;
            cfg.ui_restrictions = true;
            cfg.max_processes = Some(4);
            cfg.json_receipt = Some(ReceiptTarget::File(receipt_path.clone()));
            let out = run_in_job(&cfg).expect("v040 receipt run failed");
            emit_json_receipt(cfg.json_receipt.as_ref().unwrap(), &out.to_receipt())
                .expect("emit receipt");
            let raw = fs::read_to_string(&receipt_path).expect("read receipt");
            assert!(
                raw.contains(&format!("\"version\":\"{VERSION}\"")),
                "raw={raw}"
            );
            assert!(raw.contains("\"restricted_token\":true"), "raw={raw}");
            assert!(raw.contains("\"ui_restrictions\":true"), "raw={raw}");
            assert!(raw.contains("\"max_processes\":4"), "raw={raw}");
            assert!(raw.contains("\"exit_code\":0"), "raw={raw}");
            // Error-path receipts also stamp the requested cage flags.
            let err_receipt = RunError::Failed {
                message: "x".into(),
                elapsed_ms: 1.0,
                scrubbed_env_count: 0,
            }
            .to_receipt()
            .with_cfg(&cfg);
            let ej = format_receipt_json(&err_receipt);
            assert!(ej.contains("\"restricted_token\":true"), "ej={ej}");
            assert!(ej.contains("\"max_processes\":4"), "ej={ej}");
        }

        #[test]
        fn test_live_reparse_blocked_emits_json_receipt() {
            let mut sandbox = TempSandboxDir::new("receipt_reparse");
            let real_target = sandbox.root.join("target_dir");
            fs::create_dir_all(&real_target).expect("failed to create target_dir");
            let junction = sandbox.create_junction("blocked_junc", &real_target);
            let receipt_path = sandbox.root.join("blocked_receipt.json");

            let mut cfg = default_test_cfg("cmd.exe", vec!["/c", "echo NOPE"]);
            cfg.cwd = Some(junction);
            cfg.no_reparse_cwd = true;
            cfg.json_receipt = Some(ReceiptTarget::File(receipt_path.clone()));

            let err = run_in_job(&cfg).expect_err("expected reparse block");
            let receipt = err.to_receipt();
            emit_json_receipt(cfg.json_receipt.as_ref().unwrap(), &receipt)
                .expect("emit_json_receipt failed");

            let raw = fs::read_to_string(&receipt_path).expect("failed to read blocked receipt");
            assert!(
                raw.contains(&format!("\"version\":\"{VERSION}\"")),
                "raw={raw}"
            );
            assert!(raw.contains("\"exit_code\":126"), "raw={raw}");
            assert!(raw.contains("\"reparse_blocked\":true"), "raw={raw}");
            assert!(raw.contains("\"timed_out\":false"), "raw={raw}");
            assert!(raw.contains("\"job_terminated\":false"), "raw={raw}");
            assert!(raw.contains("\"peak_memory_mb\":0.00"), "raw={raw}");
        }

        #[test]
        fn test_parse_cli_args_v050_no_net_flags() {
            // Default --no-net allows loopback (no_loopback=false)
            match parse_args(vec!["--no-net".into(), "--".into(), "cmd.exe".into()]).unwrap() {
                CliAction::Run(cfg) => {
                    assert!(cfg.no_net);
                    assert!(!cfg.no_loopback);
                }
                other => panic!("expected Run, got {other:?}"),
            }
            // Explicit --allow-loopback keeps no_loopback=false
            match parse_args(vec![
                "--no-net".into(),
                "--allow-loopback".into(),
                "--".into(),
                "cmd.exe".into(),
            ])
            .unwrap()
            {
                CliAction::Run(cfg) => {
                    assert!(cfg.no_net);
                    assert!(!cfg.no_loopback);
                }
                other => panic!("expected Run, got {other:?}"),
            }
            // --no-net --no-loopback (in either order) sets both true
            match parse_args(vec![
                "--no-loopback".into(),
                "--no-net".into(),
                "--".into(),
                "cmd.exe".into(),
            ])
            .unwrap()
            {
                CliAction::Run(cfg) => {
                    assert!(cfg.no_net);
                    assert!(cfg.no_loopback);
                }
                other => panic!("expected Run, got {other:?}"),
            }
            // Last loopback flag wins: --no-net --no-loopback --allow-loopback -> no_loopback=false
            match parse_args(vec![
                "--no-net".into(),
                "--no-loopback".into(),
                "--allow-loopback".into(),
                "--".into(),
                "cmd.exe".into(),
            ])
            .unwrap()
            {
                CliAction::Run(cfg) => {
                    assert!(cfg.no_net);
                    assert!(!cfg.no_loopback);
                }
                other => panic!("expected Run, got {other:?}"),
            }
            // --no-loopback without --no-net fails closed
            let err = parse_args(vec!["--no-loopback".into(), "--".into(), "cmd.exe".into()])
                .expect_err("--no-loopback without --no-net must fail");
            assert!(err.contains("--no-net"), "unexpected err: {err}");
        }

        #[test]
        fn test_no_net_env_blackhole_and_loopback_modes() {
            let base = vec![
                ("http_proxy".into(), "http://10.0.0.1:7890".into()),
                ("https_proxy".into(), "http://10.0.0.1:7890".into()),
                ("all_proxy".into(), "socks5://10.0.0.1:7891".into()),
                ("no_proxy".into(), "corp.internal,10.0.0.0/8".into()),
                ("SAFE_VAR".into(), "kept".into()),
            ];
            let keep = BTreeSet::new();

            // 1. --no-net with default loopback allowed (+ --sanitize-env)
            let res_allow = build_child_env_map(base.clone(), true, false, &keep, true, false);
            assert_eq!(
                res_allow.map.get("HTTP_PROXY").unwrap().1,
                NO_NET_HTTP_PROXY
            );
            assert_eq!(
                res_allow.map.get("HTTPS_PROXY").unwrap().1,
                NO_NET_HTTP_PROXY
            );
            assert_eq!(res_allow.map.get("ALL_PROXY").unwrap().1, NO_NET_ALL_PROXY);
            assert_eq!(
                res_allow.map.get("NO_PROXY").unwrap().1,
                NO_NET_LOOPBACK_NO_PROXY
            );
            assert_eq!(res_allow.map.get("AGENT_OS_NO_NET").unwrap().1, "1");
            assert_eq!(res_allow.map.get("PIP_NO_INDEX").unwrap().1, "1");
            assert_eq!(res_allow.map.get("NPM_CONFIG_OFFLINE").unwrap().1, "true");
            assert_eq!(res_allow.map.get("CARGO_NET_OFFLINE").unwrap().1, "true");
            assert_eq!(res_allow.map.get("SAFE_VAR").unwrap().1, "kept");

            // 2. --no-net --no-loopback WITH --sanitize-env: sanitize MUST NOT re-add localhost to NO_PROXY
            let res_black = build_child_env_map(base, true, false, &keep, true, true);
            assert_eq!(
                res_black.map.get("HTTP_PROXY").unwrap().1,
                NO_NET_HTTP_PROXY
            );
            assert_eq!(
                res_black.map.get("HTTPS_PROXY").unwrap().1,
                NO_NET_HTTP_PROXY
            );
            assert_eq!(res_black.map.get("ALL_PROXY").unwrap().1, NO_NET_ALL_PROXY);
            assert_eq!(res_black.map.get("NO_PROXY").unwrap().1, "");
            assert_eq!(res_black.map.get("AGENT_OS_NO_NET").unwrap().1, "1");
            assert_eq!(res_black.map.get("PIP_NO_INDEX").unwrap().1, "1");
            assert_eq!(res_black.map.get("NPM_CONFIG_OFFLINE").unwrap().1, "true");
            assert_eq!(res_black.map.get("CARGO_NET_OFFLINE").unwrap().1, "true");
        }

        #[test]
        fn test_live_no_net_child_env_isolation() {
            let mut base: Vec<(String, String)> = env::vars().collect();
            base.push(("http_proxy".into(), "http://10.1.2.3:8080".into()));
            base.push(("https_proxy".into(), "http://10.1.2.3:8080".into()));
            base.push(("all_proxy".into(), "socks5://10.1.2.3:1080".into()));

            let mut cfg = default_test_cfg(
                "cmd.exe",
                vec![
                    "/d",
                    "/c",
                    "echo HP=%HTTP_PROXY% LP=%http_proxy% SP=%HTTPS_PROXY% AP=%ALL_PROXY% NP=%NO_PROXY% NN=%AGENT_OS_NO_NET% PIP=%PIP_NO_INDEX% NPM=%NPM_CONFIG_OFFLINE% CRG=%CARGO_NET_OFFLINE%",
                ],
            );
            cfg.no_net = true;
            let out = run_in_job_with_env(&cfg, base).expect("live --no-net test failed");
            assert_eq!(out.exit_code, 0, "stderr={}", out.stderr);
            assert!(out.no_net);
            assert!(!out.no_loopback);
            assert!(
                out.stdout.contains("HP=http://127.0.0.1:9"),
                "stdout={}",
                out.stdout
            );
            assert!(
                out.stdout.contains("LP=http://127.0.0.1:9"),
                "stdout={}",
                out.stdout
            );
            assert!(
                out.stdout.contains("SP=http://127.0.0.1:9"),
                "stdout={}",
                out.stdout
            );
            assert!(
                out.stdout.contains("AP=socks5://127.0.0.1:9"),
                "stdout={}",
                out.stdout
            );
            assert!(
                out.stdout.contains("NP=127.0.0.1,localhost"),
                "stdout={}",
                out.stdout
            );
            assert!(out.stdout.contains("NN=1"), "stdout={}", out.stdout);
            assert!(out.stdout.contains("PIP=1"), "stdout={}", out.stdout);
            assert!(out.stdout.contains("NPM=true"), "stdout={}", out.stdout);
            assert!(out.stdout.contains("CRG=true"), "stdout={}", out.stdout);
            assert!(
                !out.stdout.contains("10.1.2.3"),
                "inherited proxy leaked: {}",
                out.stdout
            );
        }

        #[test]
        fn test_live_no_net_no_loopback_clears_no_proxy() {
            let mut base: Vec<(String, String)> = env::vars().collect();
            base.push(("NO_PROXY".into(), "127.0.0.1,localhost,corp.local".into()));

            let mut cfg = default_test_cfg(
                "cmd.exe",
                vec![
                    "/d",
                    "/c",
                    "if defined NO_PROXY (echo NP=SET:%NO_PROXY%) else (echo NP=EMPTY) & echo HP=%HTTP_PROXY% NN=%AGENT_OS_NO_NET%",
                ],
            );
            cfg.sanitize_env = true;
            cfg.no_net = true;
            cfg.no_loopback = true;
            let out = run_in_job_with_env(&cfg, base).expect("live --no-net --no-loopback failed");
            assert_eq!(out.exit_code, 0, "stderr={}", out.stderr);
            assert!(out.no_net);
            assert!(out.no_loopback);
            assert!(
                out.stdout.contains("HP=http://127.0.0.1:9"),
                "stdout={}",
                out.stdout
            );
            assert!(
                out.stdout.contains("NP=EMPTY"),
                "NO_PROXY must be empty: {}",
                out.stdout
            );
            assert!(
                !out.stdout.contains("corp.local"),
                "inherited NO_PROXY leaked: {}",
                out.stdout
            );
            assert!(out.stdout.contains("NN=1"), "stdout={}", out.stdout);
        }

        #[test]
        fn test_live_no_net_curl_blackhole_fail_closed() {
            let curl_path = resolve_executable("curl.exe");
            assert!(curl_path.is_file(), "expected Windows inbox curl.exe");
            let mut cfg = default_test_cfg(
                "curl.exe",
                vec!["-v", "-sS", "--max-time", "3", "http://example.com"],
            );
            cfg.no_net = true;
            let out = run_in_job(&cfg).expect("curl --no-net run failed");
            assert_ne!(out.exit_code, 0, "external HTTP must fail under --no-net");
            assert!(
                out.stderr.contains("127.0.0.1") && out.stderr.contains('9'),
                "expected proxy blackhole 127.0.0.1:9 in curl stderr, got: {}",
                out.stderr
            );
        }

        #[test]
        fn test_live_json_receipt_v050_no_net_fields() {
            let sandbox = TempSandboxDir::new("receipt_v050");
            let receipt_path = sandbox.root.join("receipt_v050.json");
            let mut cfg = default_test_cfg("cmd.exe", vec!["/c", "echo v050_ok"]);
            cfg.no_net = true;
            cfg.no_loopback = true;
            cfg.json_receipt = Some(ReceiptTarget::File(receipt_path.clone()));
            let out = run_in_job(&cfg).expect("v050 receipt run failed");
            emit_json_receipt(cfg.json_receipt.as_ref().unwrap(), &out.to_receipt())
                .expect("emit receipt");
            let raw = fs::read_to_string(&receipt_path).expect("read receipt");
            assert!(
                raw.contains(&format!("\"version\":\"{VERSION}\"")),
                "raw={raw}"
            );
            assert!(
                raw.contains("\"max_processes\":null,\"max_output_bytes\":null,\"no_net\":true,\"no_loopback\":true"),
                "raw={raw}"
            );
            let oj = format_outcome_json(&out);
            assert!(
                oj.contains("\"no_net\":true,\"no_loopback\":true"),
                "oj={oj}"
            );
            // Error-path receipt stamps no_net & no_loopback too
            let err_r = RunError::Failed {
                message: "boom".into(),
                elapsed_ms: 1.0,
                scrubbed_env_count: 0,
            }
            .to_receipt()
            .with_cfg(&cfg);
            let ej = format_receipt_json(&err_r);
            assert!(
                ej.contains("\"no_net\":true,\"no_loopback\":true"),
                "ej={ej}"
            );
        }

        #[test]
        fn test_parse_cli_args_v060_low_integrity_and_max_output() {
            let act = parse_args(vec![
                "--low-integrity".into(),
                "--max-output-bytes".into(),
                "4096".into(),
                "--".into(),
                "cmd.exe".into(),
                "/c".into(),
                "echo".into(),
                "ok".into(),
            ])
            .unwrap();
            match act {
                CliAction::Run(cfg) => {
                    assert!(cfg.low_integrity);
                    assert!(!cfg.restricted_token);
                    assert_eq!(cfg.max_output_bytes, Some(4096));
                }
                other => panic!("expected Run, got {other:?}"),
            }

            let act2 = parse_args(vec![
                "--restricted-token".into(),
                "--low-integrity".into(),
                "--max-output-bytes=2048".into(),
                "--".into(),
                "cmd.exe".into(),
            ])
            .unwrap();
            match act2 {
                CliAction::Run(cfg) => {
                    assert!(cfg.restricted_token);
                    assert!(cfg.low_integrity);
                    assert_eq!(cfg.max_output_bytes, Some(2048));
                }
                other => panic!("expected Run, got {other:?}"),
            }

            for bad in ["0", "-1", "notanumber", ""] {
                assert!(
                    parse_args(vec![
                        "--max-output-bytes".into(),
                        bad.into(),
                        "--".into(),
                        "cmd".into(),
                    ])
                    .is_err(),
                    "expected --max-output-bytes {bad} to fail"
                );
            }
            assert!(parse_args(vec!["--max-output-bytes".into()]).is_err());
        }

        #[test]
        fn test_low_integrity_fail_closed_on_invalid_token() {
            let err_dup = match duplicate_primary_token(null_mut()) {
                Ok(_) => panic!("duplicate_primary_token(null) must fail closed"),
                Err(e) => e,
            };
            assert!(
                err_dup.contains("--low-integrity fail-closed"),
                "err={err_dup}"
            );

            let err_ic = set_token_low_integrity(null_mut())
                .expect_err("set_token_low_integrity(null) must fail closed");
            assert!(
                err_ic.contains("--low-integrity fail-closed"),
                "err={err_ic}"
            );
        }

        #[test]
        fn test_pipe_drain_forward_and_capture_caps() {
            // 1. Exact boundary (total == cap): NOT truncated.
            let chunks1 = [b"hello".as_slice(), b"world".as_slice()];
            let mut idx1 = 0usize;
            let mut fwd1: Vec<u8> = Vec::new();
            let (tot1, trunc1) = drain_stream(
                |buf| {
                    if idx1 >= chunks1.len() {
                        return 0;
                    }
                    let c = chunks1[idx1];
                    idx1 += 1;
                    buf[..c.len()].copy_from_slice(c);
                    c.len()
                },
                Some(&mut fwd1),
                None,
                Some(10),
            );
            assert_eq!(tot1, 10);
            assert!(!trunc1);
            assert_eq!(fwd1, b"helloworld");

            // 2. Multi-chunk crossing cap (total > cap): forwards exact cap, drains rest.
            let chunks2 = [
                b"123456".as_slice(),
                b"7890abcd".as_slice(),
                b"efgh".as_slice(),
            ];
            let mut idx2 = 0usize;
            let mut fwd2: Vec<u8> = Vec::new();
            let (tot2, trunc2) = drain_stream(
                |buf| {
                    if idx2 >= chunks2.len() {
                        return 0;
                    }
                    let c = chunks2[idx2];
                    idx2 += 1;
                    buf[..c.len()].copy_from_slice(c);
                    c.len()
                },
                Some(&mut fwd2),
                None,
                Some(8),
            );
            assert_eq!(tot2, 18);
            assert!(trunc2);
            assert_eq!(fwd2, b"12345678");

            // 3. Capture mode with cap = 5.
            let chunks3 = [b"abcdefghij".as_slice()];
            let mut idx3 = 0usize;
            let mut cap3: Vec<u8> = Vec::new();
            let (tot3, trunc3) = drain_stream::<_, io::Sink>(
                |buf| {
                    if idx3 >= chunks3.len() {
                        return 0;
                    }
                    let c = chunks3[idx3];
                    idx3 += 1;
                    buf[..c.len()].copy_from_slice(c);
                    c.len()
                },
                None,
                Some(&mut cap3),
                Some(5),
            );
            assert_eq!(tot3, 10);
            assert!(trunc3);
            assert_eq!(cap3, b"abcde");
        }

        #[test]
        fn test_live_low_integrity_benign_child_succeeds() {
            let mut cfg = default_test_cfg("cmd.exe", vec!["/d", "/c", "echo low_ic_ok"]);
            cfg.low_integrity = true;
            let out = run_in_job(&cfg).expect("benign --low-integrity run failed");
            assert_eq!(out.exit_code, 0, "stderr={}", out.stderr);
            assert!(out.low_integrity);
            assert!(!out.restricted_token);
            assert_eq!(out.remaining_active, 0);
            assert!(out.stdout.contains("low_ic_ok"), "stdout={}", out.stdout);
        }

        #[test]
        fn test_live_low_integrity_blocks_medium_integrity_write() {
            let sandbox = TempSandboxDir::new("low_ic_write_guard");
            let control_file = sandbox.root.join("medium_control.txt");
            let escape_file = sandbox.root.join("low_ic_escape.txt");

            // Positive control: normal Medium-Integrity child CAN write into sandbox.root.
            let mut med_cfg =
                default_test_cfg("cmd.exe", vec!["/d", "/c", "echo ok > medium_control.txt"]);
            med_cfg.cwd = Some(sandbox.root.clone());
            let med_out = run_in_job(&med_cfg).expect("medium control run failed");
            assert_eq!(med_out.exit_code, 0, "stderr={}", med_out.stderr);
            assert!(control_file.is_file(), "medium control write must succeed");

            // Adversarial probe: Low-Integrity child MUST be kernel-denied writing to Medium dir.
            let mut low_cfg = default_test_cfg(
                "cmd.exe",
                vec!["/d", "/c", "echo pwned > low_ic_escape.txt"],
            );
            low_cfg.cwd = Some(sandbox.root.clone());
            low_cfg.low_integrity = true;
            let low_out = run_in_job(&low_cfg).expect("low-integrity probe run failed");
            assert_ne!(
                low_out.exit_code, 0,
                "Low-Integrity write into Medium directory MUST be kernel-denied"
            );
            assert!(
                !escape_file.exists(),
                "escape file must NOT exist after Low-Integrity write denial"
            );
            assert!(
                !low_out.stderr.trim().is_empty(),
                "expected kernel denial stderr from cmd.exe"
            );
        }

        #[test]
        fn test_live_restricted_token_plus_low_integrity_blocks_write() {
            let sandbox = TempSandboxDir::new("rt_plus_low_ic");
            let escape_file = sandbox.root.join("combo_escape.txt");

            // Benign execution succeeds under combined --restricted-token + --low-integrity.
            let mut benign = default_test_cfg("cmd.exe", vec!["/d", "/c", "echo combo_ic_ok"]);
            benign.restricted_token = true;
            benign.low_integrity = true;
            let benign_out = run_in_job(&benign).expect("combined benign run failed");
            assert_eq!(benign_out.exit_code, 0, "stderr={}", benign_out.stderr);
            assert!(benign_out.restricted_token);
            assert!(benign_out.low_integrity);
            assert!(
                benign_out.stdout.contains("combo_ic_ok"),
                "stdout={}",
                benign_out.stdout
            );

            // Write attempt into Medium directory is kernel-denied.
            let mut probe =
                default_test_cfg("cmd.exe", vec!["/d", "/c", "echo pwned > combo_escape.txt"]);
            probe.cwd = Some(sandbox.root.clone());
            probe.restricted_token = true;
            probe.low_integrity = true;
            let probe_out = run_in_job(&probe).expect("combined write probe failed");
            assert_ne!(
                probe_out.exit_code, 0,
                "combined write probe must be denied"
            );
            assert!(!escape_file.exists(), "combo_escape.txt must NOT exist");
        }

        #[test]
        fn test_live_max_output_bytes_untruncated_pass() {
            let mut cfg = default_test_cfg("cmd.exe", vec!["/d", "/c", "echo small_output_ok"]);
            cfg.max_output_bytes = Some(4096);
            let out = run_in_job(&cfg).expect("untruncated max_output_bytes run failed");
            assert_eq!(out.exit_code, 0, "stderr={}", out.stderr);
            assert_eq!(out.max_output_bytes, Some(4096));
            assert!(!out.output_truncated);
            assert!(out.stdout_bytes > 0 && out.stdout_bytes <= 4096);
            assert_eq!(out.stderr_bytes, 0);
            assert!(
                out.stdout.contains("small_output_ok"),
                "stdout={}",
                out.stdout
            );
        }

        #[test]
        fn test_live_max_output_bytes_truncates_stdout_bomb_without_deadlock() {
            // Emit ~80 KB (> Windows pipe buffer) in 400 fast iterations to prove concurrent
            // draining never deadlocks even under heavy CPU contention.
            let payload = "A".repeat(200);
            let cmd = format!("for /L %i in (1,1,400) do @echo {payload}");
            let mut cfg = default_test_cfg("cmd.exe", vec!["/d", "/c", &cmd]);
            cfg.timeout_ms = Some(10_000);
            cfg.max_output_bytes = Some(128);
            let out = run_in_job(&cfg).expect("stdout bomb run failed");
            assert_eq!(
                out.exit_code, 0,
                "child must exit cleanly without pipe deadlock"
            );
            assert!(!out.timed_out);
            assert!(out.output_truncated, "expected output_truncated=true");
            assert_eq!(out.max_output_bytes, Some(128));
            assert_eq!(
                out.stdout.len(),
                128,
                "captured stdout must be strictly capped at 128 bytes"
            );
            assert!(
                out.stdout_bytes > 70_000,
                "expected total emitted stdout_bytes > 70000, got {}",
                out.stdout_bytes
            );
            assert_eq!(out.stderr_bytes, 0);
        }

        #[test]
        fn test_live_max_output_bytes_truncates_stderr_independently() {
            // Emit large stderr + small stdout to verify per-stream cap does not starve either stream.
            let mut cfg = default_test_cfg(
                "cmd.exe",
                vec![
                    "/d",
                    "/c",
                    "echo stdout_survived & for /L %i in (1,1,300) do @echo EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE 1>&2",
                ],
            );
            cfg.timeout_ms = Some(10_000);
            cfg.max_output_bytes = Some(64);
            let out = run_in_job(&cfg).expect("stderr bomb run failed");
            assert_eq!(out.exit_code, 0, "child must exit cleanly");
            assert!(out.output_truncated);
            assert!(
                out.stdout.contains("stdout_survived"),
                "stdout={}",
                out.stdout
            );
            assert!(out.stdout_bytes < 64, "stdout_bytes={}", out.stdout_bytes);
            assert_eq!(
                out.stderr.len(),
                64,
                "stderr must be strictly capped at 64 bytes"
            );
            assert!(
                out.stderr_bytes > 10_000,
                "expected stderr_bytes > 10000, got {}",
                out.stderr_bytes
            );
        }

        #[test]
        fn test_live_json_receipt_v060_fields() {
            let sandbox = TempSandboxDir::new("receipt_v060");
            let receipt_path = sandbox.root.join("receipt_v060.json");
            let mut cfg = default_test_cfg(
                "cmd.exe",
                vec![
                    "/d",
                    "/c",
                    "for /L %i in (1,1,100) do @echo BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
                ],
            );
            cfg.low_integrity = true;
            cfg.max_output_bytes = Some(100);
            cfg.json_receipt = Some(ReceiptTarget::File(receipt_path.clone()));
            let out = run_in_job(&cfg).expect("v060 receipt run failed");
            emit_json_receipt(cfg.json_receipt.as_ref().unwrap(), &out.to_receipt())
                .expect("emit receipt");

            let raw = fs::read_to_string(&receipt_path).expect("read receipt");
            assert!(
                raw.contains(&format!("\"version\":\"{VERSION}\"")),
                "raw={raw}"
            );
            assert!(raw.contains("\"low_integrity\":true"), "raw={raw}");
            assert!(raw.contains("\"max_output_bytes\":100"), "raw={raw}");
            assert!(raw.contains("\"output_truncated\":true"), "raw={raw}");
            assert!(
                raw.contains(&format!("\"stdout_bytes\":{}", out.stdout_bytes)),
                "raw={raw}"
            );
            assert!(raw.contains("\"stderr_bytes\":0"), "raw={raw}");

            let oj = format_outcome_json(&out);
            assert!(oj.contains("\"low_integrity\":true"), "oj={oj}");
            assert!(oj.contains("\"max_output_bytes\":100"), "oj={oj}");
            assert!(oj.contains("\"output_truncated\":true"), "oj={oj}");

            let err_r = RunError::Failed {
                message: "v060_err".into(),
                elapsed_ms: 1.0,
                scrubbed_env_count: 0,
            }
            .to_receipt()
            .with_cfg(&cfg);
            let ej = format_receipt_json(&err_r);
            assert!(ej.contains("\"low_integrity\":true"), "ej={ej}");
            assert!(ej.contains("\"max_output_bytes\":100"), "ej={ej}");
            assert!(ej.contains("\"output_truncated\":false}"), "ej={ej}");
        }

        #[test]
        fn test_v060_rfc008_parse_normal_priority_and_thread_cap_helper() {
            match parse_args(vec![
                "--".into(),
                "cmd.exe".into(),
                "/c".into(),
                "echo".into(),
            ])
            .unwrap()
            {
                CliAction::Run(cfg) => assert!(!cfg.normal_priority),
                other => panic!("unexpected {other:?}"),
            }
            match parse_args(vec![
                "--normal-priority".into(),
                "--".into(),
                "cmd.exe".into(),
                "/c".into(),
                "echo".into(),
            ])
            .unwrap()
            {
                CliAction::Run(cfg) => assert!(cfg.normal_priority),
                other => panic!("unexpected {other:?}"),
            }

            // Missing or >6 gets capped to 6; valid <=6 is preserved.
            let mut m = BTreeMap::new();
            m.insert(
                "CARGO_BUILD_JOBS".into(),
                ("CARGO_BUILD_JOBS".into(), "16".into()),
            );
            apply_smooth_thread_caps(&mut m);
            assert_eq!(m.get("CARGO_BUILD_JOBS").unwrap().1, "6");
            assert_eq!(m.get("RAYON_NUM_THREADS").unwrap().1, "6");

            let mut m2 = BTreeMap::new();
            m2.insert(
                "CARGO_BUILD_JOBS".into(),
                ("CARGO_BUILD_JOBS".into(), "2".into()),
            );
            m2.insert(
                "RAYON_NUM_THREADS".into(),
                ("RAYON_NUM_THREADS".into(), "4".into()),
            );
            apply_smooth_thread_caps(&mut m2);
            assert_eq!(m2.get("CARGO_BUILD_JOBS").unwrap().1, "2");
            assert_eq!(m2.get("RAYON_NUM_THREADS").unwrap().1, "4");
        }

        #[test]
        fn test_v060_rfc008_live_default_below_normal_eco_qos_and_thread_caps() {
            let mut cfg = default_test_cfg(
                "cmd.exe",
                vec![
                    "/d",
                    "/c",
                    "echo CBJ=%CARGO_BUILD_JOBS% RNT=%RAYON_NUM_THREADS%",
                ],
            );
            cfg.normal_priority = false;
            cfg.timeout_ms = Some(30_000);
            let mut base: Vec<(String, String)> = env::vars()
                .filter(|(k, _)| {
                    !k.eq_ignore_ascii_case("CARGO_BUILD_JOBS")
                        && !k.eq_ignore_ascii_case("RAYON_NUM_THREADS")
                })
                .collect();
            base.push(("CARGO_BUILD_JOBS".into(), "16".into()));
            let out = run_in_job_with_env(&cfg, base).expect("default smooth run should succeed");
            assert_eq!(out.exit_code, 0);
            assert_eq!(out.priority_class, PRIORITY_CLASS_BELOW_NORMAL);
            assert!(out.stdout.contains("CBJ=6"), "stdout={}", out.stdout);
            assert!(out.stdout.contains("RNT=6"), "stdout={}", out.stdout);
            let rj = format_receipt_json(&out.to_receipt());
            assert!(
                rj.contains("\"priority_class\":\"below_normal\""),
                "rj={rj}"
            );
            assert!(rj.contains("\"eco_qos\":"), "rj={rj}");
        }

        #[test]
        fn test_v060_rfc008_live_normal_priority_opt_out_and_preserves_low_cap() {
            // 1. --normal-priority skips EcoQoS and sets priority_class="normal"
            let mut cfg_norm =
                default_test_cfg("cmd.exe", vec!["/d", "/c", "echo CBJ=%CARGO_BUILD_JOBS%"]);
            cfg_norm.normal_priority = true;
            let mut base_hi: Vec<(String, String)> = env::vars()
                .filter(|(k, _)| !k.eq_ignore_ascii_case("CARGO_BUILD_JOBS"))
                .collect();
            base_hi.push(("CARGO_BUILD_JOBS".into(), "12".into()));
            let out_norm = run_in_job_with_env(&cfg_norm, base_hi)
                .expect("normal-priority run should succeed");
            assert_eq!(out_norm.exit_code, 0);
            assert_eq!(out_norm.priority_class, PRIORITY_CLASS_NORMAL);
            assert!(!out_norm.eco_qos);
            assert!(
                out_norm.stdout.contains("CBJ=12"),
                "stdout={}",
                out_norm.stdout
            );

            // 2. Default smooth mode preserves caller CARGO_BUILD_JOBS=2
            let mut cfg_def =
                default_test_cfg("cmd.exe", vec!["/d", "/c", "echo CBJ=%CARGO_BUILD_JOBS%"]);
            cfg_def.normal_priority = false;
            cfg_def.timeout_ms = Some(30_000);
            let mut base_lo: Vec<(String, String)> = env::vars()
                .filter(|(k, _)| !k.eq_ignore_ascii_case("CARGO_BUILD_JOBS"))
                .collect();
            base_lo.push(("CARGO_BUILD_JOBS".into(), "2".into()));
            let out_lo = run_in_job_with_env(&cfg_def, base_lo)
                .expect("default smooth low-cap run should succeed");
            assert_eq!(out_lo.exit_code, 0);
            assert_eq!(out_lo.priority_class, PRIORITY_CLASS_BELOW_NORMAL);
            assert!(out_lo.stdout.contains("CBJ=2"), "stdout={}", out_lo.stdout);
        }

        #[test]
        fn rfc014_scrub_secrets_strips_deepseek_and_provider_keys_in_child() {
            let mut keep = BTreeSet::new();
            keep.insert("ALLOW_KEY".into());
            let base = vec![
                ("PATH".into(), r"C:\Windows\System32".into()),
                ("DEEPSEEK_API_KEY".into(), "sk-ds-test".into()),
                ("NEBIUS_API_KEY".into(), "sk-neb-test".into()),
                ("AZURE_CLIENT_SECRET".into(), "sec-test".into()),
                ("GH_TOKEN".into(), "gho-test".into()),
                ("ALLOW_KEY".into(), "kept".into()),
            ];
            let res = build_child_env_map_full(base, false, false, true, &keep, false, false);
            assert_eq!(res.scrubbed_env_count, 4);
            assert!(!res.map.contains_key("DEEPSEEK_API_KEY"));
            assert!(!res.map.contains_key("NEBIUS_API_KEY"));
            assert!(!res.map.contains_key("AZURE_CLIENT_SECRET"));
            assert!(!res.map.contains_key("GH_TOKEN"));
            assert_eq!(
                res.map.get("ALLOW_KEY").map(|(_, v)| v.as_str()),
                Some("kept")
            );

            let mut live_env: Vec<(String, String)> = env::vars().collect();
            live_env.push(("DEEPSEEK_API_KEY".into(), "sk-live-hidden".into()));
            live_env.push(("SAFE_CHILD_TAG".into(), "ok-visible".into()));
            let mut cfg = default_test_cfg(
                "cmd.exe",
                vec![
                    "/d",
                    "/c",
                    "echo DS=%DEEPSEEK_API_KEY% TAG=%SAFE_CHILD_TAG%",
                ],
            );
            cfg.scrub_secrets = true;
            let out = run_in_job_with_env(&cfg, live_env).expect("live scrub-secrets run");
            assert_eq!(out.exit_code, 0, "stderr={}", out.stderr);
            assert!(
                !out.stdout.contains("sk-live-hidden"),
                "stdout={}",
                out.stdout
            );
            assert!(
                out.stdout.contains("TAG=ok-visible"),
                "stdout={}",
                out.stdout
            );
        }

        #[test]
        fn test_v080_parse_io_low_and_live_memory_io_priorities() {
            // 1. CLI parsing: default, --io-low, and --normal-priority --io-low
            match parse_args(vec![
                "--".into(),
                "cmd.exe".into(),
                "/c".into(),
                "echo".into(),
            ])
            .unwrap()
            {
                CliAction::Run(cfg) => {
                    assert!(!cfg.normal_priority);
                    assert!(!cfg.io_low);
                }
                other => panic!("unexpected {other:?}"),
            }
            match parse_args(vec![
                "--io-low".into(),
                "--".into(),
                "cmd.exe".into(),
                "/c".into(),
                "echo".into(),
            ])
            .unwrap()
            {
                CliAction::Run(cfg) => {
                    assert!(!cfg.normal_priority);
                    assert!(cfg.io_low);
                }
                other => panic!("unexpected {other:?}"),
            }
            match parse_args(vec![
                "--normal-priority".into(),
                "--io-low".into(),
                "--".into(),
                "cmd.exe".into(),
                "/c".into(),
                "echo".into(),
            ])
            .unwrap()
            {
                CliAction::Run(cfg) => {
                    assert!(cfg.normal_priority);
                    assert!(cfg.io_low);
                }
                other => panic!("unexpected {other:?}"),
            }

            // 2. Smooth mode default: io_priority_low=true and memory_priority_low=true
            let mut cfg_smooth = default_test_cfg("cmd.exe", vec!["/d", "/c", "echo ok"]);
            cfg_smooth.normal_priority = false;
            cfg_smooth.timeout_ms = Some(30_000);
            let out_smooth = run_in_job(&cfg_smooth).expect("smooth run should succeed");
            assert_eq!(out_smooth.exit_code, 0);
            assert!(out_smooth.io_priority_low);
            assert!(out_smooth.memory_priority_low);
            let oj_smooth = format_outcome_json(&out_smooth);
            assert!(
                oj_smooth.contains("\"io_priority_low\":true"),
                "oj={oj_smooth}"
            );
            assert!(
                oj_smooth.contains("\"memory_priority_low\":true"),
                "oj={oj_smooth}"
            );
            let rj_smooth = format_receipt_json(&out_smooth.to_receipt());
            assert!(
                rj_smooth.contains("\"io_priority_low\":true"),
                "rj={rj_smooth}"
            );
            assert!(
                rj_smooth.contains("\"memory_priority_low\":true"),
                "rj={rj_smooth}"
            );

            // 3. --normal-priority disables both io_priority_low and memory_priority_low
            let mut cfg_norm = default_test_cfg("cmd.exe", vec!["/d", "/c", "echo ok"]);
            cfg_norm.normal_priority = true;
            let out_norm = run_in_job(&cfg_norm).expect("normal-priority run should succeed");
            assert_eq!(out_norm.exit_code, 0);
            assert!(!out_norm.io_priority_low);
            assert!(!out_norm.memory_priority_low);

            // 4. --normal-priority --io-low keeps memory_priority_low=false but forces io_priority_low=true
            let mut cfg_norm_io = default_test_cfg("cmd.exe", vec!["/d", "/c", "echo ok"]);
            cfg_norm_io.normal_priority = true;
            cfg_norm_io.io_low = true;
            let out_norm_io =
                run_in_job(&cfg_norm_io).expect("normal-priority --io-low run should succeed");
            assert_eq!(out_norm_io.exit_code, 0);
            assert_eq!(out_norm_io.priority_class, PRIORITY_CLASS_NORMAL);
            assert!(!out_norm_io.eco_qos);
            assert!(!out_norm_io.memory_priority_low);
            assert!(out_norm_io.io_priority_low);
        }

        #[test]
        fn test_concurrent_spawns_do_not_leak_pipe_handles_across_threads() {
            let sleeper_handle = thread::spawn(|| {
                let mut slow_cfg =
                    default_test_cfg("cmd.exe", vec!["/d", "/c", "ping -n 30 127.0.0.1 >nul"]);
                slow_cfg.timeout_ms = Some(6000);
                run_in_job(&slow_cfg).expect("slow job run failed")
            });

            let mut fast_handles = Vec::new();
            for idx in 0..6 {
                fast_handles.push(thread::spawn(move || {
                    let msg = format!("fast_pipe_ok_{idx}");
                    let cfg = default_test_cfg("cmd.exe", vec!["/d", "/c", &format!("echo {msg}")]);
                    let out = run_in_job(&cfg).expect("fast concurrent job failed");
                    assert_eq!(out.exit_code, 0);
                    assert!(out.stdout.contains(&msg), "stdout={}", out.stdout);
                    out.elapsed_ms
                }));
            }

            for h in fast_handles {
                let elapsed = h.join().expect("fast thread panicked");
                assert!(
                    elapsed < 5000.0,
                    "fast sibling job blocked on leaked pipe handle ({elapsed}ms)"
                );
            }

            let slow_out = sleeper_handle.join().expect("slow thread panicked");
            assert!(slow_out.timed_out);
            assert_eq!(slow_out.exit_code, TIMEOUT_EXIT_CODE);
            assert_eq!(slow_out.remaining_active, 0);
        }

        #[test]
        fn test_v081_memory_limit_aliases_parse_identically_and_reject_invalid() {
            let base = parse_args(vec![
                "--memory-limit-mb".into(),
                "512".into(),
                "--".into(),
                "cmd.exe".into(),
                "/c".into(),
                "echo".into(),
            ])
            .expect("--memory-limit-mb should parse");

            for args in [
                vec!["--max-mem-mb", "512", "--", "cmd.exe", "/c", "echo"],
                vec!["--max-mem-mb=512", "--", "cmd.exe", "/c", "echo"],
                vec!["--max-ram-mb", "512", "--", "cmd.exe", "/c", "echo"],
                vec!["--max-ram-mb=512", "--", "cmd.exe", "/c", "echo"],
            ] {
                let parsed = parse_args(args.into_iter().map(String::from))
                    .expect("memory limit alias should parse");
                assert_eq!(parsed, base);
            }

            for bad_args in [
                vec!["--max-mem-mb"],
                vec!["--max-ram-mb"],
                vec!["--max-mem-mb", "0", "--", "cmd.exe"],
                vec!["--max-ram-mb", "0", "--", "cmd.exe"],
                vec!["--max-mem-mb=0", "--", "cmd.exe"],
                vec!["--max-ram-mb=0", "--", "cmd.exe"],
                vec!["--max-mem-mb", "abc", "--", "cmd.exe"],
                vec!["--max-ram-mb", "-1", "--", "cmd.exe"],
                vec!["--max-mem-mb=abc", "--", "cmd.exe"],
                vec!["--max-ram-mb=-5", "--", "cmd.exe"],
            ] {
                assert!(
                    parse_args(bad_args.into_iter().map(String::from)).is_err(),
                    "invalid memory limit alias args must be rejected"
                );
            }
        }

        #[test]
        fn test_v081_memory_limit_aliases_override_precedence() {
            let parsed = parse_args(
                [
                    "--memory-limit-mb",
                    "256",
                    "--max-mem-mb",
                    "512",
                    "--max-ram-mb=1024",
                    "--",
                    "cmd.exe",
                ]
                .into_iter()
                .map(String::from),
            )
            .expect("chained memory limit aliases should parse");
            let expected = parse_args(
                ["--memory-limit-mb", "1024", "--", "cmd.exe"]
                    .into_iter()
                    .map(String::from),
            )
            .unwrap();
            assert_eq!(parsed, expected);

            let parsed2 = parse_args(
                ["--max-ram-mb", "1024", "--max-mem-mb=2048", "--", "cmd.exe"]
                    .into_iter()
                    .map(String::from),
            )
            .expect("reverse chained memory limit aliases should parse");
            let expected2 = parse_args(
                ["--memory-limit-mb", "2048", "--", "cmd.exe"]
                    .into_iter()
                    .map(String::from),
            )
            .unwrap();
            assert_eq!(parsed2, expected2);
        }

        #[link(name = "kernel32")]
        extern "system" {
            fn WriteFile(
                h_file: Handle,
                lp_buffer: *const u8,
                n_bytes: u32,
                lp_written: *mut u32,
                lp_overlapped: *mut c_void,
            ) -> Bool;
        }

        fn run_ms(cfg: &RunConfig) -> (RunOutcome, f64) {
            let sw = Instant::now();
            let out = run_in_job(cfg).expect("run_in_job failed");
            (out, sw.elapsed().as_secs_f64() * 1000.0)
        }

        #[test]
        fn test_rfc155_parse_pipe_grace_ms() {
            let get = |args: Vec<&str>| match parse_args(args.into_iter().map(String::from)) {
                Ok(CliAction::Run(c)) => Ok(c.pipe_grace_ms),
                Ok(other) => panic!("unexpected {other:?}"),
                Err(e) => Err(e),
            };
            assert_eq!(get(vec!["--", "cmd.exe"]).unwrap(), 150);
            assert_eq!(
                get(vec!["--pipe-grace-ms", "0", "--", "cmd.exe"]).unwrap(),
                0
            );
            assert_eq!(
                get(vec!["--pipe-grace-ms=75", "--", "cmd.exe"]).unwrap(),
                75
            );
            assert_eq!(
                get(vec![
                    "--pipe-grace-ms",
                    "1",
                    "--pipe-grace-ms=9",
                    "--",
                    "cmd.exe"
                ])
                .unwrap(),
                9
            );
            assert!(get(vec!["--pipe-grace-ms"]).is_err());
            assert!(get(vec!["--pipe-grace-ms", "abc", "--", "cmd.exe"]).is_err());
            assert!(get(vec!["--pipe-grace-ms=-1", "--", "cmd.exe"]).is_err());
            assert!(get(vec!["--pipe-grace-ms=60001", "--", "cmd.exe"]).is_err());
        }

        #[test]
        fn test_rfc155_detached_child_holding_pipes_returns_fast() {
            // Root exits immediately while a detached descendant keeps inheriting the stdout/stderr
            // pipe write-ends for ~30s. Must return well under 400ms (not hang for the ping).
            let mut best = f64::MAX;
            let mut best_post = f64::MAX;
            for _ in 0..5 {
                let cfg = default_test_cfg(
                    "cmd.exe",
                    vec!["/d", "/c", "start /b ping -n 30 127.0.0.1 & echo root_done"],
                );
                let (out, wall) = run_ms(&cfg);
                assert_eq!(out.exit_code, 0);
                assert!(out.stdout.contains("root_done"), "stdout={}", out.stdout);
                assert!(out.reaped && out.job_terminated, "orphan must be reaped");
                assert_eq!(out.pipe_grace_ms, 150);
                best = best.min(wall);
                best_post = best_post.min(out.post_exit_ms);
            }
            eprintln!(
                "rfc155 orphan-pipe best wall latency = {best:.1}ms, root-exit->return = {best_post:.1}ms"
            );
            // Root-exit -> return is the load-independent proof (150ms grace + job kill + drain);
            // total wall additionally includes cmd.exe/ping startup under host CPU contention.
            assert!(
                best_post < 400.0,
                "orphan-pipe root-exit->return took {best_post:.1}ms (>=400ms)"
            );
            assert!(best < 2500.0, "orphan-pipe total wall took {best:.1}ms");
        }

        #[test]
        fn test_rfc155_grace_zero_keeps_buffered_output_and_cuts_orphan() {
            for i in 0..10 {
                let mut cfg =
                    default_test_cfg("cmd.exe", vec!["/d", "/c", &format!("echo zero_grace_{i}")]);
                cfg.pipe_grace_ms = 0;
                let out = run_in_job(&cfg).expect("grace=0 run failed");
                assert_eq!(out.exit_code, 0);
                assert!(
                    out.stdout.contains(&format!("zero_grace_{i}")),
                    "buffered bytes lost with grace=0: {:?}",
                    out.stdout
                );
            }
            let mut cfg = default_test_cfg(
                "cmd.exe",
                vec!["/d", "/c", "start /b ping -n 30 127.0.0.1 & echo cut_now"],
            );
            cfg.pipe_grace_ms = 0;
            let (out, wall) = run_ms(&cfg);
            assert!(out.stdout.contains("cut_now"), "stdout={}", out.stdout);
            assert!(wall < 3000.0, "grace=0 orphan cut took {wall:.1}ms");
        }

        #[test]
        fn test_rfc155_finish_cancels_reader_held_by_escaped_writer() {
            // Simulates a descendant that escaped the Job Object: the pipe write-end stays open, so
            // no EOF ever arrives. The bounded drain must cancel the blocked ReadFile, keep the
            // bytes already written, and return promptly.
            for grace_ms in [0u64, 100] {
                let (r, w) = create_inheritable_pipe().expect("pipe");
                let payload = b"partial-output";
                let mut written = 0u32;
                let ok = unsafe {
                    WriteFile(
                        w.raw(),
                        payload.as_ptr(),
                        payload.len() as u32,
                        &mut written,
                        null_mut(),
                    )
                };
                assert_ne!(ok, 0);
                let drainer = spawn_pipe_drainer(r, PipeMode::Capture { max_bytes: None });
                let sw = Instant::now();
                let (res, _e, cut) =
                    finish_drainers(Some(drainer), None, Duration::from_millis(grace_ms));
                assert!(cut, "reader held by an open write-end must be cut");
                let ms = sw.elapsed().as_secs_f64() * 1000.0;
                assert!(ms < 400.0, "cancel took {ms:.1}ms (grace={grace_ms})");
                assert_eq!(res.captured, payload, "grace={grace_ms}");
                drop(w);
            }
        }

        #[test]
        fn test_rfc155_json_exposes_pipe_fields() {
            let cfg = default_test_cfg("cmd.exe", vec!["/d", "/c", "echo hi"]);
            let out = run_in_job(&cfg).expect("run failed");
            assert!(!out.pipe_cut, "clean exit must not need a pipe cut");
            let j = format_outcome_json(&out);
            assert!(j.contains("\"pipe_grace_ms\":150"), "j={j}");
            assert!(j.contains("\"pipe_cut\":false"), "j={j}");
        }

        #[test]
        fn test_p0_winjob_pipe_drainer_early_drop_and_unwind_safety() {
            // Simulate early `?` return and panic unwind while a pipe write-end is still open.
            // Drop must set abort=true, cancel blocked ReadFile via CancelIoEx, and only close
            // the Win32 handle once both PipeDrainer and the reader closure drop their Arc.
            let (r1, w1) = create_inheritable_pipe().expect("pipe1");
            let drainer1 = spawn_pipe_drainer(r1, PipeMode::Capture { max_bytes: None });
            let weak1 = Arc::downgrade(&drainer1.handle);
            let abort1 = Arc::clone(&drainer1.abort);
            assert_eq!(weak1.strong_count(), 2);
            thread::sleep(Duration::from_millis(10));
            let sw = Instant::now();
            drop(drainer1);
            assert!(
                sw.elapsed() < Duration::from_millis(250),
                "PipeDrainer::drop stalled on open write end: {:?}",
                sw.elapsed()
            );
            assert!(abort1.load(Ordering::SeqCst), "Drop must set abort=true");
            assert_eq!(
                weak1.strong_count(),
                0,
                "Arc<OwnedHandle> must reach 0 once both PipeDrainer and reader exit"
            );
            drop(w1);

            let (r2, w2) = create_inheritable_pipe().expect("pipe2");
            let drainer2 = spawn_pipe_drainer(r2, PipeMode::Capture { max_bytes: None });
            let weak2 = Arc::downgrade(&drainer2.handle);
            let abort2 = Arc::clone(&drainer2.abort);
            thread::sleep(Duration::from_millis(10));
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _held = drainer2;
                panic!("simulated unwind");
            }));
            assert!(res.is_err());
            assert!(
                abort2.load(Ordering::SeqCst),
                "unwind Drop must set abort=true"
            );
            for _ in 0..50 {
                if weak2.strong_count() == 0 {
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
            assert_eq!(weak2.strong_count(), 0);
            drop(w2);
        }

        #[test]
        fn test_c85_p1_finish_drainers_joins_both_without_detach_leak_under_shared_deadline() {
            let (ro, wo) = create_inheritable_pipe().expect("stdout pipe");
            let (re, we) = create_inheritable_pipe().expect("stderr pipe");
            let do_ = spawn_pipe_drainer(ro, PipeMode::Capture { max_bytes: None });
            let de_ = spawn_pipe_drainer(re, PipeMode::Capture { max_bytes: None });
            let weak_o = Arc::downgrade(&do_.handle);
            let weak_e = Arc::downgrade(&de_.handle);
            let sw = Instant::now();
            let (_ro, _re, cut) = finish_drainers(Some(do_), Some(de_), Duration::from_millis(25));
            let elapsed = sw.elapsed();
            assert!(cut);
            assert!(
                elapsed < Duration::from_millis(300),
                "shared deadline took too long: {elapsed:?}"
            );
            assert_eq!(weak_o.strong_count(), 0, "stdout handle leaked");
            assert_eq!(weak_e.strong_count(), 0, "stderr handle leaked");
            drop(wo);
            drop(we);
        }
    }
}

#[cfg(windows)]
fn main() {
    win_impl::run_main();
}

#[cfg(not(windows))]
fn main() {
    eprintln!(
        "{}: requires Windows Win32 Job Objects.",
        env!("CARGO_PKG_NAME")
    );
    std::process::exit(2);
}
