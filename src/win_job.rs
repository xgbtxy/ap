//! Win32 Kernel Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) guard.
//! Ensures zero orphaned child/grandchild processes survive on Windows even if
//! `ap.exe` is abruptly killed (`TerminateProcess` / `Ctrl+C`) or panics.

#[cfg(windows)]
mod imp {
    use std::os::windows::io::AsRawHandle;
    use std::process::Child;
    use std::ptr;
    use std::time::{Duration, Instant};

    type Handle = *mut core::ffi::c_void;
    type Bool = i32;

    const JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION: i32 = 1;
    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: i32 = 9;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;

    #[repr(C)]
    #[derive(Copy, Clone, Default)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[repr(C)]
    #[derive(Copy, Clone)]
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

    impl Default for JobObjectBasicLimitInformation {
        fn default() -> Self {
            unsafe { core::mem::zeroed() }
        }
    }

    #[repr(C)]
    #[derive(Copy, Clone, Default)]
    struct JobObjectExtendedLimitInformation {
        basic_limit_information: JobObjectBasicLimitInformation,
        io_info: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    #[repr(C)]
    #[derive(Copy, Clone, Default)]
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

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateJobObjectW(
            lp_job_attributes: *const core::ffi::c_void,
            lp_name: *const u16,
        ) -> Handle;
        fn SetInformationJobObject(
            h_job: Handle,
            job_object_info_class: i32,
            lp_job_object_info: *const core::ffi::c_void,
            cb_job_object_info_length: u32,
        ) -> Bool;
        fn AssignProcessToJobObject(h_job: Handle, h_process: Handle) -> Bool;
        fn CloseHandle(h_object: Handle) -> Bool;
        fn TerminateJobObject(h_job: Handle, u_exit_code: u32) -> Bool;
        fn QueryInformationJobObject(
            h_job: Handle,
            job_object_info_class: i32,
            lp_job_object_info: *mut core::ffi::c_void,
            cb_job_object_info_length: u32,
            lp_return_length: *mut u32,
        ) -> Bool;
        fn CancelIoEx(h_file: Handle, lp_overlapped: *mut core::ffi::c_void) -> Bool;
    }

    /// Cancels any I/O pending on `handle` (held alive via `Arc` across caller and reader thread)
    /// so a reader blocked on a descendant-held write end unblocks without handle-close races.
    pub fn cancel_handle_io<H: AsRawHandle>(handle: &H) {
        let raw = handle.as_raw_handle() as Handle;
        if !raw.is_null() {
            unsafe {
                CancelIoEx(raw, ptr::null_mut());
            }
        }
    }

    /// Cancels any I/O pending on `raw_handle` (a pipe read end owned by another thread) so a reader
    /// blocked on a descendant-held write end unblocks. Idempotent; safe to call repeatedly.
    pub fn cancel_pending_io(raw_handle: usize) {
        if raw_handle != 0 {
            unsafe {
                CancelIoEx(raw_handle as Handle, ptr::null_mut());
            }
        }
    }

    pub struct WinJobGuard {
        handle: Handle,
    }

    impl WinJobGuard {
        /// Creates a non-inheritable Win32 Job Object configured with
        /// `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` and attaches `child` to it.
        pub fn attach(child: &Child) -> Option<Self> {
            unsafe {
                // Null security attributes => bInheritHandle = FALSE (prevents handle leak to children!)
                let job = CreateJobObjectW(ptr::null(), ptr::null());
                if job.is_null() {
                    return None;
                }
                let mut info = JobObjectExtendedLimitInformation::default();
                info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                let ok_set = SetInformationJobObject(
                    job,
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                    (&info as *const JobObjectExtendedLimitInformation).cast(),
                    core::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
                );
                if ok_set == 0 {
                    let _ = CloseHandle(job);
                    return None;
                }
                let raw_proc = child.as_raw_handle() as Handle;
                if AssignProcessToJobObject(job, raw_proc) == 0 {
                    let _ = CloseHandle(job);
                    return None;
                }
                Some(Self { handle: job })
            }
        }

        /// Number of processes still alive in the job. A failed accounting query is surfaced as
        /// `Err` so callers fail closed (treat the job as NOT idle) instead of assuming zero.
        pub fn active_processes(&self) -> Result<u32, std::io::Error> {
            let mut info = JobObjectBasicAccountingInformation::default();
            let ok = unsafe {
                QueryInformationJobObject(
                    self.handle,
                    JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION,
                    (&mut info as *mut JobObjectBasicAccountingInformation).cast(),
                    core::mem::size_of::<JobObjectBasicAccountingInformation>() as u32,
                    ptr::null_mut(),
                )
            };
            if ok == 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(info.active_processes)
            }
        }

        /// Waits up to `grace` for every process in the job to exit. Returns `true` only when the
        /// job is positively observed idle; `false` when descendants are alive OR the accounting
        /// query keeps failing (fail-closed: the caller then cuts/terminates the tree).
        pub fn wait_idle(&self, grace: Duration) -> bool {
            let deadline = Instant::now() + grace;
            loop {
                if matches!(self.active_processes(), Ok(0)) {
                    return true;
                }
                if Instant::now() >= deadline {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(2));
            }
        }

        /// Immediately terminates every process in the job (the whole descendant tree).
        pub fn terminate(&self) {
            unsafe {
                let _ = TerminateJobObject(self.handle, 1);
            }
        }
    }

    impl Drop for WinJobGuard {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                unsafe {
                    let _ = CloseHandle(self.handle);
                }
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[link(name = "kernel32")]
        extern "system" {
            fn CreateEventW(
                lp_event_attributes: *const core::ffi::c_void,
                b_manual_reset: Bool,
                b_initial_state: Bool,
                lp_name: *const u16,
            ) -> Handle;
        }

        #[test]
        fn p1_query_failure_is_err_and_never_reported_idle() {
            // Note: on Windows, QueryInformationJobObject(NULL, ...) queries the *current*
            // process's job if running inside a Job Object. Use a non-job kernel Event handle
            // so QueryInformationJobObject deterministically fails with ERROR_INVALID_HANDLE
            // while Drop cleanly closes the valid Event handle.
            let non_job_handle = unsafe { CreateEventW(ptr::null(), 0, 0, ptr::null()) };
            assert!(!non_job_handle.is_null());
            let g = WinJobGuard {
                handle: non_job_handle,
            };
            assert!(g.active_processes().is_err(), "failed query must be Err");
            let t0 = Instant::now();
            assert!(
                !g.wait_idle(Duration::from_millis(30)),
                "query failure must be treated as NOT idle (fail-closed)"
            );
            assert!(t0.elapsed() >= Duration::from_millis(25));
        }
    }
}

#[cfg(windows)]
pub use imp::{cancel_handle_io, cancel_pending_io, WinJobGuard};

/// No-op on non-Windows targets (pipe reads are unblocked by process-group kill instead).
#[cfg(not(windows))]
pub fn cancel_handle_io<H>(_handle: &H) {}

/// No-op on non-Windows targets (pipe reads are unblocked by process-group kill instead).
#[cfg(not(windows))]
pub fn cancel_pending_io(_raw_handle: usize) {}

#[cfg(not(windows))]
pub struct WinJobGuard;

#[cfg(not(windows))]
impl WinJobGuard {
    pub fn attach(_child: &std::process::Child) -> Option<Self> {
        None
    }

    pub fn active_processes(&self) -> Result<u32, std::io::Error> {
        Ok(0)
    }

    pub fn wait_idle(&self, _grace: std::time::Duration) -> bool {
        true
    }

    pub fn terminate(&self) {}
}

#[cfg(not(windows))]
impl Drop for WinJobGuard {
    fn drop(&mut self) {}
}
