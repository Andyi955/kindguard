//! Safe Win32 FFI wrappers for process inspection, foreground window title,
//! process termination, global Ctrl+Alt+S panic hotkey, and startup registration.
//! Includes clean cross-platform stubs for Linux/macOS CI testing.

use crate::signatures::ProcessInfo;

#[cfg(windows)]
mod imp {
    use super::ProcessInfo;
    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::ptr;

    type Handle = *mut core::ffi::c_void;
    type Hwnd = *mut core::ffi::c_void;
    type Dword = u32;
    type Bool = i32;

    const INVALID_HANDLE_VALUE: Handle = (-1isize) as Handle;
    const TH32CS_SNAPPROCESS: Dword = 0x0000_0002;
    const PROCESS_QUERY_LIMITED_INFORMATION: Dword = 0x1000;
    const PROCESS_TERMINATE: Dword = 0x0001;
    const MOD_ALT: u32 = 0x0001;
    const MOD_CONTROL: u32 = 0x0002;
    const MOD_NOREPEAT: u32 = 0x4000;
    const VK_S: u32 = 0x53;
    const WM_HOTKEY: u32 = 0x0312;
    const SW_SHOWNORMAL: i32 = 1;

    #[repr(C)]
    struct ProcessEntry32W {
        dw_size: Dword,
        cnt_usage: Dword,
        th32_process_id: Dword,
        th32_default_heap_id: usize,
        th32_module_id: Dword,
        cnt_threads: Dword,
        th32_parent_process_id: Dword,
        pc_pri_class_base: i32,
        dw_flags: Dword,
        sz_exe_file: [u16; 260],
    }

    #[repr(C)]
    struct Point {
        x: i32,
        y: i32,
    }

    #[repr(C)]
    struct Msg {
        hwnd: Hwnd,
        message: u32,
        w_param: usize,
        l_param: isize,
        time: Dword,
        pt: Point,
        l_private: Dword,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateToolhelp32Snapshot(dw_flags: Dword, th32_process_id: Dword) -> Handle;
        fn Process32FirstW(h_snapshot: Handle, lppe: *mut ProcessEntry32W) -> Bool;
        fn Process32NextW(h_snapshot: Handle, lppe: *mut ProcessEntry32W) -> Bool;
        fn OpenProcess(dw_desired_access: Dword, b_inherit_handle: Bool, dw_process_id: Dword) -> Handle;
        fn QueryFullProcessImageNameW(h_process: Handle, dw_flags: Dword, lp_exe_name: *mut u16, lpdw_size: *mut Dword) -> Bool;
        fn TerminateProcess(h_process: Handle, u_exit_code: u32) -> Bool;
        fn CloseHandle(h_object: Handle) -> Bool;
    }

    #[link(name = "user32")]
    extern "system" {
        fn GetForegroundWindow() -> Hwnd;
        fn GetWindowTextW(hwnd: Hwnd, lp_string: *mut u16, n_max_count: i32) -> i32;
        fn RegisterHotKey(hwnd: Hwnd, id: i32, fs_modifiers: u32, vk: u32) -> Bool;
        fn GetMessageW(lp_msg: *mut Msg, hwnd: Hwnd, w_msg_filter_min: u32, w_msg_filter_max: u32) -> Bool;
    }

    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteW(
            hwnd: Hwnd,
            lp_operation: *const u16,
            lp_file: *const u16,
            lp_parameters: *const u16,
            lp_directory: *const u16,
            n_show_cmd: i32,
        ) -> Handle;
    }

    fn utf16_z_to_string(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        OsString::from_wide(&buf[..len]).to_string_lossy().into_owned()
    }

    fn to_wide_z(s: &str) -> Vec<u16> {
        OsString::from(s).encode_wide().chain(Some(0)).collect()
    }

    fn query_full_path(pid: u32) -> String {
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return String::new();
            }
            let mut buf = [0u16; 1024];
            let mut sz: Dword = buf.len() as Dword;
            let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut sz);
            CloseHandle(h);
            if ok != 0 && sz > 0 {
                OsString::from_wide(&buf[..sz as usize]).to_string_lossy().into_owned()
            } else {
                String::new()
            }
        }
    }

    pub fn list_processes() -> Vec<ProcessInfo> {
        let mut out = Vec::with_capacity(256);
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == INVALID_HANDLE_VALUE || snap.is_null() {
                return out;
            }
            let mut entry: ProcessEntry32W = std::mem::zeroed();
            entry.dw_size = std::mem::size_of::<ProcessEntry32W>() as Dword;
            if Process32FirstW(snap, &mut entry) != 0 {
                loop {
                    let pid = entry.th32_process_id;
                    let exe_name = utf16_z_to_string(&entry.sz_exe_file);
                    let full_path = if pid > 4 { query_full_path(pid) } else { String::new() };
                    out.push(ProcessInfo { pid, exe_name, full_path });
                    if Process32NextW(snap, &mut entry) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
        }
        out
    }

    pub fn foreground_window_title() -> String {
        unsafe {
            let hwnd = GetForegroundWindow();
            if hwnd.is_null() {
                return String::new();
            }
            let mut buf = [0u16; 512];
            let len = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
            if len > 0 {
                OsString::from_wide(&buf[..len as usize]).to_string_lossy().into_owned()
            } else {
                String::new()
            }
        }
    }

    pub fn terminate_process(pid: u32) -> bool {
        if pid <= 4 || pid == std::process::id() {
            return false;
        }
        unsafe {
            let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
            if h.is_null() {
                return false;
            }
            let ok = TerminateProcess(h, 1) != 0;
            CloseHandle(h);
            ok
        }
    }

    pub fn open_url_in_browser(url: &str) {
        let op = to_wide_z("open");
        let target = to_wide_z(url);
        unsafe {
            ShellExecuteW(ptr::null_mut(), op.as_ptr(), target.as_ptr(), ptr::null(), ptr::null(), SW_SHOWNORMAL);
        }
    }

    /// Blocks the calling thread listening for global Windows hotkey `Ctrl + Alt + S`.
    pub fn run_panic_hotkey_loop<F: Fn() + Send + 'static>(on_trigger: F) {
        unsafe {
            let ok = RegisterHotKey(ptr::null_mut(), 1, MOD_CONTROL | MOD_ALT | MOD_NOREPEAT, VK_S);
            if ok == 0 {
                eprintln!("[KindGuard] Note: Ctrl+Alt+S hotkey already registered by another app.");
                return;
            }
            let mut msg: Msg = std::mem::zeroed();
            while GetMessageW(&mut msg, ptr::null_mut(), 0, 0) > 0 {
                if msg.message == WM_HOTKEY && msg.w_param == 1 {
                    on_trigger();
                }
            }
        }
    }

    pub fn install_startup() -> Result<(), String> {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let val = format!("\"{}\" --no-browser", exe.display());
        let status = std::process::Command::new("reg.exe")
            .args([
                "add",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "/v", "KindGuard",
                "/t", "REG_SZ",
                "/d", &val,
                "/f",
            ])
            .status()
            .map_err(|e| e.to_string())?;
        if status.success() { Ok(()) } else { Err("reg.exe failed adding startup entry".into()) }
    }

    pub fn uninstall_startup() -> Result<(), String> {
        let status = std::process::Command::new("reg.exe")
            .args([
                "delete",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "/v", "KindGuard",
                "/f",
            ])
            .status()
            .map_err(|e| e.to_string())?;
        if status.success() { Ok(()) } else { Err("reg.exe failed removing startup entry".into()) }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::ProcessInfo;

    pub fn list_processes() -> Vec<ProcessInfo> { Vec::new() }
    pub fn foreground_window_title() -> String { String::new() }
    pub fn terminate_process(_pid: u32) -> bool { false }
    pub fn open_url_in_browser(_url: &str) {}
    pub fn run_panic_hotkey_loop<F: Fn() + Send + 'static>(_on_trigger: F) {}
    pub fn install_startup() -> Result<(), String> {
        Err("Windows startup registration is only available on Windows.".into())
    }
    pub fn uninstall_startup() -> Result<(), String> {
        Err("Windows startup removal is only available on Windows.".into())
    }
}

pub use imp::*;
