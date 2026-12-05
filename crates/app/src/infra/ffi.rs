//! OS calls (ARCHITECTURE §2.3). The only file of the app that contains `unsafe`.
//!
//! Safe wrappers only; `localtime.rs`, `i18n.rs`, `elevation.rs` and `save_dialog.rs` call these
//! and nothing else.
//! - Local time: Windows `SystemTimeToTzSpecificLocalTime`, Linux `localtime_r`.
//! - UI language: Windows `GetUserDefaultUILanguage`. Linux reads environment variables in `i18n.rs`.
//! - Administrator (ARCHITECTURE §2.3, §10, Windows only): the process token and
//!   `ShellExecuteExW` "runas".
//! - Save dialog (ARCHITECTURE §2.3, §12.10, Windows only): comdlg32 `GetSaveFileNameW`.
//! - Any other OS: no local time (callers use UTC) and no UI language (callers use English).

/// A calendar date and time of day without a zone (proleptic Gregorian).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Civil {
    pub year: i32,
    /// 1..=12
    pub month: u32,
    /// 1..=31
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
}

/// Local time for a UTC instant.
///
/// `unix_secs` and `utc` describe the same instant (Windows reads `utc`, Linux reads `unix_secs`).
/// `None` when the OS cannot convert it (or there is no local time source on this OS).
pub fn utc_to_local(unix_secs: i64, utc: Civil) -> Option<Civil> {
    imp::utc_to_local(unix_secs, utc)
}

/// Whether the Windows user's UI language is Korean. `None` on other OSes.
pub fn ui_language_is_korean() -> Option<bool> {
    imp::ui_language_is_korean()
}

#[cfg(windows)]
/// What the process token says (ARCHITECTURE §2.3, §10.1): Windows `OpenProcessToken` +
/// `GetTokenInformation` TokenElevation, TokenElevationType and TokenUser.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenState {
    pub elevated: bool,
    /// 1 Default, 2 Full, 3 Limited.
    pub elevation_type: u32,
    /// The user's SID as a string ("S-1-5-21-..."), when it could be read.
    pub user_sid: Option<String>,
}

/// The process token. `None` on other OSes or when the token cannot be read.
#[cfg(windows)]
pub fn token_state() -> Option<TokenState> {
    elevation::token_state()
}

#[cfg(windows)]
/// `ShellExecuteExW("runas", exe, params)` failed: the error code (1223 = the user cancelled).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RunasError(pub u32);

/// Starts `exe` with `params` as administrator (the UAC prompt) and returns once it started.
#[cfg(windows)]
pub fn runas(exe: &std::path::Path, params: &str) -> Result<(), RunasError> {
    elevation::runas(exe, params)
}

/// What the Windows save dialog shows first (ARCHITECTURE §12.10).
#[cfg(windows)]
pub struct SaveFileArgs<'a> {
    /// The owner window (HWND), or 0 for none.
    pub owner: isize,
    pub title: &'a str,
    pub initial_dir: &'a std::path::Path,
    /// File name without a folder.
    pub file_name: &'a str,
    /// `OPENFILENAMEW.lpstrFilter`: "name\0pattern\0" pairs ending with an extra NUL.
    pub filter: &'a [u16],
    /// Added when the user types a name without an extension ("txt", no dot).
    pub default_ext: &'a str,
}

/// comdlg32 `GetSaveFileNameW` (ARCHITECTURE §2.3, §12.10), which asks before overwriting. Blocks
/// until the dialog closes, so call it on its own thread. `Ok(None)`: cancelled; `Err`: the
/// `CommDlgExtendedError` code.
#[cfg(windows)]
pub fn save_file_name(args: &SaveFileArgs<'_>) -> Result<Option<std::path::PathBuf>, u32> {
    save_dialog::save_file_name(args)
}

#[cfg(windows)]
mod save_dialog {
    use core::ffi::c_void;
    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::path::PathBuf;

    use super::SaveFileArgs;

    /// UTF-16 units of the file name buffer: room for long paths (`\\?\` and 32767 units).
    const FILE_BUF: usize = 32_768;
    const OFN_OVERWRITEPROMPT: u32 = 0x0000_0002;
    const OFN_HIDEREADONLY: u32 = 0x0000_0004;
    const OFN_NOCHANGEDIR: u32 = 0x0000_0008;
    const OFN_PATHMUSTEXIST: u32 = 0x0000_0800;
    const OFN_NOREADONLYRETURN: u32 = 0x0000_8000;
    const OFN_EXPLORER: u32 = 0x0008_0000;

    /// Win32 `OPENFILENAMEW` (x64 layout of commdlg.h, `_WIN32_WINNT >= 0x0500`).
    #[repr(C)]
    struct OpenFileNameW {
        l_struct_size: u32,
        hwnd_owner: isize,
        h_instance: *mut c_void,
        lpstr_filter: *const u16,
        lpstr_custom_filter: *mut u16,
        n_max_cust_filter: u32,
        n_filter_index: u32,
        lpstr_file: *mut u16,
        n_max_file: u32,
        lpstr_file_title: *mut u16,
        n_max_file_title: u32,
        lpstr_initial_dir: *const u16,
        lpstr_title: *const u16,
        flags: u32,
        n_file_offset: u16,
        n_file_extension: u16,
        lpstr_def_ext: *const u16,
        l_cust_data: isize,
        lpfn_hook: *mut c_void,
        lp_template_name: *const u16,
        pv_reserved: *mut c_void,
        dw_reserved: u32,
        flags_ex: u32,
    }

    // A size assertion per Windows struct (ARCHITECTURE §2.3; SDK header x64 layout, sizeof 152).
    #[cfg(target_pointer_width = "64")]
    const _: () = assert!(core::mem::size_of::<OpenFileNameW>() == 152);

    #[link(name = "comdlg32")]
    unsafe extern "system" {
        fn GetSaveFileNameW(ofn: *mut OpenFileNameW) -> i32;
        fn CommDlgExtendedError() -> u32;
    }

    fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    pub fn save_file_name(args: &SaveFileArgs<'_>) -> Result<Option<PathBuf>, u32> {
        let title = wide(args.title.as_ref());
        let dir = wide(args.initial_dir.as_os_str());
        let def_ext = wide(args.default_ext.as_ref());
        // The filter must end with two NULs; one more is harmless when the caller added them.
        let mut filter = args.filter.to_vec();
        filter.extend([0, 0]);
        let mut file = vec![0u16; FILE_BUF];
        let name: Vec<u16> = args.file_name.encode_utf16().collect();
        // Leave room for the NUL; a name that does not fit starts empty.
        if name.len() < FILE_BUF {
            file[..name.len()].copy_from_slice(&name);
        }
        let mut ofn = OpenFileNameW {
            l_struct_size: core::mem::size_of::<OpenFileNameW>() as u32,
            hwnd_owner: args.owner,
            h_instance: core::ptr::null_mut(),
            lpstr_filter: filter.as_ptr(),
            lpstr_custom_filter: core::ptr::null_mut(),
            n_max_cust_filter: 0,
            n_filter_index: 1,
            lpstr_file: file.as_mut_ptr(),
            n_max_file: FILE_BUF as u32,
            lpstr_file_title: core::ptr::null_mut(),
            n_max_file_title: 0,
            lpstr_initial_dir: dir.as_ptr(),
            lpstr_title: title.as_ptr(),
            flags: OFN_OVERWRITEPROMPT
                | OFN_HIDEREADONLY
                | OFN_NOCHANGEDIR
                | OFN_PATHMUSTEXIST
                | OFN_NOREADONLYRETURN
                | OFN_EXPLORER,
            n_file_offset: 0,
            n_file_extension: 0,
            lpstr_def_ext: def_ext.as_ptr(),
            l_cust_data: 0,
            lpfn_hook: core::ptr::null_mut(),
            lp_template_name: core::ptr::null(),
            pv_reserved: core::ptr::null_mut(),
            dw_reserved: 0,
            flags_ex: 0,
        };
        // SAFETY: `ofn` is a fully initialised OPENFILENAMEW with its size set. Every string it
        // points to is NUL-terminated (the filter ends with two NULs) and lives until the call
        // returns; `lpstr_file` is a writable buffer of `n_max_file` units holding a
        // NUL-terminated name. No hook or template is used. The owner is a window of this
        // process or 0.
        let ok = unsafe { GetSaveFileNameW(&mut ofn) };
        if ok != 0 {
            let len = file.iter().position(|&c| c == 0).unwrap_or(file.len());
            return Ok(Some(PathBuf::from(OsString::from_wide(&file[..len]))));
        }
        // SAFETY: no arguments; reads this thread's common dialog error right after the call.
        match unsafe { CommDlgExtendedError() } {
            0 => Ok(None),
            code => Err(code),
        }
    }
}

#[cfg(windows)]
mod elevation {
    use core::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    use super::{RunasError, TokenState};

    type Handle = *mut c_void;

    const TOKEN_QUERY: u32 = 0x0008;
    /// TOKEN_INFORMATION_CLASS values.
    const TOKEN_USER: u32 = 1;
    const TOKEN_ELEVATION_TYPE: u32 = 18;
    const TOKEN_ELEVATION: u32 = 20;
    const SEE_MASK_NOASYNC: u32 = 0x0000_0100;
    const SW_SHOWNORMAL: i32 = 1;

    /// Win32 `SID_AND_ATTRIBUTES` (the only member of `TOKEN_USER`).
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct TokenUser {
        sid: *mut c_void,
        attributes: u32,
    }

    /// Win32 `SHELLEXECUTEINFOW` (x64 layout of shellapi.h; the union is a HANDLE).
    #[repr(C)]
    struct ShellExecuteInfoW {
        cb_size: u32,
        f_mask: u32,
        hwnd: Handle,
        lp_verb: *const u16,
        lp_file: *const u16,
        lp_parameters: *const u16,
        lp_directory: *const u16,
        n_show: i32,
        h_inst_app: Handle,
        lp_id_list: *mut c_void,
        lp_class: *const u16,
        hkey_class: Handle,
        dw_hot_key: u32,
        h_icon_or_monitor: Handle,
        h_process: Handle,
    }

    // A size assertion per Windows struct (ARCHITECTURE §2.3). These two are from the SDK
    // header's x64 layout (not measured with cl.exe like the structs of sock-core's `net/ffi`).
    #[cfg(target_pointer_width = "64")]
    const _: () = assert!(core::mem::size_of::<TokenUser>() == 16);
    #[cfg(target_pointer_width = "64")]
    const _: () = assert!(core::mem::size_of::<ShellExecuteInfoW>() == 112);

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> Handle;
        fn CloseHandle(h: Handle) -> i32;
        fn GetLastError() -> u32;
        fn LocalFree(mem: *mut c_void) -> *mut c_void;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> i32;
        fn GetTokenInformation(
            token: Handle,
            class: u32,
            info: *mut c_void,
            len: u32,
            ret_len: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *mut c_void, out: *mut *mut u16) -> i32;
    }

    #[link(name = "shell32")]
    unsafe extern "system" {
        fn ShellExecuteExW(info: *mut ShellExecuteInfoW) -> i32;
    }

    /// Closes the token handle when dropped.
    struct Token(Handle);

    impl Drop for Token {
        fn drop(&mut self) {
            // SAFETY: `self.0` is a token handle that OpenProcessToken returned and nothing else
            // closes; it is closed exactly once here.
            unsafe { CloseHandle(self.0) };
        }
    }

    fn open_token() -> Option<Token> {
        let mut h: Handle = core::ptr::null_mut();
        // SAFETY: GetCurrentProcess returns a pseudo handle that needs no closing; `h` is a valid
        // out pointer for the call.
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut h) };
        (ok != 0 && !h.is_null()).then_some(Token(h))
    }

    /// A 4-byte token information value (TokenElevation, TokenElevationType).
    fn token_u32(t: &Token, class: u32) -> Option<u32> {
        let mut v: u32 = 0;
        let mut ret: u32 = 0;
        // SAFETY: `v` is a valid, aligned 4-byte buffer and its size is passed; `ret` is a valid
        // out pointer; the token is open for query.
        let ok = unsafe { GetTokenInformation(t.0, class, (&raw mut v).cast(), 4, &mut ret) };
        (ok != 0).then_some(v)
    }

    fn user_sid(t: &Token) -> Option<String> {
        let mut need: u32 = 0;
        // SAFETY: a size query: no buffer (NULL, 0) and a valid out pointer for the size. It
        // fails with ERROR_INSUFFICIENT_BUFFER and sets `need`.
        unsafe { GetTokenInformation(t.0, TOKEN_USER, core::ptr::null_mut(), 0, &mut need) };
        if (need as usize) < core::mem::size_of::<TokenUser>() {
            return None;
        }
        // u64 elements keep the buffer aligned for the pointer at its start.
        let mut buf = vec![0u64; (need as usize).div_ceil(8)];
        let mut ret: u32 = 0;
        // SAFETY: `buf` holds at least `need` bytes, is 8-byte aligned and outlives the call.
        let ok = unsafe {
            GetTokenInformation(t.0, TOKEN_USER, buf.as_mut_ptr().cast(), need, &mut ret)
        };
        if ok == 0 {
            return None;
        }
        // SAFETY: on success the buffer starts with a TOKEN_USER; it is aligned and large enough
        // (checked above). The SID it points to lives inside `buf`.
        let user: TokenUser = unsafe { core::ptr::read(buf.as_ptr().cast::<TokenUser>()) };
        let mut text: *mut u16 = core::ptr::null_mut();
        // SAFETY: `user.sid` points to a valid SID inside `buf`, which is still alive; `text` is
        // a valid out pointer. On success the string is freed with LocalFree below.
        let ok = unsafe { ConvertSidToStringSidW(user.sid, &mut text) };
        if ok == 0 || text.is_null() {
            return None;
        }
        // SAFETY: `text` is a NUL-terminated UTF-16 string from ConvertSidToStringSidW; the length
        // is counted up to the NUL and the slice is copied before the string is freed.
        let sid = unsafe {
            let mut n = 0;
            while *text.add(n) != 0 {
                n += 1;
            }
            String::from_utf16_lossy(core::slice::from_raw_parts(text, n))
        };
        // SAFETY: `text` was allocated by ConvertSidToStringSidW with LocalAlloc and is freed once.
        unsafe { LocalFree(text.cast()) };
        Some(sid)
    }

    pub fn token_state() -> Option<TokenState> {
        let t = open_token()?;
        Some(TokenState {
            elevated: token_u32(&t, TOKEN_ELEVATION)? != 0,
            elevation_type: token_u32(&t, TOKEN_ELEVATION_TYPE).unwrap_or(0),
            user_sid: user_sid(&t),
        })
    }

    fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    pub fn runas(exe: &std::path::Path, params: &str) -> Result<(), RunasError> {
        let verb = wide("runas".as_ref());
        let file = wide(exe.as_os_str());
        let params = wide(params.as_ref());
        let mut info = ShellExecuteInfoW {
            cb_size: core::mem::size_of::<ShellExecuteInfoW>() as u32,
            f_mask: SEE_MASK_NOASYNC,
            hwnd: core::ptr::null_mut(),
            lp_verb: verb.as_ptr(),
            lp_file: file.as_ptr(),
            lp_parameters: params.as_ptr(),
            lp_directory: core::ptr::null(),
            n_show: SW_SHOWNORMAL,
            h_inst_app: core::ptr::null_mut(),
            lp_id_list: core::ptr::null_mut(),
            lp_class: core::ptr::null(),
            hkey_class: core::ptr::null_mut(),
            dw_hot_key: 0,
            h_icon_or_monitor: core::ptr::null_mut(),
            h_process: core::ptr::null_mut(),
        };
        // SAFETY: `info` is a fully initialised SHELLEXECUTEINFOW with its size set; the strings
        // it points to are NUL-terminated and live until the call returns. No process handle is
        // asked for (no SEE_MASK_NOCLOSEPROCESS), so nothing has to be closed afterwards.
        let ok = unsafe { ShellExecuteExW(&mut info) };
        if ok != 0 {
            Ok(())
        } else {
            // SAFETY: no arguments; reads the calling thread's last error right after the call.
            Err(RunasError(unsafe { GetLastError() }))
        }
    }
}

#[cfg(windows)]
mod imp {
    use super::Civil;

    /// Win32 `SYSTEMTIME`.
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct SystemTime {
        year: u16,
        month: u16,
        day_of_week: u16,
        day: u16,
        hour: u16,
        minute: u16,
        second: u16,
        milliseconds: u16,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        /// `lpTimeZoneInformation` NULL means the currently active time zone.
        fn SystemTimeToTzSpecificLocalTime(
            lp_time_zone_information: *const core::ffi::c_void,
            lp_universal_time: *const SystemTime,
            lp_local_time: *mut SystemTime,
        ) -> i32;
        fn GetUserDefaultUILanguage() -> u16;
    }

    pub fn utc_to_local(_unix_secs: i64, utc: Civil) -> Option<Civil> {
        let year = u16::try_from(utc.year).ok()?;
        let input = SystemTime {
            year,
            month: u16::try_from(utc.month).ok()?,
            day_of_week: 0,
            day: u16::try_from(utc.day).ok()?,
            hour: u16::try_from(utc.hour).ok()?,
            minute: u16::try_from(utc.minute).ok()?,
            second: u16::try_from(utc.second).ok()?,
            milliseconds: 0,
        };
        let mut out = SystemTime::default();
        // SAFETY: `input` and `out` are valid, properly aligned `SYSTEMTIME` structs that live for
        // the whole call; the time zone pointer is NULL, which the API defines as "current zone".
        let ok = unsafe { SystemTimeToTzSpecificLocalTime(core::ptr::null(), &input, &mut out) };
        if ok == 0 {
            return None;
        }
        Some(Civil {
            year: i32::from(out.year),
            month: u32::from(out.month),
            day: u32::from(out.day),
            hour: u32::from(out.hour),
            minute: u32::from(out.minute),
            second: u32::from(out.second),
        })
    }

    pub fn ui_language_is_korean() -> Option<bool> {
        // SAFETY: the function takes no arguments, has no preconditions and only returns a LANGID.
        let langid = unsafe { GetUserDefaultUILanguage() };
        // The primary language is the low 10 bits of a LANGID; LANG_KOREAN = 0x12.
        Some(langid & 0x03ff == 0x12)
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use super::Civil;
    use core::ffi::{c_char, c_int, c_long};

    /// C `struct tm` as laid out by glibc and musl on Linux.
    #[repr(C)]
    struct Tm {
        tm_sec: c_int,
        tm_min: c_int,
        tm_hour: c_int,
        tm_mday: c_int,
        tm_mon: c_int,
        tm_year: c_int,
        tm_wday: c_int,
        tm_yday: c_int,
        tm_isdst: c_int,
        tm_gmtoff: c_long,
        tm_zone: *const c_char,
    }

    unsafe extern "C" {
        /// `time_t` is `long` on Linux.
        fn localtime_r(timep: *const c_long, result: *mut Tm) -> *mut Tm;
    }

    pub fn utc_to_local(unix_secs: i64, _utc: Civil) -> Option<Civil> {
        let t = c_long::try_from(unix_secs).ok()?;
        let mut tm = Tm {
            tm_sec: 0,
            tm_min: 0,
            tm_hour: 0,
            tm_mday: 0,
            tm_mon: 0,
            tm_year: 0,
            tm_wday: 0,
            tm_yday: 0,
            tm_isdst: 0,
            tm_gmtoff: 0,
            tm_zone: core::ptr::null(),
        };
        // SAFETY: `t` and `tm` are valid for the call. `localtime_r` is thread-safe: it writes only
        // to `tm` and returns either `&mut tm` or NULL on failure. `tm_zone` is not read afterwards.
        let r = unsafe { localtime_r(&t, &mut tm) };
        if r.is_null() {
            return None;
        }
        Some(Civil {
            year: tm.tm_year.checked_add(1900)?,
            month: u32::try_from(tm.tm_mon.checked_add(1)?).ok()?,
            day: u32::try_from(tm.tm_mday).ok()?,
            hour: u32::try_from(tm.tm_hour).ok()?,
            minute: u32::try_from(tm.tm_min).ok()?,
            // `tm_sec` may be 60 on a leap second; clamp so the result stays a valid time of day.
            second: u32::try_from(tm.tm_sec).ok()?.min(59),
        })
    }

    pub fn ui_language_is_korean() -> Option<bool> {
        None
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod imp {
    use super::Civil;

    pub fn utc_to_local(_unix_secs: i64, _utc: Civil) -> Option<Civil> {
        None
    }

    pub fn ui_language_is_korean() -> Option<bool> {
        None
    }
}

#[cfg(test)]
mod tests {
    // Every test here is Windows-only.
    #[cfg(windows)]
    use super::*;

    #[cfg(windows)]
    #[test]
    fn windows_local_time_is_within_a_day_of_utc() {
        let utc = Civil {
            year: 2026,
            month: 12,
            day: 3,
            hour: 1,
            minute: 21,
            second: 3,
        };
        let local = utc_to_local(1_796_260_863, utc).expect("conversion works on Windows");
        // Any zone is within +-14 h, so the local date is the 2nd, 3rd or 4th.
        assert!((2..=4).contains(&local.day), "{local:?}");
        // Zones differ by whole quarter hours, so the minute shifts by a multiple of 15.
        assert_eq!((local.minute % 15, local.second), (21 % 15, 3));
    }

    #[cfg(windows)]
    #[test]
    fn windows_rejects_out_of_range_dates() {
        let bad = Civil {
            year: 1200,
            month: 1,
            day: 1,
            hour: 0,
            minute: 0,
            second: 0,
        };
        assert_eq!(utc_to_local(0, bad), None);
        let neg = Civil {
            year: -5,
            month: 1,
            day: 1,
            hour: 0,
            minute: 0,
            second: 0,
        };
        assert_eq!(utc_to_local(0, neg), None);
    }

    #[cfg(windows)]
    #[test]
    fn windows_ui_language_is_known() {
        assert!(ui_language_is_korean().is_some());
    }

    /// Reading the token needs no rights; `runas` is never called in tests (it shows UAC).
    #[cfg(windows)]
    #[test]
    fn windows_token_is_read() {
        let t = token_state().expect("the process token can be read");
        assert!((1..=3).contains(&t.elevation_type), "{t:?}");
        let sid = t.user_sid.expect("the user SID can be read");
        assert!(sid.starts_with("S-1-"), "{sid}");
    }
}
