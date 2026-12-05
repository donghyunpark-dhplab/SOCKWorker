//! Windows Packet Monitor API (PktMonApi.dll) and the PktMon driver service (ARCHITECTURE §2.3).
//!
//! Also the Windows side of the capture boundary (ARCHITECTURE §9.1, §10.1): `CaptureHandle`
//! captures a network interface with Packet Monitor, or with SIO_RCVALL (`win_rcvall`) for
//! 127.0.0.1 and when Packet Monitor cannot be used; `capabilities` decides what this computer
//! can do now.
//!
//! - PktMonApi.dll is loaded once, from System32 by full path, and never freed, so that a late
//!   callback cannot run unmapped code. Only documented `PacketMonitor*` functions are called; the
//!   undocumented `Pktmon*` ones (start, stop, unload, global filters) are not.
//! - Packet Monitor starts the PktMon driver. When it was stopped before the first capture of this
//!   process, the last capture to end stops it again (ARCHITECTURE §9.4).
//! - Struct layouts are the x64 SDK layouts measured with cl.exe (ARCHITECTURE §2.3).
//! - An interface's data sources are found by several kinds of evidence, strongest first (GUID,
//!   MAC address, description, friendly name; `Evidence`), among the visible network-interface
//!   sources and then also the hidden ones. Not yet measured: the administrator test
//!   `pktmon_diagnostics` prints what Packet Monitor and GetAdaptersAddresses say.

use std::collections::{HashSet, VecDeque};
use std::ffi::{CStr, c_char, c_void};
use std::io;
use std::mem::{self, offset_of, size_of};
use std::net::{IpAddr, Ipv4Addr};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::panic::{self, AssertUnwindSafe};
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use crate::limits::{CAPTURE_DEDUP_REMEMBER, PKTMON_BUFFER_MULTIPLIER, PKTMON_TRUNCATION_BYTES};
use crate::net::shared::lock;
use crate::types::{
    Availability, Capabilities, CaptureBackend, CaptureSource, CapturedPacket, Direction,
    InterfaceInfo, Limitation, LinkType, Reason,
};

use super::win_rcvall::RcvallCapture;

/// Called by the backend for every packet, on the backend's thread (ARCHITECTURE §9.1).
pub(super) type OnPacket = Box<dyn FnMut(CapturedPacket) + Send>;

/// `CapturedPacket::iface` of 127.0.0.1 captures.
const LOOPBACK_NAME: &str = "loopback";

// ---------------------------------------------------------------------------------------------
// The capture boundary (ARCHITECTURE §9.1)
// ---------------------------------------------------------------------------------------------

/// A running capture: Packet Monitor on a network interface, or SIO_RCVALL.
pub(crate) struct CaptureHandle {
    inner: Inner,
}

enum Inner {
    Pktmon(PktmonCapture),
    Rcvall(RcvallCapture),
}

impl CaptureHandle {
    /// Starts capturing (ARCHITECTURE §9.1). Needs an elevated process: otherwise it fails with
    /// `PermissionDenied` before anything is opened or loaded.
    ///
    /// - `LoopbackV4`: SIO_RCVALL on 127.0.0.1 (`promiscuous` asks for RCVALL_ON).
    /// - `Interface`: Packet Monitor; when it cannot be used, SIO_RCVALL on the interface's first
    ///   IPv4 address (only IPv4, incoming packets may be missing).
    pub(crate) fn start(
        source: &CaptureSource,
        promiscuous: bool,
        snaplen: u32,
        on_packet: OnPacket,
    ) -> io::Result<CaptureHandle> {
        if !is_elevated()? {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "capturing packets needs administrator rights",
            ));
        }
        let snaplen = usize::try_from(snaplen).unwrap_or(usize::MAX);
        let inner = match source {
            CaptureSource::LoopbackV4 => Inner::Rcvall(RcvallCapture::start(
                Ipv4Addr::LOCALHOST,
                LOOPBACK_NAME.to_string(),
                promiscuous,
                snaplen,
                on_packet,
            )?),
            CaptureSource::Interface { id } => {
                let list = crate::net::ffi::interfaces();
                let empty = list.is_empty();
                let Some(iface) = list.into_iter().find(|i| i.id == *id) else {
                    let why = if empty {
                        "the list of network interfaces is empty (it could not be read)"
                    } else {
                        "no network interface has this id"
                    };
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("interface {id}: {why}"),
                    ));
                };
                start_interface(&iface, promiscuous, snaplen, on_packet)?
            }
        };
        Ok(CaptureHandle { inner })
    }

    /// The backend ended by itself after an error (ARCHITECTURE §9.6), which `stop` returns: Packet
    /// Monitor reported a fatal stream stop (or the callback panicked), or the SIO_RCVALL
    /// receive thread failed.
    pub(crate) fn is_finished(&self) -> bool {
        match &self.inner {
            Inner::Pktmon(capture) => capture.failed(),
            Inner::Rcvall(capture) => capture.is_finished(),
        }
    }

    pub(crate) fn backend(&self) -> CaptureBackend {
        match self.inner {
            Inner::Pktmon(_) => CaptureBackend::Pktmon,
            Inner::Rcvall(_) => CaptureBackend::Rcvall,
        }
    }

    /// Packet Monitor: the missed packets it reported so far (`Some(0)` right after start).
    /// SIO_RCVALL has no such count.
    pub(crate) fn kernel_dropped(&self) -> Option<u64> {
        match &self.inner {
            Inner::Pktmon(capture) => Some(capture.missed()),
            Inner::Rcvall(_) => None,
        }
    }

    /// Stops; returns the first error of stopping, of the capture after start, or of restoring
    /// the PktMon driver.
    pub(crate) fn stop(self) -> io::Result<()> {
        match self.inner {
            Inner::Pktmon(capture) => capture.stop(),
            Inner::Rcvall(capture) => capture.stop(),
        }
    }
}

/// Packet Monitor on `iface`, else SIO_RCVALL on its first IPv4 address.
fn start_interface(
    iface: &InterfaceInfo,
    promiscuous: bool,
    snaplen: usize,
    on_packet: OnPacket,
) -> io::Result<Inner> {
    let mut slot = Some(on_packet);
    let pktmon_error = match PktmonCapture::start(iface, snaplen, &mut slot) {
        Ok(capture) => return Ok(Inner::Pktmon(capture)),
        Err(e) => e,
    };
    // Packet Monitor gives the callback back unless it may still be in use.
    let Some(on_packet) = slot else {
        return Err(pktmon_error);
    };
    let name = &iface.name;
    let Some(addr) = first_ipv4(iface) else {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!(
                "Packet Monitor cannot capture on {name} ({pktmon_error}), and SIO_RCVALL needs an IPv4 address, which {name} does not have"
            ),
        ));
    };
    RcvallCapture::start(addr, name.clone(), promiscuous, snaplen, on_packet)
        .map(Inner::Rcvall)
        .map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("{e} (Packet Monitor could not be used either: {pktmon_error})"),
            )
        })
}

fn first_ipv4(iface: &InterfaceInfo) -> Option<Ipv4Addr> {
    iface.addrs.iter().find_map(|addr| match addr {
        IpAddr::V4(v4) => Some(*v4),
        IpAddr::V6(_) => None,
    })
}

// ---------------------------------------------------------------------------------------------
// capabilities (ARCHITECTURE §10.1)
// ---------------------------------------------------------------------------------------------

/// Decided anew at every call. Packet Monitor is only looked up (GetProcAddress), never
/// initialized here: that would start its driver.
pub(crate) fn capabilities() -> Capabilities {
    decide(is_elevated().map_err(|e| e.to_string()), || api().is_ok())
}

/// The table of ARCHITECTURE §10.1. `pktmon_present` is asked only when elevated.
fn decide(elevated: Result<bool, String>, pktmon_present: impl FnOnce() -> bool) -> Capabilities {
    let unavailable = |reason: Reason| Capabilities {
        elevated: false,
        ping: Availability::Available,
        raw: Availability::Unavailable(reason.clone()),
        nic_capture: Availability::Unavailable(reason.clone()),
        loopback_capture: Availability::Unavailable(reason),
        nic_capture_backend: None,
    };
    match elevated {
        // The token could not be read: say why instead of guessing.
        Err(text) => unavailable(Reason::Os(text)),
        Ok(false) => unavailable(Reason::NotElevated),
        Ok(true) => {
            let (nic_capture, backend) = if pktmon_present() {
                (Availability::Available, CaptureBackend::Pktmon)
            } else {
                (
                    Availability::Limited(Limitation::OutgoingOnly),
                    CaptureBackend::Rcvall,
                )
            };
            Capabilities {
                elevated: true,
                ping: Availability::Available,
                raw: Availability::Available,
                nic_capture,
                loopback_capture: Availability::Available,
                nic_capture_backend: Some(backend),
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Win32: process token, module loading, service control
// ---------------------------------------------------------------------------------------------

const TOKEN_QUERY: u32 = 0x0008;
/// TOKEN_INFORMATION_CLASS TokenElevation
const TOKEN_ELEVATION_CLASS: u32 = 20;
const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
const SC_MANAGER_CONNECT: u32 = 0x0001;
const SERVICE_QUERY_STATUS: u32 = 0x0004;
const SERVICE_STOP: u32 = 0x0020;
const SERVICE_CONTROL_STOP: u32 = 0x0000_0001;
const SERVICE_STOPPED: u32 = 1;
const SERVICE_RUNNING: u32 = 4;
/// ERROR_SERVICE_NOT_ACTIVE: stopping a service that is not running.
const ERROR_SERVICE_NOT_ACTIVE: i32 = 1062;

/// `TOKEN_ELEVATION`
#[repr(C)]
struct TokenElevation {
    is_elevated: u32,
}

/// `SERVICE_STATUS`
#[repr(C)]
#[derive(Default)]
struct ServiceStatus {
    _service_type: u32,
    current_state: u32,
    _controls_accepted: u32,
    _win32_exit_code: u32,
    _service_specific_exit_code: u32,
    _check_point: u32,
    _wait_hint: u32,
}

const _: () = {
    assert!(size_of::<TokenElevation>() == 4);
    assert!(size_of::<ServiceStatus>() == 28);
    assert!(offset_of!(ServiceStatus, current_state) == 4);
};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> *mut c_void;
    fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
    fn LoadLibraryExW(name: *const u16, file: *mut c_void, flags: u32) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenProcessToken(process: *mut c_void, access: u32, token: *mut *mut c_void) -> i32;
    fn GetTokenInformation(
        token: *mut c_void,
        class: u32,
        info: *mut c_void,
        length: u32,
        returned: *mut u32,
    ) -> i32;
    fn OpenSCManagerW(machine: *const u16, database: *const u16, access: u32) -> *mut c_void;
    fn OpenServiceW(manager: *mut c_void, name: *const u16, access: u32) -> *mut c_void;
    fn QueryServiceStatus(service: *mut c_void, status: *mut ServiceStatus) -> i32;
    fn ControlService(service: *mut c_void, control: u32, status: *mut ServiceStatus) -> i32;
    fn CloseServiceHandle(handle: *mut c_void) -> i32;
}

fn context(what: &str, error: io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("{what}: {error}"))
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// Whether this process runs elevated (TokenElevation).
pub(super) fn is_elevated() -> io::Result<bool> {
    let mut token: *mut c_void = ptr::null_mut();
    // SAFETY: GetCurrentProcess returns a pseudo handle that needs no closing. `token` is a live,
    // writable handle-sized out value that OpenProcessToken fills only on success.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(context(
            "open the process token",
            io::Error::last_os_error(),
        ));
    }
    // SAFETY: on success `token` is a new token handle that nothing else owns; the OwnedHandle
    // closes it exactly once.
    let token = unsafe { OwnedHandle::from_raw_handle(token as RawHandle) };
    let mut elevation = TokenElevation { is_elevated: 0 };
    let mut returned: u32 = 0;
    // SAFETY: the token is open with TOKEN_QUERY and borrowed for the call. `elevation` is a live,
    // writable TOKEN_ELEVATION of exactly the size passed, and `returned` a live u32; the call
    // keeps no pointer.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TOKEN_ELEVATION_CLASS,
            (&raw mut elevation).cast(),
            size_of::<TokenElevation>() as u32,
            &mut returned,
        )
    };
    if ok == 0 {
        return Err(context(
            "read the elevation of the process token",
            io::Error::last_os_error(),
        ));
    }
    Ok(elevation.is_elevated != 0)
}

/// A service control manager or service handle.
struct ScHandle(*mut c_void);

impl Drop for ScHandle {
    fn drop(&mut self) {
        // SAFETY: the handle was returned (non-null) by OpenSCManagerW or OpenServiceW and is
        // closed only here, once. A failure leaves nothing to do.
        unsafe { CloseServiceHandle(self.0) };
    }
}

/// The PktMon driver service, opened for SERVICE_QUERY_STATUS | SERVICE_STOP only.
struct PktmonService {
    // Declared first: dropped (closed) before the manager.
    service: ScHandle,
    _manager: ScHandle,
}

impl PktmonService {
    fn open() -> io::Result<PktmonService> {
        // SAFETY: null machine and database mean the local, active database; no memory of ours.
        let manager = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) };
        if manager.is_null() {
            return Err(context(
                "open the service control manager",
                io::Error::last_os_error(),
            ));
        }
        let manager = ScHandle(manager);
        let name = wide("PktMon");
        // SAFETY: `manager` is an open SCM handle; `name` is NUL-terminated and live for the call.
        let service = unsafe {
            OpenServiceW(
                manager.0,
                name.as_ptr(),
                SERVICE_QUERY_STATUS | SERVICE_STOP,
            )
        };
        if service.is_null() {
            return Err(context(
                "open the PktMon driver service",
                io::Error::last_os_error(),
            ));
        }
        Ok(PktmonService {
            service: ScHandle(service),
            _manager: manager,
        })
    }

    fn state(&self) -> io::Result<u32> {
        let mut status = ServiceStatus::default();
        // SAFETY: an open service handle with SERVICE_QUERY_STATUS; `status` is a live, writable
        // SERVICE_STATUS.
        if unsafe { QueryServiceStatus(self.service.0, &mut status) } == 0 {
            return Err(context(
                "read the state of the PktMon driver",
                io::Error::last_os_error(),
            ));
        }
        Ok(status.current_state)
    }

    fn stop(&self) -> io::Result<()> {
        let mut status = ServiceStatus::default();
        // SAFETY: an open service handle with SERVICE_STOP; `status` is a live, writable
        // SERVICE_STATUS.
        if unsafe { ControlService(self.service.0, SERVICE_CONTROL_STOP, &mut status) } == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(ERROR_SERVICE_NOT_ACTIVE) {
                return Ok(());
            }
            return Err(context("stop the PktMon driver again", error));
        }
        Ok(())
    }
}

/// Captures of this process that use Packet Monitor, and whether the driver is to be stopped
/// when the last one ends (it was stopped before the first one began).
struct DriverState {
    users: usize,
    restore: bool,
}

static DRIVER: Mutex<DriverState> = Mutex::new(DriverState {
    users: 0,
    restore: false,
});

/// One capture's use of the PktMon driver: taken before PacketMonitorInitialize, given back after
/// PacketMonitorUninitialize.
struct DriverUse {
    held: bool,
}

impl DriverUse {
    /// The first user reads the driver's state. When it cannot be read, Packet Monitor is not
    /// used: the driver could not be put back.
    fn acquire() -> io::Result<DriverUse> {
        let mut driver = lock(&DRIVER);
        if driver.users == 0 {
            driver.restore = PktmonService::open()?.state()? == SERVICE_STOPPED;
        }
        driver.users += 1;
        Ok(DriverUse { held: true })
    }

    /// The last user stops the driver when it was stopped before and is running now.
    /// True when it asked the driver to stop (ControlService STOP).
    fn release(&mut self) -> io::Result<bool> {
        if !mem::replace(&mut self.held, false) {
            return Ok(false);
        }
        let mut driver = lock(&DRIVER);
        driver.users = driver.users.saturating_sub(1);
        if driver.users > 0 || !mem::replace(&mut driver.restore, false) {
            return Ok(false);
        }
        // Under the lock, so that a capture starting meanwhile reads the state after this.
        let service = PktmonService::open()?;
        if service.state()? != SERVICE_RUNNING {
            return Ok(false);
        }
        service.stop()?;
        Ok(true)
    }
}

impl Drop for DriverUse {
    fn drop(&mut self) {
        // Only reached without `release` when a capture is dropped while unwinding; nothing can
        // be told then.
        let _ = self.release();
    }
}

// ---------------------------------------------------------------------------------------------
// Packet Monitor API (Microsoft Learn, packetmonitor.h)
// ---------------------------------------------------------------------------------------------

type Handle = *mut c_void;
type Hresult = i32;

const API_VERSION_1_0: u32 = 0x0001_0000;
/// PACKETMONITOR_DATA_SOURCE_KIND: PacketMonitorDataSourceKindNetworkInterface
const KIND_NETWORK_INTERFACE: i32 = 1;
/// The specification's `IsPresent` bit field (first declared = lowest bit): which member of
/// `Detail` is set.
const PRESENT_GUID: u32 = 0x1;
const PRESENT_IPV6: u32 = 0x2;
const PRESENT_IPV4: u32 = 0x4;
const PRESENT_MAC: u32 = 0x8;
/// PKTMON_PACKET_TYPE
const PACKET_ETHERNET: u16 = 1;
const PACKET_WIFI: u16 = 2;
const PACKET_IP: u16 = 3;
/// PACKETMONITOR_STREAM_EVENT_KIND
const EVENT_STOPPED: i32 = 1;
const EVENT_FATAL_ERROR: i32 = 2;

/// `PACKETMONITOR_STREAM_DATA_DESCRIPTOR`
#[repr(C)]
struct DataDescriptor {
    data: *const u8,
    data_size: u32,
    metadata_offset: u32,
    packet_offset: u32,
    packet_length: u32,
    missed_packet_write_count: u32,
    missed_packet_read_count: u32,
}

/// `PACKETMONITOR_STREAM_METADATA`
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct Metadata {
    pkt_group_id: u64,
    pkt_count: u16,
    _appearance_count: u16,
    direction_name: u16,
    packet_type: u16,
    _component_id: u16,
    _edge_id: u16,
    _reserved: u16,
    _drop_reason: u32,
    _drop_location: u32,
    _processor: u16,
    _timestamp: i64,
}

type EventCallback = extern "system" fn(context: *mut c_void, info: *const c_void, kind: i32);
type DataCallback = extern "system" fn(context: *mut c_void, data: *const DataDescriptor);

/// `PACKETMONITOR_REALTIME_STREAM_CONFIGURATION`
#[repr(C)]
struct StreamConfiguration {
    user_context: *mut c_void,
    event_callback: Option<EventCallback>,
    data_callback: Option<DataCallback>,
    buffer_size_multiplier: u16,
    truncation_size: u16,
}

/// `PACKETMONITOR_DATA_SOURCE_SPECIFICATION`. The name lengths (64, 128) come from a third-party
/// header, not from Microsoft Learn; the 424-byte stride was measured (ARCHITECTURE §2.3).
#[repr(C)]
struct DataSourceSpecification {
    kind: i32,
    name: [u16; 64],
    description: [u16; 128],
    id: u32,
    secondary_id: u32,
    parent_id: u32,
    is_present: u32,
    /// union { GUID; PACKETMONITOR_IP_ADDRESS; UCHAR MacAddress[6] }, 8-byte aligned.
    detail: [u64; 2],
}

/// `PACKETMONITOR_STREAM_STOP_INFO_OUT`, a member of the event info union.
#[repr(C)]
struct StreamStopInfo {
    is_fatal_error: u8,
    reason: u32,
}

const _: () = {
    assert!(size_of::<DataDescriptor>() == 32);
    assert!(offset_of!(DataDescriptor, packet_length) == 20);
    assert!(size_of::<Metadata>() == 48);
    assert!(offset_of!(Metadata, packet_type) == 14);
    assert!(offset_of!(Metadata, _drop_reason) == 24);
    assert!(offset_of!(Metadata, _timestamp) == 40);
    assert!(size_of::<StreamConfiguration>() == 32);
    assert!(offset_of!(StreamConfiguration, buffer_size_multiplier) == 24);
    assert!(offset_of!(StreamConfiguration, truncation_size) == 26);
    assert!(size_of::<DataSourceSpecification>() == 424);
    assert!(offset_of!(DataSourceSpecification, description) == 132);
    assert!(offset_of!(DataSourceSpecification, id) == 388);
    assert!(offset_of!(DataSourceSpecification, is_present) == 400);
    assert!(offset_of!(DataSourceSpecification, detail) == 408);
    assert!(size_of::<StreamStopInfo>() == 8);
};

type FnInitialize =
    unsafe extern "system" fn(version: u32, reserved: *mut c_void, handle: *mut Handle) -> Hresult;
type FnUninitialize = unsafe extern "system" fn(handle: Handle);
type FnEnumDataSources = unsafe extern "system" fn(
    handle: Handle,
    kind: i32,
    show_hidden: u8,
    capacity: usize,
    needed: *mut usize,
    list: *mut c_void,
) -> Hresult;
type FnCreateLiveSession =
    unsafe extern "system" fn(handle: Handle, name: *const u16, session: *mut Handle) -> Hresult;
type FnAddSingleDataSourceToSession =
    unsafe extern "system" fn(session: Handle, source: *const DataSourceSpecification) -> Hresult;
type FnCreateRealtimeStream = unsafe extern "system" fn(
    handle: Handle,
    config: *const StreamConfiguration,
    stream: *mut Handle,
) -> Hresult;
type FnAttachOutputToSession =
    unsafe extern "system" fn(session: Handle, output: Handle) -> Hresult;
type FnSetSessionActive = unsafe extern "system" fn(session: Handle, active: u8) -> Hresult;
type FnCloseRealtimeStream = unsafe extern "system" fn(stream: Handle);
type FnCloseSessionHandle = unsafe extern "system" fn(session: Handle);

/// The `PacketMonitor*` functions used (10 of the 11 documented; AddCaptureConstraint is not).
struct Api {
    initialize: FnInitialize,
    uninitialize: FnUninitialize,
    enum_data_sources: FnEnumDataSources,
    create_live_session: FnCreateLiveSession,
    add_single_data_source: FnAddSingleDataSourceToSession,
    create_realtime_stream: FnCreateRealtimeStream,
    attach_output: FnAttachOutputToSession,
    set_session_active: FnSetSessionActive,
    close_realtime_stream: FnCloseRealtimeStream,
    close_session_handle: FnCloseSessionHandle,
}

/// PktMonApi.dll and its functions, looked up once per process.
fn api() -> io::Result<&'static Api> {
    static API: OnceLock<Result<Api, (io::ErrorKind, String)>> = OnceLock::new();
    match API.get_or_init(load_api) {
        Ok(api) => Ok(api),
        Err((kind, text)) => Err(io::Error::new(*kind, text.clone())),
    }
}

fn load_api() -> Result<Api, (io::ErrorKind, String)> {
    let failed = |what: &str, error: io::Error| (error.kind(), format!("{what}: {error}"));
    let mut dir = [0u16; 260];
    // SAFETY: `dir` is live and writable for the length passed; the call writes at most that.
    let n = unsafe { GetSystemDirectoryW(dir.as_mut_ptr(), dir.len() as u32) } as usize;
    if n == 0 || n >= dir.len() {
        return Err(failed(
            "find the system directory",
            io::Error::last_os_error(),
        ));
    }
    let mut path: Vec<u16> = dir[..n].to_vec();
    path.extend("\\PktMonApi.dll".encode_utf16());
    path.push(0);
    // SAFETY: `path` is a NUL-terminated full path, live for the call; the file handle must be
    // null. The module is never freed.
    let module =
        unsafe { LoadLibraryExW(path.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
    if module.is_null() {
        return Err(failed(
            "load PktMonApi.dll from the system directory",
            io::Error::last_os_error(),
        ));
    }
    let find = |name: &CStr| {
        // SAFETY: `module` is loaded and never freed; `name` is NUL-terminated and live.
        let function = unsafe { GetProcAddress(module, name.as_ptr().cast()) };
        if function.is_null() {
            Err((
                io::ErrorKind::Unsupported,
                format!(
                    "PktMonApi.dll has no {}: this Windows has no Packet Monitor API",
                    name.to_string_lossy()
                ),
            ))
        } else {
            Ok(function)
        }
    };
    // SAFETY (each transmute): the pointer is the export of that name from PktMonApi.dll, a
    // function with exactly the C signature of the type (packetmonitor.h on Microsoft Learn,
    // WINAPI = system ABI); the module is never unloaded, so the pointer stays valid.
    unsafe {
        Ok(Api {
            initialize: mem::transmute::<*mut c_void, FnInitialize>(find(
                c"PacketMonitorInitialize",
            )?),
            uninitialize: mem::transmute::<*mut c_void, FnUninitialize>(find(
                c"PacketMonitorUninitialize",
            )?),
            enum_data_sources: mem::transmute::<*mut c_void, FnEnumDataSources>(find(
                c"PacketMonitorEnumDataSources",
            )?),
            create_live_session: mem::transmute::<*mut c_void, FnCreateLiveSession>(find(
                c"PacketMonitorCreateLiveSession",
            )?),
            add_single_data_source: mem::transmute::<*mut c_void, FnAddSingleDataSourceToSession>(
                find(c"PacketMonitorAddSingleDataSourceToSession")?,
            ),
            create_realtime_stream: mem::transmute::<*mut c_void, FnCreateRealtimeStream>(find(
                c"PacketMonitorCreateRealtimeStream",
            )?),
            attach_output: mem::transmute::<*mut c_void, FnAttachOutputToSession>(find(
                c"PacketMonitorAttachOutputToSession",
            )?),
            set_session_active: mem::transmute::<*mut c_void, FnSetSessionActive>(find(
                c"PacketMonitorSetSessionActive",
            )?),
            close_realtime_stream: mem::transmute::<*mut c_void, FnCloseRealtimeStream>(find(
                c"PacketMonitorCloseRealtimeStream",
            )?),
            close_session_handle: mem::transmute::<*mut c_void, FnCloseSessionHandle>(find(
                c"PacketMonitorCloseSessionHandle",
            )?),
        })
    }
}

/// A failed HRESULT as an io::Error. HRESULT_FROM_WIN32 values keep their Win32 code.
fn hresult(what: &str, hr: Hresult) -> io::Result<()> {
    if hr >= 0 {
        return Ok(());
    }
    let code = hr as u32;
    if code & 0xFFFF_0000 == 0x8007_0000 {
        let error = io::Error::from_raw_os_error((code & 0xFFFF) as i32);
        return Err(context(what, error));
    }
    Err(io::Error::other(format!(
        "{what} failed (HRESULT 0x{code:08X})"
    )))
}

/// The GUID of a data source's detail, as `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}`.
fn guid_text(detail: &[u64; 2]) -> String {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&detail[0].to_ne_bytes());
    b[8..].copy_from_slice(&detail[1].to_ne_bytes());
    let data1 = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let data2 = u16::from_le_bytes([b[4], b[5]]);
    let data3 = u16::from_le_bytes([b[6], b[7]]);
    format!(
        "{{{data1:08X}-{data2:04X}-{data3:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

/// GUID strings compared without braces and case.
fn same_guid(a: &str, b: &str) -> bool {
    let bare = |s: &str| {
        s.trim()
            .trim_start_matches('{')
            .trim_end_matches('}')
            .to_string()
    };
    bare(a).eq_ignore_ascii_case(&bare(b))
}

/// The text of a NUL-terminated UTF-16 array (all of it when there is no NUL).
fn wide_text(chars: &[u16]) -> String {
    let len = chars.iter().position(|&c| c == 0).unwrap_or(chars.len());
    String::from_utf16_lossy(&chars[..len])
}

/// One network-interface data source as `PacketMonitorEnumDataSources` lists it.
struct Source {
    /// Into the buffer returned with it: for AddSingleDataSourceToSession.
    spec: *const DataSourceSpecification,
    kind: i32,
    name: String,
    description: String,
    id: u32,
    secondary_id: u32,
    parent_id: u32,
    is_present: u32,
    /// The `Detail` union in memory order.
    detail: [u8; 16],
}

impl Source {
    fn guid(&self) -> Option<String> {
        if self.is_present & PRESENT_GUID == 0 {
            return None;
        }
        let low = u64::from_ne_bytes(self.detail[..8].try_into().ok()?);
        let high = u64::from_ne_bytes(self.detail[8..].try_into().ok()?);
        Some(guid_text(&[low, high]))
    }

    fn mac(&self) -> Option<&[u8]> {
        (self.is_present & PRESENT_MAC != 0).then(|| &self.detail[..6])
    }

    /// Every identifying field, without addresses: an IP or MAC detail is only named.
    fn describe(&self) -> String {
        let mut present = Vec::new();
        for (bit, what) in [
            (PRESENT_GUID, "GUID"),
            (PRESENT_IPV6, "IPv6"),
            (PRESENT_IPV4, "IPv4"),
            (PRESENT_MAC, "MAC"),
        ] {
            if self.is_present & bit != 0 {
                present.push(what);
            }
        }
        let detail = match self.guid() {
            Some(guid) => format!("GUID {guid}"),
            None if present.is_empty() => "none".to_string(),
            None => format!("{} (address not shown)", present.join("+")),
        };
        format!(
            "kind={} name={:?} description={:?} id={} secondary_id={} parent_id={} is_present=0x{:x} [{}] detail={detail}",
            self.kind,
            self.name,
            self.description,
            self.id,
            self.secondary_id,
            self.parent_id,
            self.is_present,
            present.join(",")
        )
    }
}

/// What identifies a network adapter, to find its data sources: from GetAdaptersAddresses, or
/// only `InterfaceInfo` when that cannot be read.
struct Adapter {
    /// AdapterName, the GUID string (`InterfaceInfo::id`).
    guid: String,
    friendly_name: String,
    description: String,
    if_index: u32,
    ipv6_if_index: u32,
    luid: u64,
    if_type: u32,
    /// The physical address; used for matching only, never shown.
    mac: Vec<u8>,
    /// Why only `InterfaceInfo` is known.
    note: Option<String>,
}

impl Adapter {
    /// The adapter of `iface`, with what GetAdaptersAddresses tells about it.
    fn of(iface: &InterfaceInfo) -> Adapter {
        let only_info = |note: String| Adapter {
            guid: iface.id.clone(),
            friendly_name: iface.name.clone(),
            description: String::new(),
            if_index: 0,
            ipv6_if_index: 0,
            luid: 0,
            if_type: 0,
            mac: Vec::new(),
            note: Some(note),
        };
        match adapters() {
            Ok(list) => list
                .into_iter()
                .find(|a| same_guid(&a.guid, &iface.id))
                .unwrap_or_else(|| only_info("not in GetAdaptersAddresses".to_string())),
            Err(e) => only_info(format!("GetAdaptersAddresses: {e}")),
        }
    }

    /// Every identifying field, without addresses (the MAC only by its length).
    fn describe(&self) -> String {
        // NET_LUID: Reserved (bits 0-23), NetLuidIndex (24-47), IfType (48-63).
        let luid_index = (self.luid >> 24) & 0xFF_FFFF;
        let luid_type = self.luid >> 48;
        format!(
            "adapter {} friendly_name={:?} description={:?} IfIndex={} Ipv6IfIndex={} LUID=0x{:016X} (NetLuidIndex {luid_index}, IfType {luid_type}) IfType={} MAC length={}{}",
            self.guid,
            self.friendly_name,
            self.description,
            self.if_index,
            self.ipv6_if_index,
            self.luid,
            self.if_type,
            self.mac.len(),
            self.note
                .as_ref()
                .map_or(String::new(), |n| format!(" ({n})"))
        )
    }
}

/// How a data source was found to be an adapter's, strongest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Evidence {
    /// The source's GUID is the AdapterName.
    Guid,
    /// The source's MAC address is the adapter's physical address.
    Mac,
    /// The source's description is the adapter's description.
    Description,
    /// The source's description or name is the adapter's friendly name.
    FriendlyName,
}

impl Evidence {
    /// For the diagnostics: the capture boundary (ARCHITECTURE §9.1) has no way to give it to the
    /// engine.
    #[cfg(test)]
    fn text(self) -> &'static str {
        match self {
            Evidence::Guid => "GUID = AdapterName",
            Evidence::Mac => "MAC address = physical address",
            Evidence::Description => "description = adapter description",
            Evidence::FriendlyName => "description or name = friendly name",
        }
    }
}

fn same_text(a: &str, b: &str) -> bool {
    let (a, b) = (a.trim(), b.trim());
    !a.is_empty() && a.eq_ignore_ascii_case(b)
}

/// The strongest evidence that `source` is `adapter`'s, if any.
fn evidence(source: &Source, adapter: &Adapter) -> Option<Evidence> {
    if source.kind != KIND_NETWORK_INTERFACE {
        return None;
    }
    if source.guid().is_some_and(|g| same_guid(&g, &adapter.guid)) {
        return Some(Evidence::Guid);
    }
    if adapter.mac.len() == 6 && source.mac() == Some(&adapter.mac[..]) {
        return Some(Evidence::Mac);
    }
    if same_text(&source.description, &adapter.description) {
        return Some(Evidence::Description);
    }
    if same_text(&source.description, &adapter.friendly_name)
        || same_text(&source.name, &adapter.friendly_name)
    {
        return Some(Evidence::FriendlyName);
    }
    None
}

/// The sources (indexes into `sources`) found with the strongest evidence there is.
fn best_matches(sources: &[Source], adapter: &Adapter) -> Option<(Evidence, Vec<usize>)> {
    let mut best: Option<(Evidence, Vec<usize>)> = None;
    for (i, source) in sources.iter().enumerate() {
        let Some(found) = evidence(source, adapter) else {
            continue;
        };
        match &mut best {
            Some((strongest, list)) if *strongest == found => list.push(i),
            Some((strongest, _)) if *strongest < found => {}
            _ => best = Some((found, vec![i])),
        }
    }
    best
}

/// The network-interface data sources (`show_hidden`: also the hidden ones). The pointers of
/// the sources point into the returned buffer, which must outlive their use.
fn data_sources(
    api: &Api,
    handle: Handle,
    show_hidden: bool,
) -> io::Result<(Vec<u64>, Vec<Source>)> {
    const WHAT: &str = "PacketMonitorEnumDataSources";
    let hidden = u8::from(show_hidden);
    let mut needed: usize = 0;
    // SAFETY: `handle` is the open Packet Monitor handle; capacity 0 and a null list ask only for
    // the size, which is written to the live `needed`.
    let first = unsafe {
        (api.enum_data_sources)(
            handle,
            KIND_NETWORK_INTERFACE,
            hidden,
            0,
            &mut needed,
            ptr::null_mut(),
        )
    };
    if needed == 0 {
        hresult(WHAT, first)?;
        return Ok((Vec::new(), Vec::new()));
    }
    let mut buffer = vec![0u64; needed.div_ceil(8)];
    let capacity = buffer.len() * 8;
    // SAFETY: `buffer` is live, writable, 8-byte aligned and `capacity` bytes long; the DLL writes
    // the list (count, pointer array, specifications) into it and keeps no pointer to it.
    let filled = unsafe {
        (api.enum_data_sources)(
            handle,
            KIND_NETWORK_INTERFACE,
            hidden,
            capacity,
            &mut needed,
            buffer.as_mut_ptr().cast(),
        )
    };
    hresult(WHAT, filled)?;
    // PACKETMONITOR_DATA_SOURCE_LIST: UINT32 NumDataSources, then at offset 8 the pointers.
    let count = (buffer[0] & 0xFFFF_FFFF) as usize;
    let base = buffer.as_ptr().cast::<u8>();
    let mut sources = Vec::new();
    for i in 0..count {
        let Some(&slot) = buffer.get(1 + i) else {
            break;
        };
        // Only specifications inside the buffer are used (measured: they all are).
        let Some(offset) = (slot as usize).checked_sub(base as usize) else {
            continue;
        };
        if offset + size_of::<DataSourceSpecification>() > capacity {
            continue;
        }
        // SAFETY: `offset` plus the specification size is within the `capacity` bytes of
        // `buffer`, so the pointer stays inside it.
        let spec = unsafe { base.add(offset) }.cast::<DataSourceSpecification>();
        // SAFETY: `spec` points at `size_of::<DataSourceSpecification>()` initialized bytes inside
        // `buffer` (zeroed, then written by the DLL); read_unaligned does not need alignment.
        let read = unsafe { ptr::read_unaligned(spec) };
        let mut detail = [0u8; 16];
        detail[..8].copy_from_slice(&read.detail[0].to_ne_bytes());
        detail[8..].copy_from_slice(&read.detail[1].to_ne_bytes());
        sources.push(Source {
            spec,
            kind: read.kind,
            name: wide_text(&read.name),
            description: wide_text(&read.description),
            id: read.id,
            secondary_id: read.secondary_id,
            parent_id: read.parent_id,
            is_present: read.is_present,
            detail,
        });
    }
    Ok((buffer, sources))
}

/// The data sources of `adapter`: the visible ones first, then also the hidden ones. Each
/// pointer points into the returned buffer. When none is found, the error names the evidence
/// looked for and lists the sources (without addresses).
fn find_sources(
    api: &Api,
    handle: Handle,
    adapter: &Adapter,
) -> io::Result<(Vec<u64>, Vec<*const DataSourceSpecification>, Evidence)> {
    let mut seen = Vec::new();
    for show_hidden in [false, true] {
        let (buffer, sources) = data_sources(api, handle, show_hidden)?;
        if let Some((found, picked)) = best_matches(&sources, adapter) {
            let specs = picked.iter().map(|&i| sources[i].spec).collect();
            return Ok((buffer, specs, found));
        }
        let listed: Vec<String> = sources.iter().map(Source::describe).collect();
        seen.push(format!(
            "showHidden={show_hidden}: {} [{}]",
            sources.len(),
            listed.join(" | ")
        ));
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!(
            "no Packet Monitor network-interface data source matches by GUID, MAC address, description or name: {}; sources {}",
            adapter.describe(),
            seen.join("; ")
        ),
    ))
}

/// GAA_FLAG_SKIP_UNICAST | SKIP_ANYCAST | SKIP_MULTICAST | SKIP_DNS_SERVER: no addresses.
const GAA_FLAGS_NO_ADDRESSES: u32 = 0x1 | 0x2 | 0x4 | 0x8;
const AF_UNSPEC: u32 = 0;
const ERROR_BUFFER_OVERFLOW: u32 = 111;
const ERROR_NO_DATA: u32 = 232;
/// First buffer size Microsoft recommends for GetAdaptersAddresses; the list can grow between
/// two calls, so it is tried a few times.
const ADAPTERS_FIRST_BYTES: u32 = 15 * 1024;
const ADAPTERS_ATTEMPTS: usize = 3;

/// `IP_ADAPTER_ADDRESSES_LH` (x64, 448 bytes measured with cl.exe). Only the fields
/// read here are named; the rest is opaque.
#[repr(C)]
struct AdapterAddresses {
    _length: u32,
    if_index: u32,
    next: *const AdapterAddresses,
    adapter_name: *const c_char,
    /// FirstUnicast, FirstAnycast, FirstMulticast, FirstDnsServer, DnsSuffix.
    _lists: [*const c_void; 5],
    description: *const u16,
    friendly_name: *const u16,
    physical_address: [u8; 8],
    physical_address_length: u32,
    _flags: u32,
    _mtu: u32,
    if_type: u32,
    _oper_status: i32,
    ipv6_if_index: u32,
    _zone_indices: [u32; 16],
    _first_prefix: *const c_void,
    _link_speeds: [u64; 2],
    _first_wins_server: *const c_void,
    _first_gateway: *const c_void,
    _metrics: [u32; 2],
    luid: u64,
    /// Dhcpv4Server .. FirstDnsSuffix.
    _rest: [u64; 27],
}

const _: () = {
    assert!(size_of::<AdapterAddresses>() == 448);
    assert!(offset_of!(AdapterAddresses, if_index) == 4);
    assert!(offset_of!(AdapterAddresses, next) == 8);
    assert!(offset_of!(AdapterAddresses, adapter_name) == 16);
    assert!(offset_of!(AdapterAddresses, description) == 64);
    assert!(offset_of!(AdapterAddresses, friendly_name) == 72);
    assert!(offset_of!(AdapterAddresses, physical_address) == 80);
    assert!(offset_of!(AdapterAddresses, physical_address_length) == 88);
    assert!(offset_of!(AdapterAddresses, if_type) == 100);
    assert!(offset_of!(AdapterAddresses, ipv6_if_index) == 108);
    assert!(offset_of!(AdapterAddresses, _first_gateway) == 208);
    assert!(offset_of!(AdapterAddresses, luid) == 224);
};

// The same declaration as in `win_raw.rs`.
#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn GetAdaptersAddresses(
        family: u32,
        flags: u32,
        reserved: *mut c_void,
        addresses: *mut c_void,
        size: *mut u32,
    ) -> u32;
}

/// The adapters with what identifies them (no addresses are asked for). `interfaces()` gives
/// the same adapters without these fields.
fn adapters() -> io::Result<Vec<Adapter>> {
    let mut size = ADAPTERS_FIRST_BYTES;
    for _ in 0..ADAPTERS_ATTEMPTS {
        // u64 words: the structs need 8-byte alignment.
        let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
        // SAFETY: `buffer` is live and writable for at least `size` bytes and `size` is a live
        // u32; the function writes a list whose pointers point into `buffer`, or the size it
        // needs into `size`, and keeps no pointer.
        let rc = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC,
                GAA_FLAGS_NO_ADDRESSES,
                ptr::null_mut(),
                buffer.as_mut_ptr().cast(),
                &mut size,
            )
        };
        match rc {
            0 => return Ok(read_adapters(&buffer)),
            ERROR_NO_DATA => return Ok(Vec::new()),
            ERROR_BUFFER_OVERFLOW => continue,
            _ => return Err(io::Error::from_raw_os_error(rc as i32)),
        }
    }
    Err(io::Error::from_raw_os_error(ERROR_BUFFER_OVERFLOW as i32))
}

/// Reads the list that a successful GetAdaptersAddresses wrote into `buffer`.
fn read_adapters(buffer: &[u64]) -> Vec<Adapter> {
    let mut list = Vec::new();
    let mut next = buffer.as_ptr().cast::<AdapterAddresses>();
    while !next.is_null() {
        // SAFETY: `next` is the start of `buffer` or a `Next` pointer of the list, which
        // GetAdaptersAddresses made point to an aligned IP_ADAPTER_ADDRESSES_LH inside `buffer`
        // (or null, which ended the loop); `buffer` is borrowed for this whole function.
        let a = unsafe { &*next };
        let mac_len = (a.physical_address_length as usize).min(a.physical_address.len());
        let name = if a.adapter_name.is_null() {
            String::new()
        } else {
            // SAFETY: a non-null, NUL-terminated ANSI string inside `buffer`.
            unsafe { CStr::from_ptr(a.adapter_name) }
                .to_string_lossy()
                .into_owned()
        };
        list.push(Adapter {
            guid: name,
            // SAFETY: null or NUL-terminated UTF-16 strings inside `buffer`.
            friendly_name: unsafe { wide_at(a.friendly_name) },
            // SAFETY: as above.
            description: unsafe { wide_at(a.description) },
            if_index: a.if_index,
            ipv6_if_index: a.ipv6_if_index,
            luid: a.luid,
            if_type: a.if_type,
            mac: a.physical_address[..mac_len].to_vec(),
            note: None,
        });
        next = a.next;
    }
    list
}

/// # Safety
/// `text` is null or points to a NUL-terminated UTF-16 string that stays valid for the call.
unsafe fn wide_at(text: *const u16) -> String {
    if text.is_null() {
        return String::new();
    }
    let mut len = 0;
    // SAFETY: every character up to and including the NUL may be read (the caller's promise).
    while unsafe { *text.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: the `len` characters before the NUL were just read.
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, len) })
}

/// What the callbacks share with the capture. One reference is given to Packet Monitor for good,
/// so it outlives any late callback; `close` empties it.
struct Context {
    iface: String,
    snaplen: usize,
    state: Mutex<CallbackState>,
    missed: AtomicU64,
    /// The first error after start (fatal stream event, panic in the callback).
    failure: Mutex<Option<String>>,
}

#[derive(Default)]
struct CallbackState {
    /// None once stopped or failed: nothing is delivered any more.
    on_packet: Option<OnPacket>,
    recent: Recent,
}

impl Context {
    fn on_data(&self, report: Report<'_>) {
        if report.missed > 0 {
            self.missed.fetch_add(report.missed, Ordering::SeqCst);
        }
        let Some((meta, bytes, length)) = report.packet else {
            return;
        };
        let at = SystemTime::now();
        let mut state = lock(&self.state);
        let CallbackState { on_packet, recent } = &mut *state;
        let Some(on_packet) = on_packet.as_mut() else {
            return;
        };
        if !recent.first_time((meta.pkt_group_id, meta.pkt_count)) {
            return;
        }
        if let Some(packet) = convert(&meta, bytes, length, &self.iface, self.snaplen, at) {
            on_packet(packet);
        }
    }

    /// Records the first failure and stops delivering.
    fn fail(&self, text: String) {
        lock(&self.failure).get_or_insert(text);
        let callback = lock(&self.state).on_packet.take();
        drop(callback);
    }
}

/// One data callback's content, borrowed from the descriptor for the time of the callback.
struct Report<'a> {
    missed: u64,
    /// The metadata, the packet bytes present and the packet length reported.
    packet: Option<(Metadata, &'a [u8], u32)>,
}

impl Report<'_> {
    /// # Safety
    /// `data` is null or points to a descriptor that Packet Monitor keeps valid, together with
    /// the `data_size` bytes at `data.data`, until the callback returns. The result must not be
    /// used after that.
    unsafe fn read<'a>(data: *const DataDescriptor) -> Option<Report<'a>> {
        if data.is_null() {
            return None;
        }
        // SAFETY: non-null and valid for the callback (the caller's promise).
        let d = unsafe { &*data };
        let missed = u64::from(d.missed_packet_write_count) + u64::from(d.missed_packet_read_count);
        let size = d.data_size as usize;
        let meta_at = d.metadata_offset as usize;
        let packet_at = d.packet_offset as usize;
        let inside = !d.data.is_null()
            && meta_at
                .checked_add(size_of::<Metadata>())
                .is_some_and(|end| end <= size)
            && packet_at <= size;
        if !inside {
            return Some(Report {
                missed,
                packet: None,
            });
        }
        // SAFETY: the metadata lies within the `size` valid bytes at `d.data` (checked above);
        // read_unaligned copies it without assuming alignment.
        let meta = unsafe { ptr::read_unaligned(d.data.add(meta_at).cast::<Metadata>()) };
        let present = (size - packet_at).min(d.packet_length as usize);
        // SAFETY: `packet_at + present <= size` (checked above), so the slice lies within the
        // valid bytes, which stay unchanged until the callback returns.
        let bytes = unsafe { std::slice::from_raw_parts(d.data.add(packet_at), present) };
        Some(Report {
            missed,
            packet: Some((meta, bytes, d.packet_length)),
        })
    }
}

extern "system" fn on_data(context: *mut c_void, data: *const DataDescriptor) {
    // SAFETY: `context` is the user context given in the stream configuration: a pointer from
    // `Arc::into_raw` whose reference is never given back, so the Context is alive.
    let context = unsafe { &*context.cast_const().cast::<Context>() };
    // A panic must not unwind into PktMonApi.dll (that would abort); it ends the delivery.
    let delivered = panic::catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Packet Monitor keeps the descriptor and its data valid while this callback
        // runs, and `report` does not outlive the closure.
        if let Some(report) = unsafe { Report::read(data) } {
            context.on_data(report);
        }
    }));
    if delivered.is_err() {
        context.fail("the packet callback panicked; capture stopped".to_string());
    }
}

extern "system" fn on_event(context: *mut c_void, info: *const c_void, kind: i32) {
    // SAFETY: as in `on_data`.
    let context = unsafe { &*context.cast_const().cast::<Context>() };
    let _ = panic::catch_unwind(AssertUnwindSafe(|| match kind {
        EVENT_STOPPED if !info.is_null() => {
            // SAFETY: for a Stopped event the info union holds a STREAM_STOP_INFO_OUT, valid
            // while the callback runs; read_unaligned copies its 8 bytes.
            let stop = unsafe { ptr::read_unaligned(info.cast::<StreamStopInfo>()) };
            if stop.is_fatal_error != 0 {
                context.fail(format!(
                    "Packet Monitor stopped the capture after a fatal error (reason {})",
                    stop.reason
                ));
            }
        }
        EVENT_FATAL_ERROR => {
            context.fail("Packet Monitor reported a fatal stream error".to_string());
        }
        _ => {}
    }));
}

/// The steps of a close and how long each took.
type Steps = Vec<(&'static str, Duration)>;

/// A Packet Monitor capture of one network interface: live session, the interface's data
/// sources, a real-time stream with callbacks.
struct PktmonCapture {
    api: &'static Api,
    handle: Handle,
    session: Handle,
    stream: Handle,
    active: bool,
    context: Option<Arc<Context>>,
    /// The data source list that the session's sources were taken from.
    _sources: Vec<u64>,
    driver: DriverUse,
}

impl PktmonCapture {
    /// The call order, as measured: Initialize → EnumDataSources → CreateLiveSession →
    /// AddSingleDataSourceToSession (the interface's NIC sources) → CreateRealtimeStream →
    /// AttachOutputToSession → SetSessionActive(TRUE). On failure everything is undone, and the
    /// callback is put back into `on_packet` when it can no longer be called.
    fn start(
        iface: &InterfaceInfo,
        snaplen: usize,
        on_packet: &mut Option<OnPacket>,
    ) -> io::Result<PktmonCapture> {
        let api = api()?;
        let mut capture = PktmonCapture {
            api,
            handle: ptr::null_mut(),
            session: ptr::null_mut(),
            stream: ptr::null_mut(),
            active: false,
            context: None,
            _sources: Vec::new(),
            driver: DriverUse::acquire()?,
        };
        match capture.open(iface, snaplen, on_packet) {
            Ok(()) => Ok(capture),
            Err(error) => {
                let (closed, callback) = capture.close();
                if on_packet.is_none() {
                    *on_packet = callback;
                }
                // The cause first; a failure of undoing is added to it.
                Err(match closed {
                    Ok(()) => error,
                    Err(e) => io::Error::new(error.kind(), format!("{error}; then: {e}")),
                })
            }
        }
    }

    fn open(
        &mut self,
        iface: &InterfaceInfo,
        snaplen: usize,
        on_packet: &mut Option<OnPacket>,
    ) -> io::Result<()> {
        let api = self.api;
        // SAFETY: plain values, a null reserved pointer as documented, and `self.handle` as the
        // live out value.
        let hr = unsafe { (api.initialize)(API_VERSION_1_0, ptr::null_mut(), &mut self.handle) };
        hresult("PacketMonitorInitialize", hr)?;
        if self.handle.is_null() {
            return Err(io::Error::other(
                "PacketMonitorInitialize returned no handle",
            ));
        }
        let (buffer, sources, _evidence) = find_sources(api, self.handle, &Adapter::of(iface))?;
        self._sources = buffer;
        let name = wide("SockWorker");
        // SAFETY: an open handle; `name` is NUL-terminated and live for the call; `self.session`
        // is the live out value.
        let hr =
            unsafe { (api.create_live_session)(self.handle, name.as_ptr(), &mut self.session) };
        hresult("PacketMonitorCreateLiveSession", hr)?;
        for source in sources {
            // SAFETY: an open session; `source` points to a specification inside
            // `self._sources`, which is alive (moved, not reallocated) until the capture ends.
            let hr = unsafe { (api.add_single_data_source)(self.session, source) };
            hresult("PacketMonitorAddSingleDataSourceToSession", hr)?;
        }
        let Some(callback) = on_packet.take() else {
            return Err(io::Error::other("no packet callback to start with"));
        };
        let context = Arc::new(Context {
            iface: iface.name.clone(),
            snaplen,
            state: Mutex::new(CallbackState {
                on_packet: Some(callback),
                recent: Recent::default(),
            }),
            missed: AtomicU64::new(0),
            failure: Mutex::new(None),
        });
        self.context = Some(context.clone());
        let config = StreamConfiguration {
            // One reference for Packet Monitor, never given back (see `Context`).
            user_context: Arc::into_raw(context).cast_mut().cast(),
            event_callback: Some(on_event),
            data_callback: Some(on_data),
            buffer_size_multiplier: PKTMON_BUFFER_MULTIPLIER,
            truncation_size: PKTMON_TRUNCATION_BYTES,
        };
        // SAFETY: an open handle; `config` is live for the call and its callbacks and context
        // stay valid for the life of the process; `self.stream` is the live out value.
        let hr = unsafe { (api.create_realtime_stream)(self.handle, &config, &mut self.stream) };
        hresult("PacketMonitorCreateRealtimeStream", hr)?;
        // SAFETY: an open session and an open stream.
        let hr = unsafe { (api.attach_output)(self.session, self.stream) };
        hresult("PacketMonitorAttachOutputToSession", hr)?;
        // SAFETY: an open session with its sources and output attached.
        let hr = unsafe { (api.set_session_active)(self.session, 1) };
        hresult("PacketMonitorSetSessionActive(TRUE)", hr)?;
        self.active = true;
        Ok(())
    }

    fn missed(&self) -> u64 {
        self.context
            .as_ref()
            .map_or(0, |c| c.missed.load(Ordering::SeqCst))
    }

    fn failed(&self) -> bool {
        self.context
            .as_ref()
            .is_some_and(|c| lock(&c.failure).is_some())
    }

    /// SetSessionActive(FALSE) → CloseRealtimeStream → CloseSessionHandle → Uninitialize, then
    /// gives the driver back. FreeLibrary is never called (a late callback stays harmless).
    /// Returns the first error and the callback, which is no longer called.
    fn close(&mut self) -> (io::Result<()>, Option<OnPacket>) {
        self.close_timed(&mut Vec::new())
    }

    /// `close`, adding each step that ran and how long it took to `steps` (the diagnostics
    /// compare them with the close deadline, ARCHITECTURE §5.6).
    fn close_timed(&mut self, steps: &mut Steps) -> (io::Result<()>, Option<OnPacket>) {
        let api = self.api;
        let mut result = Ok(());
        if mem::replace(&mut self.active, false) {
            let started = Instant::now();
            // SAFETY: an open, active session. No callback comes after this returns (measured).
            let hr = unsafe { (api.set_session_active)(self.session, 0) };
            steps.push(("SetSessionActive(FALSE)", started.elapsed()));
            result = hresult("PacketMonitorSetSessionActive(FALSE)", hr);
        }
        let stream = mem::replace(&mut self.stream, ptr::null_mut());
        if !stream.is_null() {
            let started = Instant::now();
            // SAFETY: a stream created by this capture, closed only here, once.
            unsafe { (api.close_realtime_stream)(stream) };
            steps.push(("CloseRealtimeStream", started.elapsed()));
        }
        let session = mem::replace(&mut self.session, ptr::null_mut());
        if !session.is_null() {
            let started = Instant::now();
            // SAFETY: a session created by this capture, closed only here, once.
            unsafe { (api.close_session_handle)(session) };
            steps.push(("CloseSessionHandle", started.elapsed()));
        }
        let handle = mem::replace(&mut self.handle, ptr::null_mut());
        if !handle.is_null() {
            let started = Instant::now();
            // SAFETY: the handle from Initialize, given back only here, once.
            unsafe { (api.uninitialize)(handle) };
            steps.push(("Uninitialize", started.elapsed()));
        }
        let mut callback = None;
        if let Some(context) = &self.context {
            // Packet Monitor keeps its reference: leave the Context empty for it.
            callback = mem::take(&mut *lock(&context.state)).on_packet;
            if let Some(text) = lock(&context.failure).take() {
                result = result.and(Err(io::Error::other(text)));
            }
        }
        let started = Instant::now();
        let released = self.driver.release();
        let step = match released {
            Ok(true) => "driver: QueryServiceStatus + ControlService(STOP)",
            _ => "driver: release without a stop",
        };
        steps.push((step, started.elapsed()));
        result = result.and(released.map(drop));
        (result, callback)
    }

    fn stop(mut self) -> io::Result<()> {
        self.close().0
    }
}

impl Drop for PktmonCapture {
    fn drop(&mut self) {
        // After `stop` this does nothing. Reached otherwise only while unwinding, when nothing
        // can be told: the capture and the driver are still put back.
        let _ = self.close();
    }
}

/// Recently seen (PktGroupId, PktCount) keys, oldest first out.
#[derive(Default)]
struct Recent {
    keys: HashSet<(u64, u16)>,
    order: VecDeque<(u64, u16)>,
}

impl Recent {
    /// True the first time a key is seen (among the last `CAPTURE_DEDUP_REMEMBER`).
    fn first_time(&mut self, key: (u64, u16)) -> bool {
        if !self.keys.insert(key) {
            return false;
        }
        self.order.push_back(key);
        if self.order.len() > CAPTURE_DEDUP_REMEMBER
            && let Some(old) = self.order.pop_front()
        {
            self.keys.remove(&old);
        }
        true
    }
}

/// PKTMON_DIRECTION_TAG: In, Rx, Ingress are received; Out, Tx, Egress are sent.
fn direction(tag: u16) -> Option<Direction> {
    match tag {
        1 | 3 | 5 => Some(Direction::Rx),
        2 | 4 | 6 => Some(Direction::Tx),
        _ => None,
    }
}

/// One Packet Monitor report as a captured packet (ARCHITECTURE §9.4): an Ethernet frame stays
/// Ethernet; an IP packet, and the IP packet inside a Wi-Fi (802.11) data frame, are Raw. Other
/// kinds (and Wi-Fi frames without IP) are not kept. `length` is the reported packet length;
/// `bytes` what is present of it.
fn convert(
    meta: &Metadata,
    bytes: &[u8],
    length: u32,
    iface: &str,
    snaplen: usize,
    at: SystemTime,
) -> Option<CapturedPacket> {
    let dir = direction(meta.direction_name);
    let (link, payload) = match meta.packet_type {
        PACKET_ETHERNET => (LinkType::Ethernet, bytes),
        PACKET_IP => (LinkType::Raw, bytes),
        PACKET_WIFI => (LinkType::Raw, ip_of_wifi(bytes)?),
        _ => return None,
    };
    // `payload` is a tail of `bytes`: what is in front of it was taken off.
    let removed = bytes.len() - payload.len();
    let wire = (length as usize).max(bytes.len()) - removed;
    Some(CapturedPacket {
        at,
        dir,
        iface: iface.to_string(),
        link,
        data: payload[..payload.len().min(snaplen)].to_vec(),
        orig_len: u32::try_from(wire).unwrap_or(u32::MAX),
        // Windows outgoing offload: a sent packet may not have its checksums filled in yet.
        csum_offloaded: dir == Some(Direction::Tx),
    })
}

/// The IP packet (IPv4 or IPv6) inside an 802.11 data frame with an RFC 1042 or bridge-tunnel
/// LLC/SNAP header. None for other frames: management, control, null data, protected (still
/// encrypted), A-MSDU, or not IP.
fn ip_of_wifi(frame: &[u8]) -> Option<&[u8]> {
    let (fc0, fc1) = (*frame.first()?, *frame.get(1)?);
    let frame_type = (fc0 >> 2) & 0x3;
    let subtype = fc0 >> 4;
    // Data frames only, and not the null-data subtypes (bit 2 of the subtype).
    if frame_type != 2 || subtype & 0x4 != 0 {
        return None;
    }
    let (to_ds, from_ds) = (fc1 & 0x01 != 0, fc1 & 0x02 != 0);
    let protected = fc1 & 0x40 != 0;
    let order = fc1 & 0x80 != 0;
    if protected {
        return None;
    }
    let qos = subtype & 0x8 != 0;
    let mut header = 24;
    if to_ds && from_ds {
        header += 6;
    }
    if qos {
        // QoS Control; bit 7 of its first byte marks an A-MSDU.
        if frame.get(header)? & 0x80 != 0 {
            return None;
        }
        header += 2;
        if order {
            // HT Control.
            header += 4;
        }
    }
    let llc = frame.get(header..header + 8)?;
    let snap = llc[..3] == [0xAA, 0xAA, 0x03]
        && (llc[3..6] == [0x00, 0x00, 0x00] || llc[3..6] == [0x00, 0x00, 0xF8]);
    if !snap {
        return None;
    }
    let ip = &frame[header + 8..];
    let version = ip.first()? >> 4;
    match (u16::from_be_bytes([llc[6], llc[7]]), version) {
        (0x0800, 4) | (0x86DD, 6) => Some(ip),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta(direction_name: u16, packet_type: u16, group: u64, count: u16) -> Metadata {
        Metadata {
            pkt_group_id: group,
            pkt_count: count,
            direction_name,
            packet_type,
            ..Metadata::default()
        }
    }

    /// A minimal IPv4 header (20 bytes) followed by `payload`.
    fn ipv4(payload: &[u8]) -> Vec<u8> {
        let mut p = vec![
            0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
        ];
        p.extend_from_slice(payload);
        p
    }

    fn snap(ethertype: u16) -> Vec<u8> {
        let [hi, lo] = ethertype.to_be_bytes();
        vec![0xAA, 0xAA, 0x03, 0, 0, 0, hi, lo]
    }

    #[test]
    fn capabilities_follow_the_windows_table() {
        let mut asked = false;
        let caps = decide(Ok(false), || {
            asked = true;
            true
        });
        assert!(!asked, "Packet Monitor is not looked up without elevation");
        assert_eq!(
            caps,
            Capabilities {
                elevated: false,
                ping: Availability::Available,
                raw: Availability::Unavailable(Reason::NotElevated),
                nic_capture: Availability::Unavailable(Reason::NotElevated),
                loopback_capture: Availability::Unavailable(Reason::NotElevated),
                nic_capture_backend: None,
            }
        );
        let caps = decide(Ok(true), || true);
        assert_eq!(
            caps,
            Capabilities {
                elevated: true,
                ping: Availability::Available,
                raw: Availability::Available,
                nic_capture: Availability::Available,
                loopback_capture: Availability::Available,
                nic_capture_backend: Some(CaptureBackend::Pktmon),
            }
        );
        let caps = decide(Ok(true), || false);
        assert_eq!(
            caps.nic_capture,
            Availability::Limited(Limitation::OutgoingOnly)
        );
        assert_eq!(caps.nic_capture_backend, Some(CaptureBackend::Rcvall));
        assert_eq!(caps.loopback_capture, Availability::Available);
        let caps = decide(Err("token: access denied".to_string()), || true);
        assert!(!caps.elevated);
        assert_eq!(caps.ping, Availability::Available);
        assert_eq!(
            caps.raw,
            Availability::Unavailable(Reason::Os("token: access denied".to_string()))
        );
        assert_eq!(caps.nic_capture_backend, None);
    }

    /// On this computer (ARCHITECTURE §10.1): tests normally run without elevation.
    #[test]
    fn capabilities_of_this_process() {
        let caps = capabilities();
        assert_eq!(caps.ping, Availability::Available);
        assert_eq!(caps.elevated, is_elevated().unwrap());
        if caps.elevated {
            assert_eq!(caps.raw, Availability::Available);
            assert_eq!(caps.loopback_capture, Availability::Available);
            assert!(caps.nic_capture_backend.is_some());
        } else {
            for availability in [&caps.raw, &caps.nic_capture, &caps.loopback_capture] {
                assert_eq!(
                    *availability,
                    Availability::Unavailable(Reason::NotElevated)
                );
            }
            assert_eq!(caps.nic_capture_backend, None);
        }
    }

    /// Without elevation nothing is opened or loaded: the start fails at once.
    #[test]
    fn start_without_elevation_is_permission_denied() {
        if is_elevated().unwrap() {
            return;
        }
        for source in [
            CaptureSource::LoopbackV4,
            CaptureSource::Interface {
                id: "{00000000-0000-0000-0000-000000000000}".to_string(),
            },
        ] {
            let on_packet: OnPacket = Box::new(|_| panic!("no packet without a capture"));
            let error = CaptureHandle::start(&source, false, 65535, on_packet)
                .err()
                .unwrap();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
        }
    }

    #[test]
    fn directions_map_to_rx_and_tx() {
        for tag in [1, 3, 5] {
            assert_eq!(direction(tag), Some(Direction::Rx));
        }
        for tag in [2, 4, 6] {
            assert_eq!(direction(tag), Some(Direction::Tx));
        }
        assert_eq!(direction(0), None);
        assert_eq!(direction(7), None);
    }

    #[test]
    fn reports_by_packet_type() {
        let at = SystemTime::now();
        let frame: Vec<u8> = (0..100).collect();
        // Ethernet stays a frame; cut to the snaplen, the length kept.
        let p = convert(
            &meta(3, PACKET_ETHERNET, 1, 1),
            &frame,
            100,
            "Ethernet",
            60,
            at,
        )
        .unwrap();
        assert_eq!(p.link, LinkType::Ethernet);
        assert_eq!(p.data, frame[..60]);
        assert_eq!(p.orig_len, 100);
        assert_eq!(p.dir, Some(Direction::Rx));
        assert!(!p.csum_offloaded);
        assert_eq!(p.iface, "Ethernet");
        assert_eq!(p.at, at);
        // IP is Raw. A sent packet may be offloaded. A length beyond the bytes present (cut by
        // Packet Monitor) is kept.
        let packet = ipv4(b"hello");
        let p = convert(
            &meta(4, PACKET_IP, 1, 1),
            &packet,
            9500,
            "Wi-Fi",
            262_144,
            at,
        )
        .unwrap();
        assert_eq!(p.link, LinkType::Raw);
        assert_eq!(p.data, packet);
        assert_eq!(p.orig_len, 9500);
        assert_eq!(p.dir, Some(Direction::Tx));
        assert!(p.csum_offloaded);
        // Wi-Fi: only the IP packet, its length without the 802.11 and LLC headers.
        let mut wifi = vec![0x08, 0x02];
        wifi.extend_from_slice(&[0; 22]);
        wifi.extend(snap(0x0800));
        wifi.extend(&packet);
        let total = u32::try_from(wifi.len()).unwrap();
        let p = convert(
            &meta(3, PACKET_WIFI, 1, 1),
            &wifi,
            total,
            "Wi-Fi",
            262_144,
            at,
        )
        .unwrap();
        assert_eq!(p.link, LinkType::Raw);
        assert_eq!(p.data, packet);
        assert_eq!(p.orig_len, u32::try_from(packet.len()).unwrap());
        // Other kinds are not kept.
        assert!(convert(&meta(3, 7, 1, 1), &frame, 100, "x", 100, at).is_none());
        assert!(convert(&meta(3, 0, 1, 1), &frame, 100, "x", 100, at).is_none());
    }

    #[test]
    fn wifi_data_frames_give_their_ip_packet() {
        let packet = ipv4(b"x");
        let with = |fc: [u8; 2], extra: &[u8], llc: Vec<u8>, ip: &[u8]| {
            let mut f = fc.to_vec();
            f.extend_from_slice(&[0; 22]);
            f.extend_from_slice(extra);
            f.extend(llc);
            f.extend_from_slice(ip);
            f
        };
        // Plain data, to the AP.
        let f = with([0x08, 0x01], &[], snap(0x0800), &packet);
        assert_eq!(ip_of_wifi(&f), Some(&packet[..]));
        // QoS data (2-byte QoS Control).
        let f = with([0x88, 0x02], &[0x00, 0x00], snap(0x0800), &packet);
        assert_eq!(ip_of_wifi(&f), Some(&packet[..]));
        // QoS data with HT Control (order bit).
        let f = with([0x88, 0x82], &[0, 0, 1, 2, 3, 4], snap(0x0800), &packet);
        assert_eq!(ip_of_wifi(&f), Some(&packet[..]));
        // Four addresses (to and from DS).
        let f = with([0x08, 0x03], &[9; 6], snap(0x0800), &packet);
        assert_eq!(ip_of_wifi(&f), Some(&packet[..]));
        // IPv6 and the bridge-tunnel SNAP.
        let mut v6 = vec![0x60];
        v6.extend_from_slice(&[0; 39]);
        let mut llc = snap(0x86DD);
        llc[5] = 0xF8;
        let f = with([0x08, 0x02], &[], llc, &v6);
        assert_eq!(ip_of_wifi(&f), Some(&v6[..]));
        // Not kept: management, null data, protected, A-MSDU, ARP, wrong version, short.
        assert_eq!(
            ip_of_wifi(&with([0x80, 0x00], &[], snap(0x0800), &packet)),
            None
        );
        assert_eq!(
            ip_of_wifi(&with([0x48, 0x01], &[], snap(0x0800), &packet)),
            None
        );
        assert_eq!(
            ip_of_wifi(&with([0x08, 0x41], &[], snap(0x0800), &packet)),
            None
        );
        assert_eq!(
            ip_of_wifi(&with([0x88, 0x02], &[0x80, 0], snap(0x0800), &packet)),
            None
        );
        assert_eq!(
            ip_of_wifi(&with([0x08, 0x02], &[], snap(0x0806), &packet)),
            None
        );
        assert_eq!(
            ip_of_wifi(&with([0x08, 0x02], &[], snap(0x86DD), &packet)),
            None
        );
        assert_eq!(ip_of_wifi(&f[..30]), None);
        assert_eq!(ip_of_wifi(&[]), None);
    }

    #[test]
    fn repeated_reports_are_kept_once() {
        let mut recent = Recent::default();
        assert!(recent.first_time((1, 0)));
        assert!(!recent.first_time((1, 0)));
        assert!(recent.first_time((1, 1)));
        assert!(recent.first_time((2, 0)));
        // Only the last CAPTURE_DEDUP_REMEMBER keys are remembered.
        for group in 10..10 + CAPTURE_DEDUP_REMEMBER as u64 {
            assert!(recent.first_time((group, 0)));
        }
        assert_eq!(recent.keys.len(), CAPTURE_DEDUP_REMEMBER);
        assert!(recent.first_time((1, 0)));
        assert!(!recent.first_time((10 + CAPTURE_DEDUP_REMEMBER as u64 - 1, 0)));
    }

    #[test]
    fn data_source_guids_compare_like_adapter_names() {
        // {6B29FC40-CA47-1067-B31D-00DD010662DA} in memory (Data1..3 little endian).
        let bytes: [u8; 16] = [
            0x40, 0xFC, 0x29, 0x6B, 0x47, 0xCA, 0x67, 0x10, 0xB3, 0x1D, 0x00, 0xDD, 0x01, 0x06,
            0x62, 0xDA,
        ];
        let detail = [
            u64::from_ne_bytes(bytes[..8].try_into().unwrap()),
            u64::from_ne_bytes(bytes[8..].try_into().unwrap()),
        ];
        let text = guid_text(&detail);
        assert_eq!(text, "{6B29FC40-CA47-1067-B31D-00DD010662DA}");
        assert!(same_guid(&text, "{6b29fc40-ca47-1067-b31d-00dd010662da}"));
        assert!(same_guid(&text, "6B29FC40-CA47-1067-B31D-00DD010662DA"));
        assert!(!same_guid(&text, "{6B29FC40-CA47-1067-B31D-00DD010662DB}"));
    }

    #[test]
    fn hresults_keep_win32_codes() {
        assert!(hresult("x", 0).is_ok());
        assert!(hresult("x", 1).is_ok());
        // E_ACCESSDENIED = HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED).
        let error = hresult("init", 0x8007_0005_u32 as i32).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(error.to_string().starts_with("init: "), "{error}");
        let error = hresult("init", 0x8000_4005_u32 as i32).unwrap_err();
        assert!(error.to_string().contains("0x80004005"), "{error}");
    }

    /// A callback descriptor: offsets checked, missed counts added, bytes limited.
    #[test]
    fn descriptors_are_read_within_their_data() {
        let mut data = vec![0u8; 48 + 10];
        let m = meta(3, PACKET_IP, 77, 2);
        // SAFETY (test): `data` has room for one Metadata at offset 0; write_unaligned needs no
        // alignment.
        unsafe { ptr::write_unaligned(data.as_mut_ptr().cast::<Metadata>(), m) };
        data[48..].copy_from_slice(&[0x45; 10]);
        let descriptor = DataDescriptor {
            data: data.as_ptr(),
            data_size: 58,
            metadata_offset: 0,
            packet_offset: 48,
            packet_length: 1500,
            missed_packet_write_count: 2,
            missed_packet_read_count: 3,
        };
        // SAFETY (test): the descriptor and `data` are alive for the whole test.
        let report = unsafe { Report::read(&descriptor) }.unwrap();
        assert_eq!(report.missed, 5);
        let (read, bytes, length) = report.packet.unwrap();
        assert_eq!((read.pkt_group_id, read.pkt_count), (77, 2));
        assert_eq!(bytes, &[0x45; 10]);
        assert_eq!(length, 1500);
        let outside = DataDescriptor {
            metadata_offset: 20,
            ..descriptor
        };
        // SAFETY (test): as above.
        let report = unsafe { Report::read(&outside) }.unwrap();
        assert!(report.packet.is_none());
        // SAFETY (test): null is allowed.
        assert!(unsafe { Report::read(ptr::null()) }.is_none());
    }

    fn source(name: &str, description: &str, is_present: u32, detail: [u8; 16]) -> Source {
        Source {
            spec: ptr::null(),
            kind: KIND_NETWORK_INTERFACE,
            name: name.to_string(),
            description: description.to_string(),
            id: 9,
            secondary_id: 0,
            parent_id: 0,
            is_present,
            detail,
        }
    }

    fn adapter(guid: &str, friendly: &str, description: &str, mac: &[u8]) -> Adapter {
        Adapter {
            guid: guid.to_string(),
            friendly_name: friendly.to_string(),
            description: description.to_string(),
            if_index: 9,
            ipv6_if_index: 9,
            luid: 0x0047_0000_0100_0000,
            if_type: 71,
            mac: mac.to_vec(),
            note: None,
        }
    }

    const GUID: &str = "{6B29FC40-CA47-1067-B31D-00DD010662DA}";
    const GUID_BYTES: [u8; 16] = [
        0x40, 0xFC, 0x29, 0x6B, 0x47, 0xCA, 0x67, 0x10, 0xB3, 0x1D, 0x00, 0xDD, 0x01, 0x06, 0x62,
        0xDA,
    ];
    const MAC: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];

    fn mac_detail(mac: [u8; 6]) -> [u8; 16] {
        let mut detail = [0u8; 16];
        detail[..6].copy_from_slice(&mac);
        detail
    }

    /// Each kind of evidence, and the strongest one wins when several sources match.
    #[test]
    fn data_sources_are_found_by_the_strongest_evidence() {
        let wifi = adapter(GUID, "Wi-Fi", "Intel(R) Wi-Fi 6E AX211 160MHz", &MAC);
        let by = |s: Source| evidence(&s, &wifi);
        assert_eq!(
            by(source("x.sys", "", PRESENT_GUID, GUID_BYTES)),
            Some(Evidence::Guid)
        );
        assert_eq!(
            by(source("x.sys", "", PRESENT_MAC, mac_detail(MAC))),
            Some(Evidence::Mac)
        );
        assert_eq!(
            by(source(
                "Netwtw14.sys",
                "intel(r) wi-fi 6e ax211 160mhz ",
                0,
                [0; 16]
            )),
            Some(Evidence::Description)
        );
        assert_eq!(
            by(source("Wi-Fi", "", 0, [0; 16])),
            Some(Evidence::FriendlyName)
        );
        // Not this adapter: another GUID, another MAC, a MAC without its bit, empty texts.
        let mut other_guid = GUID_BYTES;
        other_guid[15] ^= 1;
        assert_eq!(by(source("x.sys", "", PRESENT_GUID, other_guid)), None);
        let mut other_mac = MAC;
        other_mac[5] ^= 1;
        assert_eq!(
            by(source("x.sys", "", PRESENT_MAC, mac_detail(other_mac))),
            None
        );
        assert_eq!(by(source("x.sys", "", 0, mac_detail(MAC))), None);
        assert_eq!(by(source("", "", 0, [0; 16])), None);
        // Only network-interface sources.
        let mut component = source("x.sys", "", PRESENT_MAC, mac_detail(MAC));
        component.kind = 0;
        assert_eq!(by(component), None);
        // An adapter known only from InterfaceInfo (no description, no MAC) is matched by name.
        let bare = Adapter {
            description: String::new(),
            mac: Vec::new(),
            ..adapter(GUID, "Wi-Fi", "", &[])
        };
        assert_eq!(evidence(&source("x.sys", "", 0, [0; 16]), &bare), None);
        assert_eq!(
            evidence(&source("x.sys", "Wi-Fi", 0, [0; 16]), &bare),
            Some(Evidence::FriendlyName)
        );
        // The strongest evidence wins; all sources with it are taken.
        let sources = [
            source(
                "bthpan.sys",
                "Bluetooth Device (Personal Area Network)",
                PRESENT_MAC,
                mac_detail([2; 6]),
            ),
            source("Netwtw14.sys", "Intel(R) Wi-Fi 6E AX211 160MHz", 0, [0; 16]),
            source("vwifimp.sys", "Wi-Fi", 0, [0; 16]),
            source("Netwtw14.sys", "", PRESENT_MAC, mac_detail(MAC)),
            source("nwifi.sys", "", PRESENT_MAC, mac_detail(MAC)),
        ];
        assert_eq!(
            best_matches(&sources, &wifi),
            Some((Evidence::Mac, vec![3, 4]))
        );
        assert_eq!(
            best_matches(&sources[..3], &wifi),
            Some((Evidence::Description, vec![1]))
        );
        assert_eq!(best_matches(&sources[..1], &wifi), None);
        assert!(Evidence::Guid < Evidence::Mac && Evidence::Description < Evidence::FriendlyName);
    }

    /// The diagnostic and error texts name an IP or MAC detail but never show it.
    #[test]
    fn source_and_adapter_texts_show_no_address() {
        let text = source("Netwtw14.sys", "Intel", PRESENT_MAC, mac_detail(MAC)).describe();
        assert!(text.contains("MAC (address not shown)"), "{text}");
        assert!(text.contains("is_present=0x8 [MAC]"), "{text}");
        for b in MAC {
            assert!(
                !text.to_lowercase().contains(&format!("{b:02x}:")),
                "{text}"
            );
        }
        let text = source("x.sys", "", PRESENT_GUID, GUID_BYTES).describe();
        assert!(text.contains(&format!("detail=GUID {GUID}")), "{text}");
        let text = adapter(GUID, "Wi-Fi", "Intel", &MAC).describe();
        assert!(text.contains("MAC length=6"), "{text}");
        assert!(text.contains("IfIndex=9"), "{text}");
        assert!(text.contains("NetLuidIndex 1, IfType 71"), "{text}");
        assert!(!text.contains("0x02") && !text.contains("55"), "{text}");
    }

    /// GetAdaptersAddresses (read only, no addresses asked for) knows the adapters of
    /// `interfaces()` by the same GUID.
    #[test]
    fn adapters_are_the_interfaces() {
        let adapters = adapters().unwrap();
        for iface in crate::net::ffi::interfaces() {
            let found = adapters.iter().find(|a| same_guid(&a.guid, &iface.id));
            let adapter = found.unwrap_or_else(|| panic!("no adapter {}", iface.id));
            assert_eq!(adapter.friendly_name, iface.name);
        }
    }

    /// Administrator diagnostics (nothing captured is kept): what `PacketMonitorEnumDataSources`
    /// lists (network-interface kind, showHidden FALSE and TRUE), what GetAdaptersAddresses and
    /// `interfaces()` say, how each interface that is up is matched, a 2-second Packet Monitor
    /// capture on each of them (counts only, or the step that failed) with the time of each close
    /// step (against `CLOSE_DEADLINE_MS`), and the close time of SIO_RCVALL on 127.0.0.1 and on
    /// each interface. No IP or MAC address is printed. The PktMon driver is put back afterwards.
    #[test]
    #[ignore = "needs administrator rights"]
    fn pktmon_diagnostics() {
        use crate::limits::CLOSE_DEADLINE_MS;
        use crate::net::shared::millis;
        assert!(is_elevated().unwrap(), "run from an elevated prompt");
        let api = api().unwrap();
        let mut listing = DriverUse::acquire().unwrap();
        println!(
            "PktMon driver state before: {}",
            PktmonService::open().unwrap().state().unwrap()
        );
        let mut handle: Handle = ptr::null_mut();
        // SAFETY (test): as in `PktmonCapture::open`.
        let hr = unsafe { (api.initialize)(API_VERSION_1_0, ptr::null_mut(), &mut handle) };
        hresult("PacketMonitorInitialize", hr).unwrap();
        let lists: Vec<(bool, Vec<u64>, Vec<Source>)> = [false, true]
            .into_iter()
            .map(|hidden| {
                let (buffer, sources) = data_sources(api, handle, hidden).unwrap();
                (hidden, buffer, sources)
            })
            .collect();
        for (hidden, _, sources) in &lists {
            println!(
                "== PacketMonitorEnumDataSources(NetworkInterface, showHidden={hidden}): {} sources",
                sources.len()
            );
            for (i, s) in sources.iter().enumerate() {
                println!("  [{i}] {}", s.describe());
            }
        }
        println!("== GetAdaptersAddresses");
        match adapters() {
            Ok(list) => list.iter().for_each(|a| println!("  {}", a.describe())),
            Err(e) => println!("  failed: {e}"),
        }
        let interfaces = crate::net::ffi::interfaces();
        println!("== interfaces(): {}", interfaces.len());
        for i in &interfaces {
            println!(
                "  id={} name={:?} up={} loopback={} (IfIndex, LUID: the adapter line of this id)",
                i.id, i.name, i.is_up, i.is_loopback
            );
        }
        let up: Vec<&InterfaceInfo> = interfaces
            .iter()
            .filter(|i| i.is_up && !i.is_loopback)
            .collect();
        println!("== matching ({} interfaces up)", up.len());
        for i in &up {
            let adapter = Adapter::of(i);
            for (hidden, _, sources) in &lists {
                match best_matches(sources, &adapter) {
                    Some((found, picked)) => println!(
                        "  {:?} showHidden={hidden}: by {} -> sources {picked:?}",
                        i.name,
                        found.text()
                    ),
                    None => println!("  {:?} showHidden={hidden}: no source", i.name),
                }
            }
        }
        // SAFETY (test): the handle from Initialize, given back once; `lists` is not used for
        // any call after this.
        unsafe { (api.uninitialize)(handle) };
        drop(lists);
        // From here on each capture holds the driver alone, as in the app: its close puts the
        // driver back, so the ControlService step is part of its close.
        let started = Instant::now();
        let released = listing.release();
        println!(
            "listing done: driver release {released:?} in {:?}{}",
            started.elapsed(),
            if matches!(released, Ok(true)) {
                format!(", {}", stopped_after())
            } else {
                String::new()
            }
        );
        let deadline = millis(CLOSE_DEADLINE_MS);
        let over = |took: Duration| {
            if took > deadline {
                " OVER the close deadline"
            } else {
                ""
            }
        };
        println!(
            "== a 2-second Packet Monitor capture on each interface that is up (close deadline {CLOSE_DEADLINE_MS} ms)"
        );
        for i in &up {
            let counts = Arc::new(Mutex::new([0usize; 3]));
            let seen = counts.clone();
            let mut slot: Option<OnPacket> = Some(Box::new(move |p: CapturedPacket| {
                let at = match p.dir {
                    Some(Direction::Rx) => 0,
                    Some(Direction::Tx) => 1,
                    None => 2,
                };
                lock(&seen)[at] += 1;
            }));
            let starting = Instant::now();
            match PktmonCapture::start(i, 65535, &mut slot) {
                Ok(mut capture) => {
                    let start_took = starting.elapsed();
                    std::thread::sleep(Duration::from_secs(2));
                    let missed = capture.missed();
                    let mut steps = Steps::new();
                    let closing = Instant::now();
                    let (result, _callback) = capture.close_timed(&mut steps);
                    let took = closing.elapsed();
                    // Closed already: dropping it does nothing more.
                    drop(capture);
                    let [rx, tx, other] = *lock(&counts);
                    let steps_text: Vec<String> =
                        steps.iter().map(|(s, d)| format!("{s} {d:?}")).collect();
                    println!(
                        "  {:?}: Packet Monitor works (start {start_took:?}): Rx {rx}, Tx {tx}, no direction {other}, missed {missed}; close {took:?}{}: {}; result {result:?}",
                        i.name,
                        over(took),
                        steps_text.join(", ")
                    );
                    if steps.iter().any(|(s, _)| s.contains("ControlService")) {
                        println!("    driver after ControlService: {}", stopped_after());
                    }
                }
                Err(e) => println!(
                    "  {:?}: Packet Monitor cannot be used (after {:?}): {e}",
                    i.name,
                    starting.elapsed()
                ),
            }
        }
        println!(
            "== SIO_RCVALL: a 1-second capture on 127.0.0.1 and on the first IPv4 address of each interface that is up (close = wake, join, RCVALL_OFF, closesocket; no address printed)"
        );
        let mut targets = vec![(LOOPBACK_NAME.to_string(), Ipv4Addr::LOCALHOST)];
        targets.extend(
            up.iter()
                .filter_map(|i| first_ipv4(i).map(|addr| (i.name.clone(), addr))),
        );
        for (name, addr) in targets {
            let count = Arc::new(AtomicU64::new(0));
            let seen = count.clone();
            let on_packet: OnPacket = Box::new(move |_| {
                seen.fetch_add(1, Ordering::SeqCst);
            });
            match RcvallCapture::start(addr, name.clone(), false, 65535, on_packet) {
                Ok(capture) => {
                    std::thread::sleep(Duration::from_secs(1));
                    let closing = Instant::now();
                    let result = capture.stop();
                    let took = closing.elapsed();
                    println!(
                        "  {name:?}: {} packets; close {took:?}{}; result {result:?}",
                        count.load(Ordering::SeqCst),
                        over(took)
                    );
                }
                Err(e) => println!("  {name:?}: SIO_RCVALL cannot start: {e}"),
            }
        }
        println!(
            "PktMon driver state after: {}",
            PktmonService::open().unwrap().state().unwrap()
        );
    }

    /// After a ControlService(STOP): how long until the driver reports STOPPED (polled every
    /// 10 ms, at most 5 s).
    fn stopped_after() -> String {
        let started = Instant::now();
        loop {
            match PktmonService::open().and_then(|s| s.state()) {
                Ok(SERVICE_STOPPED) => return format!("STOPPED after {:?}", started.elapsed()),
                Ok(state) if started.elapsed() > Duration::from_secs(5) => {
                    return format!("still in state {state} after 5 s");
                }
                Ok(_) => std::thread::sleep(Duration::from_millis(10)),
                Err(e) => return format!("state unreadable: {e}"),
            }
        }
    }
}
