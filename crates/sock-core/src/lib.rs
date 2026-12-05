//! Socket engine and pure helpers for SockWorker. std plus the TLS crates (rustls,
//! rustls-platform-verifier, rustls-pki-types, x509-cert, rcgen; ARCHITECTURE §2.2).

pub mod addr;
pub mod checksum;
pub mod codec;
pub mod engine;
pub mod export;
pub mod limits;
pub mod logbuf;
mod net;
pub mod packet;
pub mod pcap;
pub mod stats;
pub mod types;

pub use engine::Engine;
pub use net::ffi::raise_open_file_limit;
pub use types::*;

/// The network interfaces of this computer (ARCHITECTURE §3.7). Read only; does not go through the
/// engine's control thread. Empty when the OS cannot list them.
pub fn interfaces() -> Vec<InterfaceInfo> {
    #[cfg(any(windows, target_os = "linux"))]
    {
        net::ffi::interfaces()
    }
    // Other OSes: not supported
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Vec::new()
    }
}

/// What the extended kinds can do on this computer now (ARCHITECTURE §3.7). Decided anew at every
/// call.
pub fn capabilities() -> Capabilities {
    #[cfg(any(windows, target_os = "linux"))]
    {
        net::ffi::capabilities()
    }
    // Other OSes: not supported
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Capabilities {
            elevated: false,
            ping: Availability::Unavailable(Reason::NotSupportedByOs),
            raw: Availability::Unavailable(Reason::NotSupportedByOs),
            nic_capture: Availability::Unavailable(Reason::NotSupportedByOs),
            loopback_capture: Availability::Unavailable(Reason::NotSupportedByOs),
            nic_capture_backend: None,
        }
    }
}
