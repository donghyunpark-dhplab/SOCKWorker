//! Engine internals (ARCHITECTURE §5.1): the control, emitter and closer threads, the socket
//! threads, and their plumbing.

mod capture;
pub(crate) mod closer;
mod conn;
pub(crate) mod control;
pub(crate) mod emitter;
pub(crate) mod error_map;
pub(crate) mod ffi;
mod ping;
mod raw;
pub(crate) mod shared;
mod tcp_client;
mod tcp_server;
mod tls;
mod udp;
