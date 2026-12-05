//! Core limits (ARCHITECTURE §4).

/// After Close or Disconnect, until every thread of that session or connection has ended.
pub const CLOSE_DEADLINE_MS: u32 = 200;
/// Longest time `Engine::shutdown` waits.
pub const SHUTDOWN_DEADLINE_MS: u32 = 1000;
/// Longest time received and sent chunks are held before they are emitted.
pub const BATCH_INTERVAL_MS: u32 = 16;
/// Held bytes reaching this are emitted at once.
pub const BATCH_MAX_BYTES: usize = 65536;
/// Size of one read buffer.
pub const READ_BUF_BYTES: usize = 65536;
/// Upper bound of `data` in one Send.
pub const MAX_SEND_BYTES: usize = 1048576;
/// Upper bound of bytes not yet written, per connection (or UDP session).
pub const SEND_QUEUE_BYTES: usize = 4194304;
/// Upper bound of one UDP datagram.
pub const UDP_MAX_PAYLOAD: usize = 65507;

pub const CONNECT_TIMEOUT_MS_DEFAULT: u32 = 5000;
pub const CONNECT_TIMEOUT_MS_MIN: u32 = 100;
pub const CONNECT_TIMEOUT_MS_MAX: u32 = 60000;

pub const MAX_CLIENTS_DEFAULT: u32 = 100;
pub const MAX_CLIENTS_MIN: u32 = 1;
pub const MAX_CLIENTS_MAX: u32 = 1000;

pub const TTL_MIN: u32 = 1;
pub const TTL_MAX: u32 = 255;

pub const REPEAT_INTERVAL_MS_DEFAULT: u32 = 1000;
pub const REPEAT_INTERVAL_MS_MIN: u32 = 10;
pub const REPEAT_INTERVAL_MS_MAX: u32 = 3600000;
/// 0 = until stopped.
pub const REPEAT_COUNT_DEFAULT: u32 = 0;
pub const REPEAT_COUNT_MAX: u32 = 1000000;

/// Most wakeups per second of one idle session.
pub const IDLE_WAKEUPS_PER_SEC_MAX: u32 = 20;
/// Added to the byte size of each log entry.
pub const LOG_ENTRY_OVERHEAD: usize = 64;
/// Log cap per session (MiB).
pub const LOG_CAP_MB_DEFAULT: u32 = 16;
pub const LOG_CAP_MB_MIN: u32 = 1;
pub const LOG_CAP_MB_MAX: u32 = 1024;
/// Bytes per line of a hex dump.
pub const HEX_DUMP_WIDTH: usize = 16;

/// Added to the close deadline for each connection (ARCHITECTURE §5.6).
pub const CLOSE_PER_CONN_MS: u32 = 1;
/// Wait before waking a closing connection again.
pub const CLOSE_REWAKE_MS: u32 = 20;
/// Time limit of the connect to ourselves that wakes an accept.
pub const WAKE_CONNECT_TIMEOUT_MS: u32 = 50;
/// Pause after an accept error before trying again.
pub const ACCEPT_RETRY_MS: u32 = 100;
/// Pause after a UDP receive error before receiving again.
pub const RECV_RETRY_MS: u32 = 100;
/// Internal messages the control thread takes in one go.
pub const CONTROL_DRAIN_MAX: usize = 64;
/// Upper bound of one TCP write.
pub const WRITE_CHUNK_BYTES: usize = 65536;
/// TCP reading stops while the receiver (`EventSink::backlog_bytes`) is this far behind.
pub const SINK_BACKLOG_MAX_BYTES: usize = 33554432;
/// While reading is stopped, how often to look again (wakes only while behind).
pub const BACKLOG_POLL_MS: u32 = 16;
/// Wait before another Notice of the same session and code.
pub const NOTICE_REPEAT_MS: u32 = 1000;
/// Stack size of the socket threads (reader, writer, accept, UDP).
pub const SOCKET_THREAD_STACK_BYTES: usize = 262144;

// Extended kinds (ARCHITECTURE §4)

/// TLS handshake deadline (socket timeouts during the blocking handshake).
pub const TLS_HANDSHAKE_TIMEOUT_MS: u32 = 10000;
/// TLS Close or Disconnect: the longest wait, from the start of closing, for the writer to send
/// close_notify and for the reader to read off what the peer still sends until it ends, before the
/// connection is woken (ARCHITECTURE §8.4). Inside the close deadline (`CLOSE_DEADLINE_MS`).
pub const TLS_CLOSE_NOTIFY_WAIT_MS: u32 = 100;
/// Ping interval bounds and default.
pub const PING_INTERVAL_MS_MIN: u32 = 10;
pub const PING_INTERVAL_MS_DEFAULT: u32 = 1000;
/// Minimum interval when the ping target is a broadcast or multicast address.
pub const PING_INTERVAL_MS_BROADCAST_MIN: u32 = 1000;
pub const PING_COUNT_DEFAULT: u32 = 5;
pub const PING_TIMEOUT_MS_DEFAULT: u32 = 2000;
pub const PING_TIMEOUT_MS_MAX: u32 = 10000;
pub const PING_PAYLOAD_DEFAULT: u16 = 32;
pub const PING_PAYLOAD_MAX_V4: u16 = 65500;
pub const PING_PAYLOAD_MAX_V6: u16 = 65527;
/// Capture: bytes kept per packet by default, and the pcap header snaplen.
pub const CAPTURE_SNAPLEN: u32 = 262144;
/// Capture: captured bytes the engine holds before it drops new packets.
pub const CAPTURE_QUEUE_BYTES: usize = 33554432;
/// Linux AF_PACKET: poll safety timeout (the wake pipe ends the wait at once).
pub const CAPTURE_POLL_MS: u32 = 100;
/// Receive buffer requested for raw and capture sockets.
pub const RAW_RCVBUF_BYTES: usize = 8388608;
/// Ping bounds the app validates against (ARCHITECTURE §4). TTL uses TTL_MIN / TTL_MAX.
pub const PING_INTERVAL_MS_MAX: u32 = 3600000;
pub const PING_COUNT_MAX: u32 = 1000000;
pub const PING_TIMEOUT_MS_MIN: u32 = 100;
/// Smallest snaplen the app accepts (enough for IPv6 + TCP headers).
pub const CAPTURE_SNAPLEN_MIN: u32 = 68;
/// Raw IP: the largest IP packet (the 16-bit length field), and the upper bound of one Send's
/// data on a raw IP session (ARCHITECTURE §9.3).
pub const RAW_MAX_PACKET_BYTES: usize = 65535;
/// Capture: how often the counts are looked at (CaptureStats at most this often, only when they
/// changed) and whether the backend has ended by itself (ARCHITECTURE §9.6).
pub const CAPTURE_STATS_INTERVAL_MS: u32 = 1000;
/// Windows Packet Monitor: recent (PktGroupId, PktCount) keys remembered to drop the repeated
/// reports of one packet (ARCHITECTURE §9.4).
pub const CAPTURE_DEDUP_REMEMBER: usize = 4096;
/// Windows Packet Monitor: bytes it keeps of each packet (its default 128, its most 9000).
/// `snaplen` cuts further.
pub const PKTMON_TRUNCATION_BYTES: u16 = 9000;
/// Windows Packet Monitor: ring buffers of 256 KB × this (1..=10).
pub const PKTMON_BUFFER_MULTIPLIER: u16 = 10;
