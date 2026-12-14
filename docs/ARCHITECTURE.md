# SockWorker architecture

SockWorker is a desktop tool for testing and debugging network communication on Windows and
Linux: TCP, UDP and TLS servers and clients, ICMP ping, raw IP and packet capture, with a log of
everything sent and received.

- Stack: Rust. The UI is egui/eframe (`crates/app`, OpenGL via glow). The engine is the library
  `crates/sock-core`: std threads and blocking sockets, plus a few direct OS calls (§2.3).
- **The contract between the app and the engine is normative in code**: the types and doc comments
  of [`crates/sock-core/src/types.rs`](../crates/sock-core/src/types.rs) (§3) and the numbers in
  [`limits.rs`](../crates/sock-core/src/limits.rs) and [`consts.rs`](../crates/app/src/consts.rs)
  (§4). Where this document and the code disagree, the code wins.

Section numbers are stable because code comments refer to them ("ARCHITECTURE §5.6").

## 1. Product

### 1.1 Features

| Area | Features |
|---|---|
| TCP | Client (host name or IP, connect timeout, TCP_NODELAY, TTL, optional local address and port), server (many clients, disconnect one) |
| UDP | Bind to an address, send to any address, broadcast, "reply to the last sender" |
| TLS | Client and server over TCP, TLS 1.2 and 1.3, certificate check by the OS / a PEM file / off, client certificates (mutual TLS), ALPN, SNI, self-signed server certificate |
| Ping | ICMP and ICMPv6 echo without privileges: interval, count, timeout, size, TTL, don't-fragment |
| Raw IP | Send hand-made IP packets (or payloads) of one IP protocol and receive that protocol (needs privileges, §10) |
| Capture | Packets of a network interface or of 127.0.0.1, filtered by protocol, host and port, saved as pcap (needs privileges) |
| Sending | Text with escapes or hex, line endings, repeated sends (interval, count), history |
| Log | One capped log per session; text, hex or both; direction and connection filters; pause; hex dump; copy; save as text, hex or pcap; connection rows |
| Other | Statistics, status bar, Korean and English, System / Dark / Light theme |

### 1.2 Not in 0.1.0

- Auto-reply rules, joining UDP multicast groups, sending files, saving and loading sessions.
- TLS 1.0 and 1.1. Npcap, libpcap and its filter syntax (capture uses only what the OS ships).
- An IPv6 hop limit for TCP and UDP (TTL is IPv4 only, §5.8), IPv6 link-local addresses (no
  scope id), capture of `::1` on Windows, TCP half-close.
- Telemetry. The app uses the network only through the sockets the user opens. One exception:
  with TLS verification "System" the OS may go online to check a certificate (§8.2); the app's
  help text says so.

### 1.3 Platforms and identity

- Windows 10 2004 (build 19041) or later, x64. Linux x86_64 with glibc 2.35 or later (Ubuntu
  22.04+, Debian 12+). The OS-call code also has the 64-bit aarch64 Linux layouts; on other targets
  the extended kinds report "unsupported".
- Executable `sockworker` (`sockworker.exe`), app ID `com.dhplab.sockworker`.
- License `MIT OR Apache-2.0` (`LICENSE-MIT`, `LICENSE-APACHE`), `Copyright (c) 2026 DHPLab
  Consulting`.

### 1.4 Terms

Code, dictionaries and this document use the same words: **session** (one tab, `SessionId`),
**connection** (one TCP or TLS connection, `ConnId`; a server has many, a client one, other kinds
none), **peer** (the other end), **target** (`SendTarget`: where a send goes), **chunk**
(`DataChunk`: the bytes of one read or write, or one datagram or raw packet), **batch** (chunks
emitted together as one `Event::Data`), **send** (`Command::Send`; a repeated send has ticks),
**log entry** (`LogEntry`, addressed by `seq`), **notice** (`Event::Notice`: a problem that does
not end the session, shown as a toast).

## 2. Workspace

### 2.1 Crates and folders

```
Cargo.toml              workspace: resolver 3, edition 2024, rust-version 1.95, version 0.3.0
.cargo/config.toml      Windows MSVC: C runtime linked into the exe (§17.1)
crates/sock-core/       library: contract, engine, pure helpers; no UI
  src/types.rs limits.rs engine.rs          contract (§3), limits (§4), Engine (§5)
  src/net/              engine threads: control, emitter, closer, conn, tcp_*, udp, tls, ping,
                        raw, capture, error_map, shared
  src/net/ffi/          OS calls; all unsafe code of the crate (§2.3)
  src/codec.rs addr.rs logbuf.rs stats.rs export.rs   pure helpers (§6, §7)
  src/packet.rs pcap.rs checksum.rs                   packet summaries, pcap, checksums (§9)
  tests/                real-socket tests (§15)
crates/app/             package and executable `sockworker`
  src/main.rs app.rs consts.rs
  src/model/            screen state, pure (§11.2)
  src/features/         screens (§12)
  src/infra/            shared services; infra/ffi.rs holds the app's OS calls
  src/i18n/             dictionaries (§13.3)
  assets/               lucide icon subset and licence, app icon (§13.4)
  build.rs              Windows exe icon and version info (§17.1)
icon-font.json          the app's icons; worker-ui's generator makes the subset and `infra/lucide.gen.rs` (§13.4)
scripts/                third-party notices generator (§17.2), Linux privileged tests (§15.4)
third-party/            licence texts for the notices generator
installer/  packaging/linux/                          release packaging (§17)
```

`sock-core` exports `Engine`, the contract types, `interfaces()`, `capabilities()`,
`raise_open_file_limit()` and the public modules `addr`, `codec`, `checksum`, `export`, `limits`,
`logbuf`, `packet`, `pcap`, `stats`, `types`. The app uses it unchanged: `Engine::submit` and
`EventSink` are the boundary (§11.3).

### 2.2 Dependencies

- **App**: `eframe` 0.37 (`default-features = false`; `glow`, `clipboard`; on Linux also `x11`,
  `wayland`) and `worker-ui`, the UI parts the Worker series shares (a git dependency pinned to a
  commit with `rev`; §12.12). egui's built-in fonts are off (§13.1). No tokio, serde, tracing, dirs, rfd, chrono or
  image; what eframe carries is used only through eframe's API (e.g.
  `eframe::icon_data::from_png_bytes`).
- **sock-core**: std plus the TLS crates: `rustls` 0.23 (`std`, `aws_lc_rs`, `tls12`, no default
  features), `rustls-platform-verifier` 0.7 (OS trust store), `rustls-pki-types` 1 (PEM),
  `x509-cert` 0.3 (certificate details), `rcgen` 0.14 (`aws_lc_rs`, `pem`; self-signed
  certificate). The provider is aws-lc-rs; `ring` must not enter the graph (`cargo tree -i ring`
  empty for both targets). `webpki-roots` is not used (licence).
- **Build**: `winresource`, a Windows-host build dependency of the app (§17.1). **Tools**: the Node
  scripts use built-in modules only.
- **Licences**: MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, 0BSD, ISC, Zlib, Unicode-3.0 /
  Unicode-DFS-2016, BlueOak-1.0.0, BSL-1.0, MPL-2.0 (unmodified, linked only). The notices
  generator refuses anything else (§17.2); check before adding a dependency.
- `Cargo.lock` is committed. Release profile: fat LTO, one codegen unit, `strip`,
  `panic = "unwind"`.

### 2.3 `unsafe` and OS calls

`unsafe` is allowed only in the folder `crates/sock-core/src/net/ffi/` and the file
`crates/app/src/infra/ffi.rs`. OS functions are declared directly with `extern "system"` /
`extern "C"` (no binding crates); every `unsafe` block has a `// SAFETY:` comment; each file exports
safe wrappers that the rest of the code calls. Struct layouts follow the x64 Windows SDK and 64-bit
Linux and are pinned with compile-time size assertions.

| File | OS | Use |
|---|---|---|
| `net/ffi/mod.rs` | Windows | `CancelIoEx`: wakes a thread blocked in socket I/O (§5.6) |
| `net/ffi/mod.rs` | both | `connect_from`: TCP connect from a chosen local address and port (WinSock `WSASocketW`, `bind`, `connect`, `WSAPoll`; Linux `socket`, `setsockopt`, `bind`, `fcntl`, `connect`, `poll`) (§5.7) |
| `net/ffi/mod.rs` | Linux | `getrlimit` / `setrlimit`: open-file limit (§5.8) |
| `net/ffi/win_icmp.rs` | Windows | iphlpapi `IcmpCreateFile`, `Icmp6CreateFile`, `IcmpSendEcho2Ex`, `Icmp6SendEcho2`, `IcmpCloseHandle`, `GetIpErrorString` |
| `net/ffi/win_raw.rs` | Windows | raw sockets (`WSASocketW` `SOCK_RAW`, `IP_HDRINCL`, `sendto`, `recvfrom`), `GetAdaptersAddresses` |
| `net/ffi/win_rcvall.rs` | Windows | `WSAIoctl(SIO_RCVALL)` capture |
| `net/ffi/win_pktmon.rs` | Windows | Packet Monitor (`PktMonApi.dll` via `LoadLibraryExW` with the full System32 path and `GetProcAddress`; documented `PacketMonitor*` functions only), PktMon driver service (`OpenSCManagerW`, `OpenServiceW`, `QueryServiceStatus`, `ControlService`), token elevation |
| `net/ffi/linux_raw.rs` | Linux | ping sockets, raw sockets, `recvmsg` and cmsgs, `IP_RECVERR` / `MSG_ERRQUEUE`, `getifaddrs`, `poll` |
| `net/ffi/linux_packet.rs` | Linux | `AF_PACKET`, `PACKET_ADD_MEMBERSHIP`, `PACKET_AUXDATA`, classic BPF, `SO_TIMESTAMPNS`, `PACKET_STATISTICS` |
| `app/src/infra/ffi.rs` | Windows | local time (`SystemTimeToTzSpecificLocalTime`), UI language (`GetUserDefaultUILanguage`), elevation (`OpenProcessToken`, `GetTokenInformation`), restart (`ShellExecuteExW` "runas"), save dialog (`GetSaveFileNameW`) |
| `app/src/infra/ffi.rs` | Linux | local time (`localtime_r`) |

The Linux UI language comes from environment variables (§13.3). Other OSes use UTC and English.

## 3. Contract (`types.rs`)

The full definitions and rules are the doc comments in `types.rs`; this section is the map.

### 3.1 Identifiers

`SessionId(u32)` and `SendId(u64)` are given by the app; a closed session can be reopened with
its id. `ConnId(u64)` is given by the engine and never reused, also across sessions, so
connection numbers `#n` count up app-wide.

### 3.2 Session kinds

| Kind | Config |
|---|---|
| `TcpClient` | host (resolved on an engine thread), port, connect timeout, nodelay, ttl, `local_ip`, `local_port` (§5.7) |
| `TcpServer` | bind address, `max_clients`, nodelay, ttl |
| `Udp` | bind address, broadcast, ttl |
| `TlsClient` | a TCP client config plus server name, `TlsVerify`, `TlsVersions`, ALPN, client identity (§8) |
| `TlsServer` | a TCP server config plus `TlsServerIdentity` (files or self-signed), `TlsClientAuth`, versions, ALPN |
| `Ping` | host, family, interval, count (0 = until closed), timeout, payload length, ttl, don't-fragment (§9.2) |
| `RawIp` | family, IP protocol number, local address, `header_included`, `allow_foreign_source` (§9.3) |
| `Capture` | `CaptureSource` (interface id or `LoopbackV4`), `CaptureFilter`, promiscuous, snaplen (§9.4–§9.6) |

### 3.3 Commands

`Engine::submit(Command)` never blocks. `Open`, `Close`, `Send` (target, data, optional
`Repeat`), `CancelSend`, `Disconnect`. `SendTarget`: `Conn`, `AllConns`, `Datagram(addr)` (UDP),
`Host(ip)` (raw IP). Rules: §5.4.

### 3.4 Events

| Event | Meaning |
|---|---|
| `SessionState` | `Opening`, `Open { local }`, `Closed { reason }` (`ByUser`, `ByPeer`, `Failed(CoreError)`) |
| `ConnOpened` / `ConnClosed` | A connection began (peer, local) / ended (reason) |
| `ConnTls` | TLS details (`TlsInfo`) right after the connection's `ConnOpened` (§8.5) |
| `Data(Vec<DataChunk>)` | A batch of Rx and Tx chunks (session, connection or None, peer, time, bytes) |
| `SendDone` | End of one `Send`: times sent and `Completed`, `Cancelled` or `Failed` |
| `Notice` | A problem that does not end the session (`session: None`: engine-wide) |
| `Ping` / `Packets` / `CaptureStats` | Ping results (§9.2), captured packets, capture losses (§9.6) |

### 3.5 Errors

`CoreError { code, message }`. The message is English, says what was being done and keeps the OS
text and number (`connect 127.0.0.1:5000: … (os error 10061)`). The app shows the text of
`ErrorCode::key()` (e.g. `error.addr_in_use`) with the message as the detail (§12.9).
`net/error_map.rs` maps I/O errors.

- Connecting: `ResolveFailed`, `ConnectRefused`, `ConnectTimeout` (a timeout after the connection
  is up is `PeerUnreachable`), `AddrInUse`, `AddrNotAvailable`, `PermissionDenied`.
- Connection: `ConnectionReset`, `ConnectionAborted`, `PeerUnreachable` (also ICMP port
  unreachable on a UDP receive, Windows only).
- Commands: `NotConnected`, `NoSuchConn`, `BadTarget`, `QueueFull`, `DataTooLarge`, `MaxClients`,
  `SessionExists`, `SessionNotFound`.
- TLS: `TlsHandshake`, `TlsCertificate`, `TlsNoCloseNotify`, `BadCertFile` (§8.5).
- Privileges and support: `NeedsElevation` (administrator / CAP_NET_RAW), `Unsupported`.
- `Io`: everything else, also an invalid configuration.

### 3.6 `EventSink`

```rust
pub trait EventSink: Send + Sync + 'static {
    fn emit(&self, event: Event);
    fn backlog_bytes(&self) -> usize { 0 }
}
```

`emit` is called only from the engine's emitter thread (one exception: when `Engine::new` cannot
start it, one `Notice` comes from the caller's thread). It must return quickly, must not call
`shutdown` or drop the engine, and may still be called after `shutdown` returned.
`backlog_bytes` is the `Data` the receiver has not taken in yet (flow control, §5.5).

### 3.7 Interfaces and capabilities

Two synchronous functions outside the engine's threads: `interfaces()` (id — Windows adapter GUID
name, Linux interface name —, display name, addresses, loopback, up; empty when the OS cannot list
them) and `capabilities()` (`elevated`; an `Availability` — `Available`, `Limited(OutgoingOnly)`,
`Unavailable(Reason)` — for ping, raw, NIC capture and loopback capture; the NIC capture backend
`Pktmon`, `Rcvall` or `AfPacket`). `capabilities()` decides anew at every call and opens test
sockets on Linux, so the app calls it only when needed (§10.1).

## 4. Limits

Code refers to every number by a named constant, never by a bare literal:

- Engine limits and timings: `crates/sock-core/src/limits.rs`.
- App-wide numbers: `crates/app/src/consts.rs` (window sizes, log row preview, send input width,
  history size, log retention, settings save delay, new-session defaults).
- A size or count that only one screen or module uses stays next to it, e.g. `NEW_SESSION_W`
  (`features/sessions.rs`), `EVENTS_PER_FRAME` and `SAFE_NAME_CHARS` (`app.rs`),
  `SELF_SIGNED_DAYS` (`net/tls.rs`).
- The sizes of the shared UI parts (text and icon sizes, tab width, panel widths, toast times and
  count) are worker-ui's (§12.12).

Byte sizes and counts are `usize`; milliseconds, counts, MiB and TTL `u32`; ports `u16`; sizes
`f32`.

| Constant | Value | Meaning |
|---|---|---|
| `CLOSE_DEADLINE_MS`, `CLOSE_PER_CONN_MS`, `SHUTDOWN_DEADLINE_MS` | 200, 1, 1000 | Close and shutdown deadlines (§5.6) |
| `BATCH_INTERVAL_MS`, `BATCH_MAX_BYTES` | 16, 65536 | Data batching (§5.2) |
| `MAX_SEND_BYTES`, `UDP_MAX_PAYLOAD`, `RAW_MAX_PACKET_BYTES` | 1 MiB, 65507, 65535 | Data of one send |
| `SEND_QUEUE_BYTES`, `WRITE_CHUNK_BYTES` | 4 MiB, 65536 | Send queue, one TCP write (§5.5) |
| `SINK_BACKLOG_MAX_BYTES` | 32 MiB | TCP reading pauses above it (§5.5) |
| `NOTICE_REPEAT_MS` | 1000 | Notice merging window (§5.2) |
| `CONNECT_TIMEOUT_MS_*`, `MAX_CLIENTS_*` | 5000 (100–60000), 100 (1–1000) | |
| `REPEAT_INTERVAL_MS_*`, `REPEAT_COUNT_*` | 1000 (10–3600000), 0 = until stopped (≤ 1000000) | |
| `LOG_CAP_MB_*` | 16 (1–1024) | Log cap per session, MiB (§6.3) |
| `TLS_HANDSHAKE_TIMEOUT_MS`, `TLS_CLOSE_NOTIFY_WAIT_MS` | 10000, 100 | §8 |
| `PING_*` | interval 1000, count 5, timeout 2000, payload 32 | §9.2 |
| `CAPTURE_SNAPLEN`, `CAPTURE_QUEUE_BYTES` | 262144, 32 MiB | §9.6 |
| `SOCKET_THREAD_STACK_BYTES` | 256 KiB | Stack of a socket thread |

## 5. Engine

`Engine::new(sink)`, `submit(Command)`, `shutdown()` and two hidden test hooks: `live_threads()`
(engine threads still running) and `forced_closes()` (wake targets given up on through the forced
path, §5.6). `Engine` is `Send`; dropping it calls `shutdown`.

### 5.1 Threads

- Engine-wide: the **control** thread (`net/control.rs`) owns every session, runs commands and
  repeat timers and emits every event except data chunks and socket-thread notices; the
  **emitter** (`net/emitter.rs`) is the only caller of `emit`; the **closer** (`net/closer.rs`)
  does the slow wakes (§5.6).
- Per session: TCP / TLS client: a connect thread (resolve, connect, TLS handshake; not counted,
  never waited for), then a reader and a writer. TCP / TLS server: an accept thread, per connection
  a reader and a writer (TLS: a handshake thread first, §8.1). UDP and raw IP: a receive and a
  writer thread. Ping: one uncounted thread. Capture: a capture thread plus the backend's thread or
  callback.
- Socket threads get `SOCKET_THREAD_STACK_BYTES` (1000 connections are 2000 threads). No busy
  loops: an idle session never wakes.
- Repeats are timed by the engine: the first tick at once, then at start + k × interval; a tick
  late by more than one interval re-anchors instead of bursting.
- A counted socket thread that ends (also by panic) leaves the `live_threads` count, then sends
  `ThreadDone`, its last message to the control thread. The control thread never joins socket
  threads.
- Terms used below:
  - **wake target** (`WakeTarget`): socket threads that are woken and closed together:
    `WakeTarget::Conn`, one connection's threads, or `WakeTarget::Session`, a session's own threads
    (accept, UDP or raw IP receive and write, capture).
  - `Unit`: the kind of one socket thread (`Reader`, `Writer`, `Accept`, `UdpRecv`, `UdpWriter`,
    `Handshake`), as `ThreadDone` reports it.
  - **gate**: a switch per connection or session that every chunk and notice of its socket
    threads passes through. Sealed, it drops their late output.
  - **life**: one run of a session from `Open` to `Closed`. A reopened id gets a new life number.

### 5.2 The event path: batching and notices

- All events reach the emitter through one FIFO channel.
- Chunks are held and emitted as one `Event::Data` after `BATCH_INTERVAL_MS` or at
  `BATCH_MAX_BYTES`; they are never merged. Held chunks go out before any other event. With
  nothing held the emitter sleeps.
- Notices are merged per session and code: one per `NOTICE_REPEAT_MS`; the next one that goes out
  ends with `(+N similar)`, and if none comes, the last dropped one goes out when the window ends.
  Held notices of a session go out before its `Opening` or `Closed`, all of them when the emitter
  ends.
- A panic inside `emit` drops that event only. A panicking control thread first emits
  `Notice { session: None, Io }`.

### 5.3 Ordering

Checked by the tests' order checker (L9, L20):

1. A session's first event is `Opening`, its last `Closed`; after it, only answers to commands sent
   to the closed session (`SendDone { Failed(SessionNotFound) }`, `Notice { SessionNotFound }`).
   A reopened session gets a new life number (§5.1); late messages of the old life are dropped.
2. Per connection: `ConnOpened` → (`ConnTls`) → its `Data` → `ConnClosed`. `ConnClosed` comes
   after the connection's last `Data`: one channel, held chunks go first, the control thread emits
   `ConnClosed` only after both socket threads sent `ThreadDone`, and a forced close seals the gate
   first. "ConnTls right after ConnOpened" means the same connection's next event.
3. Every `ConnClosed` of a session precedes its `Closed`.
4. Rx chunks of a connection, and its Tx chunks, come in byte order.
5. Exactly one `SendDone` per `Send`, before `Closed` when the session was open (a command racing
   `shutdown` from another thread may be dropped).
6. TCP client: `ConnOpened`, then `Open { local }`; at the end `ConnClosed`, then `Closed` with the
   same reason. TCP server: `Open`, then `ConnOpened`s. UDP: `Open` once bound.
7. A failed open (bind, resolve, connect, handshake): `Opening` → `Closed { Failed }`.

### 5.4 Command rules

- `Open` of an id that is not closed: `Notice { SessionExists }`. A configuration outside §4:
  `Opening` → `Closed { Failed(Io) }` (the app checks first).
- `Close`: `ConnClosed(ByUser)` per connection, `SendDone(Cancelled)` for a running repeat, then
  `Closed(ByUser)`. Unknown id: `Notice { SessionNotFound }`.
- `Send` refused before queueing: `SendDone { times: 0, Failed }` with `SessionNotFound`,
  `NotConnected` (not open, or `AllConns` without connections), `BadTarget` (UDP takes `Datagram`,
  raw IP `Host`, TCP / TLS `Conn` or `AllConns`, ping and capture nothing), `NoSuchConn`,
  `DataTooLarge`, or `Io` for a repeat out of range. Otherwise: not repeated → `SendDone(1,
  Completed)` once queued; repeated → `Completed` after `count` ticks, `Cancelled` on
  `CancelSend` or close, `Failed` when a tick fails. Empty data: TCP writes nothing, UDP sends a
  0-byte datagram.
- `Disconnect`: server connection → `ConnClosed(ByUser)`; client → `ConnClosed(ByUser)`, then
  `Closed(ByUser)`. UDP, ping, raw IP, capture → `Notice { BadTarget }`; unknown connection →
  `Notice { NoSuchConn }`.
- A connection over `max_clients` is accepted and closed at once with `Notice { MaxClients }` (peer
  in the message), without `ConnOpened`. Closing and handshaking connections count.

### 5.5 Sending and flow control

- Each TCP connection, UDP session and raw IP session has a queue bounded by `SEND_QUEUE_BYTES`; an
  item counts until fully written. A `Conn` send that does not fit fails with `QueueFull`; with
  `AllConns` a full connection is skipped with its own `Notice { QueueFull }`.
- The writer writes at most `WRITE_CHUNK_BYTES` per call and reports each write as a Tx chunk. It
  takes the bytes off the queue count *before* emitting the chunk, so a sink that sends again on
  seeing Tx never meets a queue still counting them. A write error closes the connection
  (`ConnClosed { Failed }`).
- **Flow control (TCP, TLS)**: before each read the reader adds the data the engine holds for the
  sink and `sink.backlog_bytes()`. Above `SINK_BACKLOG_MAX_BYTES` it stops reading and looks again
  every `BACKLOG_POLL_MS` (a stop still ends it at once); TCP then slows the peer. UDP and raw IP
  never pause (the kernel drops); capture has its own queue (§9.6).

### 5.6 Closing, shutdown and the forced path

On Windows nothing in std wakes a `recv` or `send` that is already blocked, and `SO_SNDTIMEO`
would let data leave after the timeout. So:

- TCP: the control side keeps a duplicate handle per connection and calls `shutdown(Both)` on it,
  plus `CancelIoEx` on Windows. The blocked call returns WSAEINTR (10004), which std reports as
  uncategorized, not `Interrupted`. Socket loops never use `write_all` / `read_exact` and check the
  stop flag before an error.
- accept: a connect to ourselves (`WAKE_CONNECT_TIMEOUT_MS`); UDP receive: an empty datagram to
  ourselves; both plus `CancelIoEx` on Windows. A writer waiting for data: a condition variable.
- The control thread sets the stop flags and wakes condition variables; the closer thread does the
  rest, because a `CancelIoEx` costs more the more threads do I/O. The control thread stays free
  for other sessions.
- **Deadline**: Close or Disconnect: `CLOSE_DEADLINE_MS + connections × CLOSE_PER_CONN_MS`;
  `shutdown`: `SHUTDOWN_DEADLINE_MS + all connections × CLOSE_PER_CONN_MS`. A wake target not ended
  `CLOSE_REWAKE_MS` after a wake is woken again; one not ended `CLOSE_DEADLINE_MS` after its first
  wake takes the **forced path**: its threads are left detached, its gate is sealed (late output
  dropped) and a `Notice { Io }` counts them. Up to `MAX_CLIENTS_MAX` connections the forced path
  must not be needed (perf tests, §15.2). After a forced `shutdown` the closer finishes its wakes,
  so detached threads still end and release their ports.
- A write cancelled while closing may still reach the peer (Windows sends cancelled data) without
  a Tx chunk: up to `WRITE_CHUNK_BYTES`, announced by a `Notice { Io }`.
- A connect in progress cannot be cut short: Close emits `Closed(ByUser)` at once and leaves the
  connect thread to end alone; `shutdown` does not wait for it. Name resolution has no timeout.
- `shutdown` emits the same events as Close, is idempotent, ignores later commands, and returns at
  once when called on the emitter thread.
- Ping, raw IP and capture: §9.7. TLS puts off the first wake for close_notify (§8.4).

### 5.7 TCP client: resolution, local address and port

- The connect thread resolves `(host, port)` and tries each address with `connect_timeout_ms`;
  the last error is reported. The host never has brackets (the app stores IPv6 literals without).
- `local_ip` None and `local_port` 0: std `TcpStream::connect_timeout`. Otherwise per address:
  another family than `local_ip` is skipped (none left: `AddrNotAvailable`, naming the family and
  host); the local address is `local_ip` or the family's unspecified address with `local_port`;
  `connect_from` (§2.3) makes a non-inheritable socket → bind → non-blocking connect → poll →
  `SO_ERROR` → blocking `TcpStream`, used like any other connection. Messages:
  `connect {addr} from {local}: <OS text> (os error N)`.
- Windows creates the socket with std's flags (`WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT`)
  so `CancelIoEx` works. Linux sets `SO_REUSEADDR` (a TIME_WAIT port can be bound for another
  peer); Windows does not (there it allows taking over a port). An IPv4-mapped `local_ip` is IPv6.
- Reconnecting from the same local port to the same peer right after closing may fail during
  TIME_WAIT: Windows `AddrInUse` for about two minutes; Linux at once if the peer uses TCP
  timestamps, else `AddrNotAvailable` for about 60 s. The engine does not retry.

### 5.8 Socket options and OS differences

- `nodelay` and `ttl` are set per socket; a failure is a `Notice { Io }` and the session goes on.
- TTL is IPv4 only (std has no hop limit; Windows rejects `IP_TTL` on IPv6, Linux ignores it). The
  engine checks the family itself: a plain IPv6 connection, or a UDP socket bound to IPv6, with a
  `ttl` gives the same `Notice { Io }` on both OSes. IPv4-mapped addresses count as IPv4.
- A read of 0 bytes ends the connection as `ByPeer` (a server stays open); a half-close by the
  peer closes the whole connection.
- UDP: Windows reports an ICMP port unreachable as `ConnectionReset` on the next receive; the
  engine emits `Notice { PeerUnreachable }` and goes on. Linux does not report it on an unconnected
  socket (no `IP_RECVERR`, no `connect` for UDP). UDP send errors are notices.
- accept errors: notices (others than reset and aborted add an `ACCEPT_RETRY_MS` pause). UDP receive
  errors: reset and unreachable give `PeerUnreachable`, others a notice and `RECV_RETRY_MS`.
- Linux: a desktop launch gets a soft open-file limit of 1024 (about 330 connections at 3
  descriptors each). `raise_open_file_limit()` raises it to the hard limit (`/proc/sys/fs/nr_open`
  when unlimited), never lower; the app calls it at start.

### 5.9 Known limits

One reader and one writer thread per connection. When the CPU is fully loaded, Windows can take
seconds to start a new thread: a server opened right after many connections may accept late
(connections beyond the listen backlog are refused meanwhile), and a TLS close_notify may not reach
the peer. A readiness-based design is outside 0.1.0.

## 6. Pure helpers

### 6.1 Codec (`codec.rs`)

`parse_text` (UTF-8 with `\r \n \t \0 \\ \xNN`; errors `BadEscape`, `IncompleteEscape` with the
backslash's character position), `parse_hex` (separators white space `:` `-` `,`; optional `0x` per
token; an even number of digits), `to_hex` (upper-case pairs, one space), `to_text_escaped`
(printable characters stay; `parse_text(to_text_escaped(b)) == b` always), `hex_dump_lines`
(`HEX_DUMP_WIDTH` bytes per line: offset, hex, `|ASCII|`), `append_line_ending` (none, CR, LF,
CRLF). The test vectors in the module fix these rules.

### 6.2 Addresses (`addr.rs`)

`parse_port`, `parse_ip` (also `[::1]`), `parse_socket_addr`, `validate_host` (IP literal, or at
most 253 bytes of `A-Z a-z 0-9 . -`). Input is trimmed; nothing looks up DNS. Host
normalization: an input that `parse_ip` reads is stored as the `IpAddr` text (no brackets, which
the engine's resolver would not accept); anything else as trimmed.

### 6.3 Log buffer (`logbuf.rs`)

- A session's `LogEntry`s up to a byte cap; entry cost = bytes + summary + `LOG_ENTRY_OVERHEAD`
  (+ the error message of a connection row closed on an error). The oldest go first, never the
  newest (an entry larger than the cap stays alone); `set_cap` evicts at once; `evicted()` counts.
- `seq` starts at 1 and is consecutive; `clear` keeps counting; `get(seq)` is O(1).
- Rows: data chunks (`push`); rows the app builds (`push_entry`): ping results (summary, no bytes)
  and packets (bytes, summary, `PacketMeta { link, orig_len, dir_known, csum_offloaded }`);
  connection rows (`push_event`: `LogEvent::Opened { local }` or `Closed(reason)`, kept as a kind,
  not text, so they read in the current language).
- One cap for all sessions, from the settings (`LOG_CAP_MB_*`).

### 6.4 Statistics (`stats.rs`)

`Counters` (Rx / Tx bytes and chunks, saturating) per session and connection; `format_bytes`
(1024-based, one decimal, `1.5 KB`).

## 7. Saved files

### 7.1 Text and hex logs (`export.rs`)

```
# SockWorker 0.1.0 log, TCP server 127.0.0.1:5000
2026-12-03T10:21:03.120+01:00	RX	127.0.0.1:50311	#3	5	hello
```

- Header `# SockWorker {version} log, {tab name}`, then one tab-separated line per entry:
  `{time}\t{RX|TX}\t{peer}\t{#conn or -}\t{len}\t{content}`, LF endings (also the last line). Time
  is local ISO 8601 with milliseconds and offset. Content: Text `to_text_escaped`, Hex `to_hex`.
- Connection rows: `{time}\t-\t{peer}\t{#conn}\t0\t{sentence in the current language}`.
- Rows without bytes that have a summary (ping results and ping summary) write the summary;
  packet rows write their summary in Text and their bytes in Hex. Tabs and line breaks in a
  sentence or summary become spaces.
- The whole session log is saved whatever the view filters; rows evicted by the cap are gone.

### 7.2 pcap (`pcap.rs`)

Classic pcap, nanosecond magic `0xa1b23c4d`, little endian, version 2.4, the session's snaplen.
Only packet rows are written. One link type in the log: that type (`LINKTYPE_RAW` 101 or
`LINKTYPE_ETHERNET` 1); mixed: Raw, with Ethernet rows cut to their IP packet
(`packet::ip_of_ethernet`, VLAN tags skipped) and non-IP frames skipped and counted. Times before
1970 are 0, after 2106 the maximum; an `orig_len` below the captured length is raised to it.

### 7.3 Names and folders

Default name `{safe tab name}-{YYYYMMDD-HHMMSS}.txt` or `.pcap` (`-2`, `-3`, … when taken). Safe:
letters and digits of any script stay; `\ / : * ? " < > |`, control and bidirectional characters
and white space become `_`; at most 60 characters; no trailing dot or space; a Windows device name
gets a leading `_`. Default folder: the last one used, else `exports/` in the data folder. The user
picks the place in a save dialog (§12.10).

## 8. TLS

### 8.1 Structure (`net/tls.rs`, `net/conn.rs`)

- TLS sessions use the TCP sessions' threads. The handshake is blocking, with the socket timeouts
  set before each read and write to what is left of `TLS_HANDSHAKE_TIMEOUT_MS`.
  - Client: on the connect thread; a failure is `Closed { Failed }`.
  - Server: the accept thread hands the socket to the control thread at once, which registers it
    as "in handshake" (counts toward `max_clients`, no send target, Disconnect gives `NoSuchConn`,
    the usual wakes stop it) and starts a handshake thread. Success: `ConnOpened`, `ConnTls`, then
    reader and writer. Failure: only a `Notice`. A slow peer holds up neither accepts nor a Close.
- After the handshake both threads share a `Link` (a `Mutex` around the rustls connection). The
  reader reads its own socket handle without the lock, feeds rustls under it, emits the plaintext
  and wakes the writer when rustls has something to send. Only the writer writes to the socket:
  it encrypts under the lock and writes outside it. The lock is never held during socket I/O.
- Rx and Tx chunks and the statistics count plaintext.

### 8.2 Verification and options

- `TlsVerify::System`: `rustls-platform-verifier`. On Windows the OS check may go online
  (revocation, intermediates, root updates) and cache in the user profile.
- `TrustFile(pem)`: only those certificates. `Off`: the certificate is not checked, the handshake
  signature is; the app never stores this choice and marks it as dangerous.
- Mutual TLS: the client sends `TlsIdentity { cert_pem, key_pem }`; the server checks it with
  `TlsClientAuth::Optional(ca)` or `Required(ca)`.
- Versions `Any` (1.2 and 1.3), `Tls12Only`, `Tls13Only`. ALPN names 1–255 bytes, in preference
  order. SNI is `server_name` or the host, sent only for a DNS name. Invalid settings fail the Open
  with `Io`.

### 8.3 Self-signed server

`TlsServerIdentity::SelfSigned` makes a certificate at every Open: CN `SockWorker self-signed`, an
rcgen default key (ECDSA P-256), SANs `localhost` and the bind address (unspecified → loopback of
its family), valid from one hour before to 365 days after the start. Its summary is in every
connection's `TlsInfo::own_self_signed`.

### 8.4 Closing and close_notify

- Close or Disconnect queues close_notify under the `Link` lock; nothing is encrypted after it.
- The writer sends it with its last flush, then shuts the socket down for sending.
- The reader reads off what the peer still sends until EOF or close_notify, with the remaining time
  as receive timeout; these bytes are not Rx. Reading them keeps unread data from turning the
  close into an RST that would drop the close_notify.
- The first wake waits until both threads have ended (then none is needed), at most
  `TLS_CLOSE_NOTIFY_WAIT_MS`; the forced-path deadline is the one of §5.6.
- A 0-byte read after the stop flag is not the peer ending (no false `TlsNoCloseNotify`).

### 8.5 TlsInfo and errors

- `TlsInfo`: version (`TLSv1.2`, `TLSv1.3`), cipher suite and key-exchange group (rustls names),
  ALPN, SNI, peer chain (`CertSummary`: subject, issuer, validity in RFC 3339 UTC, SANs, SHA-256),
  `verified` (the peer's certificate was checked and sent), `own_self_signed`. Read with x509-cert;
  SHA-256 from the crypto provider.
- `TlsCertificate`: certificate check failed (rustls text), no certificate, or a certificate alert
  from the peer (also after the handshake). `TlsHandshake`: other handshake failures.
  `BadCertFile`: unreadable PEM, key or CA file. `Io`: other failures after the handshake (good
  plaintext read before a broken record is emitted first). TCP ending without close_notify:
  `Notice { TlsNoCloseNotify }`, then `ConnClosed(ByPeer)`.

## 9. Ping, raw IP and capture

### 9.1 OS layer

`net/ping.rs`, `net/raw.rs`, `net/capture.rs` and `lib.rs` call a small `pub(crate)` interface that
`net/ffi/mod.rs` re-exports from the `win_*` or `linux_*` files, with the same signatures on both:
`interfaces()`, `capabilities()`, `PingSocket { open, echo, wake }` (`EchoOutcome`: reply, timeout,
unreachable, TTL expired), `RawSocket { open, send_to, recv, wake }` and
`CaptureHandle { start, backend, kernel_dropped, is_finished, stop }` (`start` passes every packet
to a callback on the backend's thread, which must return quickly). Sockets are shared through
`Arc` and closed when the last reference goes (§9.7). These kinds report `Open { local }` with port
0: ping the unspecified address of its family, raw IP its bind address, capture unspecified IPv4.

### 9.2 Ping (`net/ping.rs`)

- No privileges on either OS. One thread per session resolves the host and sends an echo request
  per interval (start + k × interval), emitting `Event::Ping` with one `PingResult` per answer: seq
  (from 1, wrapping), send time, target, answering address, outcome (`Reply`, `Timeout`,
  `Unreachable(text)`, `TtlExpired`, `Error`), round trip measured with `Instant`, reply TTL, size.
  The payload repeats `abcdefghijklmnopqrstuvw`.
- After `count` answers the thread ends; the session stays `Open` until closed. A broadcast or
  multicast target raises the interval to `PING_INTERVAL_MS_BROADCAST_MIN`, with a notice.
- Windows: `IcmpSendEcho2Ex` / `Icmp6SendEcho2`, synchronous on the session thread; unreachable
  text from `GetIpErrorString`.
- Linux: a ping socket (`SOCK_DGRAM` + `IPPROTO_ICMP` / `IPPROTO_ICMPV6`). The kernel sets the
  identifier and checksum and delivers only the socket's own replies, matched by seq. ICMP errors
  come from the error queue (`IP_RECVERR`), the reply TTL from `IP_RECVTTL` / `IPV6_RECVHOPLIMIT`.
  `EACCES` means `net.ipv4.ping_group_range` does not allow the user (`Reason::PingGroupRange`).

### 9.3 Raw IP (`net/raw.rs`)

- Needs administrator (Windows) or CAP_NET_RAW (Linux); otherwise `NeedsElevation`. Like UDP: a
  receive and a writer thread share one raw socket. Packets are `Data` chunks without connection,
  peer port 0.
- Receive: **IPv4 data starts with the IP header; IPv6 data is the payload only** (the source is
  the peer). IPv6 hop limit and destination do not reach the app in 0.1.0.
- Send (`SendTarget::Host`, at most `RAW_MAX_PACKET_BYTES`): with `header_included` the data starts
  with the IP header (IPv4 `IP_HDRINCL`; IPv6 on Linux only, on Windows `Unsupported`).
- Source check (with `header_included`, once per Send): 0 and loopback count as ours; another
  address must be in `interfaces()` unless `allow_foreign_source`, which the app sets only after
  the user confirmed a warning. Otherwise `BadTarget`.
- Checksums: an upper-layer checksum field (TCP offset 16, UDP 6, ICMP 2, ICMPv6 2) that is 0 is
  filled by the engine (`checksum.rs`, with the IPv6 pseudo-header); non-zero is sent as is, so
  wrong checksums can be tested. A computed UDP 0 becomes `0xFFFF`. Fragments and IPv6 extension
  headers are not handled. IPv4 `IP_HDRINCL`: the kernel fills the header checksum and length (id
  and source when 0); IPv6 header included: nothing. Without header included Linux overwrites the
  ICMPv6 checksum, so a wrong one cannot be sent that way.
- Windows restrictions: no TCP data over raw sockets; UDP with a foreign source is dropped. A
  receiving raw socket can bring up the Windows Firewall prompt; the app warns and never creates
  firewall rules.

### 9.4 Capture on Windows (`win_pktmon.rs`, `win_rcvall.rs`)

- **Network interface: Packet Monitor**: incoming and outgoing, IPv4 and IPv6, direction and loss
  counts. Data sources are matched by GUID, MAC address, description, friendly name (strongest
  first; visible, then hidden sources). Repeated reports of one packet are merged by
  (PktGroupId, PktCount). Ethernet stays Ethernet; other media (Wi-Fi) are cut to IP (Raw).
  Packet Monitor keeps `PKTMON_TRUNCATION_BYTES` per packet. Times are when the app received the
  packet. If the PktMon driver was stopped before the first capture, the last capture stops it
  again.
- **127.0.0.1: `SIO_RCVALL`** on a raw IPv4 socket bound to 127.0.0.1: TCP, UDP and ICMP once each,
  no direction, no kernel loss count.
- **Fallback**: when the Packet Monitor API cannot be used (its functions are missing or it fails
  to start; the Windows version is not looked at), `SIO_RCVALL` on the interface's IPv4 address:
  `Limited(OutgoingOnly)`, incoming packets may be missing (firewall). The session does not yet
  say why Packet Monitor could not be used.
- `::1` is not supported.

### 9.5 Capture on Linux (`linux_packet.rs`)

- `socket(AF_PACKET, SOCK_DGRAM, 0)`, a fixed classic BPF, bind with `ETH_P_ALL`; promiscuous mode
  joins `PACKET_MR_PROMISC`. The BPF keeps IPv4 and IPv6 (IPv4 only for `LoopbackV4` on `lo`),
  drops `lo`'s outgoing copies in the kernel and cuts to `snaplen`.
- Packets start at the IP header (`LinkType::Raw`); tun and WireGuard work the same.
  `orig_len` from `PACKET_AUXDATA`, checksum-not-ready from `TP_STATUS_CSUMNOTREADY`, time from
  `SO_TIMESTAMPNS`, losses from `PACKET_STATISTICS`. Direction: outgoing Tx; host, broadcast,
  multicast, other-host Rx; `lo` none.
- An interface down at start fails the Open; one that goes down or away ends the session with
  `Failed(Io)`.

### 9.6 Engine side: filter, queue, losses, decoding

- One capture thread per session owns the backend from start to stop; a failed start closes the
  session like a failed connect (an unknown interface id is `BadTarget`, missing rights
  `NeedsElevation`). Packets go to the emitter in batches (`Event::Packets`).
- The filter (protocol, host as source or destination, TCP/UDP port) is applied in the engine, the
  same on both OSes (`packet::matches`). The queue holds `CAPTURE_QUEUE_BYTES`; what does not fit
  is dropped and counted.
- Capture follows the sink's backlog like TCP reading (§5.5): while the sink is behind, the
  capture thread holds its batch and looks again every `BACKLOG_POLL_MS`; meanwhile the queue
  limit drops new packets.
- Every `CAPTURE_STATS_INTERVAL_MS`: `CaptureStats` when the counts changed (kernel and engine
  losses apart), and a check whether the backend ended by itself (then the session closes with its
  error). A user Close sends no final `CaptureStats`.
- `packet.rs` decodes Ethernet, 802.1Q, ARP, IPv4, IPv6 (extension headers skipped), TCP, UDP, ICMP
  and ICMPv6 into a one-line English summary (formats in its module doc). Every read is
  bounds-checked; broken packets say "truncated" or "malformed". A checksum mismatch is shown as
  "possibly offloaded", never as an error, and is checked only for whole, unfragmented datagrams.

### 9.7 Waking and closing descriptors

- Windows raw and `SIO_RCVALL`: `CancelIoEx`. Windows ping cannot be cut short; the call ends by
  its timeout and the thread is not waited for.
- Linux ping and raw: `shutdown(SHUT_RD)` after setting a `woken` flag (the flag decides: an empty
  IPv6 raw payload is a real 0-byte read). Linux `AF_PACKET` wakes neither on `shutdown` nor on
  `close`, so its thread waits in `poll([socket, wake pipe], CAPTURE_POLL_MS)`.
- Raw IP and ping are woken by the control thread directly (one socket per session); capture stops
  in its own thread. The deadlines of §5.6 apply.
- **Descriptor rule (all sockets)**: never close a socket another thread is blocked on; it is
  closed after the receiving thread returned (a blocked call holds the file, and the number could
  be reused).

## 10. Privileges

### 10.1 What `capabilities()` reports

| | Windows | Linux (opens a test socket of each kind) |
|---|---|---|
| `elevated` | process token | false |
| ping | always available | `EACCES` → `PingGroupRange`; `EAFNOSUPPORT` / `EPROTONOSUPPORT` → `NotSupportedByOs` |
| raw | elevated, else `NotElevated` | `EPERM` → `AppImage` (`APPIMAGE` set), `Namespace` (not the top user namespace) or `NoCapNetRaw`; `EACCES` → `Sandbox` |
| NIC capture | elevated: Packet Monitor present → `Pktmon`, else `Limited(OutgoingOnly)` / `Rcvall`; else `NotElevated` | `AF_PACKET`, reasons as raw; `AfPacket` |
| loopback capture | elevated (`Rcvall`) | as NIC capture |

Linux opens sockets instead of reading the capability bits, which AppArmor, SELinux, seccomp,
containers and user namespaces make misleading. Windows only looks whether the Packet Monitor
functions exist (initializing it would start its driver); a real failure shows at Open.

### 10.2 Windows: restart as administrator

The new-session window offers "Restart as administrator" (§12.3), with a confirmation when tabs
are open (their logs close). Order: save the settings → `ShellExecuteExW("runas")` on this exe
with `--elevated-from=<SID>` → started: exit; cancelled (1223): go on with a toast. An elevated
process of another user (another administrator's credentials) uses that user's data folder and
says so in a toast. The status bar always shows the privilege state.

### 10.3 Linux: setcap

No restart. The new-session window shows `sudo setcap cap_net_raw=ep '<executable>'` with a copy
button and says to run it again after every update (a new executable loses the capability). In an
AppImage capabilities do not apply, and the window says so. The deb package changes nothing. The
status bar shows whether raw sockets can be opened.

## 11. App structure (`crates/app`)

### 11.1 Start-up and exit

- `main`: data folder → diagnostic log → open-file limit (Linux) → panic hook → settings →
  language → window (title `SockWorker`, app id, size from the settings, minimum `WINDOW_MIN_*`,
  icon from the embedded 256 px PNG). Release builds have no console window on Windows.
- The creation callback logs display facts (GL shader version; on Linux, `XDG_SESSION_TYPE` and
  whether `WAYLAND_DISPLAY` and `DISPLAY` are set), installs fonts and theme, and builds `App`,
  which creates the engine.
- `on_exit`: save the settings (window size included), then `Engine::shutdown`.

### 11.2 `model/`, `features/`, `infra/`

- `model/`: screen state and pure logic without egui types, unit tested. `Model` holds the sessions
  in tab order, the active tab and pending notices. `SessionModel`: kind, state, connections
  (`ConnModel`, with TLS details), `LogBuffer`, `LogView` (mode, filters, pause, selection, visible
  rows), `Composer` (input, mode, line ending, target, repeat, history), counters, the running
  repeat, ping and capture numbers. `model/rows.rs` builds ping, packet and summary rows. A new
  session starts with default view and composer settings; reopening keeps its log and statistics.
- `features/`: drawing (`sessions.rs`, `new_kinds.rs`, `panel.rs`, `log_view.rs`, `send.rs`,
  `status.rs`, `settings.rs`). Draw functions read the model (inputs and view settings may change
  directly) and push `Action`s.
- `infra/`: `i18n`, `icons`, `fonts`, `theme`, `toast`, `settings`, `localtime`, `diaglog`,
  `save_dialog`, `elevation`, `about`, `app_icon`, `open_folder`, `ffi` (§2.3). The screens draw
  with worker-ui's parts (§12.12).

### 11.3 Events into the model

- The app's `EventSink` puts every event into an mpsc channel and calls `request_repaint()`; it
  counts the `Data` bytes not yet applied, which is its `backlog_bytes()` (§5.5).
- Each frame starts by applying up to 4096 events with `Model::apply` (more waiting: another frame
  at once), then turns `model.notices` into toasts and diagnostic-log lines.
- `Model::apply`: events of unknown or removed sessions are ignored; `Closed` clears connections and
  the running repeat; `Failed` becomes an error notice, a failed server connection a warning (a
  client's failure is told by its `Closed`); `ConnOpened` / `ConnClosed` add connection rows;
  `Data`, ping results and packets become log rows and counters.

### 11.4 Actions

`features::Action` lists what screens can ask for (open, reopen, close, remove or select a tab,
send, cancel, disconnect, clear, save log or pcap, restart elevated, open data folder, copy,
settings, about, the raw IP reopen question). Actions are applied after the frame, so nothing
changes the model while it is drawn. The applying function takes a `FnMut(Command)` instead of the
engine, so tests run it without sockets. Screen-only state (new-session inputs, open windows,
compose errors, a pending save) lives in `App`.

### 11.5 Repainting

An idle app does not repaint. Repaints come from engine events, input, a toast on screen, a
connection list showing connection times (once a second), the settings save delay and the save
dialog's answer. The log turns only the visible rows into text (`show_rows`); a test draws 100 000
entries in one frame. The window stays responsive while large loopback transfers arrive.

## 12. Screens

### 12.1 Layout

```
┌───────────────────────────────────────────────────────────────────────────┐
│ [+ New session] [Reopen] [Close session]                [Settings] [About] │ toolbar
├───────────────────────────────────────────────────────────────────────────┤
│ [● TCP server 127.0.0.1:5000 ×] [● TCP client 127.0.0.1:5000 ×]            │ tabs
├─────────────────┬─────────────────────────────────────────────────────────┤
│ 2 connections   │ [Text|Hex|Both] Direction[All] Connection[All] [⏸][⤓][🗑][Export] │
│ ● #3 127.0.0.1… │ Time         Dir Peer                Len Content         │
│ ● #4 127.0.0.1… │ 10:21:03.120 ●   #3 127.0.0.1:50311  –   Connected       │
│ Statistics      │ 10:21:03.150 RX  #3 127.0.0.1:50311  5   hello           │
│                 ├─────────────────────────────────────────────────────────┤
│                 │ hex dump of the selected entry (collapsible)             │
├─────────────────┴─────────────────────────────────────────────────────────┤
│ Target[All] [Text|Hex] Line end[None] [input..................] [Send]    │ send bar
│ □ Repeat  interval [1000] ms  count [0]                                   │
├───────────────────────────────────────────────────────────────────────────┤
│ Listening 127.0.0.1:5000 · 2 connections · … · log 0.1/16 MB              │ status bar
└───────────────────────────────────────────────────────────────────────────┘
```

### 12.2 Toolbar and tabs

- Toolbar: New session (Ctrl+N), Reopen (active tab closed), Close session (not closed), Settings,
  About.
- Tab: state dot, kind icon, name, close button. Name `{kind} {address}`: servers, UDP and raw IP
  the local address, clients the remote one, ping the target, capture the interface name
  (`Capture 127.0.0.1` for loopback). Width follows the name up to worker-ui's `TAB_MAX_WIDTH`
  (269), then `…` with a tooltip. The same name heads saved logs and names saved files (§7).
- Dot: green open or listening, yellow opening, gray closed (and a finished ping), red failed.
- The tab strip is worker-ui's (`tabs::tab_strip`). Only the chosen tab has the accent fill, its
  kind icon in the name's colour. The row scrolls by whole tabs (also with the wheel), shows its
  scroll bar only when it overflows and brings a new or chosen tab into view. `×` closes
  the session and removes the tab at once. With no tab, a hint with a New session button shows.

### 12.3 New-session window

- Width `NEW_SESSION_W` (560), height from the content; centred when opened, then fixed. The frame
  is worker-ui's dialog (`dialog::Dialog`): the kinds stay at the top while only the form scrolls
  in a small app window.
- Kinds: a 4 × 2 segmented grid — TCP client, TCP server, TLS client, TLS server / UDP, Ping, Raw
  IP, Packet capture.
- The form has a fixed label column (the longest label of any kind in that language) and a fixed
  input column, so inputs start on one line for every kind; units sit in their own column after the
  inputs, so inputs with and without a unit end on one line. Technical
  labels (NODELAY, SNI, ALPN, address family, TTL, DF, protocol number, snaplen, promiscuous mode,
  certificate check) have a short tooltip.
- Fields: TCP client host, port, connect timeout, NODELAY, Advanced TTL / local address / local
  port. TCP server bind, port, max clients, NODELAY, Advanced TTL. UDP bind, port, broadcast,
  Advanced TTL. TLS client host, port, certificate check, the rest under Advanced. TLS server bind,
  port, certificate (self-signed or files), client authentication and CA, versions, ALPN. Ping
  host, family, interval, count, timeout, size, TTL, DF. Raw IP family, protocol (common numbers
  listed), local address, header included, allow other source addresses (confirmed in a dialog).
  Capture: interface (up ones; loopback is the single entry 127.0.0.1; name and first IPv4
  address), protocol / host / port filter, promiscuous, snaplen.
- Checks: `validate_host`, `parse_ip`, `parse_port`, the ranges of §4, and a local address of
  another family than a literal host. Invalid fields get a red border and a message, and Open is
  disabled; Advanced opens when it holds an error or a stored value.
- Notes: 127.0.0.1 is reachable from this PC only; `0.0.0.0` / `::` may bring up the Windows
  Firewall prompt; TTL is IPv4 only; a fixed local port can fail an immediate reconnect (§5.7).
- A kind that cannot be used has an orange ⚠ with the reason as tooltip and a band at the top of
  its form: the reason and, on Windows, "Restart as administrator" (§10.2), on Linux the setcap
  command (§10.3). Open is disabled for `Unavailable`, allowed for `Limited`. Windows notes for raw
  IP and capture are in a collapsed "Good to know on Windows" section.
- Cancel and Open (primary) at the bottom right. "Restart as administrator" with tabs open asks
  first in worker-ui's confirmation window (`dialog::confirm`). Opening stores the values as next defaults
  (except the TLS "off" choice, the TCP / UDP TTL and the raw IP "allow other source addresses",
  which is asked again at every open).

### 12.4 Left panel

TCP / TLS servers: the connections (`#id peer`, connection time, bytes, Disconnect) with the
session statistics right under them; clients: their connection; ping: the target. UDP, raw IP and
capture have none. A TLS connection shows its details (version, cipher, ALPN, SNI, certificates,
SHA-256 in monospace with a copy button); the "certificate not checked" warning is only for a TLS
client with verification off; the details and the statistics are read-only name and value grids.
The panel is worker-ui's (`panel::SidePanel`, its head with the title and the hide button): its
width can be dragged (200–360, 260 at first); below an app width of 900 it starts folded.

### 12.5 Log view

- Bar: Text / Hex / Both, direction filter, connection filter (not for UDP; a closed connection
  stays listed as `#id (closed)` while chosen), Pause / Resume, auto-scroll, Clear, Export (Text,
  Hex; pcap for capture). The bar is worker-ui's toolbar: it wraps by groups; no button is cut or
  hidden. Disabled buttons say
  why in a tooltip.
- Columns: time (local `HH:MM:SS.mmm`), direction (RX / TX in colour, a dot for connection rows,
  `?` when unknown), peer (`#conn address`; IP only when the port is 0), length (exact; `–`
  without bytes), content (the first `LOG_ROW_PREVIEW_BYTES`, cut to the width with `…`; Both is
  two lines). Raw IP sessions start in Hex. The headings are worker-ui's (`table`), small and
  aligned like their values; a ping session's content heading says it is in the ping tool's output
  format. No line divides the headings from the rows, nor the dump's header from its body.
- A click selects a row (light-blue background); the dump shows the whole entry. The context menu
  copies the whole entry as text or hex. Pause keeps recording and shows "Paused · N new entries";
  Resume jumps to the end. Scrolling up turns auto-scroll off.

### 12.6 Connection, ping and packet rows

- **Connection rows** (TCP and TLS): one when a connection opens, one when it closes, at the
  event's time; a dot in the direction column (green, gray, red on an error), `–` as length, and a
  sentence in the label colour in every view mode: "Connected · local {local}" (client),
  "Connected" (server), "Disconnected · closed by peer", "Disconnected · closed here",
  "Disconnected · {error}". Shown only with direction filter All, filtered by connection, not
  counted in statistics; copy as hex gives nothing.
- **Ping rows**: one per result, RX, peer the answering or target IP, a summary such as
  `reply from 127.0.0.1 seq=3 time=0.21 ms ttl=128`. When the count is reached the app shows the
  session as finished (gray dot, "Ping finished 127.0.0.1 · Replies 5/5 · Loss 0% · …") and adds a
  summary row ("ping statistics: sent 5, received 5, loss 0%, …"). Finished counts from the last
  open; the statistics add up across reopens.
- **Packet rows** and raw IP receive rows: bytes plus the decoded summary ("(checksum offloaded)"
  when flagged); peer from the source address and port. Unknown direction shows `?` and appears
  only with direction filter All.

### 12.7 Send bar

Target (servers: All or one connection; UDP: a remote-address field and "reply to sender"; raw IP:
a destination; clients: none), Text / Hex, line ending (dimmed for Hex), a one-line input (Enter
sends, Up / Down browse the last `HISTORY_MAX` inputs), Send, and the repeat row. While a repeat
runs, Send becomes Stop at the same width. Below `SEND_INPUT_MIN_W` of input width, input and
button move to a second row. A compose error shows under the input with its position. The UDP
remote address and raw IP destination are remembered after a successful send.

### 12.8 Status bar

State and address (a ping shows its target), connections, sent and received bytes and chunks, log
use against the cap (and evicted entries), capture losses, ping numbers, joined by " · " and cut
with `…` when narrow (worker-ui's `status_bar`); the privilege word stays at the right. English counts use the singular for 1.

### 12.9 Toasts

Lower right, above the send bar and status bar, and above the hex dump (its header row while it is
folded); drawn by
worker-ui's `toast::Toasts` (at most 6; info, success and warning stay 4 s, errors 8 s; hovering
restarts the timer). Lines: the summary (from the error code), a hint for some codes (what to do
or what it means), an exported file's folder (wrapped at folder separators) and its file name on a
line of its own with "Open folder", then the OS's own words.

### 12.10 Save dialog

Saving asks for the place with the OS's save dialog, starting in the last folder with the name of
§7.3; Cancel writes nothing; one dialog at a time. It runs on its own thread and its answer wakes
the window. Windows: comdlg32 `GetSaveFileNameW` (asks before overwriting; a failure is an error
toast). Linux: `zenity --file-selection --save --confirm-overwrite` or `kdialog
--getsavefilename` when on `PATH`; otherwise, or when the tool fails (not a cancel), a small window
in the app (worker-ui's dialog frame). A failure logs one warning with the command and exit code only, never the path.

### 12.11 Settings and About windows

Settings: language (System, Korean, English), theme, log cap (MiB), and a button that opens the
data folder; changes apply at once and are saved `SETTINGS_SAVE_DEBOUNCE_MS` later. About (its
title names the app): version, description, then a read-only grid of licence, copyright, data
folder (a path broken after folder separators), icons and the third-party notices; Open data
folder; the lucide licence. The notices' Open button is enabled when `THIRD-PARTY-NOTICES.txt` is found next
to the executable (Windows installer and zip) or, on Linux, also in `../share/doc/sockworker/`
from it (deb and AppImage).

### 12.12 Visual rules

- One accent colour, blue, for everything chosen, on or selected; green only for state (dots, RX).
  State colours: green open, yellow connecting, red failed, gray closed; warnings orange. A
  dangerous choice (certificate check off) is orange instead of the accent.
- Text sizes: small 11, body 13, monospace 12.5, titles 15 (logical points); three text colours:
  strong (values), normal (labels), weak (hints).
- Buttons: primary (accent, one per window), secondary, icon-only. "Pick one" is always a segmented
  control. Inputs have a visible border in the light theme. One corner radius everywhere.
- The shared parts come from worker-ui (`widgets`: segmented controls, buttons, `FormGrid` with its
  unit column, `FactsGrid`, `checkbox_group`, notice bands, term labels, row and state colours;
  `dialog`, `tabs`, `toolbar`, `status_bar`, `table`, `panel`, `fold`, `path`, `toast`), and so do
  the series' colours and sizes (`theme`); `infra/theme.rs` holds SockWorker's accent.

## 13. Fonts, themes, languages, icons

### 13.1 Fonts

egui's built-in fonts are off; OS fonts are read at start by worker-ui (`fonts::install`). Windows: Segoe UI → Malgun Gothic →
Segoe UI Symbol; monospace Consolas → Malgun Gothic. Linux: Noto Sans CJK KR (or NanumGothic) →
DejaVu Sans; monospace DejaVu Sans Mono → Noto Sans Mono CJK KR → a proportional Hangul font, so
Hangul in the log never shows as boxes. A `.ttc` is read once and shared. Missing files are
warnings; the chosen file and face per slot are logged. The lucide subset is added last as a
fallback of both families and as its own family `"lucide"`, which icon functions use (text fonts may
draw other glyphs at its code points).

### 13.2 Themes

System (default, follows the OS), Dark, Light. The user's choice is what is stored; worker-ui
applies it with SockWorker's accent (`theme::apply`).

### 13.3 Languages and dictionaries

- Korean and English; the default follows the OS (Windows UI language; Linux `LC_ALL`,
  `LC_MESSAGES`, `LANG`): Korean → Korean, else English.
- Every screen text comes from Rust dictionaries in `crates/app/src/i18n/`: areas `common`
  (`common.`, `error.`, `about.`, `toast.`), `session` (`toolbar.`, `tab.`, `session.`, `send.`,
  `status.`, `settings.`) and `log` (`log.`), each with KO and EN tables, merged by `infra::i18n`.
- `t(key)`: current language → English → the key (one warning per missing key); `tf` fills
  `{name}` placeholders. A text with a count `X` has `X_one` for a count of 1 (`count_key`,
  `tf_count`); a text with two counts is split.
- Tests: same keys and placeholders in KO and EN, no empty value, no key in two areas, each key
  with its area's prefix, every `error.*` key present. Tests that switch the global language hold
  `set_lang_test_lock()`. Wording follows §1.4.

### 13.4 Icons

- UI icons: a subset of lucide-static 1.82.0 (22 icons, `assets/lucide-subset.ttf`, licence
  `assets/LICENSE-lucide.txt`) made from `icon-font.json` by worker-ui's `tools/gen-icon-font.mjs`,
  which also writes `Icon` (`infra/lucide.gen.rs`, not edited by hand); worker-ui's parts draw
  their own icons (chevrons, close, toast kinds) from the crate's subset of the same lucide
  version. Icons are drawn only with worker-ui's `icon_text`, `icon_label` and
  `icon_only_button`, never as a character inside text. Icon-only buttons have tooltips; sizes are
  `ICON_*`. State dots are painted circles, not icons. New icons are not added for 0.1.0; screens
  pick from the subset.
- App icon: `crates/app/assets/app-icon/` (SVG, PNG 16–512, `icon.ico`, `SOURCE.md`) kept byte
  for byte (`.gitattributes` `-text`). Its `README.md` lists the SHA-256 of those 12 files, and a
  test (`infra/app_icon.rs`) checks every one of them against it. The window icon is the embedded
  256 px PNG (another test checks that it decodes); the exe and installer use `icon.ico`.

## 14. Settings, data folder, diagnostic log

### 14.1 Data folder

`%APPDATA%\com.dhplab.sockworker` (Windows), `$XDG_DATA_HOME/com.dhplab.sockworker` or
`~/.local/share/com.dhplab.sockworker` (Linux), else a folder under the temp directory. It holds
`settings.ini`, `logs/` and `exports/`; uninstalling leaves it.

### 14.2 `settings.ini`

`key=value` lines, first `schemaVersion=1`; keys are the field names of `infra::settings::Settings`
(language, theme, log cap, window size, the last values of every new-session kind, the UDP remote
and raw IP destination, the capture interface, the last save folder). Enums lower-case, booleans
`true` / `false`, numbers decimal. Unknown keys are ignored; a wrong value falls back to its
default with a warning; ranged values are clamped. Written to a temporary file and renamed; saved
after a change (debounced), on exit and before a restart as administrator.

### 14.3 Diagnostic log

`logs/sockworker.YYYY-MM-DD.log`, one line per message; files older than `DIAG_LOG_KEEP_DAYS` are
deleted at start; before `init` lines go to stderr. A panic hook writes the message and a
backtrace. Logged: start and exit, the open-file limit, display facts, fonts, settings problems,
every notice shown as a toast, save failures.

## 15. Tests

`cargo test --workspace` must pass.

### 15.1 Unit tests

Pure modules (`codec`, `addr`, `logbuf`, `stats`, `export`, `packet`, `pcap`, `checksum`, notice
merging with injected times, the OS layer's parsing) and the app's `model/` are unit tested. The app
also tests action handling with a fake engine, settings, dictionaries, font choice, save-dialog
command lines, the app icon hashes (§13.4), and layouts at the narrowest widths in both languages. No test
opens a real dialog or the UAC prompt. Test vectors are fixed: an expected value is never changed
to fit an implementation.

### 15.2 Engine scenarios: loopback and perf

- Scenarios L1–L28 (`tests/scenarios/mod.rs`) run in two binaries: `tests/loopback.rs` checks
  results and order with generous waits (`patience()`) and accepts the forced path (heavy load can
  make it legitimate); `tests/perf.rs` runs them strictly (deadlines, everything ended when
  `shutdown` returns, no forced path) plus L14 and L15. perf is `#[ignore]`; run it on an idle PC:
  `cargo test -p sock-core --test perf -- --ignored --test-threads=1`.
- `tests/common/mod.rs`: event collector, std peers, order checker (L9), and two helpers:
  `patience()`, the upper bound for "eventually" (`CONNECT_TIMEOUT_MS_DEFAULT`), and `strict()`,
  true only in the perf binary. Time limits are asserted only `if strict()`. A correctness failure
  under load is investigated, not hidden with a longer limit.
- Coverage: exchange (L1, L2), refused connect (L3), close with connections (L4), UDP and port
  unreachable (L5), `max_clients` (L6), repeats (L7, L8, L21), order checker (L9, L20), shutdown
  (L10, L15), 32 MiB transfer (L11), `QueueFull` (L12), refused sends (L13), closing 1000
  connections (L14), a blocked write at close (L16), flow control (L17), UDP and Disconnect
  deadlines (L18), notice merging (L19), local address and port (L22–L27), `connect_from` timeout
  (L28, Linux).

### 15.3 TLS and ping tests

`tests/tls.rs` (certificates made with rcgen in the test): 1.2 and 1.3, verification System /
file / off, mutual TLS, ALPN, SNI, close_notify both ways and missing, a broken record, large
transfers both ways, a silent peer, handshakes counting toward `max_clients`, bad files, ConnTls
order. The System check is `#[ignore]` on Windows (the OS may go online). perf closes a TLS server
with 1000 connections. `tests/ping.rs` pings 127.0.0.1 and ::1.

### 15.4 Privileged tests

- `#[ignore]`, run on demand: `tests/privileged_raw.rs` (both OSes), `tests/privileged_capture.rs`
  (Windows: 127.0.0.1 with `SIO_RCVALL`; a network interface with Packet Monitor, counts only;
  PktMon driver state unchanged), `tests/privileged_capture_linux.rs`, and `privileged_` tests in
  the Linux OS layer. Their no-rights tests run in every `cargo test` and skip themselves when the
  process has rights.
- Windows: from an elevated prompt, `--ignored --test-threads=1`; `SOCKWORKER_TEST_IFACE` picks
  the interface. Compare firewall rules and the PktMon driver state before and after.
- Linux: `bash scripts/test-linux-privileged.sh [filter]` runs them in `unshare -rn` without sudo
  (it refuses root), in a private namespace with `lo`, `dummy0` and a veth pair; it builds first,
  then the tests run `--offline`. A new namespace starts with the kernel default
  `ping_group_range` "1 0" (no ping sockets); the privileged tests that need ping sockets widen the
  range inside it, and one test checks `Reason::PingGroupRange` in a fresh namespace. The ordinary
  `tests/ping.rs` runs in a plain `cargo test` outside any namespace.

### 15.5 Test rules

Tests bind only `127.0.0.1` and `::1`, port 0, so no firewall prompt appears. Every wait has a
limit from `limits.rs`.

## 16. Quality rules

- `cargo fmt --all -- --check`, and `cargo clippy --workspace --all-targets -- -D warnings` on
  Windows and on Linux, each for its own target (the Windows target cannot be checked from Linux:
  aws-lc-sys needs the MSVC tools).
- `unwrap` / `expect` only in tests and where an invariant is obvious (with a comment); `build.rs`
  may fail loudly.
- Errors are never swallowed: the engine reports events, the app toasts and the diagnostic log.
- Test-only items are `#[cfg(test)]`; test-only fields carry `#[cfg_attr(not(test),
  allow(dead_code))]` with a reason; one-OS items a `cfg_attr` allow for the other.
- New text into both dictionaries (§13.3); new numbers as named constants where §4 says (engine
  limits in `limits.rs`, app-wide values in `consts.rs`, one screen's sizes beside it); new
  `unsafe` only into the two FFI places (§2.3).

## 17. Release

Build steps and tools: [BUILDING.md](BUILDING.md). This section says what a release contains.

### 17.1 Windows executable

- `crates/app/build.rs` embeds `icon.ico` and version info (`ProductName` / `FileDescription`
  `SockWorker`, `CompanyName` `DHPLab Consulting`, `LegalCopyright`, `OriginalFilename`
  `sockworker.exe`, versions from `CARGO_PKG_VERSION`) with `winresource`, only when host and
  target are Windows. A failure fails the build.
- **C runtime inside the exe**: `.cargo/config.toml` sets `-C target-feature=+crt-static` for
  Windows MSVC, so the exe runs without the Visual C++ Redistributable. `RUSTFLAGS` /
  `CARGO_ENCODED_RUSTFLAGS` would override it, and cargo finds the file only inside the
  repository. `installer/check-imports.ps1 -Path <exe>` reads the PE import and delay-load tables
  and fails (exit 1) on any C runtime DLL (`vcruntime*`, `msvcp*`, `msvcr*`, `concrt*`,
  `vccorlib*`, `ucrtbase*`, `api-ms-win-crt-*`); exit 2 when it cannot read the file.

### 17.2 Third-party notices

`node scripts/gen-third-party-notices.mjs` audits the `sockworker` package's graph (release
features, normal and build dependencies) for `x86_64-pc-windows-msvc` and
`x86_64-unknown-linux-gnu`, marks platform-only components, checks the allow-list (§2.2) and
writes `THIRD-PARTY-NOTICES.txt` deterministically; `--check` audits and fails on findings or a
stale file. `third-party/` holds verbatim texts the packages lack, extra notices and the lucide
subset's licence, each with source and SHA-256 in a manifest ([`third-party/README.md`](../third-party/README.md)).
The app icon is DHPLab's own and needs no notice.

### 17.3 Windows installer and zip

`installer/build.ps1`: rustflags check → `cargo build -p sockworker --release --locked` → import
check → notices `--check` → Inno Setup 6 (`installer/sockworker.iss`) → zip → sizes and SHA-256.
Output in `dist\`: `SockWorker-<version>-windows-x64-setup.exe` and `…-windows-x64.zip` (one folder
with `sockworker.exe`, the licences, `THIRD-PARTY-NOTICES.txt`, `README.md`). The installer is
per-user by default (all users on request), English and Korean, optional desktop icon, Windows 10
build 19041+, keeps the data folder on uninstall and refreshes the icon cache; its `AppId` never
changes. Nothing is code-signed.

### 17.4 Linux packages

`installer/build-linux.sh` builds `SockWorker-<version>-linux-x64.deb` (cargo-deb) and `.AppImage`
in `dist/`, linked against glibc 2.35 with cargo-zigbuild whatever the build machine has;
downloads are pinned by SHA-256. The deb depends on the window-system and GL libraries winit and
glutin load at run time and on `fonts-dejavu-core`, recommends `fonts-noto-cjk`, and installs the
executable, desktop entry, AppStream metainfo, icons and licences. The AppImage's
`packaging/linux/AppRun` adds the bundled libxkbcommon, libxkbcommon-x11 and libxcb-xkb to the
library path only when the system lacks libxkbcommon-x11. The AppImage file starts with the
upstream AppImage type 2 runtime (pinned by SHA-256); the licences of its components are shipped
from `packaging/linux/appimage-runtime/`. Desktop entry `com.dhplab.sockworker.desktop`
(Development, Debugger) and `com.dhplab.sockworker.metainfo.xml`, both validated offline by the
build script.
