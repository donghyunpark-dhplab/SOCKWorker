# SockWorker

A desktop tool for testing and debugging network programs and devices, for Windows and Linux.
Open TCP, UDP and TLS servers and clients, send text or hex data and watch what comes back; ping a
host, send and receive raw IP packets, or capture packets and save them for Wireshark. Written in
Rust with an egui UI.

The UI is available in English and Korean, with system, dark and light themes. SockWorker uses the
network only for the sockets you open: no update checks, no telemetry. With the TLS certificate
check "System", the OS itself may go online to check a certificate.

## Features

| Session | What it does |
|---|---|
| **TCP client** | Connect to a host name or address · connect timeout, `TCP_NODELAY`, TTL · optional fixed local address and port |
| **TCP server** | Listen on an address and port · several clients at once (up to a set maximum) · send to one client or to all, disconnect a client |
| **UDP** | Bind an address and port, send to a remote address or to the last peer that sent · broadcast on request |
| **TLS client** | TLS 1.2 and 1.3 · SNI and ALPN · certificate check against the OS certificate store, a PEM file or off (for tests) · client certificate · shows version, cipher suite, key exchange and the peer's certificate chain |
| **TLS server** | Self-signed certificate made on the spot, or your certificate and key (PEM) · client authentication none / optional / required |
| **Ping** | ICMP echo over IPv4 and IPv6 · interval, count, reply time limit, data size, don't fragment · replies, loss and round-trip min / avg / max |
| **Raw IP** | Send and receive IP packets of any protocol number · with or without your own IP header · TCP, UDP and ICMP checksums filled in when left at 0 |
| **Packet capture** | Capture on 127.0.0.1 or a network interface · filter by protocol, address and port · bytes kept per packet, promiscuous mode · save as pcap |

Every session opens in its own tab, with:

- **Sending**: text (with `\r \n \t \0 \\ \xNN` escapes and a choice of line ending) or hex · repeat
  at a set interval and count · history of sent data.
- **Log**: text, hex or both side by side · filter by direction and by connection · "Connected" and
  "Disconnected" rows with the reason · hex dump of the selected row · pause, auto-scroll, clear ·
  copy rows as text or hex · a size cap per session.
- **Saving**: the log as text or hex; a capture also as pcap.
- **Statistics**: bytes and chunks sent and received, per session and per connection.

Raw IP and packet capture need administrator rights on Windows (the app can restart itself as
administrator) and `CAP_NET_RAW` on Linux (the app shows the `setcap` command). See
[Permissions](#permissions).

## Platforms

| | |
|---|---|
| Tested | Windows 11 x64 · Ubuntu 26.04.1 LTS with GNOME 50 on Wayland, x64 |
| Targets | Windows 10 version 2004 or later, Windows 11 · Linux x64 with glibc 2.35 or newer (Ubuntu 22.04+, Debian 12+) |

There is no macOS build. Some features depend on the operating system (for example, Windows
cannot capture `::1`, and raw sockets on Windows cannot send TCP data); the app shows these
limitations where they apply.

**Known issues** and platform limitations are listed in [KNOWN_ISSUES.md](KNOWN_ISSUES.md).

## Install

Download a package from the
[Releases page](https://github.com/donghyunpark-dhplab/SOCKWorker/releases):

- **Windows:** `SockWorker-<version>-windows-x64-setup.exe` (installs for the current user, no
  administrator rights needed), or the portable `SockWorker-<version>-windows-x64.zip`. The files
  are not code-signed, so Windows SmartScreen may show a warning; choose
  **More info → Run anyway**.
- **Linux (x64):** the Debian package, for Ubuntu 22.04+ / Debian 12+:

  ```sh
  sudo apt install ./SockWorker-<version>-linux-x64.deb
  ```

  or the AppImage, which needs no installation (but needs FUSE to run):

  ```sh
  chmod +x SockWorker-<version>-linux-x64.AppImage
  ./SockWorker-<version>-linux-x64.AppImage
  ```

  **If you need Raw IP or packet capture, use the Debian package:** `setcap` does not apply to an
  AppImage.

## Permissions

TCP, UDP, TLS and ping need no special rights.

- **Windows:** Raw IP and packet capture need administrator rights. In the new-session window,
  **Restart as administrator** starts SockWorker again elevated (open sessions and logs are
  closed). Windows Firewall may ask about SockWorker when such a session opens; if you cancel,
  Windows adds a rule that blocks incoming packets for it.
- **Linux:** Raw IP and packet capture need the `CAP_NET_RAW` capability. With the Debian package,
  run once:

  ```sh
  sudo setcap cap_net_raw=ep '/usr/bin/sockworker'
  ```

  and start SockWorker again. After updating or reinstalling the package, run the command again.
  The new-session window shows this command for the running program, with a copy button.
- **Linux, ping:** SockWorker uses unprivileged ping sockets, so your user's group must be inside
  `net.ipv4.ping_group_range` (the systemd default allows all groups). `setcap` does not change this.

## Building from source

You need Rust 1.95 or newer; on Windows also the MSVC build tools with a Windows SDK, on Linux a C
compiler (for example `build-essential`).

```sh
cargo build --release -p sockworker      # target/release/sockworker (sockworker.exe on Windows)
cargo run --release -p sockworker
cargo test
```

Prerequisites per OS, the tests that need rights, the release packages and the generator scripts
are described in [docs/BUILDING.md](docs/BUILDING.md). The design is in
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Data folder

UI settings (`settings.ini`) and the diagnostic log (`logs/`, kept for 7 days) are stored in:

- Windows: `%APPDATA%\com.dhplab.sockworker`
- Linux: `$XDG_DATA_HOME/com.dhplab.sockworker` (usually `~/.local/share/com.dhplab.sockworker`)

Session logs are kept in memory only, until you save them. The About window shows the data folder,
and both the About and Settings windows can open it.

## License

SockWorker is licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in
SockWorker by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without
any additional terms or conditions.

The SockWorker name and the app icon (`crates/app/assets/app-icon/`) are not covered by these
licences and may not be used for other products without permission.

Third-party components and their licences are listed in
[THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt). This includes the lucide icons embedded in the
app (ISC); the About window links to the notices.
