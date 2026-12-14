# Known issues

> This list reflects testing up to 0.1.0 and will change.

Tested on Windows 11 x64 and on Ubuntu 26.04.1 LTS with GNOME 50 on Wayland (x64). The design
background is in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Windows

### Platform limitations

These come from Windows and cannot be worked around in SockWorker. Most of them are also shown in
the app's new-session window.

- **Unsigned files**: the installer and the exe are not code-signed. Windows SmartScreen may show a
  warning; choose **More info → Run anyway**. On a PC with Smart App Control turned on, SockWorker
  may be blocked (not verified).
- **Rights**: Raw IP and packet capture need administrator rights. The new-session window offers
  **Restart as administrator**; open sessions and their logs are closed.
- **Windows Firewall**: opening a Raw IP or capture session may bring up the Windows Firewall
  prompt for SockWorker. If you cancel it, Windows adds a rule that blocks incoming packets for that
  exe. Binding a TCP or UDP server to any address (`0.0.0.0`, `::`) may bring up the same prompt.
- **Packet capture**
  - `::1` cannot be captured.
  - On `127.0.0.1` (captured with `SIO_RCVALL`) the direction of a packet is unknown: the direction
    column shows `?`, and these packets are not shown under the RX or TX filter.
  - Network interfaces are captured with Packet Monitor (pktmon). Where the Packet Monitor API is
    not available, interface capture also falls back to `SIO_RCVALL`, and the firewall may let only
    outgoing packets be seen.
- **Raw IP**
  - Raw sockets cannot send TCP data.
  - UDP packets whose source address is not on an interface of this PC are dropped by Windows.
  - For IPv6, the sent data cannot include the IPv6 header.
- **Fixed local port**: when a TCP client uses a fixed local port, reconnecting from the same port
  right after a disconnect fails with "address already in use" (TIME_WAIT). It works again after
  about 2 minutes.

### Open issues

- **Slow thread start under full CPU load.** When the CPU is fully loaded, Windows can take several
  seconds to run a new thread for the first time. SockWorker uses two threads per connection, so
  under such load:
  - a server opened right after many connections were made may not accept connections for several
    seconds, and connections beyond the listen backlog (128) may be refused;
  - when a TLS connection is closed, the peer sometimes does not receive `close_notify`.

## Linux

### Platform limitations

These come from Linux or from the packaging format and cannot be worked around in SockWorker. The
app shows the rights it is missing in the new-session window and the status bar.

- **Rights for Raw IP and packet capture**: they need the `CAP_NET_RAW` capability. With the Debian
  package, run once:

  ```sh
  sudo setcap cap_net_raw=ep '/usr/bin/sockworker'
  ```

  and start SockWorker again. The new-session window shows this command for the running program,
  with a copy button. Updating or reinstalling the package replaces the executable and drops the
  capability: run the command again afterwards.
- **AppImage and `setcap`**: `setcap` does not apply to an AppImage, because its executable runs
  from a FUSE mount of the user (mounted `nosuid`). Raw IP and capture are therefore not available
  in the AppImage unless it is run as root. If you need them, use the Debian package. Alternatively,
  unpack the AppImage and set the capability on the unpacked executable:

  ```sh
  ./SockWorker-<version>-linux-x64.AppImage --appimage-extract
  sudo setcap cap_net_raw=ep squashfs-root/usr/bin/sockworker
  ./squashfs-root/AppRun
  ```

- **AppImage and FUSE**: the AppImage needs FUSE to run. Where FUSE is not available (for example
  in some containers), start it with `--appimage-extract-and-run`.
- **Ping**: SockWorker uses unprivileged ping sockets, which work only when your user's group is
  inside `net.ipv4.ping_group_range`. The systemd default (`0 2147483647`) allows every group, so
  ping works on Ubuntu, Debian and Fedora. Where the kernel default (`1 0`) is still in place
  (minimal installations without systemd, some containers), ping cannot be used, and `setcap` does
  not change that. To allow it:

  ```sh
  sudo sysctl -w net.ipv4.ping_group_range="0 2147483647"
  ```

- **UDP and ICMP errors**: a UDP session that is not connected to one peer receives no ICMP
  errors. Sending to a closed port gives no notice.
- **`localhost` over IPv6**: Ubuntu's default `/etc/hosts` has no `::1 localhost` line, so a
  **Ping** to `localhost` with IPv6 chosen as the address family fails to resolve. Use `::1`
  instead.
- **Korean text**: the UI shows Korean only when Noto Sans CJK (`fonts-noto-cjk`) or NanumGothic is
  installed. The Debian package recommends `fonts-noto-cjk` (apt installs it by default), and the AppImage carries no fonts.
- **Save dialog with zenity 4.x**: zenity 4 ignores `--confirm-overwrite`; the GTK file dialog asks
  before overwriting instead. zenity 4.0 can open with an empty file name field; type a name
  before saving.

### Open issues

- **AppImage save dialog**: when the AppImage uses its bundled libraries (only on systems without
  `libxkbcommon-x11`), the `LD_LIBRARY_PATH` it sets is passed on to `zenity` or `kdialog`, and the
  save dialog can fail to start. SockWorker then asks for the path in its own save window.
- **Tab names**: tabs are at most 420 px wide; with the Linux UI font, names with long IPv4
  addresses end in "…" (the tooltip shows the whole name).
- **Not yet verified on Linux**: packet capture on a real network interface; installing the Debian
  package and the `setcap` path; saving with `kdialog`. Raw IP and capture have been tested only
  inside an unprivileged user namespace (on `lo` and `veth` interfaces).

## All platforms

### Limitations

- **No half-close**: when the peer only shuts down its sending side (`SHUT_WR`), SockWorker closes
  the whole connection, so nothing can be sent back on it afterwards.
- **Name resolution** has no time limit. The connect timeout applies to each address of the host
  separately.
- **TTL** of TCP, UDP and TLS sessions applies to IPv4 only; on IPv6 it is not applied and the app
  shows a notice. Ping applies its TTL to IPv4 and IPv6 (as the IPv6 hop limit).
- **IPv6 raw receive**: received data starts after the IPv6 header; the source address is shown in
  the peer column.

### Open issues

- **Ping summary language**: the ping statistics row stays in the language that was active when it
  was written; changing the language does not update it.

### Not in this version

Multicast, sending files, automatic replies and saving sessions are not part of this version.
