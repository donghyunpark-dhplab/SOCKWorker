# Building SockWorker

SockWorker is a Cargo workspace with two crates:

- `crates/sock-core`: the engine library: TCP, UDP and TLS sessions, ping, raw IP, packet capture,
  pcap and log export. It has no UI.
- `crates/app`: the desktop app (cargo package and executable `sockworker`), an egui UI on top of
  `sock-core`.

The design is described in [ARCHITECTURE.md](ARCHITECTURE.md).

## Prerequisites

### All platforms

- Rust stable via rustup, **Rust 1.95 or newer** (the workspace `rust-version`). There is no
  `rust-toolchain.toml`; any stable toolchain from 1.95 on works.
- Node.js 22 or newer, **only** for the packaging and generator scripts below. They use Node's
  built-in modules only; there is no `npm install`.

### Windows

- Windows 10 version 2004 or later, or Windows 11.
- The MSVC toolchain (`x86_64-pc-windows-msvc`): Visual Studio or the Build Tools for Visual Studio
  with the "Desktop development with C++" workload, including a Windows SDK. The SDK's resource
  compiler embeds the app icon and version information into the executable
  (`crates/app/build.rs`).
- For the installer only: [Inno Setup 6](https://jrsoftware.org/isinfo.php).

### Linux

- The usual Rust toolchain setup with a C compiler (for example `build-essential` on Ubuntu); the
  TLS crypto library (aws-lc) is compiled from C. No development packages of C libraries are
  needed: the window-system and OpenGL libraries are loaded at run time.
- To run the app:
  - A desktop session (Wayland or X11) with working OpenGL drivers.
  - Fonts: DejaVu Sans / DejaVu Sans Mono, and Noto Sans CJK (`fonts-noto-cjk`) or NanumGothic for
    Korean text.
  - Optional: `zenity` or `kdialog` for the save dialog. Without either, the app asks for the path
    in a window of its own.

## Build and run

```sh
cargo build --release -p sockworker     # target/release/sockworker (sockworker.exe on Windows)
cargo run --release -p sockworker
```

The release build on Windows has no console window. The app writes a diagnostic log to the `logs/`
folder of its data folder (see the [README](../README.md#data-folder)).

On Windows, `.cargo/config.toml` links the C runtime (VC++ runtime and UCRT) statically
(`+crt-static`), so `sockworker.exe` runs without the Visual C++ Redistributable. `RUSTFLAGS` or
`CARGO_ENCODED_RUSTFLAGS` in the environment **replace** that setting instead of adding to it:
build from the repository root without them.

Raw IP and packet capture need rights (administrator on Windows, `CAP_NET_RAW` on Linux); see the
[README](../README.md#permissions). A binary built with `cargo build` on Linux needs its own
`setcap` after every build, because a new file has no capabilities.

## Checks

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
```

Clippy must report no warnings on both Windows and Linux. Run the Windows check on Windows: clippy
for the Windows target cannot be run from Linux, because `aws-lc-sys` needs the MSVC tools.

## Tests

```sh
cargo test
```

runs the unit tests of both crates and the engine's real-socket tests. All tests bind only to
`127.0.0.1` and `::1` (port 0) and send nothing beyond loopback. On Linux, the ping tests need
your user's group inside `net.ipv4.ping_group_range` (the systemd default allows all groups).

The app's screen tests draw with the OS fonts, as the app does: on Windows the system fonts
(Segoe UI, Malgun Gothic, Consolas); a Linux test PC needs the packages `fonts-noto-cjk` and
`fonts-dejavu-core`.

Some tests are marked `#[ignore]` and run only when asked for:

### Performance tests

The engine's timing deadlines are checked by `tests/perf.rs`. Run them on an otherwise idle PC (no
build or other test running), one at a time:

```sh
cargo test -p sock-core --test perf -- --ignored --test-threads=1
```

### Tests that need rights: Windows

From a command prompt run as administrator:

```sh
cargo test -p sock-core --test privileged_raw -- --ignored --test-threads=1
cargo test -p sock-core --test privileged_capture -- --ignored --test-threads=1 --nocapture
cargo test -p sock-core --lib -- --ignored --test-threads=1 --nocapture
```

- `privileged_raw`: raw IP sessions on `127.0.0.1` and `::1`.
- `privileged_capture`: capture on `127.0.0.1` (marked UDP and TCP traffic and one ping), 5 seconds
  of passive counting on a network interface through Packet Monitor (only counts are printed, no
  address), and a check that the Packet Monitor driver is left in the state it was in. The
  interface is the first one that is up, not loopback and has an IPv4 address; set
  `SOCKWORKER_TEST_IFACE` to an interface name to pick another. Run these one at a time
  (`--test-threads=1`): two of them use Packet Monitor.
- `--lib`: raw-socket and Packet Monitor tests inside `sock-core`.

The other tests in these files need no rights and run in every `cargo test`.

### Tests that need rights: Linux

```sh
bash scripts/test-linux-privileged.sh [test-name filter] [--nocapture]
```

The script needs **no sudo** and refuses to run as root. It builds the tests, then runs the
`#[ignore]` tests of the library, `tests/privileged_capture_linux.rs` and `tests/privileged_raw.rs`
inside `unshare -rn`: a new user namespace in which your user is root, with a network namespace of
its own. There the tests have `CAP_NET_RAW` and `CAP_NET_ADMIN` over that namespace only. The
script brings up `lo` and creates `dummy0` and a `veth0`/`veth1` pair; everything goes away when it
ends, and the host's network is not touched.

It needs `ip` (iproute2). Where unprivileged user and network namespaces are not available, the
script prints `skipped:` and exits successfully. The privileged tests also skip themselves when
they are run outside the script.

## Generators

### Third-party notices

`THIRD-PARTY-NOTICES.txt` in the repository root lists the licences of every component compiled
into the app, for Windows x86_64 and Linux x86_64, and of the icon font embedded in it. It is
generated, and the dependency licences are audited against an allow-list kept in the script:

```sh
node scripts/gen-third-party-notices.mjs            # audit and rewrite THIRD-PARTY-NOTICES.txt
node scripts/gen-third-party-notices.mjs --check    # audit only; fails on findings or a stale file
```

It needs `cargo` and `rustc` in `PATH`, and gives the same output on Windows and Linux. Run it
after changing dependencies or their features. Licence texts that a dependency's package does not
include, and the licence of the embedded icon font, are kept in `third-party/`; see
[third-party/README.md](../third-party/README.md). Both packaging scripts run `--check` and stop
when it fails.

### Icon font

Icons are drawn from two subsets of the lucide icon font. The `worker-ui` crate (the UI parts shared
by the Worker series) carries its own, with the icons its parts draw. SockWorker's own subset,
`crates/app/assets/lucide-subset.ttf`, holds the icons only SockWorker draws, and
`crates/app/src/infra/lucide.gen.rs` maps their names to its characters. Both files are committed;
you only need the generator to add an icon or to verify the files.

The generator is `tools/gen-icon-font.mjs` of the WorkerUI repository; SockWorker has no generator
of its own. `icon-font.json` in the repository root is SockWorker's config for it: the output
paths and the icon list. Run the generator of a local clone of WorkerUI (at the commit SockWorker
pins in `crates/app/Cargo.toml`) with `--config`.

The source is the npm package `lucide-static` at the version pinned in the generator (currently
1.82.0). Fetch and unpack it in a folder outside the repository, for example:

```sh
npm pack lucide-static@1.82.0           # → lucide-static-1.82.0.tgz
tar xzf lucide-static-1.82.0.tgz        # → package/
# from the repository root:
node <WorkerUI clone>/tools/gen-icon-font.mjs --config icon-font.json --source <path>/package           # regenerate
node <WorkerUI clone>/tools/gen-icon-font.mjs --config icon-font.json --check                           # verify the committed files
node <WorkerUI clone>/tools/gen-icon-font.mjs --config icon-font.json --check --source <path>/package   # also rebuild and compare
```

The generator checks the SHA-256 of the package's `font/lucide.ttf`, so every run starts from the
same bytes. To add an icon, add it to the `icons` list in `icon-font.json`. Both subsets must come
from the same lucide package: a test (`the_icon_font_has_the_lucide_source_of_worker_ui`) compares
the `source-package` and `source-sha256` lines of `lucide.gen.rs` with the crate's. After
regenerating, run `node scripts/gen-third-party-notices.mjs --check`: it verifies both embedded
fonts against the records the generator writes into their `lucide.gen.rs`.

## Packaging

Output goes to `dist/`. Release files are named `SockWorker-<version>-<os>-x64` with the format's
extension (`-setup.exe`, `.zip`, `.deb`, `.AppImage`); the version comes from the workspace
`Cargo.toml`.

### Windows: installer and zip

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File installer\build.ps1
```

Needs Rust (MSVC toolchain), Node.js and Inno Setup 6. `cargo` and `node` are looked up on `PATH`;
`ISCC.exe` on `PATH`, in `%LOCALAPPDATA%\Programs\Inno Setup 6` or in
`%ProgramFiles(x86)%\Inno Setup 6`. The script:

1. stops when `RUSTFLAGS` or `CARGO_ENCODED_RUSTFLAGS` is set, because either would replace the
   `+crt-static` setting of `.cargo/config.toml` and the exe would need the Visual C++ runtime DLLs;
2. builds `cargo build -p sockworker --release --locked`;
3. runs `installer\check-imports.ps1` on `target\release\sockworker.exe`;
4. runs the third-party notices check;
5. builds the installer from `installer\sockworker.iss` with Inno Setup
   (`dist\SockWorker-<version>-windows-x64-setup.exe`);
6. writes the portable zip `dist\SockWorker-<version>-windows-x64.zip`, with one top-level folder
   `SockWorker-<version>/`;

and prints the size and SHA-256 of both files. The installer and the zip contain `sockworker.exe`,
`LICENSE-MIT`, `LICENSE-APACHE`, `THIRD-PARTY-NOTICES.txt` and `README.md`. The installer installs
for the current user by default (no administrator rights); its dialog offers an install for all
users instead. Do not compile `sockworker.iss` directly: `build.ps1` passes the version to it.

`check-imports.ps1` reads the import and delay-load import tables of an exe (PE32 and PE32+) with
Windows PowerShell alone (no `dumpbin`) and lists every DLL. It fails when one of them is a C
runtime DLL (`vcruntime*`, `msvcp*`, `msvcr*`, `concrt*`, `vccorlib*`, `ucrtbase*`,
`api-ms-win-crt-*`). You can also run it on its own:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File installer\check-imports.ps1 -Path target\release\sockworker.exe
```

Exit codes: 0 no C runtime DLL, 1 C runtime DLLs found, 2 error (missing or unreadable file).

### Linux: .deb and AppImage

Run on Ubuntu or Debian x86_64:

```sh
bash installer/build-linux.sh              # .deb and AppImage
bash installer/build-linux.sh --deb        # .deb only
bash installer/build-linux.sh --appimage   # AppImage only
```

Needs, once:

```sh
sudo apt install build-essential curl xz-utils binutils dpkg-dev file appstream desktop-file-utils
cargo install cargo-deb cargo-zigbuild
```

plus Rust (rustup) and Node.js 22+. `appstreamcli` (package `appstream`) is required;
`desktop-file-validate` (package `desktop-file-utils`) is optional, and without it the script skips
the `.desktop` check with a note. zig (0.13.0), appimagetool (1.9.1), the AppImage runtime and the
libraries bundled in the AppImage are downloaded by the script at pinned versions into the cargo
target folder and checked by SHA-256.

The script:

1. runs the checks: the third-party notices check, `appstreamcli validate --no-net` on the
   AppStream metadata, and `desktop-file-validate` on the desktop entry;
2. builds with `cargo zigbuild --release --locked -p sockworker` against **glibc 2.35**, whatever
   the glibc of the build machine, and checks with `objdump` that the binary needs no newer glibc.
   The packages therefore run on Ubuntu 22.04+, Debian 12+ and other x64 systems with glibc 2.35
   or newer;
3. builds `dist/SockWorker-<version>-linux-x64.deb` with `cargo-deb` (metadata and dependencies in
   `crates/app/Cargo.toml`; `fonts-noto-cjk` is only recommended);
4. builds `dist/SockWorker-<version>-linux-x64.AppImage`. It bundles `libxkbcommon`,
   `libxkbcommon-x11` and `libxcb-xkb` from Ubuntu 22.04, with their copyright files and a
   `BUNDLED-LIBRARIES.txt`; `AppRun` uses them only when the system has no `libxkbcommon-x11`.
   The AppImage file starts with the AppImage type 2 runtime, a statically linked program with
   components of its own (libfuse, squashfuse, zstd, zlib, musl libc, mimalloc); their licence
   texts are copied from `packaging/linux/appimage-runtime/` to
   `usr/share/doc/sockworker/appimage-runtime/` (start with `README.txt` there). appimagetool runs
   with `--no-appstream`: the metadata was already validated offline in step 1, and appimagetool's
   own check would also fetch the URLs in it.

The desktop entry, the AppStream metadata, `AppRun` and the runtime licence texts are in
`packaging/linux/`. Both packages contain `LICENSE-MIT`, `LICENSE-APACHE`,
`THIRD-PARTY-NOTICES.txt` and `README.md` under `usr/share/doc/sockworker/`.
