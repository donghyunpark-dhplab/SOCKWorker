#!/usr/bin/env bash
# Builds the Linux release packages of SockWorker. Run on Ubuntu/Debian x86_64:
#
#   bash installer/build-linux.sh              # .deb and AppImage
#   bash installer/build-linux.sh --deb        # .deb only
#   bash installer/build-linux.sh --appimage   # AppImage only
#
# Output: dist/SockWorker-<version>-linux-x64.deb, dist/SockWorker-<version>-linux-x64.AppImage
#
# Supported systems: glibc 2.35 or newer (Ubuntu 22.04+, Debian 12+). The binary is linked against
# glibc 2.35 with cargo-zigbuild, whatever the glibc of the build machine; the script checks this.
#
# Needs (once):
#   sudo apt install build-essential curl xz-utils binutils dpkg-dev file appstream desktop-file-utils
#   Rust (rustup), Node.js 22+, and: cargo install cargo-deb cargo-zigbuild
# zig, appimagetool, the AppImage runtime and the bundled libraries are downloaded by this script
# at fixed versions into the cargo target folder and checked against the SHA-256 values below.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"

MODE="${1:-all}"
case "$MODE" in
    all | --deb | --appimage) ;;
    *) echo "usage: bash installer/build-linux.sh [--deb|--appimage]" >&2; exit 2 ;;
esac

TRIPLE="x86_64-unknown-linux-gnu"
GLIBC_MAX="2.35"

# zig for cargo-zigbuild. SHA-256 from https://ziglang.org/download/index.json
ZIG_VERSION="0.13.0"
ZIG_URL="https://ziglang.org/download/$ZIG_VERSION/zig-linux-x86_64-$ZIG_VERSION.tar.xz"
ZIG_SHA256="d45312e61ebcc48032b77bc4cf7fd6915c11fa16e4aad116b66c9468211230ea"

# appimagetool and the type 2 AppImage runtime it embeds (passed with --runtime-file, so nothing
# is fetched during the build). SHA-256 as published with the GitHub release assets.
APPIMAGETOOL_VERSION="1.9.1"
APPIMAGETOOL_URL="https://github.com/AppImage/appimagetool/releases/download/$APPIMAGETOOL_VERSION/appimagetool-x86_64.AppImage"
APPIMAGETOOL_SHA256="ed4ce84f0d9caff66f50bcca6ff6f35aae54ce8135408b3fa33abfc3cb384eb0"
RUNTIME_VERSION="20251108"
RUNTIME_URL="https://github.com/AppImage/type2-runtime/releases/download/$RUNTIME_VERSION/runtime-x86_64"
RUNTIME_SHA256="2fca8b443c92510f1483a883f60061ad09b46b978b2631c807cd873a47ec260d"

# Libraries bundled in the AppImage (see packaging/linux/AppRun): Ubuntu 22.04 (jammy) main.
# SHA-256 from the jammy Packages index (signed by the Ubuntu archive key).
UBUNTU_POOL="http://archive.ubuntu.com/ubuntu/pool/main"
BUNDLED_DEBS=(
    # package            version         pool path                                                 sha256                                                             library
    "libxkbcommon0       1.4.0-1         libx/libxkbcommon/libxkbcommon0_1.4.0-1_amd64.deb         a0470edb237d52b71ad41f755c043164abed01423585ed5ea19525b3baaf84f7 libxkbcommon.so.0"
    "libxkbcommon-x11-0  1.4.0-1         libx/libxkbcommon/libxkbcommon-x11-0_1.4.0-1_amd64.deb    e29c40fab6e0f055218aee4c7e60cd61ea82283229d7ac7ac02e226e92a5b0d5 libxkbcommon-x11.so.0"
    "libxcb-xkb1         1.14-3ubuntu3   libx/libxcb/libxcb-xkb1_1.14-3ubuntu3_amd64.deb           4cf69af3ff6a60b63f9f6ea6e7d27471114c6bcbcf3f981f7b88f361029e5eb8 libxcb-xkb.so.1"
)

die() { echo "error: $*" >&2; exit 1; }

for tool in cargo node curl sha256sum objdump tar xz dpkg-deb appstreamcli; do
    command -v "$tool" >/dev/null || die "$tool not found (see the header of this script)"
done
cargo zigbuild --help >/dev/null 2>&1 || die "cargo-zigbuild not found: cargo install cargo-zigbuild"
if [ "$MODE" != "--appimage" ]; then
    cargo deb --version >/dev/null 2>&1 || die "cargo-deb not found: cargo install cargo-deb"
fi

# Version (inherited from the workspace) and target folder (honours CARGO_TARGET_DIR).
META="$(cargo metadata --no-deps --format-version 1)"
VERSION="$(node -e 'const m = JSON.parse(require("fs").readFileSync(0, "utf8")); process.stdout.write(m.packages.find((p) => p.name === "sockworker").version)' <<<"$META")"
TARGET_DIR="$(node -e 'process.stdout.write(JSON.parse(require("fs").readFileSync(0, "utf8")).target_directory)' <<<"$META")"
BIN="$TARGET_DIR/$TRIPLE/release/sockworker"
CACHE="$TARGET_DIR/packaging"
DEB="dist/SockWorker-${VERSION}-linux-x64.deb"
APPIMAGE="dist/SockWorker-${VERSION}-linux-x64.AppImage"
echo "== SockWorker $VERSION (glibc $GLIBC_MAX or newer)"

# fetch <url> <sha256> <file>: download once into the cache, verify every time.
fetch() {
    local url="$1" sha="$2" file="$3"
    if [ -f "$file" ] && echo "$sha  $file" | sha256sum --check --status; then
        return
    fi
    echo "   downloading $url"
    mkdir -p "$(dirname "$file")"
    rm -f "$file" "$file.part"
    curl -fsSL --retry 3 -o "$file.part" "$url"
    echo "$sha  $file.part" | sha256sum --check --status || { rm -f "$file.part"; die "SHA-256 mismatch: $url"; }
    mv "$file.part" "$file"
}

# Highest GLIBC_x.y symbol version a file needs; fails if it is newer than GLIBC_MAX.
check_glibc() {
    local need
    need="$(objdump -T "$1" | grep -o 'GLIBC_[0-9.]*' | sed 's/GLIBC_//' | sort -V | tail -1)"
    if [ -n "$need" ] && [ "$(printf '%s\n%s\n' "$need" "$GLIBC_MAX" | sort -V | tail -1)" != "$GLIBC_MAX" ]; then
        die "$1 needs glibc $need (at most $GLIBC_MAX allowed)"
    fi
    echo "   $(basename "$1"): glibc ${need:-none}"
}

# The only place where cargo uses the network (crates.io and the git dependencies, into
# $CARGO_HOME). Every later cargo call runs offline: CARGO_NET_OFFLINE also covers the cargo
# calls inside the Node script below, and zigbuild gets --frozen.
echo "== Fetch dependencies"
cargo fetch --locked
export CARGO_NET_OFFLINE=true

echo "== Checks"
node scripts/gen-third-party-notices.mjs --check
appstreamcli validate --no-net packaging/linux/com.dhplab.sockworker.metainfo.xml
if command -v desktop-file-validate >/dev/null; then
    desktop-file-validate packaging/linux/com.dhplab.sockworker.desktop
else
    echo "   desktop-file-validate not found (desktop-file-utils): skipping the .desktop check"
fi

echo "== zig $ZIG_VERSION"
fetch "$ZIG_URL" "$ZIG_SHA256" "$CACHE/zig-$ZIG_VERSION.tar.xz"
ZIG_DIR="$CACHE/zig-linux-x86_64-$ZIG_VERSION"
if [ ! -x "$ZIG_DIR/zig" ]; then
    rm -rf "$ZIG_DIR"
    tar -xJf "$CACHE/zig-$ZIG_VERSION.tar.xz" -C "$CACHE"
fi
export PATH="$ZIG_DIR:$PATH"

echo "== Path hiding"
# No path of this PC (home folder, account name) in the binary: cargo home (registry sources),
# rustup home (std sources), the repository and its target folder are remapped; C code
# (aws-lc-sys, built by zig cc) gets the same prefixes. RUSTFLAGS from the environment would be
# replaced, so the script refuses a set one.
if [ -n "${RUSTFLAGS:-}" ] || [ -n "${CARGO_ENCODED_RUSTFLAGS:-}" ]; then
    echo "RUSTFLAGS or CARGO_ENCODED_RUSTFLAGS is set; clear it and run again." >&2
    exit 1
fi
CARGO_HOME_DIR="${CARGO_HOME:-$HOME/.cargo}"
RUSTUP_HOME_DIR="${RUSTUP_HOME:-$HOME/.rustup}"
export RUSTFLAGS="--remap-path-prefix=$CARGO_HOME_DIR=/cargo --remap-path-prefix=$RUSTUP_HOME_DIR=/rustup --remap-path-prefix=$ROOT=/build --remap-path-prefix=$TARGET_DIR=/target"
PREFIX_MAP="-ffile-prefix-map=$CARGO_HOME_DIR=/cargo -ffile-prefix-map=$RUSTUP_HOME_DIR=/rustup -ffile-prefix-map=$ROOT=/build -ffile-prefix-map=$TARGET_DIR=/target"
export CFLAGS="${CFLAGS:+$CFLAGS }$PREFIX_MAP"
export CXXFLAGS="${CXXFLAGS:+$CXXFLAGS }$PREFIX_MAP"
echo "   --remap-path-prefix: /cargo /rustup /build /target"

echo "== Release build (cargo-zigbuild, glibc $GLIBC_MAX)"
cargo zigbuild --release --frozen -p sockworker --target "$TRIPLE.$GLIBC_MAX"
check_glibc "$BIN"

echo "== User path check"
# The binary must not hold the home folder or the account name (ASCII; the build has no UTF-16).
hits=0
for needle in "$HOME" "/home/" ".cargo" "${USER:-}"; do  # check-public: allow (needles of the user path check)
    [ -n "$needle" ] || continue
    n=$(grep -c -a -F -- "$needle" "$BIN" || true)
    if [ "$n" -gt 0 ]; then
        echo "   $needle: $n" >&2
        hits=$((hits + n))
    fi
done
if [ "$hits" -gt 0 ]; then
    echo "The binary contains a path of this PC (see above)." >&2
    exit 1
fi
echo "   0 hits"

mkdir -p dist

if [ "$MODE" != "--appimage" ]; then
    echo "== .deb"
    rm -f "$DEB"
    # With --target, cargo-deb reads `target/release/...` assets from target/<triple>/release/.
    cargo deb -p sockworker --no-build --target "$TRIPLE" --output "$DEB"
    dpkg-deb --field "$DEB" Package Version Depends Recommends
fi

if [ "$MODE" = "--deb" ]; then
    ls -l "$DEB"
    exit 0
fi

echo "== AppImage"
fetch "$APPIMAGETOOL_URL" "$APPIMAGETOOL_SHA256" "$CACHE/appimagetool-$APPIMAGETOOL_VERSION-x86_64.AppImage"
fetch "$RUNTIME_URL" "$RUNTIME_SHA256" "$CACHE/runtime-$RUNTIME_VERSION-x86_64"
chmod +x "$CACHE/appimagetool-$APPIMAGETOOL_VERSION-x86_64.AppImage"

APPDIR="$CACHE/AppDir"
DOC="$APPDIR/usr/share/doc/sockworker"
rm -rf "$APPDIR"
mkdir -p "$APPDIR/usr/bin" "$APPDIR/usr/lib" "$APPDIR/usr/share/applications" \
    "$APPDIR/usr/share/metainfo" "$DOC/bundled"
cp "$BIN" "$APPDIR/usr/bin/"
install -m 755 packaging/linux/AppRun "$APPDIR/AppRun"
cp packaging/linux/com.dhplab.sockworker.desktop "$APPDIR/"
cp packaging/linux/com.dhplab.sockworker.desktop "$APPDIR/usr/share/applications/"
# appimagetool 1.9.1 looks for (and validates) <desktop id>.appdata.xml, the older AppStream name.
cp packaging/linux/com.dhplab.sockworker.metainfo.xml "$APPDIR/usr/share/metainfo/com.dhplab.sockworker.appdata.xml"
cp crates/app/assets/app-icon/sockworker-icon-256.png "$APPDIR/com.dhplab.sockworker.png"
for n in 16 24 32 48 64 128 256 512; do
    install -D -m 644 "crates/app/assets/app-icon/sockworker-icon-$n.png" \
        "$APPDIR/usr/share/icons/hicolor/${n}x${n}/apps/com.dhplab.sockworker.png"
done
cp LICENSE-MIT LICENSE-APACHE THIRD-PARTY-NOTICES.txt README.md "$DOC/"
# Licences of the components inside the AppImage type 2 runtime (the start of the AppImage file).
mkdir -p "$DOC/appimage-runtime"
cp packaging/linux/appimage-runtime/*.txt "$DOC/appimage-runtime/"

# Bundled libraries: unpack each pinned Ubuntu package, take the library and its copyright file.
{
    echo "Libraries bundled in the SockWorker AppImage, in usr/lib/."
    echo "Taken unmodified from the Ubuntu 22.04 LTS (jammy) packages below. AppRun uses them only"
    echo "when the system has no libxkbcommon-x11.so.0. Each package's copyright file is in"
    echo "bundled/<package>/copyright."
    echo
    echo "The AppImage file itself starts with the AppImage type 2 runtime $RUNTIME_VERSION (not part of"
    echo "usr/lib). It is a statically linked program with its own components (libfuse, squashfuse,"
    echo "zstd, zlib, musl libc, mimalloc). Their licences and sources are in appimage-runtime/"
    echo "(start with appimage-runtime/README.txt)."
    echo
    printf '%-20s %-16s %s\n' "Package" "Version" "File"
} >"$DOC/BUNDLED-LIBRARIES.txt"
for entry in "${BUNDLED_DEBS[@]}"; do
    read -r pkg ver pool sha lib <<<"$entry"
    deb="$CACHE/debs/$(basename "$pool")"
    fetch "$UBUNTU_POOL/$pool" "$sha" "$deb"
    x="$CACHE/debs/$pkg"
    rm -rf "$x"
    dpkg-deb -x "$deb" "$x"
    [ "$(dpkg-deb --field "$deb" Version)" = "$ver" ] || die "$deb is not version $ver"
    cp -L "$x/usr/lib/x86_64-linux-gnu/$lib" "$APPDIR/usr/lib/$lib"
    check_glibc "$APPDIR/usr/lib/$lib"
    [ -f "$x/usr/share/doc/$pkg/copyright" ] || die "$pkg has no usr/share/doc/$pkg/copyright"
    install -D -m 644 "$x/usr/share/doc/$pkg/copyright" "$DOC/bundled/$pkg/copyright"
    printf '%-20s %-16s %s\n' "$pkg" "$ver" "usr/lib/$lib" >>"$DOC/BUNDLED-LIBRARIES.txt"
    rm -rf "$x"
done

rm -f "$APPIMAGE"
# APPIMAGE_EXTRACT_AND_RUN: appimagetool itself also runs without FUSE.
# --no-appstream: the metainfo is validated offline above. appimagetool's own check also fetches
# the URLs in it, which fails while the repository is not yet public; a release must not depend
# on the network.
ARCH=x86_64 VERSION="$VERSION" APPIMAGE_EXTRACT_AND_RUN=1 \
    "$CACHE/appimagetool-$APPIMAGETOOL_VERSION-x86_64.AppImage" --no-appstream \
    --runtime-file "$CACHE/runtime-$RUNTIME_VERSION-x86_64" "$APPDIR" "$APPIMAGE"
rm -rf "$APPDIR"

echo "== Done"
ls -l "$DEB" "$APPIMAGE" 2>/dev/null || true
