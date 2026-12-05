AppImage type 2 runtime: licences
=================================

The SockWorker AppImage file starts with the AppImage type 2 runtime (the small program that
mounts the SquashFS image and starts SockWorker). The runtime is not part of SockWorker. It is
taken unmodified from the upstream release and checked against a fixed SHA-256 value by
installer/build-linux.sh:

  Runtime version:  20251108 (git commit dd6cebedcbddde9c82f89b011e8e1d40b6e43868)
  Binary:           https://github.com/AppImage/type2-runtime/releases/download/20251108/runtime-x86_64
  SHA-256:          2fca8b443c92510f1483a883f60061ad09b46b978b2631c807cd873a47ec260d
  Source code:      https://github.com/AppImage/type2-runtime/tree/20251108
  Source archive:   https://github.com/AppImage/type2-runtime/archive/refs/tags/20251108.tar.gz

The runtime is a statically linked program (static-PIE, built on Alpine Linux 3.21 with clang;
see scripts/docker/Dockerfile and scripts/common/install-dependencies.sh in the source above).
It contains the components below. The licence texts in this folder are copied unchanged from
each component's own source, at the version named here.

Component    Version  Licence             Text in this folder
-----------  -------  ------------------  ---------------------------------------
AppImage     20251108 MIT                 LICENSE-type2-runtime.txt
type2-runtime
libfuse 3    3.15.0   LGPL-2.1 (lib/)     LICENSE-libfuse-LGPL-2.1.txt,
                                          LICENSE-libfuse-scope.txt
squashfuse   0.5.2    BSD-2-Clause        LICENSE-squashfuse.txt
zstd         1.5.6    BSD-3-Clause        LICENSE-zstd.txt
                      (dual: BSD OR GPLv2; the BSD terms are used here)
zlib         1.3.1    Zlib                LICENSE-zlib.txt
musl libc    1.2.5    MIT (and others     LICENSE-musl.txt
                      named in the file)
mimalloc     2.1.7    MIT                 LICENSE-mimalloc.txt

Where each text and version comes from
--------------------------------------

AppImage type2-runtime 20251108 (tag 20251108)
  Source:  https://github.com/AppImage/type2-runtime/tree/20251108
  Text:    https://raw.githubusercontent.com/AppImage/type2-runtime/20251108/LICENSE
  The LICENSE file also lists the statically linked third-party libraries: musl libc, libfuse,
  squashfuse, libzstd and zlib. The strings in the runtime binary show the same list, and
  also show libfuse 3.15.0, squashfuse 0.5.2, zlib 1.3.1 and zstd 1.5.6.

libfuse 3.15.0
  Version: scripts/common/install-dependencies.sh at the tag downloads fuse-3.15.0.tar.xz and
           applies patches/libfuse/mount.c.diff from the runtime source before building it as a
           static library.
  Source:  https://github.com/libfuse/libfuse/releases/download/fuse-3.15.0/fuse-3.15.0.tar.xz
           https://github.com/libfuse/libfuse/tree/fuse-3.15.0
  Text:    https://raw.githubusercontent.com/libfuse/libfuse/fuse-3.15.0/LGPL2.txt
           https://raw.githubusercontent.com/libfuse/libfuse/fuse-3.15.0/LICENSE
  The LICENSE file of libfuse says that the files in include/ and lib/ may be used under the
  GNU LGPL version 2.1; all other files (utilities such as fusermount3) are GPL-2.0 only. Only
  the library is linked into the runtime.

squashfuse 0.5.2
  Version: scripts/common/install-dependencies.sh downloads the 0.5.2 archive.
  Source:  https://github.com/vasi/squashfuse/archive/0.5.2.tar.gz
           https://github.com/vasi/squashfuse/tree/0.5.2
  Text:    https://raw.githubusercontent.com/vasi/squashfuse/0.5.2/LICENSE

zstd 1.5.6
  Version: The Dockerfile installs the Alpine 3.21 packages zstd-dev and zstd-static. The
           string "1.5.6" is in the runtime binary.
  Source:  https://github.com/facebook/zstd/tree/v1.5.6
  Text:    https://raw.githubusercontent.com/facebook/zstd/v1.5.6/LICENSE
  zstd is dual licensed under BSD OR GPLv2 (its README.md says so). The BSD text is given here.

zlib 1.3.1
  Version: The Dockerfile installs the Alpine 3.21 packages zlib-dev and zlib-static. The
           string "inflate 1.3.1 Copyright 1995-2024 Mark Adler" is in the runtime binary.
  Source:  https://github.com/madler/zlib/tree/v1.3.1
  Text:    https://raw.githubusercontent.com/madler/zlib/v1.3.1/LICENSE

musl libc 1.2.5
  Version: The runtime is linked against the musl libc of Alpine 3.21, which is musl 1.2.5
           (https://gitlab.alpinelinux.org/alpine/aports/-/blob/3.21-stable/main/musl/APKBUILD).
  Source:  https://git.musl-libc.org/cgit/musl/tag/?h=v1.2.5
  Text:    https://git.musl-libc.org/cgit/musl/plain/COPYRIGHT?h=v1.2.5
  This is the file that the runtime's own LICENSE points to.

mimalloc 2.1.7
  Version: The Dockerfile installs the Alpine 3.21 package mimalloc-dev (-lmimalloc in
           src/runtime/Makefile). In the Alpine 3.21 package tree this is mimalloc2 2.1.7
           (https://gitlab.alpinelinux.org/alpine/aports/-/blob/3.21-stable/community/mimalloc2/APKBUILD).
           The exact package version used for the published runtime binary is not recorded in
           the binary; the licence (MIT) is the same for the 2.x releases.
  Source:  https://github.com/microsoft/mimalloc/tree/v2.1.7
  Text:    https://raw.githubusercontent.com/microsoft/mimalloc/v2.1.7/LICENSE
  The runtime's own LICENSE file does not list mimalloc, but the runtime binary contains it.

Not linked
----------

squashfuse can also use xz/lzma, lz4 and lzo, but the runtime's build files install only the
zstd and zlib static libraries, so those decompressors are not expected to be part of the
runtime. (The names "lz4", "lzma" and "lzo" do appear in the runtime binary, as entries of
squashfuse's table of compression names.)

GNU LGPL notice for libfuse
---------------------------

The runtime contains libfuse 3.15.0, which is licensed under the GNU Lesser General Public
License, version 2.1, and is linked statically into the runtime. The complete source code of the
runtime, including the build files and the patch applied to libfuse (patches/libfuse/mount.c.diff),
is available at https://github.com/AppImage/type2-runtime/tree/20251108 and in the release
archive https://github.com/AppImage/type2-runtime/archive/refs/tags/20251108.tar.gz. The source
of libfuse 3.15.0 is available at
https://github.com/libfuse/libfuse/releases/download/fuse-3.15.0/fuse-3.15.0.tar.xz. With that
source you can rebuild the runtime (scripts/docker/build-with-docker.sh) and replace it in an
AppImage: an AppImage is the runtime followed by a SquashFS image, so the runtime can be
exchanged for a modified build, or the image can be extracted with
"SockWorker-<version>-linux-x64.AppImage --appimage-extract".
