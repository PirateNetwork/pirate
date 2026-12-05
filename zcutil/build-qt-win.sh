#!/bin/bash
#
# Cross-compiles Pirate's Qt GUI (pirate-qt.exe) for Windows (x86_64-w64-mingw32)
# from Linux, statically linked, then packages it via build-zip.sh.
#
# Usage: build-qt-win.sh [ --enable-system-command ] [ MAKEARGS... ]
#   If --enable-system-command is passed, -walletnotify, -blocknotify and
#   -alertnotify can run their configured command. Without it, the node
#   refuses to start with any of them set.
HOST=x86_64-w64-mingw32
CXX=x86_64-w64-mingw32-g++-posix
CC=x86_64-w64-mingw32-gcc-posix
PREFIX="$(pwd)/depends/$HOST"
ARTIFACTS_DIR="$(pwd)/artifacts"

set -eu -o pipefail

set -x
cd "$(dirname "$(readlink -f "$0")")/.."

# If --enable-system-command is the next argument, pass it on to configure,
# which lets -walletnotify, -blocknotify and -alertnotify run their
# configured command. Without it, the node refuses to start with any of
# them set.
SYSTEM_COMMAND_ARG=''
if [ "x${1:-}" = 'x--enable-system-command' ]
then
    SYSTEM_COMMAND_ARG='--enable-system-command'
    shift
fi

cd depends/ && make HOST=$HOST V=1
cd ../

./autogen.sh

CONFIG_SITE=$PWD/depends/x86_64-w64-mingw32/share/config.site \
    CXXFLAGS="-DPTW32_STATIC_LIB -DCURL_STATICLIB -DCURVE_ALT_BN128 -pthread -g0 -O2" \
    ./configure $SYSTEM_COMMAND_ARG --prefix="${PREFIX}" --host=x86_64-w64-mingw32 --enable-static --disable-shared \
    --with-gui=qt5 --disable-bip70 --enable-tests=no

sed -i 's/-lboost_system-mt /-lboost_system-mt-s /' configure
cd src/
CC="${CC}" CXX="${CXX}" make "$@" V=1

cp qt/pirate-qt.exe qt/pirate-qt-win.exe
cp qt/pirate-qt-win.exe ../pirate-qt-win.exe

cd ..

# `--prefix` above points at the depends tree so the build itself can find its
# dependencies; that's not where a human wants the finished binaries, so stage
# a real `make install` through a throwaway DESTDIR and re-root just the
# `$PREFIX` subtree into a flat, repo-local artifacts/ folder.
STAGING_DIR="$(mktemp -d)"
make install DESTDIR="$STAGING_DIR"
rm -rf "$ARTIFACTS_DIR"
mkdir -p "$ARTIFACTS_DIR"
cp -a "${STAGING_DIR}${PREFIX}/." "$ARTIFACTS_DIR/"
rm -rf "$STAGING_DIR"

# CXXFLAGS above already has -g0 (no debug info), but strip the
# artifacts/bin/ copies anyway for consistency with the other build-qt-*.sh
# scripts - the originals under src/ are left untouched either way.
STRIP="$(sed -n 's/^STRIP *= *//p' Makefile | head -1)"
if [ -n "$STRIP" ]; then
    for f in "$ARTIFACTS_DIR"/bin/*; do
        if [ -f "$f" ]; then
            "$STRIP" "$f" 2>/dev/null || true
        fi
    done
fi

./zcutil/build-zip.sh "$HOST" both