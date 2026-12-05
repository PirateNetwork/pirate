#!/bin/bash
#
# Cross-compiles Pirate's daemon/CLI (pirated.exe, pirate-cli.exe, pirate-tx.exe)
# for Windows (x86_64-w64-mingw32) from Linux, statically linked, no GUI.
#
# Usage: build-win.sh [ --enable-system-command ] [ MAKEARGS... ]
#   If --enable-system-command is passed, -walletnotify, -blocknotify and
#   -alertnotify can run their configured command. Without it, the node
#   refuses to start with any of them set.
HOST=x86_64-w64-mingw32
CXX=x86_64-w64-mingw32-g++-posix
CC=x86_64-w64-mingw32-gcc-posix
PREFIX="$(pwd)/depends/$HOST"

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
    CXXFLAGS="-DPTW32_STATIC_LIB -DCURL_STATICLIB -DCURVE_ALT_BN128 -pthread" \
    ./configure $SYSTEM_COMMAND_ARG --prefix="${PREFIX}" --host=x86_64-w64-mingw32 --enable-static --disable-shared \
    --with-gui=no --disable-bip70 --enable-tests=yes

sed -i 's/-lboost_system-mt /-lboost_system-mt-s /' configure
cd src/
CC="${CC}" CXX="${CXX}" make "$@" V=1
