#!/bin/bash
#
# Cross-compiles a debug/TESTMODE build of Pirate's daemon/CLI for Windows
# (x86_64-w64-mingw32) from Linux, for local dtest use - not a release build.
#
# Usage: build-win-dtest.sh [ --enable-system-command ] [ MAKEARGS... ]
#   If --enable-system-command is passed, -walletnotify, -blocknotify and
#   -alertnotify can run their configured command. Without it, the node
#   refuses to start with any of them set.
export HOST=x86_64-w64-mingw32
CXX=x86_64-w64-mingw32-g++-posix
CC=x86_64-w64-mingw32-gcc-posix

set -eu -o pipefail
set -x

UTIL_DIR="$(dirname "$(readlink -f "$0")")"
BASE_DIR="$(dirname "$(readlink -f "$UTIL_DIR")")"
PREFIX="$BASE_DIR/depends/$HOST"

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

cd $BASE_DIR/depends
make HOST=$HOST NO_QT=1 "$@"
cd $BASE_DIR

./autogen.sh
CONFIG_SITE=$PWD/depends/x86_64-w64-mingw32/share/config.site CXXFLAGS="-DPTW32_STATIC_LIB -DCURL_STATICLIB -DCURVE_ALT_BN128 -pthread" CPPFLAGS=-DTESTMODE ./configure $SYSTEM_COMMAND_ARG --prefix="${PREFIX}" --host=x86_64-w64-mingw32 --enable-static --disable-shared
sed -i 's/-lboost_system-mt /-lboost_system-mt-s /' configure
cd src/
CC="${CC} -g " CXX="${CXX} -g " make V=1  pirated.exe pirate-cli.exe pirate-tx.exe
