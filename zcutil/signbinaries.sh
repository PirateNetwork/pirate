#!/bin/bash

# Stop at the first failure, so a release is never shipped with signatures
# missing.
set -euo pipefail

function cmd_pref() {
    if type -p "$2" > /dev/null; then
        eval "$1=$2"
    else
        eval "$1=$3"
    fi
}

# If a g-prefixed version of the command exists, use it preferentially.
function gprefix() {
    cmd_pref "$1" "g$2" "$2"
}

gprefix READLINK readlink
cd "$(dirname "$("$READLINK" -f "$0")")/.."

# Read the version ./configure already derived from configure.ac's
# _CLIENT_VERSION_* macros (e.g. "6.0.0-rc2"), rather than hand-maintaining
# a second copy of it here - same approach as build-deb.sh/build-zip.sh.
# -v/--version below can still override this.
# A checkout that hasn't been configured, as in CI, has no Makefile; the
# version then comes from -v/--version.
APP_VERSION=""
if [ -f Makefile ]; then
  APP_VERSION="$(sed -n 's/^PACKAGE_VERSION *= *//p' Makefile | head -1)"
fi
export APP_VERSION

# Accept the variables as command line arguments as well
POSITIONAL=()
while [[ $# -gt 0 ]]
do
key="$1"

case $key in
    -v|--version)
    APP_VERSION="$2"
    shift # past argument
    shift # past value
    ;;
    *)    # unknown option
    POSITIONAL+=("$1") # save it in an array for later
    shift # past argument
    ;;
esac
done
set -- ${POSITIONAL[@]+"${POSITIONAL[@]}"} # restore positional parameters

if [ -z "$APP_VERSION" ]; then
    echo "APP_VERSION is not set (could not read PACKAGE_VERSION from ./Makefile - did ./configure run first? or pass -v/--version explicitly)" >&2
    exit 1
fi

GPG_ARGS=(--batch)
if [ -n "${PIRATE_GPG_PASSPHRASE:-}" ]; then
  # Read from file descriptor 3 (see the gpg call below), so the passphrase
  # never appears on a command line, where other processes could read it.
  GPG_ARGS+=(--pinentry-mode loopback --passphrase-fd 3)
fi

# Store the hash and signatures here
rm -rf release/signatures
mkdir -p release/signatures

cd release

# Remove previous signatures/hashes
rm -f "sha256sum-v$APP_VERSION.txt"
rm -f "signatures-v$APP_VERSION.tar.gz"

shopt -s nullglob
BINARIES=(pirate*-v"$APP_VERSION"*)
if [ "${#BINARIES[@]}" -eq 0 ]; then
  echo "No release files for version $APP_VERSION in release/." >&2
  exit 1
fi

# sha256sum the binaries
sha256sum -- "${BINARIES[@]}" > "sha256sum-v$APP_VERSION.txt"

# Names are quoted and come after --, so none can be read as a gpg option.
for i in "${BINARIES[@]}" "sha256sum-v$APP_VERSION.txt"; do
  echo "Signing $i"
  gpg "${GPG_ARGS[@]}" --output "signatures/$i.sig" --detach-sig -- "$i" 3<<<"${PIRATE_GPG_PASSPHRASE:-}"
  gpg --batch --verify -- "signatures/$i.sig" "$i"
done

mv "sha256sum-v$APP_VERSION.txt" signatures/
cp ../zcutil/res/SIGNATURES_README signatures/README

cd signatures
#tar -czf signatures-v$APP_VERSION.tar.gz *
zip "signatures-v$APP_VERSION.zip" -- *
mv "signatures-v$APP_VERSION.zip" ..
