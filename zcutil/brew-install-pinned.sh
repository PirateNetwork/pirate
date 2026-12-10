#!/usr/bin/env bash
# Copyright (c) 2026 The Pirate Chain developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .
#
# Installs Homebrew formulae as homebrew-core defines them at one fixed
# commit, $HOMEBREW_CORE_COMMIT, so a CI build gets the same versions, and
# bottles checked against the same recorded SHA-256s, every time - instead of
# whatever homebrew-core says on the day. A formula the machine already has
# at another version, as runner images come with some, is replaced by the
# pinned one. Dependencies the machine already has are kept as they are.
#
# Homebrew no longer builds bottles for Intel macOS, so there a formula the
# runner already has is kept at its version rather than rebuilt from source
# on every run; only a missing one is installed from the pinned commit.
#
# Usage: HOMEBREW_CORE_COMMIT=<commit> zcutil/brew-install-pinned.sh formula...

set -euo pipefail

if [ -z "${HOMEBREW_CORE_COMMIT:-}" ]; then
    echo "HOMEBREW_CORE_COMMIT is not set: name the homebrew-core commit to install from." >&2
    exit 1
fi

# Formulae come from the local homebrew-core checkout below, never from the
# formulae API or a self-update.
export HOMEBREW_NO_INSTALL_FROM_API=1
export HOMEBREW_NO_AUTO_UPDATE=1
export HOMEBREW_NO_INSTALL_UPGRADE=1
export HOMEBREW_NO_INSTALLED_DEPENDENTS_CHECK=1
export HOMEBREW_NO_ENV_HINTS=1

# Formulae at the pinned commit use bottle syntax that older Homebrew can't
# read. Raise this with HOMEBREW_CORE_COMMIT when the formulae need it.
MIN_BREW_VERSION=7.0.14
BREW_VERSION="$(brew --version | sed -n 's/^Homebrew \([0-9][0-9.]*\).*/\1/p' | head -1)"
if [ -z "$BREW_VERSION" ] || [ "$(printf '%s\n' "$MIN_BREW_VERSION" "$BREW_VERSION" | sort -V | head -1)" != "$MIN_BREW_VERSION" ]; then
    echo "Homebrew ${BREW_VERSION:-(unknown)} is older than $MIN_BREW_VERSION, which the formulae at $HOMEBREW_CORE_COMMIT need." >&2
    exit 1
fi

KEEP_INSTALLED=0
if [ "$(uname -m)" = "x86_64" ]; then
    KEEP_INSTALLED=1
fi

CORE="$(brew --repository)/Library/Taps/homebrew/homebrew-core"
if [ "$(git -C "$CORE" rev-parse HEAD 2>/dev/null || true)" != "$HOMEBREW_CORE_COMMIT" ]; then
    rm -rf "$CORE"
    mkdir -p "$CORE"
    git -C "$CORE" init -q
    git -C "$CORE" remote add origin https://github.com/Homebrew/homebrew-core.git
    git -C "$CORE" fetch -q --depth 1 origin "$HOMEBREW_CORE_COMMIT"
    git -C "$CORE" checkout -q --detach FETCH_HEAD
    if [ "$(git -C "$CORE" rev-parse HEAD)" != "$HOMEBREW_CORE_COMMIT" ]; then
        echo "homebrew-core isn't at $HOMEBREW_CORE_COMMIT after fetching it." >&2
        exit 1
    fi
fi

# The version a formula has at the pinned commit, as brew writes installed
# versions: the version, then _revision when the formula has one.
pinned_version() {
    brew info --json=v2 --formula "$1" | python3 -c '
import json, sys
formula = json.load(sys.stdin)["formulae"][0]
version = formula["versions"]["stable"]
revision = formula.get("revision", 0)
print(f"{version}_{revision}" if revision else version)
'
}

installed_versions() {
    brew list --formula --versions "$1" 2>/dev/null | cut -d' ' -f2- || true
}

for formula in "$@"; do
    pinned="$(pinned_version "$formula")"
    installed="$(installed_versions "$formula")"
    if [ -n "$installed" ] && [ "$KEEP_INSTALLED" = 1 ]; then
        echo "$formula $installed (kept as installed on Intel; pinned is $pinned)"
        continue
    fi
    if [ "$installed" != "$pinned" ]; then
        if [ -n "$installed" ]; then
            echo "Replacing $formula $installed with $pinned from homebrew-core $HOMEBREW_CORE_COMMIT"
            brew uninstall --formula --force --ignore-dependencies "$formula"
        fi
        brew install --formula "$formula"
    fi
    installed="$(installed_versions "$formula")"
    if [ "$installed" != "$pinned" ]; then
        echo "$formula is at $installed after installing, not the pinned $pinned." >&2
        exit 1
    fi
    echo "$formula $installed"
done
