#!/bin/sh
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
#
# Fails if the built COIDCCAEPCrypto target exports a global symbol without the oidccaep_
# prefix (see scripts/gen-c-prefix.sh). Run after `swift build` or `swift test`:
#
#   scripts/check-c-symbols.sh [scratch path, default .build] [configuration, default debug]
#
# The object list comes from SwiftPM's build manifest (<scratch>/<configuration>.yaml), so stale
# objects left in a cached build directory are not counted.
set -eu

NM=${NM:-nm}
PREFIX=oidccaep_
scratch=${1:-.build}
config=${2:-debug}
manifest="$scratch/$config.yaml"

if [ ! -f "$manifest" ]; then
    echo "check-c-symbols: $manifest not found; build the package first" >&2
    exit 1
fi
objects=$(grep -oE '[^" ]*/COIDCCAEPCrypto\.build/[^" ]*\.o' "$manifest" | LC_ALL=C sort -u)
if [ -z "$objects" ]; then
    echo "check-c-symbols: no COIDCCAEPCrypto objects in $manifest" >&2
    exit 1
fi
for obj in $objects; do
    [ -f "$obj" ] || { echo "check-c-symbols: $obj missing; build the package first" >&2; exit 1; }
done

strip='s/^//'
[ "$(uname)" = Darwin ] && strip='s/^_//'
# shellcheck disable=SC2086
symbols=$("$NM" -g $objects | awk 'NF == 3 && $2 ~ /^[A-TV-Z]$/ { print $3 }' | sed -e "$strip" | LC_ALL=C sort -u)
bad=$(printf '%s\n' "$symbols" | grep -v "^$PREFIX" || true)
count=$(printf '%s\n' "$symbols" | grep -c . || true)
nobj=$(printf '%s\n' "$objects" | wc -l | tr -d ' ')

if [ -n "$bad" ]; then
    echo "check-c-symbols: COIDCCAEPCrypto exports global symbols without the $PREFIX prefix:" >&2
    printf '  %s\n' $bad >&2
    echo "Run scripts/gen-c-prefix.sh (or scripts/vendor-c-crypto.sh after a refresh)." >&2
    exit 1
fi
echo "check-c-symbols: $count global symbols in $nobj objects, all prefixed $PREFIX"
