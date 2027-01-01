#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Penthertz <https://penthertz.com> (https://x.com/PentHertz)
#
# List the C libraries bundled into the macOS builds, in the
# `name<TAB>version<TAB>source` format of scripts/check_static_deps.py.
#
# Usage: macos_components.sh <Frameworks dir>
#
# Versions come from the dylibs: the file name for libfido2 and libcbor
# (libfido2.1.17.0.dylib), the embedded version string for OpenSSL, whose
# file name only has the major version. Fails if one cannot be read, so
# that a release never goes out with a list that hides a library.
set -euo pipefail

dir="${1:?usage: macos_components.sh <Frameworks dir>}"

for lib in libfido2:Yubico/libfido2 libcbor:PJK/libcbor; do
    name="${lib%%:*}"
    version=""
    for f in "$dir/$name".*.dylib; do
        version="$(basename "$f" | sed -nE "s/^$name\.([0-9]+\.[0-9]+\.[0-9]+)\.dylib$/\1/p")"
        [ -z "$version" ] || break
    done
    if [ -z "$version" ]; then
        echo "error: no versioned $name dylib in $dir" >&2
        exit 1
    fi
    printf '%s\t%s\tgithub:%s\n' "$name" "$version" "${lib#*:}"
done

found=0
for f in "$dir"/libcrypto*.dylib; do
    [ -e "$f" ] || continue
    version="$(strings -a "$f" | sed -nE 's/^OpenSSL ([0-9]+\.[0-9]+\.[0-9]+) .*/\1/p' | sort -u)"
    if [ "$(printf '%s\n' "$version" | grep -c .)" != 1 ]; then
        echo "error: could not read the OpenSSL version of $f" >&2
        exit 1
    fi
    printf 'openssl\t%s\topenssl:release-metadata\n' "$version"
    found=1
done
if [ "$found" = 0 ]; then
    echo "error: no libcrypto dylib in $dir" >&2
    exit 1
fi
