#!/usr/bin/env bash
#
# stage_tpm2_tss.sh - fetch the pinned tpm2-tss source for `bundled-tpm`
# Linux builds and print the path to export as TPM2_TSS_SOURCE_PATH.
#
# R15-J3: without TPM2_TSS_SOURCE_PATH, tss-esapi-sys runs
# `git clone --depth 1 --branch 4.1.3` at build time (a mutable tag, no
# hash) and statically links the result into the shipped binary. This
# fetches the release archive once, verifies its SHA-256 and unpacks it.
#
# The archive is not a git checkout, and tpm2-tss's `bootstrap` (which
# tss-esapi-sys always runs) starts with `git describe ... > VERSION`,
# which then fails under `set -e`. The tree therefore gets a VERSION file
# with the pinned version, and bootstrap only falls back to
# `git describe` when VERSION is missing. Same value `git describe`
# gives on the tag, so configure's AX_IS_RELEASE still sees a release.
#
# Usage: scripts/stage_tpm2_tss.sh DEST_DIR
#   e.g. echo "TPM2_TSS_SOURCE_PATH=$(scripts/stage_tpm2_tss.sh "$RUNNER_TEMP/tss")" >> "$GITHUB_ENV"

set -euo pipefail

# Bump deliberately, together with the hash. 4.2.0: 4.1.3 has eleven
# security advisories fixed upstream (ten in 4.1.4, one more in 4.2.0).
# 4.2.1: nine more advisories (GHSA-h664-qxhh-gx3w and eight others),
# mostly response-length checks in the TCTI, SYS and MU layers.
# 4.2.2: GHSA-89w7-5q38-fgm3 plus bounds fixes in MU, ESYS, SAPI, FAPI
# and the swtpm TCTI.
# 4.2.3: GHSA-8fwv-r544-cjrh (FAPI quote PCR selections).
# Keep in step with .github/actions/stage-tpm2-tss and
# scripts/static_fido2_tpm_alpine.sh.
TPM2_TSS_VERSION="4.2.3"
TPM2_TSS_TARBALL_SHA256="8772c30bcf2ac21ae3e5e09b29449dd4b0b14b83ec0c2eec2ab55f47a925d113"

[ $# -eq 1 ] || { echo "usage: $0 DEST_DIR" >&2; exit 2; }
mkdir -p "$1"
DEST="$(cd "$1" && pwd)"
tarball="$DEST/tpm2-tss-$TPM2_TSS_VERSION.tar.gz"
curl -fsSL --retry 3 -o "$tarball" \
    "https://github.com/tpm2-software/tpm2-tss/archive/refs/tags/$TPM2_TSS_VERSION.tar.gz"
echo "$TPM2_TSS_TARBALL_SHA256  $tarball" | sha256sum -c - >&2
src="$DEST/tpm2-tss-$TPM2_TSS_VERSION"
# Fresh tree on every run, so a re-run patches pristine sources.
rm -rf "$src"
tar -xzf "$tarball" -C "$DEST"

printf '%s\n' "$TPM2_TSS_VERSION" > "$src/VERSION"
describe='git describe --tags --always --dirty > VERSION'
grep -qxF "$describe" "$src/bootstrap" || {
    echo "error: tpm2-tss bootstrap no longer has '$describe'; re-check the patch" >&2
    exit 1
}
sed -i "s/^$describe\$/[ -f VERSION ] || $describe/" "$src/bootstrap"
grep -qxF "[ -f VERSION ] || $describe" "$src/bootstrap"

echo "$src"
