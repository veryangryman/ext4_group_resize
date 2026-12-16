#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Build the analyzer-only kit in a disposable networkless namespace.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p target
out=$(mktemp -d "$PWD/target/archive-kit.XXXXXXXX")
exec bwrap --ro-bind / / --unshare-net --unshare-pid --proc /proc --dev /dev \
    --tmpfs /tmp --bind "$out" /tmp/out --setenv CARGO_TARGET_DIR /tmp/build \
    --setenv CARGO_HOME /tmp/cargo --setenv CARGO_NET_OFFLINE true \
    --setenv LC_ALL C --setenv OUTDIR "$out" /bin/bash -seu <<'LAB'
set -o pipefail
kit=/tmp/ext4-archive
mkdir -p "$kit/source"
cp -R src native Cargo.toml Cargo.lock build.rs "$kit/source/"
cp tools/build-standalone.sh "$kit/source/"
cp LICENSE "$kit/"
cp tools/ARCHIVE.md "$kit/README.md"
cd "$kit/source"
bash build-standalone.sh
cd "$kit"
cp /tmp/build/x86_64-unknown-linux-gnu/release/ext4-group-analyze .
cp ext4-group-analyze /tmp/out/
find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum >SHA256SUMS
cd /tmp
tar --owner=0 --group=0 --numeric-owner -czf out/ext4-archive.tar.gz ext4-archive
cd out
sha256sum ext4-group-analyze | tee ext4-group-analyze.sha256
echo "$OUTDIR/ext4-group-analyze"
sha256sum ext4-archive.tar.gz | tee ext4-archive.tar.gz.sha256
echo "$OUTDIR/ext4-archive.tar.gz"
LAB
