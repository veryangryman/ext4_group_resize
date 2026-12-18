#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# The device-capable converter is always packaged separately from the analyzer.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p target
out=$(mktemp -d "$PWD/target/converter-kit.XXXXXXXX")
exec bwrap --ro-bind / / --unshare-net --unshare-pid --proc /proc --dev /dev \
    --tmpfs /tmp --bind "$out" /tmp/out --setenv CARGO_TARGET_DIR /tmp/build \
    --setenv CARGO_HOME /tmp/cargo --setenv CARGO_NET_OFFLINE true \
    --setenv LC_ALL C --setenv OUTDIR "$out" /bin/bash -seu <<'LAB'
set -o pipefail
umask 022
. /etc/os-release
[[ $ID == debian && $VERSION_ID == 13 && $(uname -m) == x86_64 ]] || {
    echo "Use a Debian 13 x86_64 build host for this kit" >&2
    exit 1
}
name=ext4-converter-debian13-amd64
kit=/tmp/$name
mkdir -p "$kit/source" "$kit/licenses"
cp Cargo.toml Cargo.lock build.rs tools/build-converter.sh "$kit/source/"
find src native -type f \( -name '*.rs' -o -name '*.c' -o -name '*.h' \) \
    -exec cp --parents -t "$kit/source" -- {} +
cp LICENSE "$kit/"
cp tools/CONVERTER-KIT.md "$kit/README.md"
libs=(libext2fs-dev comerr-dev libssl-dev zlib1g-dev libzstd-dev libc6-dev)
for pkg in "${libs[@]}"; do
    cp "/usr/share/doc/$pkg/copyright" "$kit/licenses/$pkg.txt"
done
cd "$kit/source"
bash build-converter.sh
cd "$kit"
cp /tmp/build/x86_64-unknown-linux-gnu/release/ext4-group-convert .
{
    echo "$PRETTY_NAME x86_64"
    ./ext4-group-convert --version
    rustc --version
    cargo --version
    echo "cc $(cc -dumpfullversion)"
    dpkg-query -W e2fsprogs "${libs[@]}"
} >BUILD.txt
find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum >SHA256SUMS
sha256sum --check --strict --quiet SHA256SUMS
cd /tmp
tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -cf - "$name" | gzip -n >"$name.tar.gz"
# Verify the actual distribution, including an offline build in a fresh tree.
mkdir /tmp/check
tar -xzf "$name.tar.gz" -C /tmp/check
(
    cd "/tmp/check/$name"
    sha256sum --check --strict --quiet SHA256SUMS
    cd source
    unset CARGO_TARGET_DIR
    bash build-converter.sh
    cmp target/x86_64-unknown-linux-gnu/release/ext4-group-convert ../ext4-group-convert
)
cp "$name.tar.gz" out/
cp "$kit/ext4-group-convert" out/
cd out
for item in ext4-group-convert "$name.tar.gz"; do
    sha256sum "$item" | tee "$item.sha256"
done
echo "$OUTDIR"
LAB
