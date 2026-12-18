#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Production CLI in TCG, no guest-only Rust cfg, no host device access.
set -eu
kit=()
if [[ ${1:-} == --kit && $# == 2 && -f $2 ]]; then
  kit=(--ro-bind "$(realpath "$2")" /tmp/kit.tar.gz)
fi
cd "$(dirname "$0")/.."
case "$*" in
  "") mode=normal ;;
  "--kit "*) [[ ${#kit[@]} -gt 0 ]] || exit 2; mode=kit ;;
  --power) mode=power ;;
  --io-errors) mode=io-errors ;;
  --commit-errors) mode=commit-errors ;;
  --cleanup-errors|"--cleanup-errors commit"|"--cleanup-errors rollback") mode=cleanup-errors ;;
  --prepare-errors|"--prepare-errors fixed"|"--prepare-errors pairs"|"--prepare-errors data"|"--prepare-errors primary") mode=prepare-errors ;;
  --boundary-errors|"--boundary-errors init"|"--boundary-errors release") mode=boundary-errors ;;
  *) echo "usage: bash tests/qemu-v6.sh [--kit ARCHIVE|--power|--io-errors|--commit-errors|--prepare-errors [fixed|pairs|data|primary]|--cleanup-errors [commit|rollback]|--boundary-errors [init|release]]" >&2; exit 2 ;;
esac
exec bwrap --ro-bind / / --unshare-net --unshare-pid --proc /proc --dev /dev \
  --setenv E4GR_V6_SUITE "$mode" \
  --setenv E4GR_V6_CASE "${2:-all}" \
  --tmpfs /tmp "${kit[@]}" --setenv CARGO_TARGET_DIR /tmp/target --setenv CARGO_HOME /tmp/cargo \
  --setenv CARGO_NET_OFFLINE true /bin/bash -seu <<'LAB'
export PATH="/usr/sbin:$PATH" LC_ALL=C
inodes=4096
if [[ $E4GR_V6_SUITE == kit ]]; then
  inodes=16384
  mkdir -p /tmp/target/release
  bin=/tmp/target/release/ext4-group-convert
  tar -xzOf /tmp/kit.tar.gz ext4-converter-debian13-amd64/ext4-group-convert >"$bin"
  chmod 755 "$bin"
  sha256sum "$bin"
else
  cargo build --release --locked --offline --features device-v6 --bin ext4-group-convert
fi
suite=$PWD/tests
cd /tmp
truncate -s 31M source.img
mkfs.ext4 -q -b 4096 -I 256 -g 1024 -N "$inodes" -U 01234567-89ab-cdef-8123-0123456789ab \
  -O meta_bg,^resize_inode,^orphan_file,^metadata_csum_seed source.img
echo 'v6 device payload' > payload
{
  for i in {12..512}; do echo "write /dev/null /x$i"; done
  echo "mkdir /parent"
  echo "write /tmp/payload /parent/data"
  echo "ln /parent/data /alias"
  echo "set_inode_field /alias links_count 2"
  for i in {30..45}; do echo "rm /x$i"; done
} | debugfs -w -f - source.img >/dev/null
e2fsck -fn source.img
python3 -I -B "$suite/qemu-v6.py"
LAB
