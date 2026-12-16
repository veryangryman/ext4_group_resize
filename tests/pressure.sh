#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Sparse files only. Never bind host block devices into the namespace.
set -eu
case "${1-}" in
    '') suite=pressure ;;
    growth) suite=table-growth ;;
    *) echo 'usage: bash tests/pressure.sh [growth]' >&2; exit 2 ;;
esac
cd "$(dirname "$0")/.."
exec bwrap --ro-bind / / --unshare-net --unshare-pid --proc /proc --dev /dev \
    --setenv E4GR_PRESSURE_SUITE "$suite" \
    --tmpfs /tmp --setenv CARGO_TARGET_DIR /tmp/target --setenv CARGO_HOME /tmp/cargo \
    --setenv CARGO_NET_OFFLINE true --setenv LC_ALL C \
    --setenv PATH "$PATH:/usr/sbin:/usr/bin:/bin" /bin/bash -seu <<'LAB'
cargo build --locked --offline --release --features device
base=$PWD
cd /tmp
python3 -I "$base/tests/populated.py" commands >fill
set -- test.img
if [[ $E4GR_PRESSURE_SUITE == pressure ]]; then
    set -- "$@" control.img
fi
for img in "$@"; do
    truncate -s 858993147904 "$img"
    mkfs.ext4 -q -b 4096 -I 256 -g 32768 -N 819200 \
        -E lazy_itable_init=1,lazy_journal_init=1,nodiscard "$img"
    debugfs -w -f fill "$img" >debug
    e2fsck -fn "$img"
done
python3 -I -u "$base/tests/$E4GR_PRESSURE_SUITE.py"
LAB
