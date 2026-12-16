#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Only synthetic sparse files in private tmpfs. Pass --selftest for the probe alone.
set -eu
cd "$(dirname "$0")/.."
exec bwrap --ro-bind / / --unshare-net --unshare-pid --proc /proc --dev /dev \
  --tmpfs /tmp --setenv CARGO_TARGET_DIR /tmp/target --setenv CARGO_HOME /tmp/cargo \
  --setenv CARGO_NET_OFFLINE true --setenv LC_ALL C \
  --setenv PATH "$PATH:/usr/sbin:/usr/bin:/bin" /bin/bash -seu -- "$@" <<'LAB'
cc -std=gnu11 -Wall -Wextra -Werror -O2 -shared -fPIC tests/converter-scale.c -o /tmp/probe.so
if [[ ${1-} != --selftest ]]; then
    cargo build --locked --offline --release --features converter --bin ext4-group-convert
fi
if [[ ${1-} == --window ]]; then
    mkdir /tmp/variant
    cp -R src native Cargo.toml Cargo.lock build.rs /tmp/variant/
    # Restrict only the structural pass in the disposable comparison build.
    sed -i '/^    let first_pair_page = 1 + n.div_ceil(46);/i\    let bytes = bytes.min(64 << 10);' \
        /tmp/variant/src/journal/v5/map/direct/index.rs
    cargo build --release --offline --locked --features converter --bin ext4-group-convert \
        --manifest-path /tmp/variant/Cargo.toml --target-dir /tmp/variant/target
fi
suite=$PWD/tests
cd /tmp
exec python3 -I -u "$suite/converter-scale.py" "$@"
LAB
