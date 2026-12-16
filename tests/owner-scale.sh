#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Larger release-mode matrix. All generated images and builds stay in tmpfs.
set -eu
cd "$(dirname "$0")/.."
exec bwrap --ro-bind / / --unshare-net --unshare-pid --proc /proc --dev /dev \
  --tmpfs /tmp --setenv SCALE_MODE "${1:-matrix}" --setenv CARGO_TARGET_DIR /tmp/target --setenv CARGO_HOME /tmp/cargo \
  --setenv CARGO_NET_OFFLINE true --setenv LC_ALL C \
  --setenv PATH "$PATH:/usr/sbin:/usr/bin:/bin" /bin/bash -seu <<'LAB'
cargo test --release --locked --offline --no-run --message-format=json >/tmp/units.json
cargo build --release --locked --offline
suite=$PWD/tests
cd /tmp
ulimit -v 98304
python3 -I -u "$suite/owner-scale.py" "$SCALE_MODE"
LAB
