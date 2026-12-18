#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Run from the source root. Keep host build scripts dynamically linked.
set -euo pipefail
export RUSTFLAGS='-C target-feature=+crt-static -C link-arg=-Wl,-Bstatic -C link-arg=-lcom_err -C link-arg=-lz -C link-arg=-lzstd'
target=x86_64-unknown-linux-gnu
cargo build --target "$target" --offline --locked --release --bin ext4-group-analyze
bin=${CARGO_TARGET_DIR:-target}/$target/release/ext4-group-analyze
dynamic=$(LC_ALL=C readelf -d "$bin")
headers=$(LC_ALL=C readelf -l "$bin")
if [[ $dynamic == *"(NEEDED)"* || $headers == *INTERP* ]]; then
    echo "Analyzer still requires a runtime loader or shared libraries" >&2
    exit 1
fi
"$bin" --version
