#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Run from the source root. Only the target executable is statically linked.
set -euo pipefail
export LC_ALL=C
target=x86_64-unknown-linux-gnu
unset CARGO_ENCODED_RUSTFLAGS
# Local LLVM symbol suffixes can vary even with identical machine code.
export RUSTFLAGS='-C strip=symbols -C target-feature=+crt-static -C link-arg=-Wl,-Bstatic -C link-arg=-lcom_err -C link-arg=-lz -C link-arg=-lzstd'
cargo build --target "$target" --offline --locked --release --features device-v6 --bin ext4-group-convert
bin=${CARGO_TARGET_DIR:-target}/$target/release/ext4-group-convert
dynamic=$(readelf -d "$bin")
headers=$(readelf -l "$bin")
if [[ $dynamic == *"(NEEDED)"* || $headers == *INTERP* ]]; then
    echo "Converter still needs a runtime loader or shared libraries" >&2
    exit 1
fi
version=$("$bin" --version)
digest=$(sha256sum <"$bin")
[[ $version == "ext4-group-convert "*" build_id=${digest%% *}" ]]
"$bin" --help > /dev/null
help=$("$bin" v6 --help)
[[ $help == *dry-run* && $help == *repair-journal* && $help == *convert* ]]
echo "$version"
