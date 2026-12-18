#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Reproduce partial-batch recovery without exposing host devices or images.
set -eu
cd "$(dirname "$0")/.."
exec bwrap --ro-bind / / --unshare-net --unshare-pid --proc /proc --dev /dev \
  --tmpfs /tmp --setenv CARGO_TARGET_DIR /tmp/target --setenv CARGO_HOME /tmp/cargo \
  --setenv CARGO_NET_OFFLINE true --setenv LC_ALL C \
  --setenv PATH "$PATH:/usr/sbin:/usr/bin:/bin" /bin/bash -seu <<'LAB'
set -o pipefail
cargo build --locked --offline --release --features device --bin ext4-group-convert
python3 -I tests/populated-cut.py build
base=$PWD
cd /tmp
tree() { python3 -I "$base/tests/populated.py" "$@"; }
tree --selftest
converter() { /tmp/target/release/ext4-group-convert "$@" --image live.img --progress=off; }
verify() {
    e2fsck -fn live.img
    dumpe2fs -h live.img | grep -E "^Inodes per group: +$1$"
    tree check live.img
}
rejected() {
    if tree check bad.img 2>err; then
        echo "unexpected match after $1" >&2
        exit 1
    fi
    grep -Fx "AssertionError: $1" err
}
truncate -s 512M live.img
mkfs.ext4 -q -b 4096 -I 256 -g 4096 -N 32768 live.img
tree commands > fill
debugfs -w -f fill live.img > /tmp/debug
verify 1024

# Each failure must be attributed to the intended object.
cp live.img bad.img
debugfs -w -R 'set_inode_field /e4gr-test/links/copy00-02 size 23' bad.img
rejected /e4gr-test/links/copy00-02
cp live.img bad.img
debugfs -w -R 'unlink /e4gr-test/links/copy00-02' bad.img
debugfs -w -R 'ln /e4gr-test/set01/file02 /e4gr-test/links/copy00-02' bad.img
rejected /e4gr-test/set00/file02
cp live.img bad.img
debugfs -w -R 'zap_block -f /e4gr-test/large -o 0 -l 1 -p 255 0' bad.img
rejected /e4gr-test/large

converter prepare --ipg 64 --isolated --pause-before-commit --verify-data full --inode-policy full >prepare
op=$(sed -nE 's/^operation op=([a-f0-9]{32}) .*/\1/p' prepare)
[[ "$op" =~ ^[a-f0-9]{32}$ ]]
grep -F 'paused PREPARED' prepare
python3 -I "$base/tests/populated-cut.py" cut --image live.img --isolated --op "$op" >cut
converter status >status
read -r width first batches < <(sed -nE 's/^cut_after=[0-9]+ width=([0-9]+) progress=([0-9]+) batches=([0-9]+)$/\1 \2 \3/p' cut)
grep -q "status op=$op .* phase=3 progress=$first .* copies=2 .* batches=$batches " status
converter resume --isolated --op "$op" >resume
grep -E "state_check phase=3 progress=$first .* confirmed=$((64*first)) current=$width remaining=[1-9][0-9]* consistent=true" resume
grep -F "replayed direction=forward start=$first end=$batches " resume
grep -F 'paused VERIFIED' resume
verify 64
converter commit --isolated --op "$op" >commit
grep -F 'cleaned phase=6 ' commit
converter status | grep 'journal=not_found'
verify 64
converter convert --ipg 128 --verify-data full --isolated >grow
grep -F 'cleaned phase=6 ' grow
converter status | grep 'journal=not_found'
verify 128
LAB
