#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
set -eu
cd "$(dirname "$0")/.."
case "${1:-}" in
  "") compare=0 ;;
  --compare) compare=1 ;;
  --compare-stream) compare=2 ;;
  --populated) compare=3 ;;
  --indexes) compare=4 ;;
  --cycle) compare=5 ;;
  --mixed) [[ $# == 1 ]] || exit 2; compare=6 ;;
  --geometry) [[ $# == 1 ]] || exit 2; compare=7 ;;
  --high-inodes) [[ $# == 1 ]] || exit 2; compare=8 ;;
  --high-recovery) [[ $# == 1 ]] || exit 2; compare=9 ;;
  --high-eio) [[ $# == 1 ]] || exit 2; compare=10 ;;
  --packet-eio) [[ $# == 1 ]] || exit 2; compare=11 ;;
  --cleanup-scale) [[ $# == 1 ]] || exit 2; compare=12 ;;
  --recovery-memory) [[ $# == 1 ]] || exit 2; compare=13 ;;
  *) exit 2 ;;
esac
if [[ $compare == 3 ]]; then
  case "${2:-all}" in all|2|8|64) ;; *) exit 2 ;; esac
  case "${3:-reuse}" in reuse|recompute|both) ;; *) exit 2 ;; esac
  [[ $# -le 3 ]] || exit 2
fi
if [[ $compare == 5 ]]; then
  case "${2:-8}" in 2|8|64) ;; *) exit 2 ;; esac
  [[ $# -le 2 ]] || exit 2
fi
exec bwrap --ro-bind / / --unshare-net --unshare-pid --proc /proc --dev /dev \
  --setenv E4GR_COMPARE "$compare" \
  --setenv E4GR_SCALE "${2:-all}" \
  --setenv E4GR_AB "${3:-reuse}" \
  --tmpfs /tmp --setenv CARGO_TARGET_DIR /tmp/target --setenv CARGO_HOME /tmp/cargo \
  --setenv CARGO_NET_OFFLINE true /bin/bash -seu <<'LAB'
set -o pipefail
test_binary() {
  cargo test "$@" --offline --locked --lib --no-run --message-format=json-render-diagnostics |
    python3 -I -B -c 'import json,sys
unit, = [v["executable"] for v in map(json.loads, sys.stdin)
         if v.get("executable") and v["target"]["name"] == "ext4_group_analyze"]
print(unit)'
}
if [[ $E4GR_COMPARE == 12 ]]; then
  unit=$(test_binary --release --features device-v6)
  "$unit" --ignored --nocapture --test-threads=1 cleanup_scale_
  exit
fi
if [[ $E4GR_COMPARE == 0 ]]; then
  cargo test --offline --locked --lib journal::v6::
  python3 -I -B tests/journal-v6-model.py
fi
export PATH="/usr/sbin:$PATH" LC_ALL=C
small_source() {
  truncate -s 31M /tmp/source.img
  mkfs.ext4 -q -b 4096 -I 256 -g 1024 -N 4096 \
    -O meta_bg,^resize_inode,^orphan_file,^metadata_csum_seed /tmp/source.img
  printf 'v6 ext4 payload\n' > /tmp/payload
  {
    for i in {12..512}; do echo "write /dev/null /x$i"; done
    echo "mkdir /parent"
    echo "mkdir /parent/child"
    echo "write /tmp/payload /parent/child/data"
    echo "ln /parent/child/data /alias"
    echo "set_inode_field /alias links_count 2"
    for i in {30..45}; do echo "rm /x$i"; done
  } | debugfs -w -f - /tmp/source.img >/dev/null
  e2fsck -fn /tmp/source.img >&2
}
if [[ $E4GR_COMPARE == 13 ]]; then
  small_source
  unit=$(test_binary --features device-v6)
  name=journal::v6::plan::ext4::lab::large::recovery_memory_admission
  sha256sum /tmp/source.img >/tmp/checksum
  "$unit" --exact --ignored --nocapture "$name" | tee /tmp/room
  need=$(sed -n 's/.* recovery_min_bytes=\([0-9]*\) .*/\1/p' /tmp/room)
  grep -q 'recovery_memory=single_pass ' /tmp/room
  E4GR_TEST_MANIFEST_BYTES=$((need - 1)) E4GR_EXPECT_SHORT=1 \
    "$unit" --exact --ignored --nocapture "$name" | tee /tmp/short
  grep -q 'recovery_memory=insufficient' /tmp/short
  grep -q 'recovery_shortfall_bytes=1$' /tmp/short
  E4GR_TEST_MANIFEST_BYTES=$((need + 384)) \
    "$unit" --exact --ignored --nocapture "$name" | tee /tmp/narrow
  grep -q 'recovery_memory=multi_pass ' /tmp/narrow
  grep -q 'owner_capacity=9 owner_passes=5 owner_rescans=4 .*link_passes=26$' /tmp/narrow
  # Walk the real source with just the forecast window budget.
  left=$(sed -n 's/.* recovery_window_bytes=\([0-9]*\) .*/\1/p' /tmp/narrow)
  [[ $left == 432 ]]
  E4GR_TEST_OWNER_IMAGE=/tmp/source.img E4GR_TEST_MANIFEST_BYTES=$left E4GR_TEST_OWNER_VERIFY=3:0 \
    "$unit" --exact --ignored --nocapture inventory::bounded::file_profile | tee /tmp/actual
  grep -q 'actual_owners rows=38 .*physical_scans=4 .*link_passes=26$' /tmp/actual
  grep -q '^owner_root=' /tmp/actual
  sha256sum --check /tmp/checksum
  exit
fi
if [[ $E4GR_COMPARE == 7 || $E4GR_COMPARE == 8 ]]; then
  unit=$(test_binary --release --features device-v6)
  if [[ $E4GR_COMPARE == 8 ]]; then
    cc -std=gnu11 -Wall -Wextra -Werror -O2 tests/populate-live.c \
      $(pkg-config --cflags --libs ext2fs) -o /tmp/populate
  fi
  cd /tmp
  ulimit -c 0
  ulimit -v $((16 * 1024 * 1024))
  truncate -s $((68719443968 * 4096)) archive.img
  MKE2FS_FIRST_META_BG=15368 mkfs.ext4 -q -b 4096 -g 32768 -G 16 -I 256 \
    -N 4294965248 -J size=128 -O meta_bg,^resize_inode,^orphan_file,^metadata_csum_seed \
    -E lazy_itable_init=1,lazy_journal_init=1,nodiscard archive.img
  # Some mke2fs versions may silently ignore the environment variable.
  dumpe2fs -h archive.img | grep -E '^First meta block group: +15368$'
  if [[ $E4GR_COMPARE == 8 ]]; then
    mv archive.img live.img
    /tmp/populate high
    chmod 400 live.img
    e2fsck -fn live.img
    before=$(stat -c '%s %b %y %z' live.img)
    for target in 896 512; do
      E4GR_TARGET=$target "$unit" --exact --ignored --nocapture \
        journal::v6::plan::ext4::lab::populated::high_inodes | tee /tmp/high.log
      grep -q "^high_v6 target=$target " /tmp/high.log
      [[ $(stat -c '%s %b %y %z' live.img) == "$before" ]]
    done
    exit
  fi
  exec 3<archive.img
  unlink archive.img
  fingerprint() { stat -Lc '%s %b %y %z' /proc/self/fd/3; }
  before=$(fingerprint)
  echo "archive bytes, sectors, mtime, ctime: $before"
  for target in 896 512; do
    E4GR_TARGET=$target "$unit" --exact --ignored --nocapture \
      journal::v6::plan::ext4::lab::large::archive_geometry <&3 | tee /tmp/geometry.log
    grep -q "^archive_v6 target=$target " /tmp/geometry.log
    [[ $(fingerprint) == "$before" ]]
  done
  exit
fi
if [[ $E4GR_COMPARE -ge 3 ]]; then
  cc -std=gnu11 -Wall -Wextra -Werror -O2 tests/populate-live.c \
    $(pkg-config --cflags --libs ext2fs) -o /tmp/populate
  suite=$PWD/tests
  if [[ $E4GR_COMPARE -ge 5 ]]; then
    unit=$(test_binary --release --features device-v6)
    cd /tmp
    if [[ $E4GR_COMPARE == 11 ]]; then
      small_source
      "$unit" --exact --ignored --nocapture \
        journal::v6::plan::ext4::lab::execution::faults::growth_relocates_distinct_redo_and_undo_ranks | tee /tmp/growth.log
      for rollback in false true; do
        grep -q "^growth_eio rollback=$rollback " /tmp/growth.log
      done
      python3 -I -B "$suite/journal-v6-populated.py" "$unit" packet-eio
    elif [[ $E4GR_COMPARE == 10 ]]; then
      "$unit" --exact --ignored --nocapture \
        journal::v6::plan::tests::prepared::high_pair_eio | tee /tmp/eio.log
      for target in 896 512; do
        for copy in 0 1; do
          grep -qx "eio_v6 ipg=$target copy=$copy pairs=32257 spares=3" /tmp/eio.log
        done
      done
      python3 -I -B "$suite/journal-v6-populated.py" "$unit" high-eio
    elif [[ $E4GR_COMPARE == 9 ]]; then
      "$unit" --exact --ignored --nocapture \
        journal::v6::plan::tests::prepared::high_pair_recovery | tee /tmp/recovery.log
      grep -qx 'recovery_v6 ipg=896 pairs=32257 pages=65' /tmp/recovery.log
      grep -qx 'recovery_v6 ipg=512 pairs=32257 pages=65' /tmp/recovery.log
      python3 -I -B "$suite/journal-v6-populated.py" "$unit" high-recovery
    elif [[ $E4GR_COMPARE == 6 ]]; then
      python3 -I -B "$suite/journal-v6-populated.py" "$unit" mixed
    else
      python3 -I -B "$suite/journal-v6-populated.py" "$unit" cycle
    fi
    exit
  fi
  unit=$(test_binary --release)
  cd /tmp
  if [[ $E4GR_COMPARE == 4 ]]; then
    python3 -I -B "$suite/journal-v6-populated.py" "$unit" indexes
    exit
  fi
  python3 -I -B "$suite/journal-v6-populated.py" "$unit" "$E4GR_SCALE"
  exit
fi
small_source
if [[ $E4GR_COMPARE != 0 ]]; then
  report=(python3 -I -B tests/journal-v6-compare.py)
  if [[ $E4GR_COMPARE == 2 ]]; then report+=(--stream); fi
  "${report[@]}" --selftest
  cargo test --release --offline --locked --lib journal::v6::plan::ext4::lab::compare::paired \
    -- --exact --ignored --nocapture > /tmp/paired.log || { tail -35 /tmp/paired.log >&2; exit 1; }
  printf '%s\n' ipg round position variant W U moves input_ns staging_ns assembly_ns write_ns \
    publish_ns reopen_ns snapshot_publish_ns snapshot_reopen_ns | paste -sd $'\t' > /tmp/results.tsv
  grep '^paired' /tmp/paired.log | cut -f2- >> /tmp/results.tsv
  "${report[@]}" < /tmp/results.tsv >&2
  cat /tmp/results.tsv
  exit
fi
cargo test --offline --locked --lib journal::v6::plan::ext4:: -- --ignored --skip lab::compare:: --skip lab::large:: --skip lab::populated:: --test-threads=1 --nocapture |
  sed -E 's/coverage verify_mode=.*$//; /^manifest_inventory /d; /^actual_owners /d; /^$/d'
unit=$(test_binary)
(
  ulimit -v 196608
  export E4GR_TEST_MANIFEST_BYTES=33554432
  export MALLOC_ARENA_MAX=1
  for case in one_gib redo_exceeds_address_space indexed_redo_exceeds_address_space; do
    "$unit" --exact --ignored --nocapture \
      "journal::v6::plan::ext4::lab::large::$case" | tee /tmp/large.log
    grep -q '^stream_ext4 bytes=' /tmp/large.log
  done
)
LAB
