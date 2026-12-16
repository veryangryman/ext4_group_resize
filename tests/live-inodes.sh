#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Optional large fixture. All writes, including libext2fs population, are in tmpfs.
set -eu
script=live-inodes.py
case "${1:-}" in
    --convert) script=converter-live.py; shift ;;
    --scattered) script=scattered-links.py; shift ;;
    --full) script=full-locality.py; shift ;;
esac
argument=
policy=hybrid
if [ "$script" = converter-live.py ]; then
    test "$#" -le 2
    argument=${1:-small}
    policy=${2:-hybrid}
    case "$argument" in small|medium|medium-commit|large|xlarge) ;; *) exit 2 ;; esac
    case "$policy" in hybrid|full) ;; *) exit 2 ;; esac
elif [ "$#" -eq 1 ]; then argument=$(realpath -e "$1"); else test "$#" -eq 0; fi
cd "$(dirname "$0")/.."
exec bwrap --ro-bind / / --unshare-net --unshare-pid --proc /proc --dev /dev \
  --tmpfs /tmp --setenv CARGO_TARGET_DIR /tmp/target --setenv CARGO_HOME /tmp/cargo \
  --setenv CARGO_NET_OFFLINE true --setenv LC_ALL C \
  --setenv PATH "$PATH:/usr/sbin:/usr/bin:/bin" /bin/bash -seu -- "$argument" "$script" "$policy" <<'LAB'
if [ "$2" = converter-live.py ]; then
    cargo build --locked --offline --release --features converter --bin ext4-group-convert
else
    cargo build --locked --offline --release
fi
cc -std=gnu11 -Wall -Wextra -Werror -O2 tests/populate-live.c \
    $(pkg-config --cflags --libs ext2fs) -o /tmp/populate
suite=$PWD/tests
cd /tmp
if [ "$2" = converter-live.py ]; then
    python3 -I -u "$suite/$2" "$1" "$3"
else
    python3 -I -u "$suite/$2" "$1"
fi
LAB
