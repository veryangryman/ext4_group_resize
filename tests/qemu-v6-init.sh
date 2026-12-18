#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu
[ "$$" = 1 ] && [ "$0" = /init ] && [ "${e4gr_v6:-}" = 1 ] || exit 2
export PATH=/bin:/usr/sbin LC_ALL=C
busybox mount -t devtmpfs devtmpfs /dev
exec </dev/ttyS0 >/dev/ttyS0 2>&1
trap 'echo "guest failed"; busybox poweroff -f' EXIT
busybox mount -t proc proc /proc
busybox mount -t sysfs sysfs /sys
for mod in /modules/*.ko; do busybox insmod "$mod"; done
busybox sleep 1
busybox cat /sys/class/block/sda/device/wwid
busybox mkdir -p /dev/disk/by-partuuid
busybox ln -s /dev/sda1 /dev/disk/by-partuuid/12345678-01
uuid=01234567-89ab-cdef-8123-0123456789ab
v6() {
    ext4-group-convert v6 "$@" --device /dev/sda1 --expect-partuuid 12345678-01 --expect-uuid "$uuid" --progress off
}
reject() {
    before=$(busybox sha256sum /dev/sda)
    if v6 "$@"; then echo "unexpected success $*"; exit 1; fi
    [ "$before" = "$(busybox sha256sum /dev/sda)" ]
}
operation() {
    v6 status > /tmp/status
    busybox cat /tmp/status
    op=$(busybox sed -n 's/^v6 op=\([0-9a-f]*\) .*/\1/p' /tmp/status)
    [ "${#op}" = 32 ]
    busybox grep -q "phase=$1 " /tmp/status
}
mirror_word() {
    # First SEED frame, little endian x86-64. Read the mirror directly,
    # independently of the converter's address translation.
    od -An -tu8 -N8 -j "$1" /tmp/journal | busybox tr -d ' '
}
mirror_repair() {
    busybox cp /tmp/journal /tmp/stale
    pristine=$(busybox sha256sum /dev/sda /tmp/journal)
    v6 status --journal-mirror /tmp/journal
    reject repair-journal --isolated --op "$op"
    reject repair-journal --op "$op" --journal-mirror /tmp/journal
    reject repair-journal --isolated --op 00000000000000000000000000000000 --journal-mirror /tmp/journal
    [ "$(mirror_word $((48 + 152)))" = 1 ]
    # Damage both MAP pages and the first ROWS page of both copies.
    set -- "$(mirror_word $((48 + 144)))" "$(mirror_word $((48 + 160)))"
    index=0
    while [ "$index" -lt 126 ] && [ "$#" -lt 4 ]; do
        at=$((48 + 4096 + 64 + index * 32))
        case "$(mirror_word "$at")" in
            2|6)
                if [ "$(mirror_word $((at + 8)))" = 0 ]; then
                    set -- "$@" "$(mirror_word $((at + 16)))"
                fi ;;
        esac
        index=$((index + 1))
    done
    [ "$#" = 4 ]
    for block in "$@"; do
        [ "$block" -gt 0 ] && [ "$block" -lt 7936 ] || exit 1
        busybox dd if=/dev/zero of=/dev/sda1 bs=4096 seek="$block" count=1 conv=notrunc
    done
    busybox sync
    damaged=$(busybox sha256sum /dev/sda /tmp/journal)
    [ "$damaged" != "$pristine" ]
    busybox cp /tmp/journal /tmp/corrupt
    printf '!' >> /tmp/corrupt
    set -- $(busybox cat /sys/class/block/sda/stat)
    old=$7
    reject status --journal-mirror /tmp/corrupt
    reject repair-journal --isolated --op "$op" --journal-mirror /tmp/corrupt
    set -- repair-journal --isolated --op "$op" --journal-mirror /tmp/journal
    v6 "$@" --dry-run > /tmp/estimate
    busybox grep 'repair=dry_run fixed_pages=2 stream_pages=2 .*phase=Prepared continued=false' /tmp/estimate
    [ "$(busybox sha256sum /dev/sda /tmp/journal)" = "$damaged" ]
    [ "$(busybox awk '{print $7}' /sys/class/block/sda/stat)" = "$old" ]
    v6 "$@" > /tmp/repaired
    busybox grep 'repair=complete fixed_pages=2 stream_pages=2 .*phase=Prepared continued=false' /tmp/repaired
    v6 "$@" > /tmp/repeat
    busybox grep 'repair=complete fixed_pages=0 stream_pages=0 ' /tmp/repeat
    [ "$(busybox sha256sum /dev/sda /tmp/journal)" = "$pristine" ]
    [ "$(busybox awk '{print $7}' /sys/class/block/sda/stat)" = "$((old + 32))" ]
    echo "guest mirror repair complete"
}
preview() {
    before=$(busybox sha256sum /dev/sda)
    counters=$(busybox cat /sys/class/block/sda/stat)
    v6 dry-run --isolated --memory-gib 16 "$@" > /tmp/preview
    busybox cat /tmp/preview
    busybox grep -q "v6 dry_run=complete unchanged=false" /tmp/preview
    if busybox grep -qE 'v6 (op|receipt)=' /tmp/preview; then exit 1; fi
    [ "$before" = "$(busybox sha256sum /dev/sda)" ]
    # Compare sectors written and discarded, even if the bytes were restored.
    set -- $counters
    old="$7 ${14}"
    set -- $(busybox cat /sys/class/block/sda/stat)
    [ "$old" = "$7 ${14}" ]
}
case "$pass" in
    kit)
        [ "$(busybox cat /sys/class/block/sda/ro)" = 1 ]
        ext4-group-convert --version
        set -- $(busybox cat /sys/class/block/sda/stat)
        initial="$7 ${14}"
        for ipg in 896 512; do
            ext4-group-convert v6 dry-run --device /dev/sda1 --expect-uuid "$uuid" \
                --expect-partuuid 12345678-01 --isolated --ipg "$ipg" \
                --inode-policy hybrid --verify-data metadata --memory-gib 32 --progress plain \
                >"/tmp/$ipg.txt"
            busybox cat "/tmp/$ipg.txt"
            set -- $(busybox cat /sys/class/block/sda/stat)
            [ "$initial" = "$7 ${14}" ]
        done
        echo "guest kit complete"
        busybox poweroff -f
        exit 1 ;;
    boundary)
        [ "$(busybox cat /sys/class/block/sda/ro)" = 1 ]
        code=0
        v6 check-boundary --isolated --op "$saved" --receipt-file /edge-receipt || code=$?
        echo "guest boundary exit=$code"
        busybox poweroff -f
        exit 1 ;;
    finish|cancel-first|cancel-prefix)
        [ "$(busybox cat /sys/class/block/sda/ro)" = 0 ]
        action=finish-boundary
        sectors=8
        if [ "$pass" != finish ]; then action=cancel-boundary; fi
        if [ "$pass" = cancel-first ]; then sectors=16; fi
        set -- $(busybox cat /sys/class/block/sda/stat)
        initial=$7
        reject "$action" --op "$saved" --receipt-file /edge-receipt
        reject "$action" --isolated --op "$saved" --receipt-file /edge-receipt --journal-mirror /missing
        reject "$action" --isolated --op 00000000000000000000000000000000 --receipt-file /edge-receipt
        set -- $(busybox cat /sys/class/block/sda/stat)
        [ "$7" = "$initial" ]
        v6 "$action" --isolated --op "$saved" --receipt-file /edge-receipt
        v6 check-boundary --isolated --op "$saved" --receipt-file /edge-receipt
        v6 "$action" --isolated --op "$saved" --receipt-file /edge-receipt
        set -- $(busybox cat /sys/class/block/sda/stat)
        [ "$7" = "$((initial + sectors))" ]
        echo "guest $pass complete"
        busybox poweroff -f
        exit 1 ;;
    preview)
        [ "$(busybox cat /sys/class/block/sda/ro)" = 1 ]
        reject prepare --ipg 64 --isolated
        preview --ipg 64 --inode-policy full --verify-data full
        echo "guest read-only complete"
        busybox poweroff -f
        exit 1 ;;
    seed)
        preview --ipg 64 --inode-policy full --verify-data full
        v6 prepare --ipg 64 --inode-policy full --verify-data full --isolated
        operation Prepared
        echo "guest prepared $op"
        busybox poweroff -f
        exit 1 ;;
    power|fault)
        case "$verb" in
            prepare|finish-boundary|cancel-boundary) [ "$pass" = fault ] ;;
            apply|resume|rollback|commit|cancel)
                operation "$phase"
                [ "$op" = "$saved" ] ;;
            *) exit 2 ;;
        esac
        if [ "$pass" = fault ]; then
            code=0
            if [ "$verb" = prepare ]; then
                v6 prepare --ipg 64 --inode-policy full --verify-data full --isolated || code=$?
            elif [ "$verb" = finish-boundary ] || [ "$verb" = cancel-boundary ]; then
                v6 "$verb" --isolated --op "$saved" --receipt-file /edge-receipt || code=$?
            else
                v6 "$verb" --isolated --op "$op" || code=$?
            fi
            echo "guest fault exit=$code"
            # The host discards the virtual write cache after the CLI exits.
            busybox sleep 120
            exit 1
        fi
        case "$phase" in
            Init)
                reject resume --isolated --op "$op" ;;
            Committed|EraseBody|EraseFixed|Release)
                reject rollback --isolated --op "$op"
                echo "guest irreversible decision" ;;
        esac
        v6 "$verb" --isolated --op "$op"
        if [ "$phase" = Planning ]; then
            operation Prepared
            [ "$op" = "$saved" ]
            v6 apply --isolated --op "$op"
        fi
        v6 status | busybox grep -q "journal=absent cleanup=unknown"
        e2fsck -fn /dev/sda1
        echo "guest power complete"
        busybox poweroff -f
        exit 1 ;;
    wrong)
        reject resume --op "$saved" --isolated
        echo "guest wrong binding rejected"
        busybox poweroff -f
        exit 1 ;;
    recover)
        operation Verified
        [ "$op" = "$saved" ]
        busybox grep -q "missing_slot=Some" /tmp/status
        v6 resume --isolated --op "$op"
        operation Verified
        busybox grep -q "missing_slot=None" /tmp/status
        v6 commit --op "$op" --isolated
        v6 status | busybox grep -q "journal=absent cleanup=unknown"
        e2fsck -fn /dev/sda1
        busybox sync
        echo "guest v6 complete"
        busybox poweroff -f
        exit 1 ;;
    start) ;;
    *) exit 2 ;;
esac
v6 status | busybox grep -q "journal=absent cleanup=unknown"
reject prepare --ipg 64
reject dry-run --ipg 64
reject dry-run --ipg 64 --isolated --journal-mirror /tmp/forbidden
[ ! -e /tmp/forbidden ]
uuid=11234567-89ab-cdef-8123-0123456789ab
reject prepare --ipg 64 --isolated
reject dry-run --ipg 64 --isolated
uuid=01234567-89ab-cdef-8123-0123456789ab
busybox mount -t ext4 /dev/sda1 /mnt
if v6 prepare --ipg 64 --isolated; then exit 1; fi
if v6 dry-run --ipg 64 --isolated; then exit 1; fi
busybox umount /mnt
reject dry-run --ipg 64 --isolated --reserve-range 1587..1589
preview --ipg 64 --reserve-range 7800..7808
preview --ipg 64 --verify-data full --pause-before-commit
reject prepare --ipg 64 --isolated --journal-mirror /missing/journal
v6 prepare --ipg 64 --isolated --pause-before-commit --verify-data full --journal-mirror /tmp/journal > /tmp/prepare
busybox grep -v '^v6 receipt=' /tmp/prepare
busybox grep '^v6 receipt=' /tmp/prepare > /tmp/init
operation Prepared
mirror_repair
reject dry-run --ipg 64 --isolated
reject apply --op 00000000000000000000000000000000 --isolated
reject commit --op "$op" --isolated
reject apply --op "$op" --isolated --journal-mirror /missing/journal
v6 resume --op "$op" --isolated
operation Prepared
v6 apply --op "$op" --isolated --journal-mirror /tmp/journal
operation Verified
reject status --journal-mirror /tmp/stale
reject repair-journal --op "$op" --isolated --journal-mirror /tmp/stale
v6 status --journal-mirror /tmp/journal
v6 resume --op "$op" --isolated
operation Verified
v6 rollback --op "$op" --isolated --journal-mirror /tmp/journal > /tmp/rollback
busybox grep -v '^v6 receipt=' /tmp/rollback
busybox sed -n 's/^v6 receipt=//p' /tmp/rollback > /tmp/release
reject status --journal-mirror /tmp/journal
reject repair-journal --dry-run --isolated --op "$op" --journal-mirror /tmp/journal
v6 check-boundary --isolated --op "$op" --receipt-file /tmp/init
v6 check-boundary --isolated --op "$op" --receipt-file /tmp/release
v6 check-boundary --isolated --op "$op" --receipt-file /tmp/release --journal-mirror /tmp/journal
reject check-boundary --isolated --op "$op" --receipt-file /tmp/init --journal-mirror /tmp/journal
reject check-boundary --isolated --op 00000000000000000000000000000000 --receipt-file /tmp/release
busybox sed 's/^./0/' /tmp/release > /tmp/bad
reject check-boundary --isolated --op "$op" --receipt-file /tmp/bad
busybox head -c 16384 /tmp/release > /tmp/short
reject check-boundary --isolated --op "$op" --receipt-file /tmp/short
v6 check-boundary --isolated --op "$op" --journal-mirror /tmp/journal
reject finish-boundary --isolated --op "$op" --receipt-file /tmp/init
reject cancel-boundary --isolated --op "$op" --receipt-file /tmp/release
v6 finish-boundary --isolated --op "$op" --receipt-file /tmp/release --journal-mirror /tmp/journal
e2fsck -fn /dev/sda1
v6 prepare --ipg 64 --isolated --reserve-range 7800..7808
operation Prepared
v6 cancel --op "$op" --isolated
v6 convert --ipg 64 --isolated
preview --ipg 128 --pause-before-commit --inode-policy full
v6 convert --ipg 128 --pause-before-commit --isolated --inode-policy full
operation Verified
echo "guest verified $op"
busybox reboot -f
