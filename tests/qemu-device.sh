# SPDX-License-Identifier: GPL-2.0-only
# Included by the guest PID 1 after virtio discovery. Never mount a mixed image.
[ "$$" = 1 ] && [ "$0" = /init ] && [ "$e4gr_guest" = 1 ] || exit 2
busybox mkdir /mnt
case "$slot" in vda|vdb) ;; *) exit 2 ;; esac
case "$selected_node" in "$slot"|"${slot}1"|"${slot}2") ;; *) exit 2 ;; esac
busybox ln -s "/dev/$selected_node" /dev/alias
# A full copy of even the smaller 31 MiB volume must not fit here.
busybox mount -t tmpfs -o size=8m tmpfs /work
busybox grep ' /work tmpfs ' /proc/mounts
cd /work
export E4GR_TEST_VERIFY=3:0 E4GR_TEST_SAMPLE=1 E4GR_TEST_FILE_ACTION="$action"
# Guest authorization comes from the claimed device and boot request.
unset E4GR_TEST_ACCESS
if [ -n "${guest_mirror:-}" ]; then
    [ "$guest_prepare" = 1 ]
    [ "$(busybox cat /sys/class/block/vdc/serial)" = e4gr-v5-mirror ]
    [ "$(busybox cat /sys/class/block/vdc/size)" = 65536 ]
    busybox mkdir /mirror
    case "$guest_mirror" in
        update) access=rw ;;
        status|repair|dry) access=ro ;;
        *) exit 2 ;;
    esac
    if [ "${mirror_ro:-}" = 1 ]; then access=ro; fi
    busybox mount -t ext4 -o "$access,noatime,nodev,nosuid,noexec" /dev/vdc /mirror
fi
case "$action" in
    start|matrix) export E4GR_TEST_FILE_ACTION="start 64" ;;
    expand) export E4GR_TEST_FILE_ACTION="start 512" ;;
    reorganize) export E4GR_TEST_FILE_ACTION="start full" ;;
    rebind|adopt-copy)
        export E4GR_TEST_FILE_ACTION="$action $expected_seq $expected_header $expected_target $selected_offset $length" ;;
esac
if [ "$action" = matrix ] && [ "$op" != - ]; then
    export E4GR_TEST_FILE_ACTION=resume
fi
stats() {
    read -r r rm rs rt w wm sectors wt active elapsed weighted d dm discarded rest < "/sys/class/block/$slot/stat"
    echo "disk writes=$w sectors=$sectors discards=$d discarded=$discarded"
}
stats
test_name=journal::v5::simulation::device_experiment
echo "guest running $action $side $cut"
if [ "${guest_prepare:-}" = 1 ]; then
    set -- "$action" --guest-device
    case "$action" in
        status) ;;
        prepare|convert)
            set -- "$@" --isolated
            density=${ipg_arg:-$target_ipg}
            if [ "$density" != current ]; then
                set -- "$@" --ipg "$density"
            fi
            if [ "$action" = convert ] || [ "${guest_replay:-}" = 1 ]; then
                set -- "$@" --pause-before-commit
            fi
            extra=${start_args:-}
            while [ -n "$extra" ]; do
                set -- "$@" "${extra%%,*}"
                case "$extra" in
                    *,*) extra=${extra#*,} ;;
                    *) extra= ;;
                esac
            done
            ranges=${range_args:-${guest_ranges:-}}
            while [ -n "$ranges" ]; do
                case "$ranges" in
                    *,*) set -- "$@" "--reserve-range=${ranges%%,*}"
                         ranges=${ranges#*,} ;;
                    *) set -- "$@" --reserve-range "$ranges"
                       ranges= ;;
                esac
            done ;;
        rebind|adopt-copy)
            set -- "$@" --isolated --op "$op" --command-id "$cid" \
                --seq "$expected_seq" --hash "$expected_header" --observed "$expected_target" \
                --offset "${bind_offset:-$selected_offset}" --length "${bind_length:-$length}" \
                "--confirm-${bind_proof:-$origin}" ;;
        apply|resume|commit|cancel|rollback|repair-journal)
            set -- "$@" --isolated --op "$op" --command-id "$cid"
            if [ "${guest_mirror:-}" = dry ]; then set -- "$@" --dry-run; fi ;;
        *) exit 2 ;;
    esac
    if [ -n "${guest_mirror:-}" ]; then set -- "$@" --journal-mirror /mirror/journal; fi
    code=0
    ext4-group-convert "$@" || code=$?
    echo "prepare CLI exit=$code"
    if [ "$fault" = 1 ]; then
        # The controller kills the VM before shutdown can flush dirty data.
        echo "guest fault stop"
        busybox sleep 120
        exit 1
    fi
elif [ "$action" = grow ]; then
    [ "$slot" = vdb ]
    # Independent post-recovery boot. Only the controller can request it
    # after checking that the recovered filesystem matches its reference.
    [ "$(busybox cat /sys/class/block/vda/serial)" = e4gr-v5-control ]
    [ "$(busybox cat /sys/class/block/vdb/serial)" = e4gr-v5-target ]
    [ "$(busybox cat /sys/class/block/vdb/size)" = 589824 ]
    probe released
    e2fsck-real -fn /dev/vdb
    resize2fs /dev/vdb
    e2fsck-real -fn /dev/vdb
    busybox mount -t ext4 -o noatime /dev/vdb /mnt
    [ ! -e /mnt/parent/new ]
    (set -C; { echo post-recovery; busybox cat /mnt/x12; } > /mnt/parent/new)
    busybox umount /mnt
    e2fsck-real -fn /dev/vdb
    echo 'grown device checked and unmounted'
elif [ "$action" = guard ]; then
    # Run on the actual node. A symlink alone would exercise a different refusal.
    [ -b "/dev/$selected_node" ]
    for cmd in status prepare; do
        set -- "$cmd" --image "/dev/$selected_node"
        if [ "$cmd" = prepare ]; then set -- "$@" --isolated --ipg 64; fi
        status=0
        ext4-group-convert "$@" >log 2>&1 || status=$?
        busybox cat log
        [ "$status" = 1 ]
        busybox grep -qx 'converter stopped: expected private image' log
        echo "file CLI refused $cmd"
    done
elif [ "$action" = matrix ]; then
    probe matrix
elif [ "$owner_cut" = 1 ]; then
    runner --exact "$test_name" --ignored --nocapture </dev/ttyS0 >log 2>&1 &
    pid=$!
    while ! busybox grep -q 'paused after sync' log; do
        kill -0 "$pid" || { busybox cat log; exit 1; }
        busybox sleep 1
    done
    busybox cat log
    probe held
    kill -9 "$pid"
    status=0
    wait "$pid" || status=$?
    [ "$status" = 137 ]
else
    if [ "${guest_cli:-}" = 1 ] && [ "$action" = status ]; then
        reject_args() {
            code=0
            ext4-group-convert "$@" >log 2>&1 || code=$?
            [ "$code" = 2 ] && busybox grep -q '^ext4-group-convert status --guest-device$' log
        }
        reject_args prepare --guest-device --ipg 64
        reject_args prepare --guest-device --isolated --inode-policy
        reject_args prepare --guest-device --isolated --ipg 64 --ipg=512
        reject_args convert --guest-device --isolated --pause-before-commit --inode-policy=full --inode-policy full
        reject_args status --guest-device --inode-policy full
        reject_args apply --guest-device --isolated --op 00000000000000000000000000000000 --inode-policy full
        reject_args resume --guest-device --isolated --op 00000000000000000000000000000000 --inode-policy=full
        reject_args prepare --guest-device --isolated --ipg 64 --reserve-range
        reject_args prepare --guest-device --isolated --ipg 64 --verify-data
        reject_args prepare --guest-device --isolated --ipg 64 --verify-data full --verify-data=full
        reject_args convert --guest-device --isolated --ipg 64 --pause-before-commit --verify-data blocks --sample-bytes 4096 --sample-bytes=4096
        reject_args prepare --guest-device --isolated --ipg 64 --verify-data=files --sample-ppm 1 --sample-ppm 1
        reject_args status --guest-device --verify-data metadata
        reject_args resume --guest-device --isolated --op 00000000000000000000000000000000 --verify-data full
        reject_args apply --guest-device --isolated --op 00000000000000000000000000000000 --sample-bytes=4096
        reject_args status --guest-device --reserve-range 300..301
        reject_args resume --guest-device --isolated --op 00000000000000000000000000000000 --reserve-range 300..301
        reject_args convert --guest-device --isolated --ipg 64
        reject_args convert --guest-device --ipg 64 --pause-before-commit
        reject_args convert --guest-device --isolated --ipg 64 --pause-before-commit --image /dev/vdb
        reject_args apply --guest-device --isolated
        reject_args apply --guest-device --isolated --op 00000000000000000000000000000000 --pause-before-commit
        reject_args commit --guest-device --isolated
        reject_args commit --guest-device --op 00000000000000000000000000000000
        reject_args commit --guest-device --isolated --op 00000000000000000000000000000000 --ipg 64
        reject_args resume --guest-device --isolated
        reject_args resume --guest-device --isolated --op 00000000000000000000000000000000 --ipg 64
        zero=00000000000000000000000000000000
        reject_args rebind --guest-device --op "$zero" --confirm-same
        reject_args rebind --guest-device --isolated --op "$zero" --seq 1 \
            --hash "$zero$zero" --observed "$zero$zero" --length "$length" --confirm-same
        reject_args adopt-copy --guest-device --isolated --op "$zero" --seq 1 \
            --hash "$zero$zero" --observed "$zero$zero" --offset 0 --length "$length"
        reject_args resume --guest-device --isolated --op "$zero" --confirm-copy
        code=0
        ext4-group-convert resume --guest-device --isolated --op 00000000000000000000000000000000 >log 2>&1 || code=$?
        [ "$code" = 1 ]
        busybox grep -q 'missing guest guest_prepare=' log
        reject_args status --guest-device --image "/dev/$selected_node"
        reject_args status --guest-device --journal-mirror /work/mirror
        reject_args repair-journal --guest-device --isolated --op "$zero"
        reject_args resume --guest-device --isolated --op "$zero" --dry-run --journal-mirror /mirror/journal
        reject_args status --guest-device --journal-mirror /mirror/journal --journal-mirror /mirror/journal
        reject_args status --guest-device "/dev/$slot"
        [ ! -e mirror ]
        echo 'guest CLI arguments checked'
        echo 'guest CLI begin'
        code=0
        ext4-group-convert status --guest-device || code=$?
        echo "guest CLI exit=$code"
        probe released
    fi
    status=0
    runner --exact "$test_name" --ignored --nocapture || status=$?
    echo "guest runner status=$status"
    if [ "$fault" = 1 ]; then
        echo "guest fault stop"
        busybox sleep 120
        exit 1
    fi
fi
probe released
stats
if [ -n "${guest_mirror:-}" ]; then busybox umount /mirror; fi
if [ -f checks ]; then busybox cat checks; fi
echo 'guest complete'
busybox poweroff -f
