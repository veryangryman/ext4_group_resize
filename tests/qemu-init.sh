#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# PID 1 in the disposable guest. All disks are disposable raw images.
set -eu
[ "$$" = 1 ] && [ "$0" = /init ] && [ "${e4gr_guest:-}" = 1 ] || exit 2
export PATH=/bin LC_ALL=C
busybox mount -t devtmpfs devtmpfs /dev
exec </dev/ttyS0 >/dev/ttyS0 2>&1
busybox mount -t proc proc /proc
busybox mount -t sysfs sysfs /sys
for mod in /modules/*.ko; do
    busybox insmod "$mod"
done
# Keep background writeback away from the deliberately dirty control.
echo 0 > /proc/sys/vm/dirty_writeback_centisecs
if [ "$cut" != 0 ]; then export E4GR_TEST_PAUSE="$cut"; fi
if [ "$side" = before ]; then export E4GR_TEST_BEFORE_SYNC=1; fi
if [ "$device" = 1 ]; then
    . /device.sh
    exit 1
fi
busybox mount -t ext4 -o noatime,data=writeback,commit=120 /dev/vda /work
cd /work
export E4GR_TEST_SAMPLE=1 E4GR_TEST_FILE_ACTION="$action"
export E4GR_TEST_ACCESS="missing 0 $length isolated selected manual $op $op"
echo "guest running $action $side $cut"
status=0
runner --exact journal::v5::simulation::file_experiment --ignored --nocapture || status=$?
echo "guest runner status=$status"
if [ "$fault" = 1 ]; then
    # Let the host discard guest RAM before any shutdown writeback or retry.
    echo "guest fault stop"
    busybox sleep 120
    exit 1
fi
cd /
busybox umount /work
echo "guest complete"
busybox poweroff -f
