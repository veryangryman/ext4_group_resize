// SPDX-License-Identifier: GPL-2.0-only
// Linux x86-64 audit fixture. Return a real short write or inject a
// selected read error. Only injected into the isolated test runner.
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static unsigned long call;

// Target a barrier by the number of image writes preceding it. Exercise
// both possible persistence outcomes of a reported EIO.
int fdatasync(int fd)
{
    const char *after = getenv("E4GR_AUDIT_SYNC_AFTER");
    struct stat live, opened;
    if (after && call == strtoul(after, NULL, 10) &&
        !stat("live.img", &live) && !fstat(fd, &opened) &&
        live.st_dev == opened.st_dev && live.st_ino == opened.st_ino) {
        if (getenv("E4GR_AUDIT_SLOW_SYNC")) {
            dprintf(2, "audit_wait_sync\n");
            usleep(750000);
        }
        int late = getenv("E4GR_AUDIT_SYNC_LATE") != NULL;
        if (late && syscall(SYS_fdatasync, fd))
            return -1;
        dprintf(2, "audit_sync_eio %lu late=%d\n", call, late);
        errno = EIO;
        return -1;
    }
    return syscall(SYS_fdatasync, fd);
}

static ssize_t emit(int fd, const void *data, size_t len, off64_t off)
{
    struct stat live, opened;
    const char *at = getenv("E4GR_AUDIT_AT");
    const char *target = getenv("E4GR_AUDIT_MIRROR") ? "external.journal" : "live.img";
    if (at && !stat(target, &live) && S_ISREG(live.st_mode) &&
        !fstat(fd, &opened) && opened.st_dev == live.st_dev && opened.st_ino == live.st_ino) {
        // Trace the requested size as well as the result, including any
        // unwanted attempt to complete a short write. At zero just trace.
        size_t count = len;
        if (++call == strtoul(at, NULL, 10) && len == 4096) {
            const char *limit = getenv("E4GR_AUDIT_BYTES");
            if (limit && !strcmp(limit, "ENOSPC")) {
                dprintf(2, "audit_io %lld %zu -1 0 0 0\n", (long long)off, len);
                errno = ENOSPC;
                return -1;
            }
            unsigned long cut = limit ? strtoul(limit, NULL, 10) : len;
            if (cut < len)
                count = cut;
        }
        uint32_t phase = 0, step = 0;
        if (len == 4096 && !memcmp(data, "E4GRJNL5", 8)) {
            memcpy(&phase, (const char *)data + 16, 4);
            memcpy(&step, (const char *)data + 20, 4);
        }
        int index = len == 4096 && !memcmp(data, "E4GRPLN1", 8);
        ssize_t n = syscall(SYS_pwrite64, fd, data, count, off);
        int saved = errno;
        dprintf(2, "audit_io %lld %zu %zd %u %u %d\n",
                (long long)off, len, n, phase, step, index);
        errno = saved;
        return n;
    }
    return syscall(SYS_pwrite64, fd, data, len, off);
}

ssize_t pwrite64(int fd, const void *data, size_t len, off64_t off)
{
    return emit(fd, data, len, off);
}

ssize_t pwrite(int fd, const void *data, size_t len, off_t off)
{
    return emit(fd, data, len, off);
}


static ssize_t probe(int fd, void *data, size_t len, off64_t off)
{
    const char *block = getenv("E4GR_AUDIT_READ_EIO");
    const char *after = getenv("E4GR_AUDIT_READ_AFTER");
    const int tables = getenv("E4GR_AUDIT_TABLES") != NULL;
    struct stat live, opened;
    if (block && (!after || call >= strtoul(after, NULL, 10)) &&
        len == (tables ? 3 : 1) * 4096 && off == 4096 * strtoll(block, NULL, 10) &&
        !stat(tables ? "tight.img" : "live.img", &live) && S_ISREG(live.st_mode) && !fstat(fd, &opened) &&
        live.st_dev == opened.st_dev && live.st_ino == opened.st_ino) {
        dprintf(2, "audit_read_eio %lld\n", (long long)off);
        errno = EIO;
        return -1;
    }
    return syscall(SYS_pread64, fd, data, len, off);
}

ssize_t pread64(int fd, void *data, size_t len, off64_t off)
{
    return probe(fd, data, len, off);
}

ssize_t pread(int fd, void *data, size_t len, off_t off)
{
    return probe(fd, data, len, off);
}
