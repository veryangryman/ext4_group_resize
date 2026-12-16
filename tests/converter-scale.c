// SPDX-License-Identifier: GPL-2.0-only
// Linux x86-64 test probe. Capture successful explicit, positioned I/O to
// the image only. No payloads, no converter changes, no e2fsck descendants.
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static FILE *trace;
static struct stat image;

static int same(const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino;
}

__attribute__((constructor)) static void start(void)
{
    struct stat current, expected;
    const char *exe = getenv("SCALE_EXE");
    if (!exe || stat(exe, &expected) || stat("/proc/self/exe", &current) ||
        !same(&current, &expected))
        return;
    if (stat("live.img", &image) || !(trace = fopen("io.bin", "wex")))
        _exit(120);
}

__attribute__((destructor)) static void finish(void)
{
    if (trace && fclose(trace))
        _exit(121);
}

static long record(int fd, uint32_t kind, uint64_t off, long result)
{
    int saved = errno;
    struct stat st;
    if (trace && !fstat(fd, &st) && same(&image, &st)) {
        struct { uint64_t off; uint32_t len, kind; } event = {off, result, kind};
        if (result < 0 || result > UINT32_MAX || fwrite(&event, sizeof event, 1, trace) != 1)
            _exit(122);
    }
    errno = saved;
    return result;
}

ssize_t pread64(int fd, void *buf, size_t len, off64_t off)
{
    return record(fd, 'r', off, syscall(SYS_pread64, fd, buf, len, off));
}

ssize_t pwrite64(int fd, const void *buf, size_t len, off64_t off)
{
    return record(fd, 'w', off, syscall(SYS_pwrite64, fd, buf, len, off));
}

ssize_t pread(int fd, void *buf, size_t len, off_t off)
{
    return pread64(fd, buf, len, off);
}

ssize_t pwrite(int fd, const void *buf, size_t len, off_t off)
{
    return pwrite64(fd, buf, len, off);
}

int fdatasync(int fd)
{
    return record(fd, 'd', 0, syscall(SYS_fdatasync, fd));
}

int fsync(int fd)
{
    return record(fd, 'f', 0, syscall(SYS_fsync, fd));
}
