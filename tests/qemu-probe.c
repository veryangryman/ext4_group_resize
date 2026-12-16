// SPDX-License-Identifier: GPL-2.0-only
// Independent competitors in the disposable guest. Only the Rust runner writes the disk.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mount.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { perror(#expr); exit(1); } } while (0)
static const char *alias = "/dev/alias";
static int claim(void) { return open(alias, O_RDWR | O_EXCL | O_CLOEXEC); }
static int mount_ro(void) { return mount(alias, "/mnt", "ext4", MS_RDONLY, "noload"); }

static void wait_for(pid_t child, int code)
{
    int status;
    CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == code);
}

// The host also requires the specific refusal from each invocation.
static void rejected(const char *scenario)
{
    printf("case %s\n", scenario);
    if (getenv("guest_cli")) {
        pid_t cli = fork();
        CHECK(cli >= 0);
        if (!cli) {
            execl("/bin/ext4-group-convert", "ext4-group-convert",
                  "status", "--guest-device", (char *)NULL);
            _exit(127);
        }
        wait_for(cli, 1);
    }
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        execl("/bin/runner", "runner", "--exact", "journal::v5::simulation::device_experiment",
              "--ignored", "--nocapture", (char *)NULL);
        _exit(127);
    }
    wait_for(child, 101);
}

static void redirected(int stream)
{
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        int fd = open(alias, O_WRONLY | O_CLOEXEC);
        // Setup errors must be distinct from the expected CLI refusal (1).
        if (fd < 0 || dup2(fd, stream) != stream)
            _exit(126);
        execl("/bin/ext4-group-convert", "ext4-group-convert",
              stream == 1 ? "--help" : "bad-argument", (char *)NULL);
        _exit(127);
    }
    wait_for(child, 1);
}

static void hidden(void)
{
    int ready[2], done[2];
    char c;
    CHECK(pipe2(ready, O_CLOEXEC) == 0 && pipe2(done, O_CLOEXEC) == 0);
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        close(ready[0]);
        close(done[1]);
        CHECK(unshare(CLONE_NEWNS) == 0);
        CHECK(mount(NULL, "/", NULL, MS_PRIVATE | MS_REC, NULL) == 0);
        CHECK(mount_ro() == 0);
        CHECK(write(ready[1], "m", 1) == 1 && read(done[0], &c, 1) == 1);
        CHECK(umount("/mnt") == 0);
        _exit(0);
    }
    close(ready[1]);
    close(done[0]);
    CHECK(read(ready[0], &c, 1) == 1);
    rejected("hidden");
    CHECK(write(done[1], "u", 1) == 1);
    wait_for(child, 0);
    close(ready[0]);
    close(done[1]);
}

// /proc/cmdline ends in a newline. In a standalone cancel or rollback
// without replay, guest_prepare=1 is the last token on that line.
static int standalone_boot(char *line)
{
    int guest = 0, prepare = 0;
    char *cursor = line, *arg;
    while ((arg = strsep(&cursor, " \t\r\n"))) {
        if (!strncmp(arg, "e4gr_guest=", sizeof("e4gr_guest=")-1)) {
            if (guest || strcmp(arg, "e4gr_guest=1"))
                return 0;
            guest = 1;
        } else if (!strncmp(arg, "guest_prepare=", sizeof("guest_prepare=")-1)) {
            if (prepare || strcmp(arg, "guest_prepare=1"))
                return 0;
            prepare = 1;
        }
    }
    return guest && prepare;
}

// Interpose only in this initramfs, then exec the real read-only checker.
static void checker(char **argv)
{
    struct stat dev, target, opened;
    char prefix[64];
    snprintf(prefix, sizeof(prefix), "/proc/%d/fd/", getppid());
    CHECK(!strcmp(argv[1], "-fn") && !strncmp(argv[2], prefix, strlen(prefix)));
    CHECK(stat(alias, &dev) == 0 && S_ISBLK(dev.st_mode));
    CHECK(stat(argv[2], &target) == 0 && S_ISBLK(target.st_mode) && target.st_rdev == dev.st_rdev);
    DIR *dir = opendir("/proc/self/fd");
    CHECK(dir);
    struct dirent *entry;
    while ((entry = readdir(dir))) {
        if (entry->d_name[0] == '.')
            continue;
        CHECK(fstatat(dirfd(dir), entry->d_name, &opened, 0) == 0);
        CHECK(!S_ISBLK(opened.st_mode) || opened.st_rdev != dev.st_rdev);
    }
    CHECK(closedir(dir) == 0);
    CHECK(claim() < 0 && errno == EBUSY);
    int fd = open(alias, O_RDONLY | O_CLOEXEC);
    CHECK(fd >= 0 && flock(fd, LOCK_EX | LOCK_NB) < 0 && errno == EWOULDBLOCK);
    CHECK(close(fd) == 0);
    fd = open("checks", O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0600);
    CHECK(fd >= 0 && write(fd, "checked\n", 8) == 8 && close(fd) == 0);
    execv("/bin/e2fsck-real", argv);
    _exit(127);
}

int main(int argc, char **argv)
{
    setbuf(stdout, NULL);
    if (argc == 3 && !strcmp(argv[0], "/usr/sbin/e2fsck")) {
        // The standalone binary clears the environment. Validate the
        // disposable initramfs independently of inherited variables.
        char cmdline[4096] = {0};
        int cmd = open("/proc/cmdline", O_RDONLY | O_CLOEXEC);
        CHECK(!environ[0] && cmd >= 0);
        ssize_t n = read(cmd, cmdline, sizeof(cmdline)-1);
        CHECK(close(cmd) == 0 && n > 0 && cmdline[n-1] == '\n' && standalone_boot(cmdline));
        checker(argv);
    }
    CHECK(getenv("e4gr_guest") && !strcmp(getenv("e4gr_guest"), "1"));
    if (argc == 3)
        checker(argv);
    CHECK(argc == 2 && getppid() == 1);
    int fd;
    if (!strcmp(argv[1], "matrix")) {
        if (getenv("guest_cli")) {
            redirected(1);
            redirected(2);
            puts("blocked redirected output");
        }
        CHECK(mount_ro() == 0);
        rejected("visible");
        CHECK(umount("/mnt") == 0);
        hidden();
        fd = claim();
        CHECK(fd >= 0);
        rejected("exclusive");
        CHECK(close(fd) == 0);
        fd = open(alias, O_RDONLY | O_CLOEXEC);
        CHECK(fd >= 0 && flock(fd, LOCK_EX | LOCK_NB) == 0);
        CHECK(mount_ro() == 0 && umount("/mnt") == 0);
        rejected("flock");
        CHECK(close(fd) == 0);
        puts("matrix complete");
    } else if (!strcmp(argv[1], "held")) {
        CHECK(claim() < 0 && errno == EBUSY);
        CHECK(mount_ro() < 0 && errno == EBUSY);
        fd = open(alias, O_RDONLY | O_CLOEXEC);
        CHECK(fd >= 0 && flock(fd, LOCK_EX | LOCK_NB) < 0 && errno == EWOULDBLOCK);
        CHECK(close(fd) == 0);
        fd = open(alias, O_RDWR | O_CLOEXEC);
        printf("held: claim and mount EBUSY, flock blocked, plain O_RDWR=%s (no write)\n",
               fd < 0 ? "denied" : "opened");
        if (fd >= 0)
            CHECK(close(fd) == 0);
    } else {
        CHECK(!strcmp(argv[1], "released"));
        fd = claim();
        CHECK(fd >= 0 && flock(fd, LOCK_EX | LOCK_NB) == 0 && close(fd) == 0);
        puts("released: both locks available");
    }
    return 0;
}
