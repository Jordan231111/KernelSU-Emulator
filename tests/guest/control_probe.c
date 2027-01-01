/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <stdint.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

struct ksu_info { uint32_t version, flags, features, uapi; };
struct uid_entry { uint32_t uid; uint8_t allow_su, umount; uint16_t reserved; };
struct uid_snapshot {
    uint64_t entries, generation;
    uint32_t capacity, count, manager_appid;
    uint8_t default_umount, reserved[3];
};
struct uid_event_fd { uint64_t generation; uint32_t flags, reserved; };

static int control_fd(void)
{
    int fd = -1;
    syscall(__NR_reboot, 0xdeadbeefUL, 0xcafebabeUL, 0UL, &fd);
    return fd;
}

static int orphan_shell(void)
{
    int channel[2], result = 3, status;
    pid_t child;
    if (getuid() != 0 || pipe(channel)) return 3;
    child = fork();
    if (child < 0) return 3;
    if (child == 0) {
        pid_t worker = fork();
        if (worker < 0) _exit(3);
        if (worker > 0) _exit(0);
        close(channel[0]);
        for (int i = 0; getppid() != 1 && i < 200; ++i) usleep(10000);
        const char *context = "u:r:shell:s0";
        int attr = open("/proc/self/attr/current", O_WRONLY);
        if (getppid() == 1 && attr >= 0 && !setgroups(0, NULL) && !setgid(2000) && !setuid(2000) &&
            write(attr, context, strlen(context)) == (ssize_t)strlen(context)) {
            int fd = control_fd();
            result = fd < 0 ? 0 : 1;
            if (fd >= 0) close(fd);
        }
        if (attr >= 0) close(attr);
        if (write(channel[1], &result, sizeof(result)) != sizeof(result)) _exit(3);
        _exit(0);
    }
    close(channel[1]);
    waitpid(child, &status, 0);
    if (read(channel[0], &result, sizeof(result)) != sizeof(result)) result = 3;
    close(channel[0]);
    printf("orphan_shell_control=%s\n", result == 0 ? "denied" : result == 1 ? "allowed" : "fixture_failed");
    return result;
}

static int snapshot_contract(void)
{
    struct uid_snapshot snapshot = {0};
    struct uid_event_fd request = {0};
    struct uid_entry *entries;
    int fd = control_fd(), event;
    uint64_t generation = 0;
    if (fd < 0) return 2;
    errno = 0;
    int rc = ioctl(fd, _IOWR('K', 24, struct uid_snapshot), &snapshot);
    if (rc && errno != ENOSPC) return 3;
    if (snapshot.count > 65535) return 4;
    entries = calloc(snapshot.count + 1, sizeof(*entries));
    if (!entries) return 5;
    snapshot.capacity = snapshot.count + 1;
    snapshot.entries = (uintptr_t)entries;
    rc = ioctl(fd, _IOWR('K', 24, struct uid_snapshot), &snapshot);
    if (rc || !snapshot.generation || snapshot.manager_appid == UINT32_MAX) return 6;
    event = ioctl(fd, _IOW('K', 25, struct uid_event_fd), &request);
    if (event < 0) return 7;
    struct pollfd pollfd = {.fd = event, .events = POLLIN};
    if (poll(&pollfd, 1, 1000) != 1 || !(pollfd.revents & POLLIN)) return 8;
    if (read(event, &generation, sizeof(generation)) != sizeof(generation) || generation < snapshot.generation)
        return 9;
    printf("snapshot_count=%u manager_appid=%u generation=%llu event_generation=%llu\n",
           snapshot.count, snapshot.manager_appid, (unsigned long long)snapshot.generation,
           (unsigned long long)generation);
    close(event);
    close(fd);
    free(entries);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "orphan-shell")) return orphan_shell();
    if (argc == 2 && !strcmp(argv[1], "snapshot")) return snapshot_contract();
    int inherited = argc == 2 && !strcmp(argv[1], "inherited");
    int fd = control_fd(), failures = 0;
    if (fd < 0) {
        printf("uid=%u control_fd=denied\n", (unsigned)getuid());
        return inherited || getuid() == 0 ? 2 : 0;
    }
    if (inherited && (getuid() != 0 || setgroups(0, NULL) || setgid(19999) || setuid(19999)))
        return 3;
    const unsigned int commands[] = {
        _IOR('K', 2, struct ksu_info), _IOC(_IOC_READ, 'K', 2, 0),
        _IOC(_IOC_READ, 'K', 5, 0), _IOC(_IOC_NONE, 'K', 1, 0),
        _IOC(_IOC_READ | _IOC_WRITE, 'K', 4, 0)
    };
    const char *names[] = {"get_info", "get_info_legacy", "check_safemode", "grant_root", "set_sepolicy"};
    for (size_t i = 0; i < sizeof(commands) / sizeof(commands[0]); ++i) {
        struct ksu_info info = {0};
        /* Do not grant root in the successful/root control case. */
        if (!inherited && i >= 3)
            continue;
        errno = 0;
        int rc = ioctl(fd, commands[i], &info), error = errno;
        printf("%s rc=%d errno=%d uid=%u\n", names[i], rc, error, (unsigned)getuid());
        if (inherited ? (rc != -1 || error != EPERM) : rc != 0)
            ++failures;
    }
    close(fd);
    if (inherited) {
        fd = control_fd();
        printf("new_fd=%s\n", fd < 0 ? "denied" : "allowed");
        if (fd >= 0) { ++failures; close(fd); }
    }
    return failures ? 1 : 0;
}
