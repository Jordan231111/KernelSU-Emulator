/* SPDX-License-Identifier: MIT
 * Exercise the separate KernelSU administrative UTS extension only inside a
 * newly created, owned UTS namespace. Parent/emulator identity is unchanged. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <unistd.h>

static int drop(void)
{
    const char *context = "u:r:untrusted_app:s0";
    int fd = open("/proc/self/attr/current", O_WRONLY);
    if (fd < 0 || setgroups(0, NULL) || setgid(19999) || setuid(19999)) return -1;
    int result = write(fd, context, strlen(context)) == (ssize_t)strlen(context) ? 0 : -1;
    close(fd);
    return result;
}
static int read_view(const char *name, char *buffer, size_t capacity)
{
    int fd = open(name, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t size = read(fd, buffer, capacity - 1);
    close(fd);
    if (size < 0) return -1;
    buffer[size] = 0;
    return 0;
}
int main(int argc, char **argv)
{
    struct utsname before, after;
    char release[128], version[128], proc[1024];
    char requested[] = "4.19.195-ksu-admin-qa\0#1 owned UTS test";
    uintptr_t value = (uintptr_t)requested, pointer = (uintptr_t)&value;
    int app = argc > 1 && !strcmp(argv[1], "app");
    if (getuid() != 0 || uname(&before) || unshare(CLONE_NEWUTS)) return 2;
    if (app && drop()) return 3;
    errno = 0;
    long rc = syscall(__NR_reboot, 0xdeadbeefUL, 10012UL, 0UL, &pointer);
    int syscall_error = errno;
    if (uname(&after)) { perror("uname"); return 4; }
    int release_ok = !read_view("/proc/sys/kernel/osrelease", release, sizeof(release));
    int version_ok = !read_view("/proc/sys/kernel/version", version, sizeof(version));
    int proc_ok = !read_view("/proc/version", proc, sizeof(proc));
    int changed = !strcmp(after.release, requested);
    int consistent = (!release_ok || !strncmp(release, after.release, strlen(after.release))) &&
                     (!version_ok || !strncmp(version, after.version, strlen(after.version))) &&
                     (!proc_ok || (strstr(proc, after.release) && strstr(proc, after.version)));
    printf("uid=%u syscall_rc=%ld errno=%d changed=%d readable_views_agree=%d proc_views=%d%d%d\nuname=%s | %s\nproc=%s",
           getuid(), rc, syscall_error, changed, consistent, release_ok, version_ok, proc_ok,
           after.release, after.version, proc_ok ? proc : "not readable\n");
    if (!app && !(release_ok && version_ok && proc_ok)) return 4;
    if (!consistent || changed == app) return 5;
    if (app && strcmp(after.release, before.release)) return 6;
    return 0;
}
