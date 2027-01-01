/* SPDX-License-Identifier: MIT
 * Owned lab probe: exercise the real vold domain's fixed-share cleanup. */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <unistd.h>
int main(int argc, char **argv)
{
    (void)argv;
    char context[80] = {0};
    int fd = open("/proc/self/attr/current", O_RDONLY);
    if (argc != 1 || getuid() != 0 || fd < 0) return 64;
    ssize_t size = read(fd, context, sizeof(context) - 1);
    close(fd);
    if (size <= 0 || strncmp(context, "u:r:vold:s0", 11)) return 65;
    int result = umount2("/mnt/shared/MuMu12Shared", MNT_DETACH);
    int error = errno;
    printf("domain=%s uid=%u result=%d errno=%d\n", context, getuid(), result, result ? error : 0);
    return result ? 1 : 0;
}
