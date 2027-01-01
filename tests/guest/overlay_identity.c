/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* A descriptor opened before specialization must retain the same identity
 * after dropping to an ordinary app. Exercise both fstat and path-based stat. */
int main(int argc, char **argv)
{
    struct stat before, inherited, reopened;
    const char *context = "u:r:untrusted_app:s0";
    int fd, attr;
    if (argc != 2 || getuid() != 0)
        return 2;
    fd = open(argv[1], O_RDONLY | O_CLOEXEC);
    if (fd < 0 || fstat(fd, &before)) {
        perror("open/fstat before specialization");
        return 3;
    }
    attr = open("/proc/self/attr/current", O_WRONLY);
    if (attr < 0 || setgroups(0, NULL) || setgid(19999) || setuid(19999) ||
        write(attr, context, strlen(context)) != (ssize_t)strlen(context)) {
        perror("specialize");
        return 4;
    }
    close(attr);
    if (fstat(fd, &inherited) || stat(argv[1], &reopened)) {
        perror("stat after specialization");
        return 5;
    }
    close(fd);
    int consistent = before.st_dev == inherited.st_dev && before.st_ino == inherited.st_ino &&
                     before.st_dev == reopened.st_dev && before.st_ino == reopened.st_ino;
    printf("uid=%u before=%llu:%llu inherited=%llu:%llu reopened=%llu:%llu consistent=%d\n",
           (unsigned)getuid(), (unsigned long long)before.st_dev, (unsigned long long)before.st_ino,
           (unsigned long long)inherited.st_dev, (unsigned long long)inherited.st_ino,
           (unsigned long long)reopened.st_dev, (unsigned long long)reopened.st_ino, consistent);
    return consistent ? 0 : 1;
}
