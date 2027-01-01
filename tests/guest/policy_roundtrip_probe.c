/* SPDX-License-Identifier: MIT
 * Root-only diagnostic: reload an already exported SELinux policy in one write.
 * It changes no allow rule. Optional omission of Android's config bit reproduces
 * the generic-libsepol serialization bug; the caller must retain the original
 * input for recovery and use only an explicitly selected disposable lab.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
int main(int argc, char **argv)
{
    if (getuid() != 0 || (argc != 2 && argc != 3)) return 2;
    int input = open(argv[1], O_RDONLY | O_CLOEXEC);
    struct stat stat;
    if (input < 0 || fstat(input, &stat) || stat.st_size < 24 || stat.st_size > 16 * 1024 * 1024) return 3;
    size_t length = (size_t)stat.st_size, offset = 0;
    unsigned char *data = malloc(length);
    if (!data) return 4;
    while (offset < length) {
        ssize_t n = read(input, data + offset, length - offset);
        if (n <= 0) return 5;
        offset += (size_t)n;
    }
    close(input);
    uint32_t *header = (void *)data;
    if (header[0] != 0xf97cff8c || header[1] != 8 || memcmp(data + 8, "SE Linux", 8) || header[4] != 30) return 6;
    if (argc == 3) {
        if (strcmp(argv[2], "--omit-route-flag")) return 7;
        header[5] &= ~0x80000000U;
    }
    int output = open("/sys/fs/selinux/load", O_WRONLY | O_CLOEXEC);
    if (output < 0) { perror("policy load open"); return 8; }
    ssize_t n = write(output, data, length);
    int error = errno;
    close(output); free(data);
    printf("policy_bytes=%zu written=%zd errno=%d\n", length, n, n < 0 ? error : 0);
    return n == (ssize_t)length ? 0 : 9;
}
