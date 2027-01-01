/* SPDX-License-Identifier: MIT
 * A hidden file between visible anonymous VMAs, including a whole hugetlb VMA.
 * All mappings belong to this diagnostic process; MAP_FIXED replaces only its
 * own reserved address range. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <unistd.h>

#define PMD_BYTES (2UL << 20)
static int app(void)
{
    const char *context = "u:r:untrusted_app:s0";
    int fd = open("/proc/self/attr/current", O_WRONLY);
    if (fd < 0 || setgroups(0, NULL) || setgid(19999) || setuid(19999)) return -1;
    int rc = write(fd, context, strlen(context)) == (ssize_t)strlen(context) ? 0 : -1;
    close(fd);
    /* setuid clears dumpability. Restore only this owned diagnostic process's
     * normal /proc self ownership, without retaining any root capability. */
    if (!rc && prctl(PR_SET_DUMPABLE, 1)) return -1;
    return rc;
}
int main(int argc, char **argv)
{
    if (argc < 3 || sysconf(_SC_PAGESIZE) != 4096) return 2;
    const size_t page = 4096, length = argc > 3 ? PMD_BYTES : page;
    const size_t entries = length / page + 2;
    uint64_t *values = calloc(entries, sizeof(*values));
    void *reservation = mmap(NULL, 3 * PMD_BYTES, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (reservation == MAP_FAILED || !values) return 3;
    uintptr_t aligned = ((uintptr_t)reservation + page + PMD_BYTES - 1) & ~(PMD_BYTES - 1);
    unsigned char *file_address = (unsigned char *)(aligned + (argc > 3 ? 0 : page));
    unsigned char *left = file_address - page, *right = file_address + length;
    *left = 7; *right = 9;
    int fd = open(argv[2], O_RDONLY);
    if (fd < 0 || mmap(file_address, length, PROT_READ, MAP_SHARED | MAP_FIXED, fd, 0) != file_address) {
        perror("owned file mapping"); return 4;
    }
    close(fd);
    for (size_t offset = 0; offset < length; offset += page)
        (void)*(volatile unsigned char *)(file_address + offset);
    if (!strcmp(argv[1], "app") && app()) return 5;
    fd = open("/proc/self/pagemap", O_RDONLY);
    if (fd < 0) { perror("self pagemap"); return 6; }
    off_t position = ((uintptr_t)left / page) * sizeof(uint64_t);
    ssize_t got = pread(fd, values, entries * sizeof(uint64_t), position);
    size_t nonzero = 0;
    for (size_t i = 1; i + 1 < entries; ++i) nonzero += values[i] != 0;
    printf("uid=%u bytes=%zd expected_bytes=%zu left_present=%u right_present=%u hidden_pages=%zu hidden_nonzero=%zu\n",
           getuid(), got, entries * sizeof(uint64_t), (unsigned)(values[0] >> 63),
           (unsigned)(values[entries - 1] >> 63), entries - 2, nonzero);
    errno = 0;
    ssize_t invalid = pread(fd, values, sizeof(uint64_t), position + 1);
    printf("unaligned_rc=%zd unaligned_errno=%d\n", invalid, errno);
    close(fd);
    munmap(reservation, 3 * PMD_BYTES);
    free(values);
    return 0;
}
