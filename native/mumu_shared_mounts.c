/* SPDX-License-Identifier: GPL-2.0-only
 * Prepare only MuMu's three fixed boot shares. No caller-selected paths/tags,
 * shell commands or persistent root service. Run before app startup.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/capability.h>
#include <linux/magic.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <unistd.h>

static int restrict_caps(void)
{
    unsigned int retained = (1U << CAP_SYS_ADMIN) | (1U << CAP_CHOWN) |
                            (1U << CAP_FOWNER) | (1U << CAP_DAC_OVERRIDE);
    struct __user_cap_header_struct header = {.version = _LINUX_CAPABILITY_VERSION_3};
    struct __user_cap_data_struct caps[2] = {{0}};
    if (setgroups(0, NULL)) return -1;
    for (int cap = 0; cap <= CAP_LAST_CAP; ++cap) {
        if (cap < 32 && (retained & (1U << cap))) continue;
        if (prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) && errno != EINVAL) return -1;
    }
    caps[0].effective = caps[0].permitted = retained;
    return syscall(__NR_capset, &header, caps) || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ? -1 : 0;
}

static int is_mounted_share(int fd, const char *tag)
{
    struct stat st;
    char expected[64], target[64], source[64], type[16];
    unsigned int dev_major, dev_minor;
    char *line = NULL;
    size_t capacity = 0;
    int found = 0;
    if (fstat(fd, &st)) return -1;
    snprintf(expected, sizeof(expected), "/mnt/shared/%s", tag);
    FILE *mounts = fopen("/proc/self/mountinfo", "re");
    if (!mounts) return -1;
    while (getline(&line, &capacity, mounts) >= 0) {
        char *separator = strstr(line, " - ");
        if (!separator ||
            sscanf(line, "%*u %*u %u:%u %*s %63s", &dev_major, &dev_minor, target) != 3 ||
            sscanf(separator + 3, "%15s %63s", type, source) != 2)
            continue;
        if (!strcmp(target, expected) && !strcmp(source, tag) && !strcmp(type, "9p") &&
            dev_major == major(st.st_dev) && dev_minor == minor(st.st_dev)) {
            found = 1;
            break;
        }
    }
    if (ferror(mounts)) { found = -1; errno = EIO; }
    free(line);
    fclose(mounts);
    return found;
}

static int mount_share(int parent, const char *tag)
{
    struct statfs fs;
    char target[64];
    int fd, result;
    char options[256];
    /* The vendor API exports icons into its per-instance private share. Give
     * that fixed mount a distinct type so system_app cannot write the user's
     * or global installation share. Host-backed modes/ownership stay intact. */
    const char *type = !strcmp(tag, "private_shared") ?
                       "mumu_private_shared_file" : "mumu_shared_file";
    snprintf(options, sizeof(options),
             "trans=virtio,version=9p2000.L,msize=266240,uid=0,gid=0,dmode=0777,fmode=0777,"
             "fscontext=u:object_r:mumu_shared_fs:s0,context=u:object_r:%s:s0", type);
    if (mkdirat(parent, tag, 0755) && errno != EEXIST) return -1;
    fd = openat(parent, tag, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    if (fstatfs(fd, &fs)) { close(fd); return -1; }
    /* 9p2000.L returns the server's statfs type (MuMu/APFS reports 0xe21a),
     * not necessarily V9FS_MAGIC. Match the mounted tag, path and device.
     * Never change ownership/modes on an existing host-backed filesystem. */
    int mounted = is_mounted_share(fd, tag);
    if (mounted) { close(fd); return mounted > 0 ? 0 : -1; }
    if (fs.f_type != TMPFS_MAGIC) { close(fd); errno = EXDEV; return -1; }
    if (fchown(fd, 0, 0) || fchmod(fd, 0755)) { close(fd); return -1; }
    snprintf(target, sizeof(target), "/proc/self/fd/%d", fd);
    alarm(15);
    result = mount(tag, target, "9p", MS_NOSUID | MS_NODEV | MS_NOEXEC | MS_SYNCHRONOUS | MS_DIRSYNC, options);
    int error = errno;
    alarm(0);
    close(fd);
    errno = error;
    return result;
}

int main(int argc, char **argv)
{
    static const char *const tags[] = {"MuMu12Shared", "global_shared", "private_shared"};
    (void)argv;
    if (argc != 1 || getuid() != 0) return 64;
    signal(SIGALRM, SIG_DFL);
    if (restrict_caps()) { perror("shared mounts: restrict capabilities"); return 1; }
    int parent = open("/mnt/shared", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (parent < 0) { perror("shared mounts: parent"); return 1; }
    for (size_t i = 0; i < sizeof(tags) / sizeof(tags[0]); ++i) {
        if (mount_share(parent, tags[i])) {
            fprintf(stderr, "shared mounts: %s: %s\n", tags[i], strerror(errno));
            close(parent);
            return 1;
        }
        printf("shared mounts: %s ready\n", tags[i]);
    }
    close(parent);
    return 0;
}
