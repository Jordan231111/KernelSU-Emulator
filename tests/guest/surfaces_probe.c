/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static int app(void)
{
    const char *context = "u:r:untrusted_app:s0";
    int fd = open("/proc/self/attr/current", O_WRONLY);
    if (fd < 0 || setgroups(0, NULL) || setgid(19999) || setuid(19999)) return -1;
    int rc = write(fd, context, strlen(context)) == (ssize_t)strlen(context) ? 0 : -1;
    close(fd);
    return rc;
}

static void emit(const char *name, long rc)
{
    printf("%s_rc=%ld %s_errno=%d\n", name, rc, name, rc < 0 ? errno : 0);
}

int main(int argc, char **argv)
{
    if (argc < 4) return 2;
    const char *operation = argv[2], *path = argv[3];
    int fd = -1;
    if (!strcmp(operation, "held")) {
        fd = open(path, O_RDONLY);
        if (fd < 0) return 3;
        struct { char path[256]; int error; } request = {.error = 126};
        if (strlen(path) >= sizeof(request.path)) return 4;
        strcpy(request.path, path);
        syscall(SYS_reboot, 0xDEADBEEF, 0xFAFAFAFA, 0x55550, &request);
        if (request.error) return 5;
    }
    if (!strcmp(argv[1], "app") && app()) return 6;
    if (argc > 4) prctl(PR_SET_NAME, argv[4], 0, 0, 0);
    printf("uid=%u\n", getuid());
    if (!strcmp(operation, "held")) {
        char link[80], target[1024];
        struct stat st;
        snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
        errno = 0; emit("readlink", readlink(link, target, sizeof(target)));
        errno = 0; emit("fstat", fstat(fd, &st));
        close(fd);
    } else if (!strcmp(operation, "fs")) {
        struct statfs st;
        if (statfs(path, &st)) { perror("statfs"); return 7; }
        printf("type=%lx bfree=%llu bavail=%llu files=%llu ffree=%llu flags=%lx\n",
               (unsigned long)st.f_type, (unsigned long long)st.f_bfree,
               (unsigned long long)st.f_bavail, (unsigned long long)st.f_files,
               (unsigned long long)st.f_ffree, (unsigned long)st.f_flags);
    } else if (!strcmp(operation, "path")) {
        char slash[1024], child[1024], destination[1024];
        struct stat st;
        snprintf(slash, sizeof(slash), "%s/", path);
        snprintf(child, sizeof(child), "%s/child", path);
        snprintf(destination, sizeof(destination), "%s-destination", path);
        errno = 0; emit("stat_slash", stat(slash, &st));
        errno = 0; emit("stat_child", stat(child, &st));
        errno = 0; fd = open(path, O_RDONLY | O_DIRECTORY); emit("open_directory", fd); if (fd >= 0) close(fd);
        errno = 0; fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600); emit("open_excl", fd); if (fd >= 0) close(fd);
        errno = 0; emit("mkdir", mkdir(path, 0700));
        errno = 0; emit("unlink_slash", unlink(slash));
        errno = 0; emit("rename_slash", rename(slash, destination));
        errno = 0; emit("link_slash", link(slash, destination));
        char buffer[1024];
        struct statfs fs;
        struct timespec times[2] = {{.tv_nsec = UTIME_OMIT}, {.tv_nsec = UTIME_OMIT}};
        char *const exec_args[] = {(char *)child, NULL};
        char *const exec_env[] = {NULL};
        errno = 0; emit("access_child", faccessat(AT_FDCWD, child, F_OK, 0));
        errno = 0; emit("readlink_child", readlink(child, buffer, sizeof(buffer)));
        errno = 0; emit("statfs_child", statfs(child, &fs));
        errno = 0; emit("chmod_child", fchmodat(AT_FDCWD, child, 0600, 0));
        errno = 0; emit("chown_child", fchownat(AT_FDCWD, child, -1, -1, 0));
        errno = 0; emit("utimens_child", utimensat(AT_FDCWD, child, times, 0));
        errno = 0; emit("truncate_child", truncate(child, 0));
        errno = 0; emit("chdir_child", chdir(child));
        errno = 0; emit("execve_child", execve(child, exec_args, exec_env));
        errno = 0; emit("execveat_child", syscall(SYS_execveat, AT_FDCWD, child, exec_args, exec_env, 0));
        errno = 0; fd = open(path, O_RDONLY | O_CREAT, 0600); emit("open_creat_read", fd); if (fd >= 0) close(fd);
    } else if (!strcmp(operation, "mutate")) {
        char destination[1024];
        snprintf(destination, sizeof(destination), "%s-destination", path);
        errno = 0; emit("unlink", unlink(path));
        errno = 0; emit("rename", rename(path, destination));
        errno = 0; emit("link", link(path, destination));
        errno = 0; emit("chmod", chmod(path, 0600));
    } else return 8;
    return 0;
}
