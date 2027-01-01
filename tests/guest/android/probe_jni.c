/* SPDX-License-Identifier: MIT */
#include <jni.h>
#include <errno.h>
#include <dirent.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdio.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/neighbour.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

struct ksu_info { uint32_t version, flags, features, uapi; };
static int retained_fd = -1;
static int seccomp_probe_signal = -1;
static int netlink_errors[3];
static int netlink_tested;

/* The official Manager and ksud discover specialization-installed descriptors
 * this way. Do not ask the kernel to weaken an app's seccomp reboot rule. */
static int scan_control(void)
{
    DIR *dir = opendir("/proc/self/fd");
    struct dirent *entry;
    int result = -1;
    if (!dir) return -1;
    while ((entry = readdir(dir))) {
        char path[128], target[128], *end;
        long fd = strtol(entry->d_name, &end, 10);
        if (*end || fd < 0 || fd > 1048576) continue;
        snprintf(path, sizeof(path), "/proc/self/fd/%ld", fd);
        ssize_t count = readlink(path, target, sizeof(target) - 1);
        if (count < 0) continue;
        target[count] = 0;
        if (strcmp(target, "anon_inode:[ksu_driver]") == 0) {
            struct ksu_info value = {0};
            if (ioctl((int)fd, _IOR('K', 2, struct ksu_info), &value) == 0) {
                result = dup((int)fd);
                break;
            }
        }
    }
    closedir(dir);
    return result;
}

static int query_route(unsigned int type)
{
    struct { struct nlmsghdr header; struct ndmsg payload; } request = {0};
    struct sockaddr_nl peer = {.nl_family = AF_NETLINK};
    char response[4096];
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0) return errno;
    struct timeval timeout = {.tv_sec = 1};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    request.header.nlmsg_len = sizeof(request);
    request.header.nlmsg_type = type;
    request.header.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    request.payload.ndm_family = AF_UNSPEC;
    int error = 0;
    if (sendto(fd, &request, sizeof(request), 0, (struct sockaddr *)&peer, sizeof(peer)) < 0) {
        error = errno;
    } else {
        ssize_t count = recv(fd, response, sizeof(response), 0);
        if (count < 0) error = errno;
        else if (count >= (ssize_t)NLMSG_LENGTH(sizeof(struct nlmsgerr)) &&
                 ((struct nlmsghdr *)response)->nlmsg_type == NLMSG_ERROR)
            error = -((struct nlmsgerr *)NLMSG_DATA((struct nlmsghdr *)response))->error;
    }
    close(fd);
    return error;
}

JNIEXPORT jstring JNICALL
Java_io_github_kernelsuemulator_probe_ProbeActivity_controlState(JNIEnv *env, jobject self)
{
    char result[768];
    struct ksu_info info = {0};
    int fresh = -1, rc = -1, error = EBADF;
    int seccomp = prctl(PR_GET_SECCOMP, 0, 0, 0, 0);
    (void)self;
    if (!netlink_tested) {
        netlink_errors[0] = query_route(RTM_GETLINK);
        netlink_errors[1] = query_route(RTM_GETNEIGH);
        netlink_errors[2] = query_route(RTM_GETNEIGHTBL);
        netlink_tested = 1;
    }
    fresh = scan_control();
    if (seccomp == 0 && fresh < 0) {
        syscall(__NR_reboot, 0xdeadbeefUL, 0xcafebabeUL, 0UL, &fresh);
    }
    if (seccomp == 2 && seccomp_probe_signal == -1) {
        /* Android's app filter kills reboot(2) before KernelSU sees it. Test
         * that real denial in a disposable child, never the Activity thread. */
        pid_t child = fork();
        if (child == 0) {
            prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
            syscall(__NR_reboot, 0xdeadbeefUL, 0xcafebabeUL, 0UL, &fresh);
            _exit(fresh >= 0 ? 1 : 0);
        }
        if (child > 0) {
            int status;
            if (waitpid(child, &status, 0) == child)
                seccomp_probe_signal = WIFSIGNALED(status) ? WTERMSIG(status) : 0;
        }
    }
    int supplied = fresh >= 0;
    if (retained_fd < 0 && supplied)
        retained_fd = fresh;
    else if (supplied)
        close(fresh);
    if (retained_fd >= 0) {
        errno = 0;
        rc = ioctl(retained_fd, _IOR('K', 2, struct ksu_info), &info);
        error = errno;
    }
    snprintf(result, sizeof(result),
             "{\"uid\":%u,\"freshFd\":%s,\"retainedFd\":%s,\"infoRc\":%d,"
             "\"infoErrno\":%d,\"version\":%u,\"uapi\":%u,\"seccomp\":%d,\"noNewPrivs\":%d,"
             "\"freshAttempted\":%s,\"seccompProbeSignal\":%d,\"netlinkErrnos\":[%d,%d,%d]}",
             (unsigned)getuid(), supplied ? "true" : "false", retained_fd >= 0 ? "true" : "false",
             rc, error, info.version, info.uapi, seccomp,
             prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0), seccomp == 0 ? "true" : "false", seccomp_probe_signal,
             netlink_errors[0], netlink_errors[1], netlink_errors[2]);
    return (*env)->NewStringUTF(env, result);
}
