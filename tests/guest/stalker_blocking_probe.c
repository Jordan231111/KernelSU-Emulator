/* SPDX-License-Identifier: MIT
 * Owned blocking-syscall fixture. A controller releases the wait only AFTER
 * Stalker has been unloaded, proving teardown does not require a wakeup. */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/futex.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/epoll.h>
#include <sys/syscall.h>
#include <unistd.h>

static pthread_t worker;
static int pipefd[2], epollfd = -1, kind, active;
static atomic_int futex_word, tid, done;
static long result;
static uint64_t flags, corrupt;
static unsigned char byte;
static struct epoll_event event;

static void *wait_once(void *unused)
{
    (void)unused;
    register long x0 __asm__("x0") = kind == 1 ? (long)&futex_word : kind == 2 ? epollfd : pipefd[0];
    register long x1 __asm__("x1") = kind == 1 ? FUTEX_WAIT_PRIVATE : kind == 2 ? (long)&event : (long)&byte;
    register long x2 __asm__("x2") = kind == 1 ? 0 : 1;
    register long x3 __asm__("x3") = kind == 2 ? -1 : 0;
    register long x4 __asm__("x4") = 0, x5 __asm__("x5") = 0;
    register long x8 __asm__("x8") = kind == 1 ? SYS_futex : kind == 2 ? SYS_epoll_pwait : SYS_read;
    register uint64_t x19 __asm__("x19") = 0x1919191919191919ULL;
    register uint64_t x20 __asm__("x20") = 0x2020202020202020ULL;
    register uint64_t x21 __asm__("x21") = 0x2121212121212121ULL;
    register uint64_t x22 __asm__("x22") = 0x2222222222222222ULL;
    register uint64_t x23 __asm__("x23") = 0x2323232323232323ULL;
    register uint64_t x24 __asm__("x24") = 0x2424242424242424ULL;
    register uint64_t x25 __asm__("x25") = 0x2525252525252525ULL;
    register uint64_t x26 __asm__("x26") = 0x2626262626262626ULL;
    register uint64_t x27 __asm__("x27") = 0x2727272727272727ULL;
    register uint64_t x28 __asm__("x28") = 0x2828282828282828ULL;
    /* Publish before loading syscall arguments: gettid may clobber x0-x8. */
    atomic_store(&tid, (int)syscall(SYS_gettid));
    x0 = kind == 1 ? (long)&futex_word : kind == 2 ? epollfd : pipefd[0];
    x1 = kind == 1 ? FUTEX_WAIT_PRIVATE : kind == 2 ? (long)&event : (long)&byte;
    x2 = kind == 1 ? 0 : 1; x3 = kind == 2 ? -1 : 0; x4 = 0; x5 = 0;
    x8 = kind == 1 ? SYS_futex : kind == 2 ? SYS_epoll_pwait : SYS_read;
    uint64_t nzcv;
    __asm__ volatile("cmp xzr, xzr\n\tsvc #0\n\tmrs %0, nzcv"
        : "=r"(nzcv), "+r"(x0), "+r"(x19), "+r"(x20), "+r"(x21), "+r"(x22),
          "+r"(x23), "+r"(x24), "+r"(x25), "+r"(x26), "+r"(x27), "+r"(x28)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8)
        : "memory", "cc");
    result = x0; flags = nzcv;
    corrupt = (x19 != 0x1919191919191919ULL) | ((x20 != 0x2020202020202020ULL) << 1)
        | ((x21 != 0x2121212121212121ULL) << 2) | ((x22 != 0x2222222222222222ULL) << 3)
        | ((x23 != 0x2323232323232323ULL) << 4) | ((x24 != 0x2424242424242424ULL) << 5)
        | ((x25 != 0x2525252525252525ULL) << 6) | ((x26 != 0x2626262626262626ULL) << 7)
        | ((x27 != 0x2727272727272727ULL) << 8) | ((x28 != 0x2828282828282828ULL) << 9);
    atomic_store(&done, 1);
    return NULL;
}

int ksu_wait_start(int mode)
{
    if (active || mode < 0 || mode > 2 || pipe(pipefd)) return -1;
    kind = mode; byte = 0; result = -999; flags = corrupt = 0;
    atomic_store(&tid, 0); atomic_store(&done, 0); atomic_store(&futex_word, 0);
    if (mode == 2) {
        epollfd = epoll_create1(EPOLL_CLOEXEC);
        struct epoll_event registration = { .events = EPOLLIN, .data.u64 = 0x5a7 };
        if (epollfd < 0 || epoll_ctl(epollfd, EPOLL_CTL_ADD, pipefd[0], &registration)) goto fail;
    }
    if (pthread_create(&worker, NULL, wait_once, NULL)) goto fail;
    active = 1; return 0;
fail:
    if (epollfd >= 0) close(epollfd);
    epollfd = -1; close(pipefd[0]); close(pipefd[1]); return -1;
}

int ksu_wait_tid(void) { return atomic_load(&tid); }
int ksu_wait_done(void) { return atomic_load(&done); }
int ksu_wait_release(void)
{
    if (!active) return -1;
    if (kind == 1) {
        atomic_store(&futex_word, 1);
        return (int)syscall(SYS_futex, &futex_word, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0);
    }
    return (int)write(pipefd[1], "Q", 1);
}
const char *ksu_wait_join(void)
{
    static char text[256];
    if (!active || !atomic_load(&done)) return NULL;
    pthread_join(worker, NULL); active = 0;
    close(pipefd[0]); close(pipefd[1]);
    if (epollfd >= 0) close(epollfd);
    epollfd = -1;
    snprintf(text, sizeof(text), "{\"result\":%ld,\"nzcv\":%llu,\"corrupt\":%llu,\"byte\":%u,\"event\":%llu}",
        result, (unsigned long long)flags, (unsigned long long)corrupt, byte, (unsigned long long)event.data.u64);
    return text;
}
