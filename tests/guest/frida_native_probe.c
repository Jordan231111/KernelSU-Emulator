/* SPDX-License-Identifier: MIT
 * Owned, bounded native-only target for CLI discovery and teardown tests. */
#define _POSIX_C_SOURCE 200809L
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t stopping;
static void stop(int signal_number) { (void)signal_number; stopping = 1; }
__attribute__((noinline, visibility("default")))
unsigned int ksu_owned_sum(unsigned int a, unsigned int b) { return a + b; }
int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "--daemon")) {
        pid_t pid = fork();
        if (pid < 0) return 2;
        if (pid) { printf("%d\n", pid); return 0; }
        if (setsid() < 0) return 3;
        int null = open("/dev/null", O_RDWR);
        if (null < 0) return 4;
        for (int i = 0; i < 3; ++i) if (dup2(null, i) < 0) return 5;
        if (null > 2) close(null);
    }
    signal(SIGTERM, stop);
    signal(SIGINT, stop);
    signal(SIGHUP, SIG_IGN);
    struct timespec pause = { .tv_nsec = 5000000 };
    volatile uint64_t result = 0;
    for (unsigned int i = 0; i < 24000 && !stopping; ++i) {
        result += ksu_owned_sum(7, 9) + (unsigned int)getpid();
        nanosleep(&pause, NULL);
    }
    return result == 0;
}
