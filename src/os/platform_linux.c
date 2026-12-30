#define _POSIX_C_SOURCE 200809L
#include "negam/platform.h"

#include <ctype.h>
#include <dirent.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

struct negam_thread {
    pthread_t handle;
    negam_thread_fn fn;
    void *arg;
};

static void *posix_thread_trampoline(void *param) {
    negam_thread_t *t = (negam_thread_t *)param;
    t->fn(t->arg);
    return NULL;
}

uint64_t negam_clock_monotonic_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

uint64_t negam_clock_realtime_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

void negam_sleep_ms(uint32_t ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
}

void negam_cpu_relax(void) {
#if defined(__x86_64__) || defined(__i386__)
    __asm__ __volatile__("pause" ::: "memory");
#elif defined(__aarch64__)
    __asm__ __volatile__("yield" ::: "memory");
#endif
}

negam_thread_t *negam_thread_create(negam_thread_fn fn, void *arg) {
    negam_thread_t *t = (negam_thread_t *)calloc(1, sizeof(*t));
    if (!t) {
        return NULL;
    }
    t->fn = fn;
    t->arg = arg;
    if (pthread_create(&t->handle, NULL, posix_thread_trampoline, t) != 0) {
        free(t);
        return NULL;
    }
    return t;
}

void negam_thread_join(negam_thread_t *t) {
    if (!t) {
        return;
    }
    pthread_join(t->handle, NULL);
    free(t);
}

int negam_process_suspend(uint32_t pid) {
    return kill((pid_t)pid, SIGSTOP) == 0 ? 0 : -1;
}

int negam_snapshot_processes(negam_proc_snapshot_cb cb, void *ctx) {
    if (!cb) {
        return -1;
    }
    DIR *dir = opendir("/proc");
    if (!dir) {
        return -1;
    }
    int count = 0;
    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL) {
        if (!isdigit((unsigned char)ent->d_name[0])) {
            continue;
        }
        uint32_t pid = (uint32_t)strtoul(ent->d_name, NULL, 10);
        if (pid == 0) {
            continue;
        }
        char path[64];
        snprintf(path, sizeof(path), "/proc/%u/stat", pid);
        FILE *fp = fopen(path, "rb");
        if (!fp) {
            continue;
        }
        char buf[512];
        size_t n = fread(buf, 1, sizeof(buf) - 1, fp);
        fclose(fp);
        buf[n] = '\0';

        char *lp = strchr(buf, '(');
        char *rp = strrchr(buf, ')');
        if (!lp || !rp || rp <= lp + 1) {
            continue;
        }
        char comm[64];
        size_t clen = (size_t)(rp - lp - 1);
        if (clen >= sizeof(comm)) {
            clen = sizeof(comm) - 1;
        }
        memcpy(comm, lp + 1, clen);
        comm[clen] = '\0';

        char state = 0;
        unsigned long ppid = 0;
        if (sscanf(rp + 2, "%c %lu", &state, &ppid) >= 2) {
            char exe_link[64];
            char exe_path[256];
            snprintf(exe_link, sizeof(exe_link), "/proc/%u/exe", pid);
            ssize_t rlen = readlink(exe_link, exe_path, sizeof(exe_path) - 1);
            if (rlen > 0) {
                exe_path[rlen] = '\0';
                cb(pid, (uint32_t)ppid, exe_path, ctx);
            } else {
                cb(pid, (uint32_t)ppid, comm, ctx);
            }
            count++;
        }
    }
    closedir(dir);
    return count;
}
