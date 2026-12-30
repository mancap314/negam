#include "negam/platform.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <stdlib.h>
#include <string.h>

struct negam_thread {
    HANDLE handle;
    negam_thread_fn fn;
    void *arg;
};

static DWORD WINAPI win_thread_trampoline(LPVOID param) {
    negam_thread_t *t = (negam_thread_t *)param;
    t->fn(t->arg);
    return 0;
}

uint64_t negam_clock_monotonic_ns(void) {
    static LARGE_INTEGER freq = {0};
    if (freq.QuadPart == 0) {
        QueryPerformanceFrequency(&freq);
    }
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    /* Split into whole seconds and remainder: counter * 1e9 overflows 64 bits after
     * ~30 minutes of uptime at a 10 MHz counter, making the clock wrap back to ~0. */
    uint64_t f = (uint64_t)freq.QuadPart;
    uint64_t c = (uint64_t)now.QuadPart;
    return (c / f) * 1000000000ULL + ((c % f) * 1000000000ULL) / f;
}

uint64_t negam_clock_realtime_ns(void) {
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER u;
    u.LowPart = ft.dwLowDateTime;
    u.HighPart = ft.dwHighDateTime;
    /* Windows epoch (1601) to Unix epoch (1970) in 100ns intervals */
    const uint64_t epoch_diff = 116444736000000000ULL;
    if (u.QuadPart < epoch_diff) {
        return 0;
    }
    return (u.QuadPart - epoch_diff) * 100ULL;
}

void negam_sleep_ms(uint32_t ms) {
    Sleep(ms);
}

void negam_cpu_relax(void) {
    YieldProcessor();
}

negam_thread_t *negam_thread_create(negam_thread_fn fn, void *arg) {
    negam_thread_t *t = (negam_thread_t *)calloc(1, sizeof(*t));
    if (!t) {
        return NULL;
    }
    t->fn = fn;
    t->arg = arg;
    t->handle = CreateThread(NULL, 0, win_thread_trampoline, t, 0, NULL);
    if (!t->handle) {
        free(t);
        return NULL;
    }
    return t;
}

void negam_thread_join(negam_thread_t *t) {
    if (!t) {
        return;
    }
    if (t->handle) {
        WaitForSingleObject(t->handle, INFINITE);
        CloseHandle(t->handle);
    }
    free(t);
}

typedef LONG(NTAPI *nt_suspend_process_fn)(HANDLE);

int negam_process_suspend(uint32_t pid) {
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    if (!ntdll) {
        return -1;
    }
    FARPROC raw_fn = GetProcAddress(ntdll, "NtSuspendProcess");
    if (!raw_fn) {
        return -1;
    }
    nt_suspend_process_fn suspend_fn = NULL;
    memcpy(&suspend_fn, &raw_fn, sizeof(suspend_fn));
    HANDLE h = OpenProcess(PROCESS_SUSPEND_RESUME, FALSE, (DWORD)pid);
    if (!h) {
        return -1;
    }
    LONG status = suspend_fn(h);
    CloseHandle(h);
    return status == 0 ? 0 : -1;
}

int negam_snapshot_processes(negam_proc_snapshot_cb cb, void *ctx) {
    if (!cb) {
        return -1;
    }
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        return -1;
    }
    PROCESSENTRY32 pe;
    memset(&pe, 0, sizeof(pe));
    pe.dwSize = sizeof(pe);
    int count = 0;
    if (Process32First(snap, &pe)) {
        do {
            char full_path[MAX_PATH];
            const char *exe = pe.szExeFile;
            HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
            if (hp) {
                DWORD sz = (DWORD)sizeof(full_path);
                if (QueryFullProcessImageNameA(hp, 0, full_path, &sz) && sz > 0) {
                    exe = full_path;
                }
                CloseHandle(hp);
            }
            cb((uint32_t)pe.th32ProcessID, (uint32_t)pe.th32ParentProcessID, exe, ctx);
            count++;
        } while (Process32Next(snap, &pe));
    }
    CloseHandle(snap);
    return count;
}
