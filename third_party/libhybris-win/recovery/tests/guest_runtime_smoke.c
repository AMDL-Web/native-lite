/* Credentialless real-Android-.so runtime smoke test for Windows native-lite.
 *
 * Loads the exact production stack (libdrm_client.dll -> libhybris-core.dll ->
 * q.so -> real pinned libCoreFP.so / libstoreservicescore.so /
 * libandroidappmusic.so / libdispatch.so / libc++_shared.so /
 * libCoreFoundation.so / libc.so) and exercises real guest thread exit +
 * _gt_tls_sweep() destructors.
 *
 * Regression target: after PR #1 enabled SysV TLS destructor execution,
 * bionic libc.so's uninitialized __bionic_tls_strerror_key (== 0) wrote
 * "Unknown error 58" into pthread key 0 (libdispatch's dispatch_tsd_key),
 * causing __dispatch_tsd_cleanup to trap with ud2 (0xc000001d) on thread exit.
 * Calling real libdispatch + real bionic libc.so::strerror(58) on exiting
 * guest threads reproduces that exact path inside CI with zero Apple account.
 */
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define SYSV __attribute__((sysv_abi))
#define B_RTLD_NOW    0x0002
#define B_RTLD_GLOBAL 0x0100
#define DISPATCH_TIME_FOREVER (~0ull)

typedef int (*backend_init_fn)(const char *, const char *, const char *);
typedef void *(*android_dlopen_fn)(const char *, int);
typedef void *(*android_dlsym_fn)(void *, const char *);
typedef void *(*resolver_fn)(const char *, const char *);

typedef void *(SYSV *guest_start_fn)(void *);
typedef int (SYSV *pcreate_fn)(uintptr_t *, const void *, guest_start_fn, void *);
typedef int (SYSV *pjoin_fn)(uintptr_t, void **);
typedef int (SYSV *psetspecific_fn)(int, const void *);
typedef void *(SYSV *pgetspecific_fn)(int);
typedef char *(SYSV *strerror_fn)(int);

typedef void *(SYSV *dispatch_queue_create_fn)(const char *, void *);
typedef void (SYSV *dispatch_work_fn)(void *);
typedef void (SYSV *dispatch_sync_f_fn)(void *, void *, dispatch_work_fn);
typedef void (SYSV *dispatch_async_f_fn)(void *, void *, dispatch_work_fn);
typedef void (SYSV *dispatch_release_fn)(void *);
typedef void *(SYSV *dispatch_semaphore_create_fn)(long);
typedef long (SYSV *dispatch_semaphore_signal_fn)(void *);
typedef long (SYSV *dispatch_semaphore_wait_fn)(void *, uint64_t);

static pcreate_fn p_create;
static pjoin_fn p_join;
static psetspecific_fn p_setspecific;
static pgetspecific_fn p_getspecific;
static strerror_fn p_hook_strerror;
static strerror_fn p_bionic_strerror;
static strerror_fn p_bionic_strsignal;

static dispatch_queue_create_fn p_dq_create;
static dispatch_sync_f_fn p_dq_sync_f;
static dispatch_async_f_fn p_dq_async_f;
static dispatch_release_fn p_dq_release;
static dispatch_semaphore_create_fn p_dsem_create;
static dispatch_semaphore_signal_fn p_dsem_signal;
static dispatch_semaphore_wait_fn p_dsem_wait;

static volatile LONG g_dispatch_work_ran;
static volatile LONG g_worker_errors;

static void SYSV sync_work(void *ctx)
{
    (void)ctx;
    InterlockedIncrement(&g_dispatch_work_ran);
    if (p_bionic_strerror) (void)p_bionic_strerror(58);
}

static void SYSV async_work(void *ctx)
{
    InterlockedIncrement(&g_dispatch_work_ran);
    /* Exercise bionic libc.so::strerror(58) inside a libdispatch pool thread
     * as well, then signal the semaphore so the caller knows we ran. */
    if (p_bionic_strerror) (void)p_bionic_strerror(58);
    if (p_hook_strerror) (void)p_hook_strerror(58);
    p_dsem_signal(ctx);
}

static void *SYSV guest_worker(void *arg)
{
    int idx = (int)(uintptr_t)arg;
    char label[64];
    snprintf(label, sizeof(label), "smoke.q.%d", idx);

    void *q = p_dq_create(label, NULL);
    if (!q) {
        fprintf(stderr, "[FAIL] dispatch_queue_create returned NULL\n");
        InterlockedIncrement(&g_worker_errors);
        return (void *)(uintptr_t)1;
    }

    p_dq_sync_f(q, NULL, sync_work);

    void *sem = p_dsem_create(0);
    if (!sem) {
        fprintf(stderr, "[FAIL] dispatch_semaphore_create returned NULL\n");
        p_dq_release(q);
        InterlockedIncrement(&g_worker_errors);
        return (void *)(uintptr_t)2;
    }
    p_dq_async_f(q, sem, async_work);
    p_dsem_wait(sem, DISPATCH_TIME_FOREVER);
    p_dq_release(sem);
    p_dq_release(q);

    /* Directly call bionic libc.so's strerror(58), strerror(999), and
     * unhooked strsignal(99) which reads uninitialized __bionic_tls_strsignal_key
     * (== 0) and calls pthread_setspecific(0, "Unknown signal 99") through
     * libc.so's real PLT. */
    if (p_bionic_strerror) {
        const char *s58 = p_bionic_strerror(58);
        const char *s999 = p_bionic_strerror(999);
        if (!s58 || !s999) {
            fprintf(stderr, "[FAIL] bionic strerror returned NULL\n");
            InterlockedIncrement(&g_worker_errors);
            return (void *)(uintptr_t)3;
        }
    }
    if (p_bionic_strsignal) {
        const char *sig99 = p_bionic_strsignal(99);
        if (!sig99 || !sig99[0]) {
            fprintf(stderr, "[FAIL] bionic strsignal(99) returned empty\n");
            InterlockedIncrement(&g_worker_errors);
            return (void *)(uintptr_t)3;
        }
    }

    const char *hs58 = p_hook_strerror ? p_hook_strerror(58) : NULL;
    if (!hs58 || !hs58[0]) {
        fprintf(stderr, "[FAIL] hooked strerror(58) failed\n");
        InterlockedIncrement(&g_worker_errors);
        return (void *)(uintptr_t)4;
    }

    int rc0 = p_setspecific(0, "Unknown error 58");
    if (rc0 != 22 || p_getspecific(0) != NULL) {
        fprintf(stderr, "[FAIL] key 0 was not rejected (rc=%d)\n", rc0);
        InterlockedIncrement(&g_worker_errors);
        return (void *)(uintptr_t)5;
    }
    /* Return cleanly so _bionic_thread_entry -> _gt_tls_sweep() runs real
     * libdispatch __dispatch_tsd_cleanup + libc++_shared emutls destructors. */
    return NULL;
}

static DWORD handle_count(void)
{
    DWORD n = 0;
    GetProcessHandleCount(GetCurrentProcess(), &n);
    return n;
}

int main(int argc, char **argv)
{
    const char *rt = (argc > 1 && argv[1][0]) ? argv[1] : ".";
    char client[1024], core[1024], linker[1024], lib64[1024];
    snprintf(client, sizeof(client), "%s/libdrm_client.dll", rt);
    snprintf(core, sizeof(core), "%s/libhybris-core.dll", rt);
    snprintf(linker, sizeof(linker), "%s/hybris-linker", rt);
    snprintf(lib64, sizeof(lib64), "%s/rootfs/system/lib64", rt);

    HMODULE drm = LoadLibraryA(client);
    if (!drm) {
        fprintf(stderr, "[FAIL] LoadLibraryA(%s) failed (%lu)\n", client, GetLastError());
        return 2;
    }
    backend_init_fn backend_init = (backend_init_fn)(void *)GetProcAddress(drm, "hybris_backend_init");
    if (!backend_init) {
        fprintf(stderr, "[FAIL] hybris_backend_init missing from libdrm_client.dll\n");
        return 2;
    }
    if (backend_init(linker, lib64, core) != 0) {
        fprintf(stderr, "[FAIL] hybris_backend_init failed\n");
        return 1;
    }
    printf("ok    hybris_backend_init loaded full Android runtime stack\n");
    fflush(stdout);

    HMODULE hybris = GetModuleHandleA("libhybris-core.dll");
    if (!hybris) hybris = LoadLibraryA(core);
    if (!hybris) {
        fprintf(stderr, "[FAIL] libhybris-core.dll handle missing (%lu)\n", GetLastError());
        return 2;
    }

    android_dlopen_fn a_dlopen = (android_dlopen_fn)(void *)GetProcAddress(hybris, "android_dlopen");
    android_dlsym_fn a_dlsym = (android_dlsym_fn)(void *)GetProcAddress(hybris, "android_dlsym");
    resolver_fn resolve = (resolver_fn)(void *)GetProcAddress(hybris, "hybris_get_hooked_symbol");
    if (!a_dlopen || !a_dlsym || !resolve) {
        fprintf(stderr, "[FAIL] missing hybris exports\n");
        return 2;
    }

    p_create = (pcreate_fn)resolve("pthread_create", "guest-smoke");
    p_join = (pjoin_fn)resolve("pthread_join", "guest-smoke");
    p_setspecific = (psetspecific_fn)resolve("pthread_setspecific", "guest-smoke");
    p_getspecific = (pgetspecific_fn)resolve("pthread_getspecific", "guest-smoke");
    p_hook_strerror = (strerror_fn)resolve("strerror", "guest-smoke");
    if (!p_create || !p_join || !p_setspecific || !p_getspecific || !p_hook_strerror) {
        fprintf(stderr, "[FAIL] missing required pthread/strerror hooks\n");
        return 2;
    }

    void *libdispatch = a_dlopen("libdispatch.so", B_RTLD_NOW | B_RTLD_GLOBAL);
    void *libc = a_dlopen("libc.so", B_RTLD_NOW | B_RTLD_GLOBAL);
    if (!libdispatch || !libc) {
        fprintf(stderr, "[FAIL] android_dlopen(libdispatch.so=%p, libc.so=%p)\n", libdispatch, libc);
        return 1;
    }
    p_dq_create = (dispatch_queue_create_fn)a_dlsym(libdispatch, "dispatch_queue_create");
    p_dq_sync_f = (dispatch_sync_f_fn)a_dlsym(libdispatch, "dispatch_sync_f");
    p_dq_async_f = (dispatch_async_f_fn)a_dlsym(libdispatch, "dispatch_async_f");
    p_dq_release = (dispatch_release_fn)a_dlsym(libdispatch, "dispatch_release");
    p_dsem_create = (dispatch_semaphore_create_fn)a_dlsym(libdispatch, "dispatch_semaphore_create");
    p_dsem_signal = (dispatch_semaphore_signal_fn)a_dlsym(libdispatch, "dispatch_semaphore_signal");
    p_dsem_wait = (dispatch_semaphore_wait_fn)a_dlsym(libdispatch, "dispatch_semaphore_wait");
    p_bionic_strerror = (strerror_fn)a_dlsym(libc, "strerror");
    p_bionic_strsignal = (strerror_fn)a_dlsym(libc, "strsignal");
    if (!p_dq_create || !p_dq_sync_f || !p_dq_async_f || !p_dq_release ||
        !p_dsem_create || !p_dsem_signal || !p_dsem_wait) {
        fprintf(stderr, "[FAIL] missing libdispatch symbols\n");
        return 1;
    }

    /* Warm up once so one-time libdispatch pool setup settles before handle check. */
    uintptr_t warm_tid = 0;
    void *warm_ret = NULL;
    if (p_create(&warm_tid, NULL, guest_worker, (void *)(uintptr_t)0) != 0 ||
        p_join(warm_tid, &warm_ret) != 0 || warm_ret != NULL) {
        fprintf(stderr, "[FAIL] warmup guest worker failed (ret=%p)\n", warm_ret);
        return 1;
    }
    Sleep(300);
    DWORD h0 = handle_count();

    enum { ITERS = 16 };
    for (int i = 1; i <= ITERS; i++) {
        uintptr_t tid = 0;
        void *ret = NULL;
        if (p_create(&tid, NULL, guest_worker, (void *)(uintptr_t)i) != 0) {
            fprintf(stderr, "[FAIL] pthread_create failed at iter %d\n", i);
            return 1;
        }
        if (p_join(tid, &ret) != 0 || ret != NULL) {
            fprintf(stderr, "[FAIL] guest worker failed at iter %d (ret=%p)\n", i, ret);
            return 1;
        }
    }
    Sleep(500);
    DWORD h1 = handle_count();
    printf("info  guest-runtime-smoke: workers=%d dispatch_callbacks=%ld handles %lu -> %lu\n",
           ITERS + 1, (long)g_dispatch_work_ran, (unsigned long)h0, (unsigned long)h1);
    if (g_worker_errors != 0) {
        fprintf(stderr, "[FAIL] %ld worker errors\n", (long)g_worker_errors);
        return 1;
    }
    if (g_dispatch_work_ran < (ITERS + 1) * 2) {
        fprintf(stderr, "[FAIL] expected >=%d dispatch callbacks, got %ld\n",
                (ITERS + 1) * 2, (long)g_dispatch_work_ran);
        return 1;
    }
    /* Allow modest dispatch pool jitter, but catch 1:1 per-thread handle leaks. */
    if (h1 > h0 + 8) {
        fprintf(stderr, "[FAIL] handle count grew during guest worker churn: %lu -> %lu\n",
                (unsigned long)h0, (unsigned long)h1);
        return 1;
    }
    printf("PASS  real guest .so + libdispatch + bionic strerror + TLS sweep\n");
    fflush(stdout);
    /* Avoid tearing down live libdispatch pool threads during CRT exit. */
    ExitProcess(0);
}
