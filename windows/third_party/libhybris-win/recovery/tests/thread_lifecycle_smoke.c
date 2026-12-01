/* Windows smoke test for the guest pthread lifecycle shim in
 * hybris/common/windows_hook_table.c.
 *
 * Background: winpthread keeps a joinable thread's HANDLE (and the thread's
 * user-mode stack, owned by the live kernel object) allocated until
 * pthread_join/pthread_detach reaps it, and the shim historically (a) dropped
 * the guest's pthread_attr_t entirely and (b) mistranslated the bionic
 * detachstate constants, so every guest thread was host-joinable and Apple
 * guest threads leaked ~1 OS handle + ~13 KB RSS each (measured: 7-8 handles
 * and ~100 KB per guest network request, never released).
 *
 * The fix moves join/detach/zombie semantics into the shim's own registry and
 * creates every host thread detached.  This test resolves the hooks exactly
 * the way the guest loader does and verifies:
 *   1. detached-create churn (attr + detach + plain) does not grow the
 *      process handle count;
 *   2. create+join returns the right value and does not grow handles;
 *   3. a joinable thread that is never reaped leaks NO handle either
 *      (a POSIX zombie is memory-only; the heap record is expected);
 *   4. TLS key destructors (SysV-ABI) run at thread exit;
 *   5. pthread_attr_setdetachstate round-trips the bionic constants.
 *
 * Build/run from an MSYS2 UCRT64 shell with the DLL beside the exe:
 *   gcc -O1 -o thread_lifecycle_smoke.exe thread_lifecycle_smoke.c && ./thread_lifecycle_smoke.exe
 */
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <pthread.h>

#define SYSV __attribute__((sysv_abi))
typedef void *(*resolver_t)(const char *, const char *);
static resolver_t resolve;
static int g_fail, g_n;

#define CHECK(cond, what) do { g_n++; if (!(cond)) { g_fail++; printf("FAIL  %s\n", what); } else printf("ok    %s\n", what); } while (0)

static void *R(const char *name)
{
    void *f = resolve(name, "smoke");
    if (!f) { g_n++; g_fail++; printf("FAIL  %s is not hooked\n", name); }
    return f;
}

/* bionic pthread_attr_t is 56 bytes; give the hooks more than enough space. */
typedef struct { unsigned char bytes[64]; } bionic_attr_t;
#define B_PTHREAD_CREATE_JOINABLE 0
#define B_PTHREAD_CREATE_DETACHED 1

typedef void *(*guest_start_fn)(void *);
static int (SYSV *pcreate)(uintptr_t *, const void *, guest_start_fn, void *);
static int (SYSV *pjoin)(uintptr_t, void **);
static int (SYSV *pdetach)(uintptr_t);
static int (SYSV *pattr_init)(void *);
static int (SYSV *pattr_destroy)(void *);
static int (SYSV *pattr_setdetachstate)(void *, int);
static int (SYSV *pattr_getdetachstate)(void *, int *);
static int (SYSV *pkey_create)(pthread_key_t *, void (*)(void *));
static int (SYSV *pkey_delete)(pthread_key_t);
static int (SYSV *psetspecific)(pthread_key_t, const void *);
static void *(SYSV *pgetspecific)(pthread_key_t);
static char *(SYSV *pstrerror)(int);

static DWORD handle_count(void)
{
    DWORD n = 0;
    GetProcessHandleCount(GetCurrentProcess(), &n);
    return n;
}

/* The shim calls the start routine with the SysV ABI. */
static void *SYSV worker_ret(void *arg) { return arg; }
static void *SYSV worker_sleep_ret(void *arg) { Sleep(120); return arg; }
static void *SYSV worker_touch_key(void *arg)
{
    /* arg: pthread_key_t value through a pointer; the value is heap memory
     * that only the destructor may free.  Also simulate an uninitialized
     * bionic libc.so TLS key (key 0, e.g. __bionic_tls_strerror_key) writing
     * "Unknown error 58" — it must be rejected and never clobber key k. */
    void *keyinfo = arg;
    pthread_key_t k = *(pthread_key_t *)keyinfo;
    void *mem = malloc(32);
    memset(mem, 0x5a, 32);
    psetspecific(k, mem);
    int rc0 = psetspecific((pthread_key_t)0, "Unknown error 58");
    if (rc0 != 22 || pgetspecific((pthread_key_t)0) != NULL || pgetspecific(k) != mem) {
        return (void *)(uintptr_t)1;
    }
    return NULL;
}

static int g_dtor_calls;
static int g_dtor_bad_value;
static void SYSV tls_dtor(void *value)
{
    if (!value || ((unsigned char *)value)[0] != 0x5a) {
        g_dtor_bad_value++;
        return;
    }
    free(value);
    g_dtor_calls++;
}

int main(void)
{
    HMODULE m = LoadLibraryA("libhybris-core.dll");
    if (!m) { printf("cannot load libhybris-core.dll (%lu)\n", GetLastError()); return 2; }
    resolve = (resolver_t)GetProcAddress(m, "hybris_get_hooked_symbol");
    if (!resolve) { printf("hybris_get_hooked_symbol not exported\n"); return 2; }

    pcreate = R("pthread_create");
    pjoin = R("pthread_join");
    pdetach = R("pthread_detach");
    pattr_init = R("pthread_attr_init");
    pattr_destroy = R("pthread_attr_destroy");
    pattr_setdetachstate = R("pthread_attr_setdetachstate");
    pattr_getdetachstate = R("pthread_attr_getdetachstate");
    pkey_create = R("pthread_key_create");
    pkey_delete = R("pthread_key_delete");
    psetspecific = R("pthread_setspecific");
    pgetspecific = R("pthread_getspecific");
    pstrerror = R("strerror");
    if (g_fail) { printf("%d hooks missing; aborting\n", g_fail); return 2; }

    /* attr round-trip: bionic JOINABLE=0 / DETACHED=1 must survive the
     * winpthread translation (JOINABLE=0 / DETACHED=0x04 there). */
    bionic_attr_t attr;
    int s = -1;
    pattr_init(&attr);
    CHECK(pattr_getdetachstate(&attr, &s) == 0 && s == B_PTHREAD_CREATE_JOINABLE, "attr init is joinable");
    CHECK(pattr_setdetachstate(&attr, B_PTHREAD_CREATE_DETACHED) == 0, "setdetachstate(DETACHED) accepted");
    s = -1;
    CHECK(pattr_getdetachstate(&attr, &s) == 0 && s == B_PTHREAD_CREATE_DETACHED, "detach state round-trips as bionic 1");
    CHECK(pattr_setdetachstate(&attr, B_PTHREAD_CREATE_JOINABLE) == 0, "setdetachstate(JOINABLE) accepted");

    /* 1+2. churn: half detached-at-create, half created joinable and joined.
     * The handle count must not grow: before the fix each thread leaked one
     * handle, so 400 iterations were +400 and unmissable. */
    DWORD h0 = handle_count();
    enum { CHURN = 400 };
    for (int i = 0; i < CHURN; i++) {
        uintptr_t tid = 0;
        if ((i & 1) == 0) {
            pattr_setdetachstate(&attr, B_PTHREAD_CREATE_DETACHED);
            if (pcreate(&tid, &attr, (guest_start_fn)worker_ret, (void *)(uintptr_t)i) != 0) { printf("FAIL  create rc\n"); g_fail++; break; }
        } else {
            pattr_setdetachstate(&attr, B_PTHREAD_CREATE_JOINABLE);
            if (pcreate(&tid, &attr, (guest_start_fn)worker_ret, (void *)(uintptr_t)i) != 0) { printf("FAIL  create rc\n"); g_fail++; break; }
            void *ret = NULL;
            CHECK(pjoin(tid, &ret) == 0 && ret == (void *)(uintptr_t)i, "join returns the start-routine result");
        }
    }
    Sleep(500);  /* let the detached half finish and clean up */
    DWORD h1 = handle_count();
    printf("info  churn handles %lu -> %lu\n", (unsigned long)h0, (unsigned long)h1);
    CHECK(h1 <= h0 + 2, "detached+join churn does not leak handles");

    /* 3. joinable but never reaped: POSIX zombie.  Handles must not grow —
     * winpthread's zombie pinned one; the shim's zombie is memory-only. */
    for (int i = 0; i < 64; i++) {
        uintptr_t tid = 0;
        if (pcreate(&tid, NULL, (guest_start_fn)worker_sleep_ret, NULL) != 0) { printf("FAIL  create rc\n"); g_fail++; break; }
    }
    Sleep(500);
    DWORD h2 = handle_count();
    printf("info  zombie handles %lu -> %lu\n", (unsigned long)h1, (unsigned long)h2);
    CHECK(h2 <= h1 + 2, "unreaped joinable threads leak no OS handle");

    /* 4. detach-after-exit: still no growth, and detach of a zombie succeeds. */
    uintptr_t tid = 0;
    pattr_setdetachstate(&attr, B_PTHREAD_CREATE_JOINABLE);
    CHECK(pcreate(&tid, &attr, (guest_start_fn)worker_ret, NULL) == 0, "create joinable");
    Sleep(200);  /* let it exit first */
    CHECK(pdetach(tid) == 0, "detach of an exited thread reaps the zombie");
    /* join of a detached thread must fail with EINVAL(22) */
    uintptr_t tid2 = 0;
    pattr_setdetachstate(&attr, B_PTHREAD_CREATE_DETACHED);
    CHECK(pcreate(&tid2, &attr, (guest_start_fn)worker_ret, NULL) == 0, "create detached");
    Sleep(200);
    CHECK(pjoin(tid2, NULL) != 0, "join of a detached thread fails");

    /* 5. TLS destructor bridging + key-0 reservation + strerror hook. */
    pthread_key_t key = 0;
    g_dtor_calls = 0;
    g_dtor_bad_value = 0;
    CHECK(pkey_create(&key, (void (*)(void *))tls_dtor) == 0 && key > 0, "key_create returns non-zero key");
    CHECK(pkey_delete((pthread_key_t)0) == 22, "key_delete(0) rejected with EINVAL");
    CHECK(psetspecific((pthread_key_t)0, "Unknown error 58") == 22, "setspecific(0) rejected with EINVAL");
    CHECK(pgetspecific((pthread_key_t)0) == NULL, "getspecific(0) returns NULL");
    const char *es58 = pstrerror(58);
    CHECK(es58 != NULL && es58[0] != '\0', "strerror(58) hooked and non-empty");
    pthread_key_t keycopy = key;
    uintptr_t tid3 = 0;
    pattr_setdetachstate(&attr, B_PTHREAD_CREATE_JOINABLE);
    CHECK(pcreate(&tid3, &attr, (guest_start_fn)worker_touch_key, &keycopy) == 0, "create key-touching thread");
    void *ret = NULL;
    CHECK(pjoin(tid3, &ret) == 0 && ret == NULL, "join key-touching thread (key 0 did not clobber real key)");
    Sleep(100);
    CHECK(g_dtor_calls == 1 && g_dtor_bad_value == 0, "SysV TLS destructor ran cleanly with intact value");
    pkey_delete(key);

    printf("%s (%d failures in %d checks)\n", g_fail ? "FAIL" : "PASS", g_fail, g_n);
    return g_fail ? 1 : 0;
}
