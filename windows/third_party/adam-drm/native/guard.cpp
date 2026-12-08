/*
 * guard.cpp — C++ exception barrier for calls into the Android FairPlay
 * libraries.  SVError (and friends) propagate as C++ exceptions thrown by
 * Bionic's libc++.  On x86-64, Bionic and host (glibc) C++ both implement
 * the Itanium ABI, but the two runtimes have separate exception personality
 * functions; a host catch(...) cannot intercept an Android-thrown exception.
 *
 * Fix: install a SIGABRT signal handler (not std::set_terminate — that only
 * covers the host C++ runtime, whereas Bionic's libc++ calls its own
 * std::terminate → abort() directly).  The SIGABRT signal is delivered to
 * whichever thread called abort(), which is always the thread whose Android
 * exception escaped.  Each guarded function arms a thread-local sigjmp_buf
 * before entering Android code; the handler siglongjmps back to that point.
 */
#include <csetjmp>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <csignal>
#include <exception>

#ifdef _WIN32
#include <windows.h>
#endif

extern "C" {
#include "drm_lib.h"
#include "mygo_diagnostics.h"
}

/* ── Thread-local recovery state ────────────────────────────────────────────*/

#ifndef _WIN32
static thread_local sigjmp_buf g_recovery_jmp;
static thread_local bool g_recovery_valid = false;

static void sigabrt_handler(int /*sig*/)
{
    if (g_recovery_valid) {
        g_recovery_valid = false;
        fprintf(stderr, "[guard] SIGABRT in Android library; recovering via siglongjmp\n");
        fflush(stderr);
        siglongjmp(g_recovery_jmp, 1);
    }
    /* No recovery point on this thread — restore default and re-raise. */
    fprintf(stderr, "[guard] SIGABRT with no recovery point — letting it crash\n");
    fflush(stderr);
    signal(SIGABRT, SIG_DFL);
    raise(SIGABRT);
}

__attribute__((constructor)) static void install_sigabrt_handler()
{
    struct sigaction sa{};
    sa.sa_handler = sigabrt_handler;
    sigemptyset(&sa.sa_mask);
    /* SA_NODEFER: allow SIGABRT inside the handler (for the re-raise path) */
    sa.sa_flags = SA_NODEFER;
    sigaction(SIGABRT, &sa, nullptr);
}

/* ── Guarded entry points ────────────────────────────────────────────────────*/

extern "C" void *aml_open_kd_ctx_guarded(const char *adam, const char *uri)
{
    /* Reinstall our SIGABRT handler on every entry.  The Go runtime
     * re-installs its own SIGABRT handler at various points (goroutine
     * scheduling, GC, etc.), so a one-time constructor install is not
     * sufficient — we must own the slot for the duration of this call. */
    struct sigaction sa{}, old_sa{};
    sa.sa_handler = sigabrt_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_NODEFER;
    sigaction(SIGABRT, &sa, &old_sa);

    void *result = nullptr;

    g_recovery_valid = true;
    if (sigsetjmp(g_recovery_jmp, 1) != 0) {
        /* Jumped back from SIGABRT handler after SVError */
        g_recovery_valid = false;
        mygo_native_diagnostic("guard_abort", SIGABRT);
        sigaction(SIGABRT, &old_sa, nullptr);
        fprintf(stderr, "[guard] key context: SVError escaped (Invalid CKC or FPS failure)\n");
        fflush(stderr);
        return nullptr;
    }

    try {
        result = drm_lib_open_kd_ctx(adam, uri);
    } catch (const std::exception &e) {
        mygo_native_diagnostic("guard_cpp_exception", 1);
        fprintf(stderr, "[guard] key context exception: %s\n", e.what());
        fflush(stderr);
    } catch (...) {
        mygo_native_diagnostic("guard_cpp_exception", 2);
        fprintf(stderr, "[guard] key context: unknown C++ exception\n");
        fflush(stderr);
    }

    g_recovery_valid = false;
    sigaction(SIGABRT, &old_sa, nullptr);
    return result;
}

extern "C" int aml_lib_login_guarded(const char *username, const char *password)
{
    int result = -1;

    g_recovery_valid = true;
    if (sigsetjmp(g_recovery_jmp, 1) != 0) {
        g_recovery_valid = false;
        mygo_native_diagnostic("guard_abort", SIGABRT);
        fprintf(stderr, "[guard] drm_lib_login: exception escaped\n");
        fflush(stderr);
        return -1;
    }

    try {
        result = drm_lib_login(username, password);
    } catch (const std::exception &e) {
        mygo_native_diagnostic("guard_cpp_exception", 1);
        fprintf(stderr, "[guard] drm_lib_login exception: %s\n", e.what());
        fflush(stderr);
    } catch (...) {
        mygo_native_diagnostic("guard_cpp_exception", 2);
        fprintf(stderr, "[guard] drm_lib_login: unknown C++ exception\n");
        fflush(stderr);
    }

    g_recovery_valid = false;
    return result;
}

static int preflight_guarded(const drm_lib_config_t *cfg, bool run_auth)
{
    int result = -1;
    g_recovery_valid = true;
    if (sigsetjmp(g_recovery_jmp, 1) != 0) {
        g_recovery_valid = false;
        mygo_native_diagnostic("guard_abort", SIGABRT);
        drm_lib_abort_init();
        return -1;
    }
    try {
        result = run_auth ? drm_lib_probe_auth(cfg) : drm_lib_prepare(cfg);
    } catch (...) {
        mygo_native_diagnostic("guard_cpp_exception", 2);
        drm_lib_abort_init();
    }
    g_recovery_valid = false;
    return result;
}

extern "C" int aml_lib_prepare_guarded(const drm_lib_config_t *cfg)
{
    return preflight_guarded(cfg, false);
}
extern "C" int aml_lib_auth_probe_guarded(const drm_lib_config_t *cfg)
{
    return preflight_guarded(cfg, true);
}

extern "C" int aml_lib_init_guarded(const drm_lib_config_t *cfg)
{
    int result = -1;

    g_recovery_valid = true;
    if (sigsetjmp(g_recovery_jmp, 1) != 0) {
        g_recovery_valid = false;
        mygo_native_diagnostic("guard_abort", SIGABRT);
        fprintf(stderr, "[guard] drm_lib_init: SVError escaped\n");
        fflush(stderr);
        drm_lib_abort_init();
        return -1;
    }

    try {
        result = drm_lib_init(cfg);
    } catch (const std::exception &e) {
        mygo_native_diagnostic("guard_cpp_exception", 1);
        fprintf(stderr, "[guard] drm_lib_init exception: %s\n", e.what());
        fflush(stderr);
        drm_lib_abort_init();
    } catch (...) {
        mygo_native_diagnostic("guard_cpp_exception", 2);
        fprintf(stderr, "[guard] drm_lib_init: unknown C++ exception\n");
        fflush(stderr);
        drm_lib_abort_init();
    }

    g_recovery_valid = false;
    return result;
}
#else

static int preflight_guarded(const drm_lib_config_t *cfg, bool run_auth)
{
    try {
        return run_auth ? drm_lib_probe_auth(cfg) : drm_lib_prepare(cfg);
    } catch (...) {
        mygo_native_diagnostic("guard_cpp_exception", 2);
        drm_lib_abort_init();
    }
    return -1;
}

/* ── Windows recovery points ───────────────────────────────────────────────
 *
 * When a playback lease rotates, every content-key context goes stale and the
 * guest reports it the only way bionic can: libc++'s terminate handler prints
 * "terminating with uncaught exception of type SVError: Invalid CKC error" and
 * calls abort().  In this port the guest's abort() is libhybris's hook-table
 * entry (libhybris-core), which forwards to the host — so the hook table is
 * where the recovery point is installed (windows_hook_table.c,
 * hybris_set_guest_abort_hook).
 *
 * It cannot be the CRT's SIGABRT handler, for a measured reason: the CRT marks
 * a signal as "being handled" until its handler *returns*, so a handler that
 * longjmps away makes every later abort() in the process skip the handler and
 * take the fastfail path (0xC0000409) with no message.  native/x64/
 * abort_recovery_tests.cpp reproduces exactly that; the global abort hook
 * replaces it and is stateless, so it works for the second rotation and every
 * one after it.
 *
 * The jump itself is GCC's __builtin_setjmp/__builtin_longjmp: rbp/rsp/rip, no
 * unwind tables touched, and GCC knows it returns twice so live values are
 * spilled around it.  MSVCRT's longjmp() cannot be used — it unwinds with
 * RtlUnwindEx and dies at the first guest frame, because the Android ELF images
 * carry no PE pdata (abort_recovery_tests.cpp --mode=msvcrt shows this).  The
 * builtin saves no XMM registers: XMM6-15 are callee-saved under the Windows
 * ABI but caller-saved under the SysV ABI the guest follows, so guest calls can
 * clobber them on the normal return path as well — a pre-existing property of
 * this port, recorded here rather than hidden.
 *
 * After the jump each recovery point releases the FairPlay call lock the jump
 * skipped (the mutex records its owner in drm_lib.c), asks for a lease refresh,
 * and reports failure.  The server answers 503 and retries the call once the
 * refresh finished, so a rotation looks like one slow request.
 *
 * A thread with no armed recovery point still dies — the documented
 * supervisor-restart fallback for a guest call that cannot be abandoned.
 */
extern "C" void fp_call_release_after_abort(void);
extern "C" void drm_lib_schedule_recovery(int code);
extern "C" void refresh_decrypt_ctx(void);

static thread_local void *g_recovery_jmp[5];
static thread_local volatile int g_recovery_valid;

/* Runs on the aborting guest thread with the guest frames still on the stack. */
static void win_guest_abort(void)
{
    if (g_recovery_valid) {
        g_recovery_valid = 0;
        fprintf(stderr, "[guard] guest abort() intercepted; recovering via __builtin_longjmp\n");
        fflush(stderr);
        __builtin_longjmp(g_recovery_jmp, 1);
    }
    fprintf(stderr, "[guard] guest abort() with no recovery point — letting it crash\n");
    fflush(stderr);
    abort();
}

/* Install once, per process.  libhybris-core is loaded by hybris_backend_init()
 * before any guest call can abort, so looking it up by name is enough. */
static void install_guest_abort_hook(void)
{
    static volatile LONG installed = 0;
    if (installed == 2) return;
    if (InterlockedCompareExchange(&installed, 1, 0) != 0) {
        while (installed == 1) Sleep(0);
        return;
    }
    HMODULE core = GetModuleHandleA("libhybris-core.dll");
    if (!core) core = LoadLibraryA("libhybris-core.dll");
    void (*setter)(void (*)(void)) = nullptr;
    if (core) {
        setter = (void (*)(void (*)(void)))GetProcAddress(core, "hybris_set_guest_abort_hook");
    }
    if (setter) {
        setter(win_guest_abort);
        installed = 2;
    } else {
        installed = 0;
        fprintf(stderr, "[guard] cannot install the guest abort hook (libhybris-core not reachable)\n");
        fflush(stderr);
    }
}

/* Set whenever an abort was caught, i.e. a guest call just failed because its
 * context was stale: the server consumes it to decide whether a retry after the
 * refresh is worth attempting.  Deliberately a plain flag rather than a poll of
 * the recovery state — the state flips a moment after the abort, and polling it
 * from every guest call would add latency to the calls that succeeded. */
static volatile LONG g_recovery_pending;

extern "C" int aml_recovery_pending_take(void)
{
    return InterlockedExchange(&g_recovery_pending, 0) != 0 ? 1 : 0;
}

/* Throttled: a client repeating a bad key URI must not turn into a stream of
 * lease reacquisitions against Apple.  At most one request per 30 s. */
static void schedule_recovery_throttled()
{
    InterlockedExchange(&g_recovery_pending, 1);
    static volatile LONG last_tick = 0;
    const LONG now = (LONG)GetTickCount64();
    const LONG prev = InterlockedCompareExchange(&last_tick, now, 0);
    if (prev != 0 && (LONG)(now - prev) < 30000) {
        fprintf(stderr, "[guard] lease recovery already requested %ld s ago; not repeating\n",
                (long)((now - prev) / 1000));
        return;
    }
    if (prev != 0) InterlockedExchange(&last_tick, now);
    drm_lib_schedule_recovery(-1);
}

static void recover_after_abort(const char *what)
{
    mygo_native_diagnostic("guard_abort", SIGABRT);
    fp_call_release_after_abort();
    fprintf(stderr, "[guard] %s: SVError escaped (stale key context), scheduling lease recovery\n", what);
    fflush(stderr);
    schedule_recovery_throttled();
}

extern "C" void *aml_open_kd_ctx_guarded(const char *adam, const char *uri)
{
    install_guest_abort_hook();
    if (__builtin_setjmp(g_recovery_jmp) != 0) {
        recover_after_abort("key context");
        return nullptr;
    }
    g_recovery_valid = 1;
    void *result = nullptr;
    try {
        result = drm_lib_open_kd_ctx(adam, uri);
    } catch (const std::exception &e) {
        mygo_native_diagnostic("guard_cpp_exception", 1);
        fprintf(stderr, "[guard] key context exception: %s\n", e.what());
    } catch (...) {
        mygo_native_diagnostic("guard_cpp_exception", 2);
        fprintf(stderr, "[guard] key context: unknown C++ exception\n");
    }
    g_recovery_valid = 0;
    return result;
}

extern "C" int aml_key_capture_guarded(const char *adam, const char *uri,
                                       drm_key_capture_t *out)
{
    install_guest_abort_hook();
    if (__builtin_setjmp(g_recovery_jmp) != 0) {
        recover_after_abort("key capture");
        return -1;
    }
    g_recovery_valid = 1;
    int result = -1;
    try {
        result = drm_lib_get_key_capture(adam, uri, out);
    } catch (const std::exception &e) {
        mygo_native_diagnostic("guard_cpp_exception", 1);
        fprintf(stderr, "[guard] key capture exception: %s\n", e.what());
    } catch (...) {
        mygo_native_diagnostic("guard_cpp_exception", 2);
        fprintf(stderr, "[guard] key capture: unknown C++ exception\n");
    }
    g_recovery_valid = 0;
    return result;
}

extern "C" int aml_decrypt_sample_guarded(const char *adam, const char *uri,
                                          uint8_t *sample, uint32_t size)
{
    install_guest_abort_hook();
    if (__builtin_setjmp(g_recovery_jmp) != 0) {
        recover_after_abort("decrypt");
        return -1;
    }
    g_recovery_valid = 1;
    int result = -1;
    try {
        result = drm_lib_decrypt_sample(adam, uri, sample, size);
    } catch (const std::exception &e) {
        mygo_native_diagnostic("guard_cpp_exception", 1);
        fprintf(stderr, "[guard] decrypt exception: %s\n", e.what());
    } catch (...) {
        mygo_native_diagnostic("guard_cpp_exception", 2);
        fprintf(stderr, "[guard] decrypt: unknown C++ exception\n");
    }
    g_recovery_valid = 0;
    return result;
}

extern "C" char *aml_get_m3u8_guarded(uint64_t adam_id)
{
    install_guest_abort_hook();
    if (__builtin_setjmp(g_recovery_jmp) != 0) {
        /* drm_lib_get_m3u8 goes through the lease manager, not g_fp_call_mutex,
         * so there is no lock to release here. */
        mygo_native_diagnostic("guard_abort", SIGABRT);
        fprintf(stderr, "[guard] m3u8: SVError escaped (stale lease context), scheduling "
                        "lease recovery\n");
        fflush(stderr);
        schedule_recovery_throttled();
        return nullptr;
    }
    g_recovery_valid = 1;
    char *result = nullptr;
    try {
        result = drm_lib_get_m3u8(adam_id);
    } catch (const std::exception &e) {
        mygo_native_diagnostic("guard_cpp_exception", 1);
        fprintf(stderr, "[guard] m3u8 exception: %s\n", e.what());
    } catch (...) {
        mygo_native_diagnostic("guard_cpp_exception", 2);
        fprintf(stderr, "[guard] m3u8: unknown C++ exception\n");
    }
    g_recovery_valid = 0;
    return result;
}

extern "C" int aml_get_m3u8_with_sinfs_guarded(uint64_t adam_id, drm_m3u8_result_t *out)
{
    install_guest_abort_hook();
    if (__builtin_setjmp(g_recovery_jmp) != 0) {
        mygo_native_diagnostic("guard_abort", SIGABRT);
        fprintf(stderr, "[guard] m3u8_with_sinfs: SVError escaped (stale lease context), scheduling "
                        "lease recovery\n");
        fflush(stderr);
        schedule_recovery_throttled();
        return -1;
    }
    g_recovery_valid = 1;
    int result = -1;
    try {
        result = drm_lib_get_m3u8_with_sinfs(adam_id, out);
    } catch (const std::exception &e) {
        mygo_native_diagnostic("guard_cpp_exception", 1);
        fprintf(stderr, "[guard] m3u8_with_sinfs exception: %s\n", e.what());
        result = -1;
    } catch (...) {
        mygo_native_diagnostic("guard_cpp_exception", 2);
        fprintf(stderr, "[guard] m3u8_with_sinfs: unknown C++ exception\n");
        result = -1;
    }
    g_recovery_valid = 0;
    return result;
}

extern "C" char *aml_refresh_account_guarded(void)
{
    install_guest_abort_hook();
    if (__builtin_setjmp(g_recovery_jmp) != 0) {
        mygo_native_diagnostic("guard_abort", SIGABRT);
        fprintf(stderr, "[guard] token refresh: SVError escaped\n");
        fflush(stderr);
        return nullptr;
    }
    g_recovery_valid = 1;
    char *result = nullptr;
    try {
        result = drm_lib_refresh_account();
    } catch (const std::exception &e) {
        mygo_native_diagnostic("guard_cpp_exception", 1);
        fprintf(stderr, "[guard] token refresh exception: %s\n", e.what());
    } catch (...) {
        mygo_native_diagnostic("guard_cpp_exception", 2);
        fprintf(stderr, "[guard] token refresh: unknown C++ exception\n");
    }
    g_recovery_valid = 0;
    return result;
}

/* The recovery worker's own refresh requests a lease from the network, so it can
 * abort too; without a recovery point that kills the worker thread. */
extern "C" int aml_recover_refresh_guarded(void)
{
    install_guest_abort_hook();
    if (__builtin_setjmp(g_recovery_jmp) != 0) {
        mygo_native_diagnostic("guard_abort", SIGABRT);
        fp_call_release_after_abort();
        fprintf(stderr, "[guard] lease refresh: SVError escaped\n");
        fflush(stderr);
        return -1;
    }
    g_recovery_valid = 1;
    try {
        refresh_decrypt_ctx();
    } catch (const std::exception &e) {
        mygo_native_diagnostic("guard_cpp_exception", 1);
        fprintf(stderr, "[guard] lease refresh exception: %s\n", e.what());
    } catch (...) {
        mygo_native_diagnostic("guard_cpp_exception", 2);
        fprintf(stderr, "[guard] lease refresh: unknown C++ exception\n");
    }
    g_recovery_valid = 0;
    return 0;
}

extern "C" int aml_lib_login_guarded(const char *username, const char *password)
{
    try {
        return drm_lib_login(username, password);
    } catch (const std::exception &e) {
        mygo_native_diagnostic("guard_cpp_exception", 1);
        fprintf(stderr, "[guard] drm_lib_login exception: %s\n", e.what());
    } catch (...) {
        mygo_native_diagnostic("guard_cpp_exception", 2);
        fprintf(stderr, "[guard] drm_lib_login: unknown C++ exception\n");
    }
    return -1;
}

extern "C" int aml_lib_prepare_guarded(const drm_lib_config_t *cfg)
{
    return preflight_guarded(cfg, false);
}
extern "C" int aml_lib_auth_probe_guarded(const drm_lib_config_t *cfg)
{
    return preflight_guarded(cfg, true);
}

extern "C" int aml_lib_init_guarded(const drm_lib_config_t *cfg)
{
    install_guest_abort_hook();
    try {
        return drm_lib_init(cfg);
    } catch (const std::exception &e) {
        mygo_native_diagnostic("guard_cpp_exception", 1);
        fprintf(stderr, "[guard] drm_lib_init exception: %s\n", e.what());
        drm_lib_abort_init();
    } catch (...) {
        mygo_native_diagnostic("guard_cpp_exception", 2);
        fprintf(stderr, "[guard] drm_lib_init: unknown C++ exception\n");
        drm_lib_abort_init();
    }
    return -1;
}
#endif
