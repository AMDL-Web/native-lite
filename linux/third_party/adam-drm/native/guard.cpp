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
#include <ctime>
#include <exception>
#include <pthread.h>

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

/* Lease reacquisition (the recovery worker's refresh_decrypt_ctx()) is the
 * other place Apple code can throw with no recovery point: it requests a new
 * playback lease from the network.  Arm the guard there as well. */
extern "C" void refresh_decrypt_ctx(void);

extern "C" int aml_recover_refresh_guarded(void)
{
    struct sigaction sa{}, old_sa{};
    sa.sa_handler = sigabrt_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_NODEFER;
    sigaction(SIGABRT, &sa, &old_sa);

    g_recovery_valid = true;
    if (sigsetjmp(g_recovery_jmp, 1) != 0) {
        g_recovery_valid = false;
        mygo_native_diagnostic("guard_abort", SIGABRT);
        fprintf(stderr, "[guard] lease refresh: SVError escaped\n");
        fflush(stderr);
        sigaction(SIGABRT, &old_sa, nullptr);
        return -1;
    }
    try {
        refresh_decrypt_ctx();
    } catch (const std::exception &e) {
        mygo_native_diagnostic("guard_cpp_exception", 1);
        fprintf(stderr, "[guard] lease refresh exception: %s\n", e.what());
        fflush(stderr);
    } catch (...) {
        mygo_native_diagnostic("guard_cpp_exception", 2);
        fprintf(stderr, "[guard] lease refresh: unknown C++ exception\n");
        fflush(stderr);
    }
    g_recovery_valid = false;
    sigaction(SIGABRT, &old_sa, nullptr);
    return 0;
}

/* Decrypt and key capture run Apple code that throws SVError when its key
 * context has gone stale (a new lease invalidates every content key context).
 * Without a recovery point that exception reaches the bionic terminate handler
 * and aborts the whole process — observed after ~11 minutes of continuous
 * /key traffic on Linux, on the first request after the
 * playback lease rotated.  Both entry points therefore arm the same SIGABRT
 * recovery point as aml_open_kd_ctx_guarded, and report failure instead of
 * dying.  The failing call is serialised by g_fp_call_mutex in drm_lib.c; a
 * siglongjmp skips its unlock, so the guard releases it on the recovery path
 * (the mutex is held by this thread: drm_lib takes it before touching Apple
 * code). */
extern pthread_mutex_t g_fp_call_mutex;
extern "C" void drm_lib_schedule_recovery(int code);

/* A stale key context is the only condition that needs a lease refresh, but the
 * guard cannot read the SVError message (bionic prints it itself).  Throttle the
 * request instead, so a client that repeats a bad key URI cannot turn into a
 * stream of lease reacquisitions against Apple. */
static void schedule_recovery_throttled()
{
    static time_t last_request = 0;
    time_t now = time(nullptr);
    if (last_request != 0 && now - last_request < 30)
        return;
    last_request = now;
    drm_lib_schedule_recovery(-1);
}

static void unlock_after_recovery()
{
    /* drm_lib takes g_fp_call_mutex before any Apple call, and only the thread
     * inside the call can reach this recovery point, so this thread owns it.
     * siglongjmp skipped the matching unlock; release it here or every later
     * FairPlay call would block forever. */
    pthread_mutex_unlock(&g_fp_call_mutex);
}

extern "C" int aml_decrypt_sample_guarded(const char *adam, const char *uri,
                                          uint8_t *sample, uint32_t size)
{
    struct sigaction sa{}, old_sa{};
    sa.sa_handler = sigabrt_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_NODEFER;
    sigaction(SIGABRT, &sa, &old_sa);

    int result = -1;
    g_recovery_valid = true;
    if (sigsetjmp(g_recovery_jmp, 1) != 0) {
        g_recovery_valid = false;
        mygo_native_diagnostic("guard_abort", SIGABRT);
        unlock_after_recovery();
        fprintf(stderr, "[guard] decrypt: SVError escaped (stale key context), scheduling "
                        "lease recovery\n");
        fflush(stderr);
        schedule_recovery_throttled();
        sigaction(SIGABRT, &old_sa, nullptr);
        return -1;
    }
    try {
        result = drm_lib_decrypt_sample(adam, uri, sample, size);
    } catch (const std::exception &e) {
        mygo_native_diagnostic("guard_cpp_exception", 1);
        fprintf(stderr, "[guard] decrypt exception: %s\n", e.what());
        fflush(stderr);
        result = -1;
    } catch (...) {
        mygo_native_diagnostic("guard_cpp_exception", 2);
        fprintf(stderr, "[guard] decrypt: unknown C++ exception\n");
        fflush(stderr);
        result = -1;
    }
    g_recovery_valid = false;
    sigaction(SIGABRT, &old_sa, nullptr);
    return result;
}

extern "C" char *aml_get_m3u8_guarded(uint64_t adam_id)
{
    struct sigaction sa{}, old_sa{};
    sa.sa_handler = sigabrt_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_NODEFER;
    sigaction(SIGABRT, &sa, &old_sa);

    char *result = nullptr;
    g_recovery_valid = true;
    if (sigsetjmp(g_recovery_jmp, 1) != 0) {
        g_recovery_valid = false;
        mygo_native_diagnostic("guard_abort", SIGABRT);
        /* drm_lib_get_m3u8 does not take g_fp_call_mutex (it goes through the
         * lease manager directly), so there is nothing to release here. */
        fprintf(stderr, "[guard] m3u8: SVError escaped (stale lease context), scheduling "
                        "lease recovery\n");
        fflush(stderr);
        schedule_recovery_throttled();
        sigaction(SIGABRT, &old_sa, nullptr);
        return nullptr;
    }
    try {
        result = drm_lib_get_m3u8(adam_id);
    } catch (const std::exception &e) {
        mygo_native_diagnostic("guard_cpp_exception", 1);
        fprintf(stderr, "[guard] m3u8 exception: %s\n", e.what());
        fflush(stderr);
    } catch (...) {
        mygo_native_diagnostic("guard_cpp_exception", 2);
        fprintf(stderr, "[guard] m3u8: unknown C++ exception\n");
        fflush(stderr);
    }
    g_recovery_valid = false;
    sigaction(SIGABRT, &old_sa, nullptr);
    return result;
}

extern "C" int aml_get_m3u8_with_sinfs_guarded(uint64_t adam_id, drm_m3u8_result_t *out)
{
    struct sigaction sa{}, old_sa{};
    sa.sa_handler = sigabrt_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_NODEFER;
    sigaction(SIGABRT, &sa, &old_sa);

    int result = -1;
    g_recovery_valid = true;
    if (sigsetjmp(g_recovery_jmp, 1) != 0) {
        g_recovery_valid = false;
        mygo_native_diagnostic("guard_abort", SIGABRT);
        fprintf(stderr, "[guard] m3u8_with_sinfs: SVError escaped (stale lease context), scheduling "
                        "lease recovery\n");
        fflush(stderr);
        schedule_recovery_throttled();
        sigaction(SIGABRT, &old_sa, nullptr);
        return -1;
    }
    try {
        result = drm_lib_get_m3u8_with_sinfs(adam_id, out);
    } catch (const std::exception &e) {
        mygo_native_diagnostic("guard_cpp_exception", 1);
        fprintf(stderr, "[guard] m3u8_with_sinfs exception: %s\n", e.what());
        fflush(stderr);
        result = -1;
    } catch (...) {
        mygo_native_diagnostic("guard_cpp_exception", 2);
        fprintf(stderr, "[guard] m3u8_with_sinfs: unknown C++ exception\n");
        fflush(stderr);
        result = -1;
    }
    g_recovery_valid = false;
    sigaction(SIGABRT, &old_sa, nullptr);
    return result;
}

extern "C" char *aml_refresh_account_guarded(void)
{
    struct sigaction sa{}, old_sa{};
    sa.sa_handler = sigabrt_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_NODEFER;
    sigaction(SIGABRT, &sa, &old_sa);

    char *result = nullptr;
    g_recovery_valid = true;
    if (sigsetjmp(g_recovery_jmp, 1) != 0) {
        g_recovery_valid = false;
        mygo_native_diagnostic("guard_abort", SIGABRT);
        fprintf(stderr, "[guard] token refresh: SVError escaped\n");
        fflush(stderr);
        sigaction(SIGABRT, &old_sa, nullptr);
        return nullptr;
    }
    try {
        result = drm_lib_refresh_account();
    } catch (const std::exception &e) {
        mygo_native_diagnostic("guard_cpp_exception", 1);
        fprintf(stderr, "[guard] token refresh exception: %s\n", e.what());
        fflush(stderr);
    } catch (...) {
        mygo_native_diagnostic("guard_cpp_exception", 2);
        fprintf(stderr, "[guard] token refresh: unknown C++ exception\n");
        fflush(stderr);
    }
    g_recovery_valid = false;
    sigaction(SIGABRT, &old_sa, nullptr);
    return result;
}

extern "C" int aml_key_capture_guarded(const char *adam, const char *uri,
                                       drm_key_capture_t *out)
{
    struct sigaction sa{}, old_sa{};
    sa.sa_handler = sigabrt_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_NODEFER;
    sigaction(SIGABRT, &sa, &old_sa);

    int result = -1;
    g_recovery_valid = true;
    if (sigsetjmp(g_recovery_jmp, 1) != 0) {
        g_recovery_valid = false;
        mygo_native_diagnostic("guard_abort", SIGABRT);
        unlock_after_recovery();
        fprintf(stderr, "[guard] key capture: SVError escaped (stale key context), scheduling "
                        "lease recovery\n");
        fflush(stderr);
        schedule_recovery_throttled();
        sigaction(SIGABRT, &old_sa, nullptr);
        return -1;
    }
    try {
        result = drm_lib_get_key_capture(adam, uri, out);
    } catch (const std::exception &e) {
        mygo_native_diagnostic("guard_cpp_exception", 1);
        fprintf(stderr, "[guard] key capture exception: %s\n", e.what());
        fflush(stderr);
        result = -1;
    } catch (...) {
        mygo_native_diagnostic("guard_cpp_exception", 2);
        fprintf(stderr, "[guard] key capture: unknown C++ exception\n");
        fflush(stderr);
        result = -1;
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

/* MinGW has the C signal API but not POSIX sigaction/sigsetjmp.  Keep the
 * exception barrier available on Windows; abort recovery is intentionally not
 * emulated because longjmp from a Windows signal handler is not reliable
 * across the Android ELF guest stack. */
extern "C" void *aml_open_kd_ctx_guarded(const char *adam, const char *uri)
{
    try {
        return drm_lib_open_kd_ctx(adam, uri);
    } catch (const std::exception &e) {
        mygo_native_diagnostic("guard_cpp_exception", 1);
        fprintf(stderr, "[guard] key context exception: %s\n", e.what());
    } catch (...) {
        mygo_native_diagnostic("guard_cpp_exception", 2);
        fprintf(stderr, "[guard] key context: unknown C++ exception\n");
    }
    return nullptr;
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
