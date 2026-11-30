/* cond_trace.c -- LD_PRELOAD trace of the glibc synchronization primitives
 * that libhybris' pthread hooks forward to.
 *
 * The Android libraries store bionic pthread objects inline (bionic's static
 * initializers are all-zero), so libhybris translates each call into a
 * malloc'd glibc object stored in the object's first 8 bytes.  Wrapping the
 * *glibc* side shows the real objects: which thread waits on which condition
 * variable with which mutex, and whether a signal ever targets that same
 * object.  `guest=` is the return address one frame above the wrapper, i.e. the
 * caller inside libhybris-core; the guest call site is one frame above that and
 * shows up in the stack dumps instead.
 *
 * Everything is written with write(2) on a stack buffer: stdio locks would
 * recurse into this very wrapper.
 *
 * Build: cc -shared -fPIC -O1 -fno-omit-frame-pointer -o cond_trace.so cond_trace.c -ldl
 * Use:   LD_PRELOAD=$PWD/cond_trace.so ./native-lite-server ...
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static int (*real_mutex_lock)(pthread_mutex_t *);
static int (*real_mutex_unlock)(pthread_mutex_t *);
static int (*real_cond_wait)(pthread_cond_t *, pthread_mutex_t *);
static int (*real_cond_timedwait)(pthread_cond_t *, pthread_mutex_t *,
                                  const struct timespec *);
static int (*real_cond_signal)(pthread_cond_t *);
static int (*real_cond_broadcast)(pthread_cond_t *);

static __thread int g_busy;
static long g_count;

__attribute__((constructor)) static void resolve_reals(void)
{
    real_mutex_lock = (int (*)(pthread_mutex_t *))dlsym(RTLD_NEXT, "pthread_mutex_lock");
    real_mutex_unlock = (int (*)(pthread_mutex_t *))dlsym(RTLD_NEXT, "pthread_mutex_unlock");
    real_cond_wait = (int (*)(pthread_cond_t *, pthread_mutex_t *))dlsym(RTLD_NEXT, "pthread_cond_wait");
    real_cond_timedwait = (int (*)(pthread_cond_t *, pthread_mutex_t *,
                                   const struct timespec *))dlsym(RTLD_NEXT, "pthread_cond_timedwait");
    real_cond_signal = (int (*)(pthread_cond_t *))dlsym(RTLD_NEXT, "pthread_cond_signal");
    real_cond_broadcast = (int (*)(pthread_cond_t *))dlsym(RTLD_NEXT, "pthread_cond_broadcast");
}

static unsigned long long now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (unsigned long long)ts.tv_sec * 1000000000ULL + (unsigned long long)ts.tv_nsec;
}

static void emit(const char *what, const void *a, const void *b, const void *c,
                 void *caller)
{
    if (g_busy) return;
    g_busy = 1;
    if (__sync_add_and_fetch(&g_count, 1) < 400000) {
        char buf[256];
        int n = snprintf(buf, sizeof(buf),
                         "[ct] %llu t%ld %-7s a=%p b=%p c=%p hook=%p\n",
                         now_ns(), (long)syscall(SYS_gettid), what, a, b, c, caller);
        if (n > 0) (void)!write(2, buf, (size_t)n);
    }
    g_busy = 0;
}

int pthread_mutex_lock(pthread_mutex_t *m)
{
    emit("lock", m, NULL, NULL, __builtin_return_address(0));
    return real_mutex_lock(m);
}

int pthread_mutex_unlock(pthread_mutex_t *m)
{
    emit("unlock", m, NULL, NULL, __builtin_return_address(0));
    return real_mutex_unlock(m);
}

int pthread_cond_wait(pthread_cond_t *c, pthread_mutex_t *m)
{
    emit("await", c, m, NULL, __builtin_return_address(0));
    int rc = real_cond_wait(c, m);
    emit("awoke", c, m, (void *)(long)rc, __builtin_return_address(0));
    return rc;
}

int pthread_cond_timedwait(pthread_cond_t *c, pthread_mutex_t *m,
                           const struct timespec *ts)
{
    emit("tawait", c, m, ts, __builtin_return_address(0));
    int rc = real_cond_timedwait(c, m, ts);
    emit("tawoke", c, m, (void *)(long)rc, __builtin_return_address(0));
    return rc;
}

int pthread_cond_signal(pthread_cond_t *c)
{
    emit("signal", c, NULL, NULL, __builtin_return_address(0));
    return real_cond_signal(c);
}

int pthread_cond_broadcast(pthread_cond_t *c)
{
    emit("bcast", c, NULL, NULL, __builtin_return_address(0));
    return real_cond_broadcast(c);
}
