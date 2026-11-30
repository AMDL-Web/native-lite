/* guest_sync_fixture.c -- bionic synchronization-object fixture.
 *
 * Compiled as an ordinary x86-64 ELF shared object and loaded through
 * libhybris' Android linker, so its undefined `pthread_*` symbols resolve to
 * the libhybris hooks exactly like the Apple libraries' calls do.  On the guest
 * side a bionic pthread_mutex_t/pthread_cond_t is an inline, trivially
 * initialized struct: a static initializer is all zeroes and no
 * pthread_mutex_init/pthread_cond_init call ever runs.
 *
 * libhybris translates such an object on first use by allocating a glibc object
 * and storing its address in the bionic object's first word.  If that install is
 * not atomic, two threads meeting a fresh object each install their own glibc
 * object; the threads then protect different mutexes (counter undercount) or
 * wait on a condition variable nobody signals (lost wakeup).  These two entry
 * points make that visible without a debugger:
 *
 *   fixture_mutex_counter(threads, iterations)
 *       -> must equal threads * iterations
 *   fixture_cond_handoff(rounds, timeout_ms)
 *       -> number of handoffs; < rounds means a wakeup was lost and the
 *          remaining rounds timed out instead of hanging the test
 *
 * The host driver (guest_sync_fixture_harness.cpp) prints the numbers, so this
 * file stays free of libc I/O that would perturb the timing.
 */
#include <pthread.h>
#include <string.h>

/* LP64 bionic sizes: pthread_mutex_t is 40 bytes, pthread_cond_t is 48. */
typedef struct { long __opaque[5]; } fixture_mutex_t;
typedef struct { long __opaque[6]; } fixture_cond_t;

#define MAX_THREADS 16

static fixture_mutex_t g_mutex;
static fixture_cond_t g_cond;
static fixture_mutex_t g_cond_mutex;
static long g_counter;
static long g_iterations;
static long g_ready;

static void *mutex_body(void *unused)
{
    (void)unused;
    while (!__atomic_load_n(&g_ready, __ATOMIC_ACQUIRE)) {
    }
    for (long i = 0; i < g_iterations; i++) {
        pthread_mutex_lock((pthread_mutex_t *)&g_mutex);
        g_counter++;
        pthread_mutex_unlock((pthread_mutex_t *)&g_mutex);
    }
    return 0;
}

long fixture_mutex_counter(int threads, int iterations)
{
    if (threads < 1 || threads > MAX_THREADS) return -1;
    pthread_t ids[MAX_THREADS];
    memset(&g_mutex, 0, sizeof(g_mutex)); /* bionic static initializer */
    g_counter = 0;
    g_iterations = iterations;
    __atomic_store_n(&g_ready, 0, __ATOMIC_RELEASE);
    for (int i = 0; i < threads; i++) {
        if (pthread_create(&ids[i], 0, mutex_body, 0) != 0) return -2;
    }
    __atomic_store_n(&g_ready, 1, __ATOMIC_RELEASE);
    for (int i = 0; i < threads; i++) pthread_join(ids[i], 0);
    return g_counter;
}

typedef struct {
    long rounds;
    long timeout_ms;
    long done;
    long timeouts;
} handoff_state;

/* The host supplies CLOCK_REALTIME: libhybris does not expose clock_gettime to
 * guest libraries (it is not in the hook table), and the guest must use the same
 * clock as glibc's pthread_cond_timedwait. */
static long long (*g_clock_ns)(void);

void fixture_set_clock_ns(long long (*fn)(void))
{
    g_clock_ns = fn;
}

static void make_deadline(struct timespec *ts, long timeout_ms)
{
    long long ns = g_clock_ns ? g_clock_ns() : 0;
    ts->tv_sec = (long)(ns / 1000000000LL) + timeout_ms / 1000;
    ts->tv_nsec = (long)(ns % 1000000000LL) + (timeout_ms % 1000) * 1000000L;
    if (ts->tv_nsec >= 1000000000L) {
        ts->tv_sec++;
        ts->tv_nsec -= 1000000000L;
    }
}

/* One producer, one consumer, alternating through a fresh zeroed
 * condition variable with a bounded wait: a lost wakeup turns into a timeout
 * that the caller can count instead of a hang. */
static handoff_state g_handoff;
static long g_pending;
static long g_consumer_ready;

static void *producer_body(void *unused)
{
    (void)unused;
    while (!__atomic_load_n(&g_consumer_ready, __ATOMIC_ACQUIRE)) {
    }
    for (long i = 0; i < g_handoff.rounds; i++) {
        pthread_mutex_lock((pthread_mutex_t *)&g_cond_mutex);
        while (g_pending != 0) {
            struct timespec ts;
            make_deadline(&ts, g_handoff.timeout_ms);
            if (pthread_cond_timedwait((pthread_cond_t *)&g_cond,
                                       (pthread_mutex_t *)&g_cond_mutex, &ts) != 0) {
                g_handoff.timeouts++;
            }
        }
        g_pending = 1;
        __atomic_add_fetch(&g_handoff.done, 1, __ATOMIC_RELAXED);
        pthread_cond_signal((pthread_cond_t *)&g_cond);
        pthread_mutex_unlock((pthread_mutex_t *)&g_cond_mutex);
    }
    return 0;
}

long fixture_cond_handoff(long rounds, long timeout_ms, long *timeouts_out)
{
    pthread_t producer;
    memset(&g_cond, 0, sizeof(g_cond));
    memset(&g_cond_mutex, 0, sizeof(g_cond_mutex));
    g_pending = 0;
    g_handoff.rounds = rounds;
    g_handoff.timeout_ms = timeout_ms;
    g_handoff.done = 0;
    g_handoff.timeouts = 0;
    __atomic_store_n(&g_consumer_ready, 0, __ATOMIC_RELEASE);
    if (pthread_create(&producer, 0, producer_body, 0) != 0) return -2;
    __atomic_store_n(&g_consumer_ready, 1, __ATOMIC_RELEASE);

    for (long i = 0; i < rounds; i++) {
        pthread_mutex_lock((pthread_mutex_t *)&g_cond_mutex);
        while (g_pending == 0) {
            struct timespec ts;
            make_deadline(&ts, timeout_ms);
            if (pthread_cond_timedwait((pthread_cond_t *)&g_cond,
                                       (pthread_mutex_t *)&g_cond_mutex, &ts) != 0) {
                g_handoff.timeouts++;
            }
        }
        g_pending = 0;
        pthread_cond_signal((pthread_cond_t *)&g_cond);
        pthread_mutex_unlock((pthread_mutex_t *)&g_cond_mutex);
    }
    pthread_join(producer, 0);
    if (timeouts_out) *timeouts_out = g_handoff.timeouts;
    return g_handoff.done;
}
