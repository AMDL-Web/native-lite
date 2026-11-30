// guest_sync_fixture_harness.cpp -- host driver for the bionic sync fixture.
//
// Loads linux/fixtures/guest_sync_fixture.c (built as a guest ELF shared
// object) through libhybris' Android linker, so its pthread_* calls go through
// the libhybris hooks exactly like the Apple libraries do, then runs the two
// fixture entry points and prints only numbers:
//
//   mutex   N threads x M lock/increment/unlock on one all-zero bionic mutex
//           must add up to N*M; a smaller result means two threads ended up
//           holding different glibc mutexes.
//   cond    producer/consumer handoff through an all-zero bionic condition
//           variable with a bounded wait; any timeout means a wakeup was lost.
//
// usage: guest-sync-fixture-harness RUNTIME_DIR [threads] [iterations]
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <string>
#include <unistd.h>
#include <time.h>

typedef int (*backend_init_fn)(const char *, const char *, const char *);
typedef void *(*aml_dlopen_fn)(const char *, int);
typedef void *(*aml_dlsym_fn)(void *, const char *);
typedef long (*mutex_fn)(int, int);
typedef long (*cond_fn)(long, long, long *);
typedef long (*counter_fn)(void);
typedef void (*reset_fn)(void);
typedef void (*set_clock_fn)(long long (*)(void));

static void *sym(void *lib, const char *name)
{
    void *p = dlsym(lib, name);
    if (!p) fprintf(stderr, "missing host symbol %s\n", name);
    return p;
}

static long long host_clock_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (long long)ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s RUNTIME_DIR [threads] [iterations]\n", argv[0]);
        return 2;
    }
    std::string runtime = argv[1];
    int threads = argc > 2 ? atoi(argv[2]) : 8;
    int iterations = argc > 3 ? atoi(argv[3]) : 20000;

    std::string lib64 = runtime + "/rootfs/system/lib64";
    std::string linker = runtime + "/hybris-linker";
    std::string core = runtime + "/libhybris-core.so";
    std::string client = runtime + "/libdrm_client.so";

    void *lib = dlopen(client.c_str(), RTLD_NOW | RTLD_LOCAL);
    if (!lib) { fprintf(stderr, "dlopen %s failed: %s\n", client.c_str(), dlerror()); return 1; }
    auto backend = (backend_init_fn)sym(lib, "hybris_backend_init");
    auto adl = (aml_dlopen_fn)sym(lib, "aml_android_dlopen");
    auto ads = (aml_dlsym_fn)sym(lib, "aml_android_dlsym");
    if (!backend || !adl || !ads) return 1;
    if (backend(linker.c_str(), lib64.c_str(), core.c_str()) != 0) {
        fprintf(stderr, "backend init failed\n");
        return 1;
    }

    std::string fixture_path = lib64 + "/libguest_sync_fixture.so";
    void *fx = adl(fixture_path.c_str(), 0x102 /* RTLD_NOW */);
    if (!fx) fx = adl("libguest_sync_fixture.so", 0x102);
    if (!fx) { fprintf(stderr, "guest dlopen fixture failed\n"); return 1; }

    auto set_clock = (set_clock_fn)ads(fx, "fixture_set_clock_ns");
    if (set_clock) set_clock(host_clock_ns);
    auto run_mutex = (mutex_fn)ads(fx, "fixture_mutex_counter");
    auto run_cond = (cond_fn)ads(fx, "fixture_cond_handoff");
    if (!run_mutex || !run_cond) { fprintf(stderr, "fixture entry points missing\n"); return 1; }

    /* These exist only once the atomic-install fix is built in.  libhybris-core
     * is loaded by the backend itself, so reopen the already-loaded object to
     * reach its symbols. */
    auto conflicts = (counter_fn)dlsym(RTLD_DEFAULT, "hybris_sync_init_conflicts");
    auto conflicts_reset = (reset_fn)dlsym(RTLD_DEFAULT, "hybris_sync_init_conflicts_reset");
    void *core_handle = dlopen(core.c_str(), RTLD_NOW | RTLD_NOLOAD);
    if (core_handle) {
        if (!conflicts) conflicts = (counter_fn)dlsym(core_handle, "hybris_sync_init_conflicts");
        if (!conflicts_reset) conflicts_reset = (reset_fn)dlsym(core_handle, "hybris_sync_init_conflicts_reset");
    }
    if (conflicts_reset) conflicts_reset();

    int failures = 0;

    /* Several rounds: the failure is a first-use race, so it needs the threads
     * to arrive at a fresh object at the same time. */
    long expected = (long)threads * (long)iterations;
    long worst = expected;
    const int rounds = 60;
    for (int r = 0; r < rounds; r++) {
        long got = run_mutex(threads, iterations);
        if (got >= 0 && got < worst) worst = got;
        if (got != expected) {
            printf("mutex round=%d threads=%d iterations=%d counter=%ld expected=%ld LOST=%ld\n",
                   r, threads, iterations, got, expected, expected - got);
            failures++;
        }
    }
    printf("mutex rounds=%d threads=%d iterations=%d expected=%ld worst_counter=%ld %s\n",
           rounds, threads, iterations, expected, worst,
           worst == expected ? "PASS" : "FAIL");

    long timeouts = 0;
    long done = run_cond(2000, 250, &timeouts);
    printf("cond rounds=2000 done=%ld timeouts=%ld %s\n", done, timeouts,
           (done == 2000 && timeouts == 0) ? "PASS" : "FAIL");
    if (done != 2000 || timeouts != 0) failures++;

    if (conflicts)
        printf("sync_init_conflicts=%ld (install races observed; each is resolved\n"
               "                      by the compare-exchange, so any number is safe)\n",
               conflicts());
    else
        printf("sync_init_conflicts=n/a (pre-fix libhybris-core)\n");

    printf("%s\n", failures == 0 ? "FIXTURE PASS" : "FIXTURE FAIL");
    fflush(stdout);
    /* The guest runtime has no clean shutdown; leave via _exit like the other
     * one-shot harnesses. */
    _exit(failures == 0 ? 0 : 1);
}
