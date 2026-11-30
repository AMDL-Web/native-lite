/* thread_probe.c -- LD_PRELOAD thread-lifecycle probe for the hybris loader.
 *
 * Guest Android libraries create threads through libhybris' pthread hook,
 * which calls the host glibc `pthread_create`.  Interposing that call records,
 * with natural timing and no debugger:
 *
 *   - every thread creation together with the full caller backtrace (the guest
 *     call site is the interesting frame: it shows which guest function is
 *     spawning threads and how often),
 *   - thread entry and return, so an immediately-exiting worker (thread churn)
 *     is visible directly.
 *
 * Guest frames have no symbols in the host's link map, so each frame is
 * annotated with `module+offset` by resolving the address against
 * /proc/self/maps (the ELF load bias of a hybris mapping is start-offset, so
 * offset = addr - bias is the file virtual address to feed to nm/objdump).
 *
 * Build:  cc -shared -fPIC -O1 -o thread_probe.so thread_probe.c -ldl
 * Use:    LD_PRELOAD=$PWD/thread_probe.so ./native-lite-server ...
 * Env:    TP_CREATE_BT=N   backtraces on the first N creations (default 40)
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <execinfo.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static int (*real_create)(pthread_t *, const pthread_attr_t *,
                          void *(*)(void *), void *);

struct map_entry {
    unsigned long start, end, bias;
    char name[192];
    int exec;
};

static struct map_entry *g_maps;
static int g_map_count;

static void load_maps(void)
{
    free(g_maps);
    g_maps = NULL;
    g_map_count = 0;
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f) return;
    int cap = 256, n = 0;
    struct map_entry *m = calloc(cap, sizeof(*m));
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        unsigned long start, end, off;
        char perms[8] = {0}, path[192] = {0};
        int fields = sscanf(line, "%lx-%lx %7s %lx %*s %*s %191s", &start, &end,
                            perms, &off, path);
        if (fields < 4) continue;
        if (n == cap) {
            cap *= 2;
            struct map_entry *grown = realloc(m, cap * sizeof(*m));
            if (!grown) break;
            m = grown;
        }
        m[n].start = start;
        m[n].end = end;
        m[n].bias = start - off;
        m[n].exec = strchr(perms, 'x') != NULL;
        snprintf(m[n].name, sizeof(m[n].name), "%s", fields >= 5 ? path : "?");
        n++;
    }
    fclose(f);
    g_maps = m;
    g_map_count = n;
}

static const char *basename_of(const char *p)
{
    const char *s = strrchr(p, '/');
    return s ? s + 1 : p;
}

static void describe(unsigned long addr, char *out, size_t outsz)
{
    for (int i = 0; i < g_map_count; i++) {
        if (addr < g_maps[i].start || addr >= g_maps[i].end) continue;
        if (g_maps[i].name[0] == '/')
            snprintf(out, outsz, "%s+0x%lx%s", basename_of(g_maps[i].name),
                     addr - g_maps[i].bias, g_maps[i].exec ? "" : " (d)");
        else
            snprintf(out, outsz, "[%s]+0x%lx", g_maps[i].name, addr - g_maps[i].start);
        return;
    }
    snprintf(out, outsz, "?");
}

static long tid(void) { return (long)syscall(SYS_gettid); }

/* glibc's backtrace() stops at the first frame it has no CFI for, which is the
 * first guest frame: Android libraries are mapped by libhybris and never enter
 * the host link map, so dl_iterate_phdr knows nothing about their .eh_frame.
 * Walking the frame-pointer chain keeps going into guest code. */
static void log_fp_chain(const char *tag)
{
    void **fp = (void **)__builtin_frame_address(0);
    char desc[256];
    for (int i = 0; i < 48 && fp; i++) {
        unsigned long self = (unsigned long)fp;
        if (self < 0x10000 || (self & 7)) break;
        void **next = (void **)fp[0];
        unsigned long ret = (unsigned long)fp[1];
        if (ret < 0x10000) break;
        describe(ret, desc, sizeof(desc));
        fprintf(stderr, "[tp] t%ld   fp#%02d %-28s %p\n", tid(), i, desc, (void *)ret);
        if (next && (unsigned long)next <= self) break;
        fp = next;
    }
}

static void log_bt(const char *tag, const char *extra, void *fn)
{
    void *bt[40];
    int n = backtrace(bt, sizeof(bt) / sizeof(bt[0]));
    char **sym = backtrace_symbols(bt, n);
    char desc[256];
    fprintf(stderr, "[tp] t%ld %s fn=%p %s depth=%d\n", tid(), tag, fn,
            extra ? extra : "", n);
    for (int i = 0; i < n; i++) {
        describe((unsigned long)bt[i], desc, sizeof(desc));
        fprintf(stderr, "[tp] t%ld   #%02d %-28s %s\n", tid(), i, desc,
                sym && sym[i] ? sym[i] : "?");
    }
    free(sym);
    log_fp_chain(tag);
}


/* ---- exception probe ----------------------------------------------------
 * Guest code that throws inside a worker thread is caught by libc++ and stored
 * in the future, so nothing surfaces on stderr.  Interposing __cxa_throw names
 * the exception type and the throw site instead. */
static void (*real_cxa_throw)(void *, void *, void (*)(void *));
static int g_throw_count;

void __cxa_throw(void *obj, void *tinfo, void (*dest)(void *))
{
    if (!real_cxa_throw)
        real_cxa_throw = (void (*)(void *, void *, void (*)(void *)))
            dlsym(RTLD_NEXT, "__cxa_throw");
    if (!real_cxa_throw) _exit(98);
    load_maps();
    const char *type_name = tinfo ? *(const char *const *)((const char *)tinfo + 8) : "?";
    char site[256], frame[256];
    unsigned long ret = (unsigned long)__builtin_return_address(0);
    describe(ret, site, sizeof(site));
    void **fp = (void **)__builtin_frame_address(0);
    unsigned long caller = 0;
    if (fp) caller = (unsigned long)fp[1];
    describe(caller, frame, sizeof(frame));
    int index = __sync_add_and_fetch(&g_throw_count, 1);
    fprintf(stderr, "[tp] t%ld THROW n=%d type=%s at=%s caller=%s\n", tid(), index,
            type_name, site, frame);
    real_cxa_throw(obj, tinfo, dest);
    _exit(99);
}

struct wrap {
    void *(*fn)(void *);
    void *arg;
};

static void *tramp(void *p)
{
    struct wrap w = *(struct wrap *)p;
    free(p);
    log_bt("enter", "", w.fn);
    void *r = w.fn(w.arg);
    log_bt("exit", "", w.fn);
    return r;
}

static int g_create_count;
static int g_create_bt_limit = 40;

int pthread_create(pthread_t *t, const pthread_attr_t *attr,
                   void *(*fn)(void *), void *arg)
{
    if (!real_create)
        real_create = (int (*)(pthread_t *, const pthread_attr_t *,
                               void *(*)(void *), void *))dlsym(RTLD_NEXT, "pthread_create");
    if (!real_create) {
        fprintf(stderr, "[tp] no real pthread_create\n");
        _exit(97);
    }
    const char *env = getenv("TP_CREATE_BT");
    if (env && atoi(env) >= 0) g_create_bt_limit = atoi(env);
    load_maps();
    int index = __sync_add_and_fetch(&g_create_count, 1);
    char extra[64];
    snprintf(extra, sizeof(extra), "arg=%p attr=%p n=%d", arg, (const void *)attr, index);
    /* libc++'s thread state is {__thread_struct*; _Tuple}, where _Tuple starts
     * with the callable: a plain function pointer, or (low bit set) a pointer
     * to member function encoded as a vtable byte offset.  Resolving the real
     * entry names the function each new thread runs, which frame-pointer-less
     * guest code makes impossible to recover from stacks. */
    char entry_note[256] = {0};
    if (arg) {
        uintptr_t *state = (uintptr_t *)arg;
        uintptr_t callable = state[1];
        unsigned long entry_addr = 0;
        if (callable & 1) {
            void *object = *(void **)((char *)arg + 0x18);
            if (object) {
                void **vtable = *(void ***)object;
                if (vtable) entry_addr = (unsigned long)vtable[(callable - 1) / 8];
            }
        } else {
            entry_addr = callable;
        }
        if (entry_addr) {
            char d[192];
            describe(entry_addr, d, sizeof(d));
            snprintf(entry_note, sizeof(entry_note), " entry=0x%lx %s", entry_addr, d);
        }
    }
    if (index <= g_create_bt_limit)
        log_bt("create", entry_note, fn);
    else
        fprintf(stderr, "[tp] t%ld create fn=%p %s%s\n", tid(), fn, extra, entry_note);

    struct wrap *w = malloc(sizeof(*w));
    if (!w) return 11;
    w->fn = fn;
    w->arg = arg;
    return real_create(t, attr, tramp, w);
}
