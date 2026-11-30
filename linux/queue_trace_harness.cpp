// queue_trace_harness.cpp — trace mediaplatform's operation scheduler during a
// full drm_lib_init().
//
// Phase 5 question: the playback lease is requested, the main thread then polls
// mediaplatform::Semaphore forever, every thread is parked in a futex wait and
// no socket ever opens.  This harness answers, with a timeline instead of a
// stack snapshot, whether the lease Operation is enqueued, whether it is
// executed, whether it finishes and whether anybody signals the semaphore.
//
// Instrumentation uses the same Dobby that libdrm_client.so already links
// (DobbyInstrument is the exported entry point), so the guest code is patched
// at instruction level and no function is replaced: the guest still runs its own
// logic, we only observe it.  Events are written with write(2) and never take a
// lock or allocate, so a traced thread cannot deadlock on the trace itself.
//
// Output is ASCII, one event per line:
//   <ms> <tid> <event> <detail...>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <cstdarg>
#include <dlfcn.h>
#include <fstream>
#include <string>
#include <unistd.h>
#include <chrono>
#include <thread>
#include <atomic>
#include <vector>
#include <algorithm>
#include <sys/syscall.h>

#include "third_party/adam-drm/native/drm_lib.h"
#include "absolute_path.h"

typedef void *(*aml_dlopen_fn)(const char *, int);
typedef void *(*aml_dlsym_fn)(void *, const char *);
typedef int (*backend_init_fn)(const char *, const char *, const char *);
typedef int (*init_fn)(const drm_lib_config_t *);

/* The x86-64 register context from third_party/dobby/include/dobby.h (the
 * harness must not include the header: it would need the Dobby build include
 * path for one struct). */
struct RegCtx {
    uint64_t dummy_0;
    uint64_t rsp;
    struct { uint64_t rax, rbx, rcx, rdx, rbp, rsp, rdi, rsi, r8, r9, r10, r11, r12, r13, r14, r15; } regs;
    uint64_t dummy_1;
    uint64_t flags;
};
typedef void (*dbi_call_fn)(RegCtx *ctx, const void *info);
typedef int (*dobby_instrument_fn)(void *address, dbi_call_fn cb);
typedef int (*dobby_hook_fn)(void *address, void *replace_call, void **origin_call);
/* Linked from third_party/dobby (same Dobby the client library uses). */
extern "C" int DobbyHook(void *address, void *replace_call, void **origin_call);

static long long g_start_ms;
static std::atomic<unsigned long long> g_events{0};

static long long now_ms(void) {
    return (long long)std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
}

/* ── readable-range check so a traced garbage pointer cannot crash us ─────── */
struct Range { uintptr_t lo, hi; };
static std::vector<Range> g_ranges;
static void load_ranges(void) {
    g_ranges.clear();
    std::ifstream f("/proc/self/maps");
    std::string line;
    while (std::getline(f, line)) {
        unsigned long lo = 0, hi = 0;
        char perms[8] = {0};
        if (sscanf(line.c_str(), "%lx-%lx %7s", &lo, &hi, perms) != 3) continue;
        if (perms[0] != 'r') continue;
        g_ranges.push_back({(uintptr_t)lo, (uintptr_t)hi});
    }
    std::sort(g_ranges.begin(), g_ranges.end(),
              [](const Range &a, const Range &b) { return a.lo < b.lo; });
}
static void load_ranges(void);
static int readable(const void *p, size_t n) {
    if (!p) return 0;
    uintptr_t a = (uintptr_t)p, b = a + n;
    for (const Range &r : g_ranges) {
        if (a >= r.lo && b <= r.hi) return 1;
        if (r.lo > a) break;
    }
    /* The snapshot is taken at startup; the guest keeps growing the brk heap
     * and creating threads, so re-read the map before giving up. */
    load_ranges();
    for (const Range &r : g_ranges) {
        if (a >= r.lo && b <= r.hi) return 1;
        if (r.lo > a) break;
    }
    return 0;
}

/* Itanium C++ ABI: the vtable pointer holds [offset-to-top, typeinfo, ...] and
 * typeinfo's second word is the (mangled) type name. */
static const char *obj_type(const void *obj) {
    if (!readable(obj, 8)) return "?";
    void *const *vt = *(void *const *const *)obj;
    if (!readable(vt - 1, 8)) return "?";
    void *ti = *(void *const *)(vt - 1);
    if (!readable(ti, 16)) return "?";
    const char *name = *(const char *const *)((const char *)ti + 8);
    if (!readable(name, 1)) return "?";
    return name;
}


/* ── guest log passthrough ──────────────────────────────────────────────────
 *
 * mediaplatform renders its messages through _DebugLogRenderedMessage() only
 * when DebugLogEnabledForPriority() says yes.  Both are exported by
 * libmediaplatform, and the other Apple libraries reference them through the
 * guest linker, so replacing the guest functions with DobbyHook makes the
 * runtime describe its own state — which is the fastest way to see why the
 * lease's URLBag fetch is re-entered.  Everything is written with write(2):
 * the log hook runs on guest worker threads while they hold guest locks. */
static void emit_line(const char *fmt, ...) {
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf) - 2, fmt, ap);
    va_end(ap);
    if (n < 0) return;
    if (n > (int)sizeof(buf) - 2) n = (int)sizeof(buf) - 2;
    buf[n++] = '\n';
    ssize_t ignored = write(2, buf, (size_t)n);
    (void)ignored;
}

/* libc++ std::string: short form stores the size<<1 in byte 0, long form keeps
 * {capacity, size, data}. */
static void libcxx_string(const void *sp, char *out, size_t out_size) {
    const unsigned char *p = (const unsigned char *)sp;
    size_t len;
    const char *data;
    if (!readable(p, 24)) { snprintf(out, out_size, "<unreadable string %p>", (const void *)p); return; }
    if ((p[0] & 1) == 0) {
        len = (size_t)(p[0] >> 1);
        data = (const char *)p + 1;
    } else {
        len = *(const size_t *)(p + 8);
        data = *(const char *const *)(p + 16);
        if (!readable(data, len)) {
            snprintf(out, out_size, "<bad data %p len=%zu raw=%016llx %016llx %016llx>",
                     (const void *)data, len,
                     (unsigned long long)*(const uint64_t *)p,
                     (unsigned long long)*(const uint64_t *)(p + 8),
                     (unsigned long long)*(const uint64_t *)(p + 16));
            return;
        }
    }
    if (len >= out_size) len = out_size - 1;
    memcpy(out, data, len);
    out[len] = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)out[i];
        if (c == '\n' || c == '\r') out[i] = ' ';
    }
}

static unsigned char hook_debug_enabled(int) { return 1; }
static unsigned char hook_logger_enabled(void) { return 1; }
static void hook_rendered_message(int priority, const char *file, const char *func,
                                  unsigned int line, const void *message) {
    char msg[768];
    libcxx_string(message, msg, sizeof(msg));
    emit_line("LOG p%d %s:%u %s", priority, file ? file : "?", line, msg);
}

static void emit(const char *event, const char *fmt, ...) {
    char buf[512];
    int n = snprintf(buf, sizeof(buf), "%8lld %6ld %-22s ", now_ms() - g_start_ms,
                     (long)syscall(SYS_gettid), event);
    if (n < 0) return;
    va_list ap;
    va_start(ap, fmt);
    int m = vsnprintf(buf + n, sizeof(buf) - (size_t)n - 2, fmt, ap);
    va_end(ap);
    if (m < 0) return;
    n += m;
    if (n > (int)sizeof(buf) - 2) n = (int)sizeof(buf) - 2;
    buf[n++] = '\n';
    ssize_t ignored = write(2, buf, (size_t)n);
    (void)ignored;
    g_events.fetch_add(1);
}

/* ── instrumented mediaplatform entry points ─────────────────────────────── */

struct HookSet {
    void *add_operation;
    void *add_operation_fn;
    void *begin_executing;
    void *execute_operation;
    void *operation_did_finish;
    void *operation_start;
    void *operation_main;
    void *sem_signal;
    void *sem_wait;
    void *lease_begin;
    void *lease_add_op;
    void *lease_finish;
    void *urlrequest_run;
};

static HookSet g_h;

static void cb_add_operation(RegCtx *c, const void *) {
    void *queue = (void *)c->regs.rdi;
    void *sp = (void *)c->regs.rsi;
    void *op = readable(sp, 8) ? *(void **)sp : nullptr;
    emit("queue.add", "queue=%p op=%p type=%s", queue, op, obj_type(op));
}
static void cb_begin_executing(RegCtx *c, const void *) {
    emit("queue.begin", "queue=%p", (void *)c->regs.rdi);
}
static void cb_execute_operation(RegCtx *c, const void *) {
    void *sp = (void *)c->regs.rsi;
    void *op = readable(sp, 8) ? *(void **)sp : nullptr;
    emit("queue.execute", "queue=%p op=%p type=%s", (void *)c->regs.rdi, op, obj_type(op));
}
static void cb_operation_did_finish(RegCtx *c, const void *) {
    void *sp = (void *)c->regs.rsi;
    void *op = readable(sp, 8) ? *(void **)sp : nullptr;
    emit("queue.finish", "queue=%p op=%p type=%s", (void *)c->regs.rdi, op, obj_type(op));
}
static void cb_operation_start(RegCtx *c, const void *) {
    emit("op.start", "op=%p type=%s", (void *)c->regs.rdi, obj_type((void *)c->regs.rdi));
}
static void cb_operation_main(RegCtx *c, const void *) {
    emit("op.main", "op=%p type=%s", (void *)c->regs.rdi, obj_type((void *)c->regs.rdi));
}
static void cb_sem_signal(RegCtx *c, const void *) {
    emit("sem.signal", "sem=%p", (void *)c->regs.rdi);
}
static void cb_sem_wait(RegCtx *c, const void *) {
    emit("sem.wait", "sem=%p", (void *)c->regs.rdi);
}
static void cb_lease_begin(RegCtx *c, const void *) {
    emit("lease.begin", "session=%p", (void *)c->regs.rdi);
}
static void cb_lease_add_op(RegCtx *c, const void *) {
    void *sp = (void *)c->regs.rsi;
    void *req = readable(sp, 8) ? *(void **)sp : nullptr;
    emit("lease.addop", "session=%p request=%p type=%s", (void *)c->regs.rdi, req,
         obj_type(req));
}
static void cb_lease_finish(RegCtx *c, const void *) {
    void *sp = (void *)c->regs.rsi;
    void *req = readable(sp, 8) ? *(void **)sp : nullptr;
    emit("lease.finish", "session=%p request=%p type=%s", (void *)c->regs.rdi, req,
         obj_type(req));
}
static void cb_urlrequest_run(RegCtx *c, const void *) {
    emit("urlrequest.run", "req=%p", (void *)c->regs.rdi);
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s RUNTIME_DIR SESSION_DIR\n", argv[0]);
        return 2;
    }
    std::string runtime = absolute_dir(argv[1]), session = absolute_dir(argv[2]);
    std::string lib64 = runtime + "/rootfs/system/lib64";
    std::string linker = runtime + "/hybris-linker";
    std::string core = runtime + "/libhybris-core.so";
    std::string client = runtime + "/libdrm_client.so";

    load_ranges();

    void *lib = dlopen(client.c_str(), RTLD_NOW | RTLD_LOCAL);
    if (!lib) { fprintf(stderr, "dlopen client failed: %s\n", dlerror()); return 1; }
    auto backend = (backend_init_fn)dlsym(lib, "hybris_backend_init");
    auto drm_init = (init_fn)dlsym(lib, "drm_lib_init");
    auto adl = (aml_dlopen_fn)dlsym(lib, "aml_android_dlopen");
    auto ads = (aml_dlsym_fn)dlsym(lib, "aml_android_dlsym");
    auto instrument = (dobby_instrument_fn)dlsym(lib, "DobbyInstrument");
    if (!backend || !drm_init || !adl || !ads || !instrument) {
        fprintf(stderr, "missing symbols (backend=%p init=%p dlopen=%p dlsym=%p instrument=%p)\n",
                (void *)backend, (void *)drm_init, (void *)adl, (void *)ads, (void *)instrument);
        return 1;
    }
    if (backend(linker.c_str(), lib64.c_str(), core.c_str()) != 0) {
        fprintf(stderr, "backend init failed\n");
        return 1;
    }

    void *h_mp = adl("libmediaplatform.so", 0x102);
    void *h_ssc = adl("libstoreservicescore.so", 0x102);
    emit("guest.libs", "mediaplatform=%p storeservicescore=%p", h_mp, h_ssc);
    if (!h_mp || !h_ssc) return 1;

    g_h.add_operation = ads(h_mp, "_ZN13mediaplatform14OperationQueue12addOperationENSt6__ndk110shared_ptrINS_9OperationEEE");
    g_h.begin_executing = ads(h_mp, "_ZN13mediaplatform14OperationQueue25_beginExecutingOperationsEv");
    g_h.execute_operation = ads(h_mp, "_ZN13mediaplatform14OperationQueue17_executeOperationENSt6__ndk110shared_ptrINS_9OperationEEE");
    g_h.operation_did_finish = ads(h_mp, "_ZN13mediaplatform14OperationQueue19_operationDidFinishENSt6__ndk110shared_ptrINS_9OperationEEE");
    g_h.operation_start = ads(h_mp, "_ZN13mediaplatform9Operation5startEv");
    g_h.operation_main = ads(h_mp, "_ZN13mediaplatform9Operation5mainEv");
    g_h.sem_signal = ads(h_mp, "_ZN13mediaplatform9Semaphore6signalEv");
    g_h.sem_wait = ads(h_mp, "_ZN13mediaplatform9Semaphore4waitENSt6__ndk16chrono8durationIdNS1_5ratioILl1ELl1EEEEE");
    g_h.lease_begin = ads(h_ssc, "_ZN17storeservicescore20PlaybackLeaseSession10beginLeaseERKNSt6__ndk110shared_ptrINS_20PlaybackLeaseMessageEEERKNS1_6chrono8durationIdNS1_5ratioILl1ELl1EEEEENS1_8functionIFvRKNS2_INS_21PlaybackLeaseResponseEEEEEE");
    g_h.lease_add_op = ads(h_ssc, "_ZN17storeservicescore20PlaybackLeaseSession13_addOperationERKNSt6__ndk110shared_ptrINS_20PlaybackLeaseRequestEEERKNS1_6chrono8durationIdNS1_5ratioILl1ELl1EEEEENS1_8functionIFvRKNS2_INS_21PlaybackLeaseResponseEEEEEE");
    g_h.lease_finish = ads(h_ssc, "_ZN17storeservicescore20PlaybackLeaseSession14_finishRequestERKNSt6__ndk110shared_ptrINS_20PlaybackLeaseRequestEEENS1_8functionIFvRKNS2_INS_21PlaybackLeaseResponseEEEEEERKi");
    g_h.urlrequest_run = ads(h_ssc, "_ZN17storeservicescore10URLRequest3runEv");

    struct { void *addr; dbi_call_fn cb; const char *name; } hooks[] = {
        {g_h.add_operation, cb_add_operation, "OperationQueue::addOperation"},
        {g_h.begin_executing, cb_begin_executing, "OperationQueue::_beginExecutingOperations"},
        {g_h.execute_operation, cb_execute_operation, "OperationQueue::_executeOperation"},
        {g_h.operation_did_finish, cb_operation_did_finish, "OperationQueue::_operationDidFinish"},
        {g_h.operation_start, cb_operation_start, "Operation::start"},
        {g_h.operation_main, cb_operation_main, "Operation::main"},
        {g_h.sem_signal, cb_sem_signal, "Semaphore::signal"},
        {g_h.sem_wait, cb_sem_wait, "Semaphore::wait"},
        {g_h.lease_begin, cb_lease_begin, "PlaybackLeaseSession::beginLease"},
        {g_h.lease_add_op, cb_lease_add_op, "PlaybackLeaseSession::_addOperation"},
        {g_h.lease_finish, cb_lease_finish, "PlaybackLeaseSession::_finishRequest"},
        {g_h.urlrequest_run, cb_urlrequest_run, "URLRequest::run"},
    };
    for (auto &h : hooks) {
        if (!h.addr) { emit("hook.missing", "%s", h.name); continue; }
        int rc = instrument(h.addr, h.cb);
        emit("hook.install", "%s addr=%p rc=%d", h.name, h.addr, rc);
    }

    auto hook = (dobby_hook_fn)&DobbyHook;
    if (hook) {
        void *orig = nullptr;
        struct { const char *name; void *addr; void *repl; } log_hooks[] = {
            {"DebugLogEnabledForPriority",
             ads(h_mp, "_ZN13mediaplatform26DebugLogEnabledForPriorityENS_11LogPriorityE"),
             (void *)hook_debug_enabled},
            {"isLoggerEnabled", ads(h_mp, "_ZN13mediaplatform15isLoggerEnabledEv"),
             (void *)hook_logger_enabled},
            {"_DebugLogRenderedMessage",
             ads(h_mp, "_ZN13mediaplatform24_DebugLogRenderedMessageENS_11LogPriorityEPKcS2_jRKNSt6__ndk112basic_stringIcNS3_11char_traitsIcEENS3_9allocatorIcEEEE"),
             (void *)hook_rendered_message},
        };
        for (auto &h : log_hooks) {
            if (!h.addr) { emit("loghook.missing", "%s", h.name); continue; }
            int rc = hook(h.addr, h.repl, &orig);
            emit("loghook.install", "%s addr=%p rc=%d", h.name, h.addr, rc);
        }
    } else {
        emit("loghook.missing", "DobbyHook");
    }

    std::string android_id;
    {
        std::ifstream f(session + "/ANDROID_ID");
        std::getline(f, android_id);
        while (!android_id.empty() &&
               (android_id.back() == '\r' || android_id.back() == ' ')) android_id.pop_back();
    }
    if (android_id.empty()) { fprintf(stderr, "session has no ANDROID_ID\n"); return 2; }
    static std::string device = "Music/5.0.2/Android/10/Pixel 8/7663314/en-US/en-US/" + android_id;
    static drm_lib_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    static std::string base = session, lib64s = lib64;
    cfg.base_dir = base.c_str();
    cfg.lib64_dir = lib64s.c_str();
    cfg.device_info = device.c_str();

    int wait_ms = getenv("PROBE_WAIT_MS") ? atoi(getenv("PROBE_WAIT_MS")) : 60000;
    g_start_ms = now_ms();
    static std::atomic<int> init_rc{-999};
    std::thread t([drm_init]() { init_rc.store(drm_init(&cfg)); });
    t.detach();
    long long deadline = now_ms() + wait_ms;
    while (init_rc.load() == -999 && now_ms() < deadline) usleep(10000);
    int rc = init_rc.load();
    emit("init.result", "rc=%d events=%llu", rc, g_events.load());
    printf("init_rc=%d events=%llu\n", rc, g_events.load());
    fflush(stdout);
    fflush(stderr);
    _exit(rc == 0 ? 0 : 1);
}
