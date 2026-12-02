// Guest thread accounting and bounding for the macOS host.
//
// android-libc-shim implements guest pthread_create with a host
// pthread_create, which is what InkCitrus relies on.  The symbol is interposed
// here (rather than patching the fetched shim source) so the cap and the
// counters live with the rest of the native backend.

#include "guest_threads.h"

#include <atomic>
#include <cerrno>
#include <cstdlib>
#include <cstring>

#include "../android-libc-shim/src/pthreads.h"

namespace {

struct Trampoline {
    void* (*fn)(void*);
    void* arg;
};

std::atomic<long> liveThreads{0};
std::atomic<long> peakThreads{0};
std::atomic<long> totalThreads{0};
std::atomic<long> refusedThreads{0};

// macOS secondary pthreads default to a 512 KiB stack, whereas Android Bionic
// gives guest threads at least 1 MiB.  Raise the floor to 2 MiB so deep guest
// call chains (SQLite, FairPlay, libcurl) cannot overflow a host worker stack.
constexpr size_t kMinGuestStackSize = 2u * 1024u * 1024u;

unsigned guest_thread_limit() {
    const char* raw = std::getenv("NATIVE_GUEST_MAX_THREADS");
    long value = (raw && *raw) ? std::strtol(raw, nullptr, 10) : 256;
    if (value < 8 || value > 4096) value = 256;
    return static_cast<unsigned>(value);
}

void* threadEntry(void* raw) {
    Trampoline entry = *static_cast<Trampoline*>(raw);
    std::free(raw);
    void* result = entry.fn(entry.arg);
    liveThreads.fetch_sub(1, std::memory_order_relaxed);
    return result;
}

} // namespace

extern "C" int native_guest_pthread_create(void* thread, const void* attr,
                                           void* (*fn)(void*), void* arg) {
    if (!thread || !fn) return EINVAL;
    if (liveThreads.load(std::memory_order_relaxed) >= static_cast<long>(guest_thread_limit())) {
        refusedThreads.fetch_add(1, std::memory_order_relaxed);
        return EAGAIN;
    }
    auto* entry = static_cast<Trampoline*>(std::malloc(sizeof(Trampoline)));
    if (!entry) {
        refusedThreads.fetch_add(1, std::memory_order_relaxed);
        return EAGAIN;
    }
    entry->fn = fn;
    entry->arg = arg;
    shim::pthread_attr_t effectiveAttr{};
    if (attr) {
        effectiveAttr = *static_cast<const shim::pthread_attr_t*>(attr);
    } else {
        shim::pthread_attr_init(&effectiveAttr);
    }
    if (effectiveAttr.stack_size < kMinGuestStackSize) {
        effectiveAttr.stack_size = kMinGuestStackSize;
    }
    int rc = shim::pthread_create(static_cast<pthread_t*>(thread),
                                  &effectiveAttr,
                                  threadEntry, entry);
    if (rc != 0) {
        std::free(entry);
        return rc;
    }
    totalThreads.fetch_add(1, std::memory_order_relaxed);
    long now = liveThreads.fetch_add(1, std::memory_order_relaxed) + 1;
    long peak = peakThreads.load(std::memory_order_relaxed);
    while (now > peak &&
           !peakThreads.compare_exchange_weak(peak, now, std::memory_order_relaxed)) {
    }
    return 0;
}

extern "C" void native_guest_thread_stats(unsigned* live, unsigned* peak,
                                          unsigned* total, unsigned* refused) {
    if (live) *live = static_cast<unsigned>(liveThreads.load(std::memory_order_relaxed));
    if (peak) *peak = static_cast<unsigned>(peakThreads.load(std::memory_order_relaxed));
    if (total) *total = static_cast<unsigned>(totalThreads.load(std::memory_order_relaxed));
    if (refused) *refused = static_cast<unsigned>(refusedThreads.load(std::memory_order_relaxed));
}
