// Deterministic test for the guest thread cap and counters.
//
// The light server workload never exceeds NATIVE_GUEST_MAX_THREADS, so a soak
// cannot prove the refusal path.  This test drives the interposed
// pthread_create directly: with a cap of 8, the 9th..12th live guest threads
// must be refused with EAGAIN, counted, and the live/peak/total/refused
// counters must match.
//
// Build: cmake --build <macos build> --target guest-threads-tests
// Run:   <build>/guest-threads-tests ; exit 0 = pass

#include "guest_threads.h"

#include <pthread.h>

#include <atomic>
#include <cerrno>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <mutex>
#include <vector>

namespace {

constexpr size_t kExpectedMinStackSize = 2u * 1024u * 1024u;

struct Gate {
    std::mutex mutex;
    std::condition_variable cv;
    bool open = false;
    std::atomic<size_t> minObservedStack{~size_t(0)};
};

void* worker(void* raw) {
    auto* gate = static_cast<Gate*>(raw);
    size_t stackSize = pthread_get_stacksize_np(pthread_self());
    size_t prev = gate->minObservedStack.load(std::memory_order_relaxed);
    while (stackSize < prev &&
           !gate->minObservedStack.compare_exchange_weak(prev, stackSize, std::memory_order_relaxed)) {
    }
    std::unique_lock<std::mutex> lock(gate->mutex);
    gate->cv.wait(lock, [gate] { return gate->open; });
    return nullptr;
}

} // namespace

int main() {
    setenv("NATIVE_GUEST_MAX_THREADS", "8", 1);
    Gate gate;
    std::vector<pthread_t> created;
    int refused = 0;
    int other = 0;
    for (int i = 0; i < 12; ++i) {
        pthread_t thread{};
        int rc = native_guest_pthread_create(&thread, nullptr, worker, &gate);
        if (rc == 0) {
            created.push_back(thread);
        } else if (rc == EAGAIN) {
            ++refused;
        } else {
            ++other;
        }
    }

    unsigned live = 0, peak = 0, total = 0, refusedCount = 0;
    native_guest_thread_stats(&live, &peak, &total, &refusedCount);
    bool countersOk = live == 8 && peak == 8 && total == 8 && refusedCount == 4;
    bool shapeOk = created.size() == 8 && refused == 4 && other == 0;

    {
        std::lock_guard<std::mutex> lock(gate.mutex);
        gate.open = true;
    }
    gate.cv.notify_all();
    for (pthread_t thread : created) pthread_join(thread, nullptr);

    native_guest_thread_stats(&live, &peak, &total, &refusedCount);
    bool drained = live == 0;
    size_t minStack = gate.minObservedStack.load(std::memory_order_relaxed);
    bool stackOk = minStack >= kExpectedMinStackSize && minStack != ~size_t(0);
    bool pass = shapeOk && countersOk && drained && stackOk;

    std::printf("{\"check\":\"guestThreadCap\",\"created\":%zu,\"refused\":%d,"
                "\"otherErrors\":%d,\"live\":%u,\"peak\":%u,\"total\":%u,"
                "\"refusedCounter\":%u,\"liveAfterJoin\":%u,\"minStackBytes\":%zu,\"pass\":%s}\n",
                created.size(), refused, other, 8u, peak, total, refusedCount, live,
                minStack, pass ? "true" : "false");
    return pass ? 0 : 1;
}
