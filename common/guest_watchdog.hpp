#pragma once
// Guest-call watchdog shared by the native backends.
//
// Apple's runtime calls (lease, license/key context, playlist, decrypt) are
// synchronous and expose no cancellation primitive: once a guest call is stuck
// it may still be touching non-reentrant FairPlay/session state, so the only
// safe recovery is to recycle the per-account process and let the supervisor
// restart it.  The supervisor contract is therefore:
//
//   - readiness is GET /status, not process start;
//   - a guest call that misses its deadline makes the process exit with 124
//     after a short grace period (so the in-flight HTTP response can be sent);
//   - the supervisor restarts the account process instead of waiting.
//
// Windows has the same semantics in windows/native_lite_server.cpp.

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unistd.h>

namespace native_lite {

// Reads a millisecond timeout from the environment, clamped to a sane range so
// a bad value cannot disable the watchdog.
inline int guest_timeout_ms(const char* name, int fallback) {
    const char* raw = getenv(name);
    if (!raw || !*raw) return fallback;
    char* end = nullptr;
    long value = strtol(raw, &end, 10);
    if (end == raw || value < 1000 || value > 300000) return fallback;
    return static_cast<int>(value);
}

// Grace period between reporting a timeout and exiting, so the HTTP layer can
// finish the 503 response for the request that timed out.
inline void schedule_process_recycle(const std::string& operation) {
    static std::mutex mutex;
    static bool scheduled = false;
    {
        std::lock_guard<std::mutex> lock(mutex);
        if (scheduled) return;
        scheduled = true;
    }
    std::thread([operation] {
        std::this_thread::sleep_for(std::chrono::seconds(2));
        std::fprintf(stderr,
                     "[ERROR] guest call timeout in %s; exiting 124 for supervisor restart\n",
                     operation.c_str());
        std::fflush(stderr);
        _exit(124);
    }).detach();
}

namespace detail {
inline std::atomic<bool> startup_complete{false};
} // namespace detail

// Arms a one-shot deadline for the whole startup path (library load, session
// resume, auth, lease, tokens).  The supervisor treats exit 124 as "restart the
// account process", so a wedged startup must not look like a healthy process
// that simply never becomes ready.
inline void startup_watchdog_arm(int timeout_ms) {
    static std::atomic<bool> armed{false};
    if (armed.exchange(true)) return;
    std::thread([timeout_ms] {
        std::this_thread::sleep_for(std::chrono::milliseconds(timeout_ms));
        if (detail::startup_complete.load(std::memory_order_relaxed)) return;
        std::fprintf(stderr,
                     "[ERROR] startup timed out after %d ms; exiting 124 for supervisor restart\n",
                     timeout_ms);
        std::fflush(stderr);
        _exit(124);
    }).detach();
}

inline void startup_watchdog_complete() {
    detail::startup_complete.store(true, std::memory_order_relaxed);
}

// Runs fn() on a detached worker and waits at most timeout_ms.  On timeout the
// worker is abandoned (there is nothing safe to cancel) and the process is
// scheduled to exit 124.  Returns false when the deadline was missed.
template <class T, class F>
bool run_guest_bounded(const std::string& operation, int timeout_ms, F fn, T* out) {
    struct State {
        std::mutex mutex;
        std::condition_variable cv;
        bool done = false;
        std::optional<T> value;
    };
    auto state = std::make_shared<State>();
    std::thread([state, fn]() mutable {
        T value = fn();
        {
            std::lock_guard<std::mutex> lock(state->mutex);
            state->value = std::move(value);
            state->done = true;
        }
        state->cv.notify_one();
    }).detach();

    std::unique_lock<std::mutex> lock(state->mutex);
    if (state->cv.wait_for(lock, std::chrono::milliseconds(timeout_ms),
                           [&] { return state->done; })) {
        if (out) *out = std::move(*state->value);
        return true;
    }
    std::fprintf(stderr, "[ERROR] guest call timed out: %s (%d ms)\n",
                 operation.c_str(), timeout_ms);
    std::fflush(stderr);
    schedule_process_recycle(operation);
    return false;
}

} // namespace native_lite
