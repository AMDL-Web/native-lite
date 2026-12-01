// Unit tests for common/token_refresh_scheduler.hpp.
// Covers:
//   1. Initial wait computation from cached token age (fresh, aged, stale,
//      unknown mtime, clock skew).
//   2. Successful refresh updating refreshed_at and next_refresh_at.
//   3. Failed refresh applying exponential backoff retry and resetting on recovery.
//   4. Graceful shutdown via condition variable (immediate wakeup from long
//      sleep and clean join while a refresh is in flight).

#include "token_refresh_scheduler.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <mutex>
#include <vector>

namespace {

int g_failed = 0;

void check(bool cond, const char* msg) {
    if (!cond) {
        std::fprintf(stderr, "FAIL: %s\n", msg);
        ++g_failed;
    }
}

struct FakeClock {
    std::atomic<int64_t> now{0};
    std::mutex wait_mu;
    std::condition_variable wait_cv;
    int wait_count = 0;
    int64_t last_delay = -1;
    int64_t last_target = -1;

    explicit FakeClock(int64_t start_unix) : now(start_unix) {}

    native_lite::TokenRefreshClock make_clock() {
        native_lite::TokenRefreshClock c;
        c.now_unix = [this]() -> int64_t {
            return now.load(std::memory_order_acquire);
        };
        c.wait_until = [this](std::unique_lock<std::mutex>& lock,
                              std::condition_variable& cv,
                              int64_t delay_sec,
                              int64_t target_unix,
                              const std::function<bool()>& stop_pred) -> bool {
            {
                std::lock_guard<std::mutex> wl(wait_mu);
                last_delay = delay_sec;
                last_target = target_unix;
                ++wait_count;
            }
            wait_cv.notify_all();
            cv.wait(lock, [&]() {
                return stop_pred() ||
                       now.load(std::memory_order_acquire) >= target_unix;
            });
            return stop_pred();
        };
        return c;
    }

    bool await_parked(int expected_wait_count) {
        std::unique_lock<std::mutex> wl(wait_mu);
        return wait_cv.wait_for(wl, std::chrono::seconds(2), [&]() {
            return wait_count >= expected_wait_count;
        });
    }

    void advance_to(int64_t target_unix,
                    native_lite::TokenRefreshScheduler& sched) {
        now.store(target_unix, std::memory_order_release);
        sched.notify();
    }
};

void test_initial_wait_math() {
    native_lite::TokenRefreshConfig cfg;
    cfg.interval_sec = 1800;
    cfg.min_initial_wait_sec = 5;

    // Fresh token (age 0) waits full interval.
    check(native_lite::compute_initial_refresh_wait(10000, 10000, true, cfg) == 1800,
          "fresh token waits full interval");
    // Half-aged token (age 1000) waits remaining 800s.
    check(native_lite::compute_initial_refresh_wait(11000, 10000, true, cfg) == 800,
          "aged token waits interval minus age");
    // Stale token (age 3600) clamps to min_initial_wait_sec (5s).
    check(native_lite::compute_initial_refresh_wait(13600, 10000, true, cfg) == 5,
          "stale token clamps to min_initial_wait_sec");
    // Almost expired token (age 1798 -> remaining 2s) clamps to 5s.
    check(native_lite::compute_initial_refresh_wait(11798, 10000, true, cfg) == 5,
          "nearly due token clamps to min_initial_wait_sec");
    // Future mtime (backward clock jump) clamps to interval.
    check(native_lite::compute_initial_refresh_wait(10000, 15000, true, cfg) == 1800,
          "future mtime clamps to interval");
    // Unknown mtime with cached token refreshes soon (5s).
    check(native_lite::compute_initial_refresh_wait(10000, 0, true, cfg) == 5,
          "unknown mtime with cached token waits min_initial_wait_sec");
    // Unknown mtime without cached token waits full interval.
    check(native_lite::compute_initial_refresh_wait(10000, 0, false, cfg) == 1800,
          "unknown mtime without cached token waits full interval");
}

void test_retry_backoff_math() {
    native_lite::TokenRefreshConfig cfg;
    cfg.interval_sec = 1800;
    cfg.initial_retry_sec = 60;
    cfg.max_retry_sec = 600;

    check(native_lite::compute_retry_backoff(1, cfg) == 60, "failure 1 -> 60s");
    check(native_lite::compute_retry_backoff(2, cfg) == 120, "failure 2 -> 120s");
    check(native_lite::compute_retry_backoff(3, cfg) == 240, "failure 3 -> 240s");
    check(native_lite::compute_retry_backoff(4, cfg) == 480, "failure 4 -> 480s");
    check(native_lite::compute_retry_backoff(5, cfg) == 600, "failure 5 -> capped at 600s");
    check(native_lite::compute_retry_backoff(10, cfg) == 600, "failure 10 -> stays capped at 600s");

    // Backoff also respects interval_sec when interval_sec < max_retry_sec.
    cfg.interval_sec = 100;
    check(native_lite::compute_retry_backoff(1, cfg) == 60, "small interval failure 1 -> 60s");
    check(native_lite::compute_retry_backoff(2, cfg) == 100, "small interval failure 2 -> capped at interval");
}

void test_startup_age_and_success_update() {
    // Cache is 1000s old at t = 20000 -> first refresh scheduled at 20800.
    FakeClock clock(20000);
    native_lite::TokenRefreshConfig cfg;
    cfg.interval_sec = 1800;
    cfg.min_initial_wait_sec = 5;
    cfg.initial_retry_sec = 60;
    cfg.max_retry_sec = 1800;

    std::atomic<int> calls{0};
    native_lite::TokenRefreshScheduler sched(
        cfg,
        [&]() -> native_lite::TokenRefreshResult {
            ++calls;
            // Simulate refresh taking 2 seconds of wall time.
            const int64_t finished = clock.now.fetch_add(2) + 2;
            return native_lite::TokenRefreshResult{true, finished};
        },
        clock.make_clock());

    sched.start(/*initial_refreshed_at=*/19000, /*has_cached_token=*/true);
    check(sched.refreshed_at() == 19000, "initial refreshed_at matches cache mtime");
    check(sched.next_refresh_at() == 20800, "initial next_refresh_at = now + (interval - age)");
    check(clock.await_parked(1), "worker parked for first refresh");
    check(calls.load() == 0, "refresh not triggered before due time");

    // Advance to due time (20800).
    clock.advance_to(20800, sched);
    check(clock.await_parked(2), "worker completed first refresh and parked for second");
    check(calls.load() == 1, "first refresh ran once");
    check(sched.refreshed_at() == 20802, "refreshed_at updated on success");
    check(sched.next_refresh_at() == 20802 + 1800, "next_refresh_at advanced by full interval");
    check(sched.consecutive_failures() == 0, "consecutive_failures is 0 after success");

    sched.stop();
}

void test_failure_backoff_and_recovery() {
    FakeClock clock(50000);
    native_lite::TokenRefreshConfig cfg;
    cfg.interval_sec = 1800;
    cfg.min_initial_wait_sec = 5;
    cfg.initial_retry_sec = 60;
    cfg.max_retry_sec = 300;

    // Scripted sequence: fail, fail, fail, fail, succeed.
    const std::vector<bool> outcomes = {false, false, false, false, true};
    std::atomic<size_t> idx{0};

    native_lite::TokenRefreshScheduler sched(
        cfg,
        [&]() -> native_lite::TokenRefreshResult {
            const size_t i = idx.fetch_add(1);
            const bool ok = i < outcomes.size() ? outcomes[i] : true;
            if (!ok) return native_lite::TokenRefreshResult{false, 0};
            return native_lite::TokenRefreshResult{true, clock.now.load()};
        },
        clock.make_clock());

    // Cache is older than interval -> due after 5s (50005).
    sched.start(/*initial_refreshed_at=*/40000, /*has_cached_token=*/true);
    check(sched.next_refresh_at() == 50005, "stale cache schedules first refresh in 5s");
    check(clock.await_parked(1), "parked before attempt 1");

    // Attempt 1 fails -> backoff 60s (50065).
    clock.advance_to(50005, sched);
    check(clock.await_parked(2), "parked after failure 1");
    check(sched.refreshed_at() == 40000, "refreshed_at unchanged on failure 1");
    check(sched.consecutive_failures() == 1, "failure count == 1");
    check(sched.next_refresh_at() == 50065, "retry 1 scheduled +60s");

    // Attempt 2 fails -> backoff 120s (50185).
    clock.advance_to(50065, sched);
    check(clock.await_parked(3), "parked after failure 2");
    check(sched.consecutive_failures() == 2, "failure count == 2");
    check(sched.next_refresh_at() == 50185, "retry 2 scheduled +120s");

    // Attempt 3 fails -> backoff 240s (50425).
    clock.advance_to(50185, sched);
    check(clock.await_parked(4), "parked after failure 3");
    check(sched.consecutive_failures() == 3, "failure count == 3");
    check(sched.next_refresh_at() == 50425, "retry 3 scheduled +240s");

    // Attempt 4 fails -> backoff capped at 300s (50725).
    clock.advance_to(50425, sched);
    check(clock.await_parked(5), "parked after failure 4");
    check(sched.consecutive_failures() == 4, "failure count == 4");
    check(sched.next_refresh_at() == 50725, "retry 4 capped at +300s");

    // Attempt 5 succeeds -> refreshed_at updated, failures reset, next +1800s.
    clock.advance_to(50725, sched);
    check(clock.await_parked(6), "parked after recovery");
    check(sched.refreshed_at() == 50725, "refreshed_at updated on recovery");
    check(sched.consecutive_failures() == 0, "failure count reset on recovery");
    check(sched.next_refresh_at() == 50725 + 1800, "next_refresh_at restored to full interval");

    sched.stop();
}

void test_graceful_shutdown_wakes_immediately() {
    native_lite::TokenRefreshConfig cfg;
    cfg.interval_sec = 3600;
    cfg.min_initial_wait_sec = 60;

    std::atomic<int> calls{0};
    native_lite::TokenRefreshScheduler sched(
        cfg,
        [&]() -> native_lite::TokenRefreshResult {
            ++calls;
            return native_lite::TokenRefreshResult{true, 0};
        },
        native_lite::TokenRefreshClock::system());

    const int64_t now = static_cast<int64_t>(std::time(nullptr));
    sched.start(now, true);

    // Give the worker thread a moment to enter cv.wait_for(3600s).
    std::this_thread::sleep_for(std::chrono::milliseconds(20));

    const auto t0 = std::chrono::steady_clock::now();
    sched.stop();
    const auto elapsed_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0)
            .count();

    check(elapsed_ms < 500, "stop() wakes condition variable immediately without blocking");
    check(calls.load() == 0, "stopped before first due refresh");
}

void test_graceful_shutdown_during_inflight_refresh() {
    FakeClock clock(1000);
    native_lite::TokenRefreshConfig cfg;
    cfg.interval_sec = 60;
    cfg.min_initial_wait_sec = 5;

    std::mutex gate_mu;
    std::condition_variable gate_cv;
    bool entered = false;
    bool release = false;
    std::atomic<int> calls{0};

    native_lite::TokenRefreshScheduler sched(
        cfg,
        [&]() -> native_lite::TokenRefreshResult {
            ++calls;
            {
                std::lock_guard<std::mutex> lk(gate_mu);
                entered = true;
            }
            gate_cv.notify_all();
            std::unique_lock<std::mutex> lk(gate_mu);
            gate_cv.wait(lk, [&]() { return release; });
            return native_lite::TokenRefreshResult{true, 1005};
        },
        clock.make_clock());

    sched.start(0, true);
    check(clock.await_parked(1), "parked before inflight test");
    clock.advance_to(1005, sched);

    {
        std::unique_lock<std::mutex> lk(gate_mu);
        bool ok = gate_cv.wait_for(lk, std::chrono::seconds(2),
                                   [&]() { return entered; });
        check(ok, "refresh callback entered");
    }

    // Request stop while callback is running, then release callback and join.
    sched.request_stop();
    {
        std::lock_guard<std::mutex> lk(gate_mu);
        release = true;
    }
    gate_cv.notify_all();
    sched.stop();

    check(calls.load() == 1, "no second refresh launched after stop requested mid-flight");
}

} // namespace

int main() {
    test_initial_wait_math();
    test_retry_backoff_math();
    test_startup_age_and_success_update();
    test_failure_backoff_and_recovery();
    test_graceful_shutdown_wakes_immediately();
    test_graceful_shutdown_during_inflight_refresh();

    if (g_failed != 0) {
        std::fprintf(stderr, "token_refresh_scheduler_tests: %d FAILED\n", g_failed);
        return 1;
    }
    std::printf("token_refresh_scheduler_tests: PASS\n");
    return 0;
}
