#pragma once
// Periodic background token refresh scheduler shared by Linux, Windows, and
// macOS native-lite servers.
//
// Scheduling policy mirrors wrapper/lite/lite_main.cpp:
//   - On startup, the first refresh runs after `interval - (now - cached_at)`,
//     clamped to [min_initial_wait, interval].  A cached token of unknown age
//     (mtime == 0) refreshes after min_initial_wait so stale sessions renew
//     promptly after a restart or sleep.
//   - On a successful refresh, `refreshed_at` is updated when the callback
//     reports a fresh timestamp, consecutive failure count resets, and the next
//     refresh is scheduled `interval` seconds later.
//   - On a failed refresh, `refreshed_at` stays unchanged and retries use
//     exponential backoff (`initial_retry * 2^(failures-1)`), capped at
//     `min(max_retry, interval)`.
//   - Sleeping uses a condition variable so `request_stop()` / `stop()` wakes
//     immediately on SIGINT/SIGTERM without waiting for a sleep loop.
//   - Wall clock and wait behavior are injectable via `TokenRefreshClock` for
//     deterministic offline unit tests.

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <functional>
#include <mutex>
#include <thread>
#include <utility>

namespace native_lite {

struct TokenRefreshConfig {
    int64_t interval_sec = 1800;
    int64_t min_initial_wait_sec = 5;
    int64_t initial_retry_sec = 60;
    int64_t max_retry_sec = 1800;
};

struct TokenRefreshResult {
    bool ok = false;
    // Unix timestamp (seconds) of the active music token when ok == true.
    // When > 0, replaces the scheduler's refreshed_at; when 0, keeps the prior value.
    int64_t refreshed_at = 0;
};

struct TokenRefreshClock {
    std::function<int64_t()> now_unix;
    // Waits until `delay_sec` seconds have elapsed (or `target_unix` is reached)
    // or `stop_pred()` becomes true.  Called with `lock` held on the scheduler's
    // mutex.  Returns true when stopped early.
    std::function<bool(std::unique_lock<std::mutex>& lock,
                       std::condition_variable& cv,
                       int64_t delay_sec,
                       int64_t target_unix,
                       const std::function<bool()>& stop_pred)>
        wait_until;

    static TokenRefreshClock system() {
        TokenRefreshClock clock;
        clock.now_unix = []() -> int64_t {
            return static_cast<int64_t>(std::time(nullptr));
        };
        clock.wait_until = [](std::unique_lock<std::mutex>& lock,
                              std::condition_variable& cv,
                              int64_t delay_sec,
                              int64_t /*target_unix*/,
                              const std::function<bool()>& stop_pred) -> bool {
            if (delay_sec <= 0) return stop_pred();
            return cv.wait_for(lock, std::chrono::seconds(delay_sec), stop_pred);
        };
        return clock;
    }
};

inline int64_t token_refresh_interval_from_env(int64_t fallback = 1800) {
    const char* raw = std::getenv("NATIVE_TOKEN_REFRESH_INTERVAL_SEC");
    if (!raw || !*raw) return fallback;
    char* end = nullptr;
    long long value = std::strtoll(raw, &end, 10);
    if (end == raw || *end != '\0' || value < 10 || value > 86400) {
        return fallback;
    }
    return static_cast<int64_t>(value);
}

inline int64_t compute_initial_refresh_wait(int64_t now_unix,
                                            int64_t last_refreshed_at,
                                            bool has_cached_token,
                                            const TokenRefreshConfig& cfg) {
    const int64_t interval = cfg.interval_sec > 0 ? cfg.interval_sec : 1800;
    const int64_t min_wait =
        std::min(std::max<int64_t>(0, cfg.min_initial_wait_sec), interval);

    if (last_refreshed_at <= 0) {
        return has_cached_token ? min_wait : interval;
    }

    int64_t age = now_unix - last_refreshed_at;
    int64_t wait = interval - age;
    if (wait < min_wait) wait = min_wait;
    if (wait > interval) wait = interval;
    return wait;
}

inline int64_t compute_retry_backoff(int consecutive_failures,
                                     const TokenRefreshConfig& cfg) {
    const int64_t interval = cfg.interval_sec > 0 ? cfg.interval_sec : 1800;
    const int64_t max_retry =
        cfg.max_retry_sec > 0 ? std::min(cfg.max_retry_sec, interval) : interval;
    const int64_t base = cfg.initial_retry_sec > 0
                             ? std::min(cfg.initial_retry_sec, max_retry)
                             : std::min<int64_t>(60, max_retry);
    if (consecutive_failures <= 1) return base;

    int64_t delay = base;
    for (int i = 1; i < consecutive_failures && delay < max_retry; ++i) {
        if (delay > max_retry / 2) {
            delay = max_retry;
            break;
        }
        delay *= 2;
    }
    return delay;
}

class TokenRefreshScheduler {
public:
    using RefreshFn = std::function<TokenRefreshResult()>;

    TokenRefreshScheduler(TokenRefreshConfig cfg,
                          RefreshFn refresh_fn,
                          TokenRefreshClock clock = TokenRefreshClock::system())
        : cfg_(cfg),
          refresh_fn_(std::move(refresh_fn)),
          clock_(std::move(clock)) {
        if (cfg_.interval_sec <= 0) cfg_.interval_sec = 1800;
        if (cfg_.min_initial_wait_sec < 0) cfg_.min_initial_wait_sec = 0;
        if (cfg_.initial_retry_sec <= 0) cfg_.initial_retry_sec = 60;
        if (cfg_.max_retry_sec <= 0) cfg_.max_retry_sec = cfg_.interval_sec;
        if (!clock_.now_unix || !clock_.wait_until) {
            clock_ = TokenRefreshClock::system();
        }
    }

    ~TokenRefreshScheduler() { stop(); }

    TokenRefreshScheduler(const TokenRefreshScheduler&) = delete;
    TokenRefreshScheduler& operator=(const TokenRefreshScheduler&) = delete;

    void start(int64_t initial_refreshed_at, bool has_cached_token) {
        std::lock_guard<std::mutex> lock(mu_);
        if (started_) return;
        stop_ = false;
        started_ = true;
        consecutive_failures_.store(0, std::memory_order_relaxed);
        refreshed_at_.store(initial_refreshed_at, std::memory_order_relaxed);

        const int64_t now = clock_.now_unix();
        const int64_t initial_wait = compute_initial_refresh_wait(
            now, initial_refreshed_at, has_cached_token, cfg_);
        const int64_t initial_target = now + initial_wait;
        next_refresh_at_.store(initial_target, std::memory_order_relaxed);

        worker_ = std::thread([this, initial_wait, initial_target]() {
            run_loop(initial_wait, initial_target);
        });
    }

    // Non-blocking stop request; safe to call from a shutdown watcher thread
    // or Windows console control handler before joining in `stop()`.
    void request_stop() {
        {
            std::lock_guard<std::mutex> lock(mu_);
            stop_ = true;
        }
        cv_.notify_all();
    }

    void stop() {
        request_stop();
        if (worker_.joinable()) {
            worker_.join();
        }
    }

    // Wakes the scheduler condition variable (used by injected test clocks).
    void notify() {
        {
            std::lock_guard<std::mutex> lock(mu_);
        }
        cv_.notify_all();
    }

    int64_t refreshed_at() const {
        return refreshed_at_.load(std::memory_order_relaxed);
    }

    int64_t next_refresh_at() const {
        return next_refresh_at_.load(std::memory_order_relaxed);
    }

    int consecutive_failures() const {
        return consecutive_failures_.load(std::memory_order_relaxed);
    }

private:
    void run_loop(int64_t wait_sec, int64_t target_unix) {
        auto stop_pred = [this]() { return stop_; };
        std::unique_lock<std::mutex> lock(mu_);
        while (!stop_) {
            const bool stopped =
                clock_.wait_until(lock, cv_, wait_sec, target_unix, stop_pred);
            if (stopped || stop_) break;

            lock.unlock();
            TokenRefreshResult result{};
            if (refresh_fn_) {
                result = refresh_fn_();
            }
            lock.lock();

            if (stop_) break;

            const int64_t now = clock_.now_unix();
            if (result.ok) {
                consecutive_failures_.store(0, std::memory_order_relaxed);
                if (result.refreshed_at > 0) {
                    refreshed_at_.store(result.refreshed_at,
                                        std::memory_order_relaxed);
                }
                wait_sec = cfg_.interval_sec;
            } else {
                const int failures =
                    consecutive_failures_.fetch_add(1, std::memory_order_relaxed) +
                    1;
                wait_sec = compute_retry_backoff(failures, cfg_);
            }
            target_unix = now + wait_sec;
            next_refresh_at_.store(target_unix, std::memory_order_relaxed);
        }
    }

    TokenRefreshConfig cfg_;
    RefreshFn refresh_fn_;
    TokenRefreshClock clock_;

    std::mutex mu_;
    std::condition_variable cv_;
    bool started_ = false;
    bool stop_ = false;
    std::thread worker_;

    std::atomic<int64_t> refreshed_at_{0};
    std::atomic<int64_t> next_refresh_at_{0};
    std::atomic<int> consecutive_failures_{0};
};

} // namespace native_lite
