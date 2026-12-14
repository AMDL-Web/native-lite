// native_lite_server.cpp — host-native wrapper-lite compatible HTTP server.
// Loads libdrm_client.so in-process and exposes wrapper-lite's HTTP envelope.
#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <memory>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cerrno>
#include <climits>
#include <csignal>
#include <cstring>
#include <ctime>
#include <dlfcn.h>
#include <fcntl.h>
#include <fstream>
#include <functional>
#include <iostream>
#include <mutex>
#include <poll.h>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <thread>
#include <vector>
#include <unistd.h>

#include "cJSON.h"
#include "third_party/adam-drm/native/drm_lib.h"
#include "native_apple_api.h"
#include "../common/adam_id.hpp"
#include "../common/cli_v2.hpp"
#include "../common/fairplay_aes_extract.hpp"
#include "../common/guest_watchdog.hpp"
#include "../common/logger.h"
#include "../common/process_stats.hpp"
#include "../common/tls_config.hpp"
#include "../common/token_refresh_scheduler.hpp"
#include "../common/wrapper_compat.hpp"
#include "absolute_path.h"

#ifndef CPPHTTPLIB_THREAD_POOL_COUNT
#define CPPHTTPLIB_THREAD_POOL_COUNT 8
#endif
#include "../common/cors.hpp"

typedef int (*backend_init_fn)(const char *, const char *, const char *);
typedef int (*drm_init_fn)(const drm_lib_config_t *);
typedef char *(*get_m3u8_fn)(uint64_t);
typedef int (*get_m3u8_with_sinfs_fn)(uint64_t, drm_m3u8_result_t *);
typedef void (*m3u8_result_free_fn)(drm_m3u8_result_t *);
typedef char *(*get_account_fn)(void);
typedef char *(*refresh_account_fn)(void);
typedef int (*key_capture_fn)(const char *, const char *, drm_key_capture_t *);
typedef void (*key_capture_free_fn)(drm_key_capture_t *);
typedef int (*recovery_active_fn)(void);
typedef unsigned (*key_context_epoch_fn)(void);
typedef const char *(*last_error_fn)(void);

static backend_init_fn p_backend_init;
static drm_init_fn p_drm_init;
static get_m3u8_fn p_get_m3u8;
static get_m3u8_with_sinfs_fn p_get_m3u8_with_sinfs;
static m3u8_result_free_fn p_m3u8_result_free;
static get_account_fn p_get_account;
static refresh_account_fn p_refresh_account;
static key_capture_fn p_key_capture;
static key_capture_free_fn p_key_capture_free;
static recovery_active_fn p_recovery_active;
static key_context_epoch_fn p_key_context_epoch;
static last_error_fn p_last_error;

static std::string g_runtime_dir;
static std::string g_session_dir;
static std::string g_android_id;
static std::string g_apple_id;
static std::string g_region;
static std::string g_android_dev_token;
static std::string g_web_dev_token;
static std::mutex g_tokens_mutex;
static std::timed_mutex g_playback_mutex;
static std::atomic<int64_t> g_music_token_refreshed_at{0};
static native_lite::TokenRefreshScheduler *g_token_scheduler = nullptr;
static int g_shutdown_pipe[2] = {-1, -1};

static void shutdown_signal_handler(int /*sig*/) {
    char byte = 's';
    if (g_shutdown_pipe[1] >= 0) {
        ssize_t ignored = write(g_shutdown_pipe[1], &byte, 1);
        (void)ignored;
    }
}

/* A guest call cannot be cancelled: libhybris runs the Android code on the
 * calling thread and the runtime exposes no abort primitive.  So every guest
 * call here runs on a detached helper thread that the request waits for with a
 * deadline.  On timeout the helper is abandoned, g_guest_stuck is set, and the
 * playback mutex is deliberately left locked: a second guest call on top of a
 * wedged one would corrupt the Android runtime.  The process stays alive and
 * keeps answering the endpoints that do not need the guest runtime, so the
 * supervisor can decide to restart it. */
static std::atomic<bool> g_guest_stuck{false};
static std::atomic<bool> g_recycle_scheduled{false};
static int g_guest_call_timeout_ms = 30000;
static int g_init_timeout_ms = 120000;

static void schedule_process_recycle(const char *what)
{
    if (getenv("NATIVE_NO_EXIT_ON_STUCK")) return;
    if (g_recycle_scheduled.exchange(true)) return;
    std::string op = what ? what : "guest";
    std::thread([op]() {
        std::this_thread::sleep_for(std::chrono::seconds(2));
        fprintf(stderr, "[ERROR] guest call timeout in %s; exiting 124 for supervisor restart\n",
                op.c_str());
        fflush(stderr);
        _exit(124);
    }).detach();
}

/* Persistent single-thread guest executor.  Guest calls are already serialized
 * by g_playback_mutex; reusing one worker thread avoids per-request detached
 * thread churn and the glibc malloc per-thread arena fragmentation it caused
 * under sustained /m3u8 + /key soak loads.  If a call exceeds its deadline the
 * caller marks g_guest_stuck and schedules a process recycle (_exit(124)),
 * preserving the original watchdog semantics. */
struct GuestExecutor {
    std::mutex mu;
    std::condition_variable cv_work;
    std::condition_variable cv_done;
    std::thread worker;
    std::function<void()> task;
    bool has_task = false;
    bool done = false;
    bool stop = false;
    bool started = false;

    ~GuestExecutor() {
        if (!started) return;
        if (g_guest_stuck.load()) {
            if (worker.joinable()) worker.detach();
            return;
        }
        {
            std::lock_guard<std::mutex> lock(mu);
            stop = true;
        }
        cv_work.notify_all();
        if (worker.joinable()) worker.join();
    }

    void start_locked() {
        if (started) return;
        started = true;
        worker = std::thread([this]() {
            for (;;) {
                std::function<void()> job;
                {
                    std::unique_lock<std::mutex> lock(mu);
                    cv_work.wait(lock, [this] { return has_task || stop; });
                    if (stop && !has_task) return;
                    job = std::move(task);
                    has_task = false;
                }
                job();
                {
                    std::lock_guard<std::mutex> lock(mu);
                    done = true;
                }
                cv_done.notify_all();
            }
        });
    }

    template <typename Fn>
    bool run(Fn &&fn, int timeout_ms) {
        std::unique_lock<std::mutex> lock(mu);
        start_locked();
        task = std::forward<Fn>(fn);
        done = false;
        has_task = true;
        cv_work.notify_one();
        return cv_done.wait_for(lock, std::chrono::milliseconds(timeout_ms),
                                [this] { return done; });
    }
};

static GuestExecutor g_guest_executor;

static long long monotonic_ms() {
    return (long long)std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
}

template <typename Fn>
static bool guest_call_bounded(const char *what, Fn fn, int timeout_ms = -1)
{
    if (timeout_ms <= 0) timeout_ms = g_guest_call_timeout_ms;
    if (g_guest_stuck.load()) return false;
    /* A lease refresh invalidates every key context; serving a guest call in the
     * middle of one returns stale keys or aborts the runtime. */
    if (p_recovery_active && p_recovery_active()) {
        fprintf(stderr, "[INFO] guest call %s skipped: lease recovery in progress\n", what);
        return false;
    }
    /* Bounded: an abandoned guest call keeps this mutex locked forever, and an
     * unbounded lock here would park every request thread and saturate the HTTP
     * worker pool (observed as ECONNREFUSED from the client at ~11 minutes). */
    if (!g_playback_mutex.try_lock_for(std::chrono::milliseconds(timeout_ms))) {
        fprintf(stderr, "[ERROR] guest call %s: playback mutex busy for %d ms\n", what, timeout_ms);
        return false;
    }
    if (g_guest_stuck.load()) {
        g_playback_mutex.unlock();
        return false;
    }
    /* Research switch (phase 5): run the guest call on the calling thread. */
    if (getenv("NATIVE_INLINE_GUEST")) {
        fn();
        g_playback_mutex.unlock();
        return true;
    }
    if (!g_guest_executor.run(std::move(fn), timeout_ms)) {
        g_guest_stuck.store(true);
        fprintf(stderr, "[ERROR] guest call %s exceeded %d ms; marking the guest backend stuck\n",
                what, timeout_ms);
        schedule_process_recycle(what);
        return false;
    }
    g_playback_mutex.unlock();
    return true;
}

/* A rotated playback lease invalidates every content key context, and the guest
 * reports that by throwing; the guard turns it into a failure return and schedules
 * a lease recovery.  Waiting for that recovery and running the call once more makes
 * the rotation invisible to the client instead of a one-off 500/503 (measured once
 * per lease period in the M6 soak).  The predicate returns whether the guest call
 * itself succeeded, so a completed-but-failed call is retried too. */
template <typename Fn>
static bool guest_call_with_recovery_retry(const char *what, Fn fn, int timeout_ms = -1)
{
    auto shared_fn = std::make_shared<std::decay_t<Fn>>(std::move(fn));
    auto attempt = [&](const char *tag) -> bool {
        auto ok = std::make_shared<std::atomic<bool>>(false);
        bool ran = guest_call_bounded(tag, [shared_fn, ok]() {
            ok->store((*shared_fn)(), std::memory_order_release);
        }, timeout_ms);
        return ran && ok->load(std::memory_order_acquire);
    };
    if (attempt(what)) return true;
    if (!p_recovery_active || !p_recovery_active()) return false;
    int wait_ms = getenv("NATIVE_RECOVERY_WAIT_MS") ? atoi(getenv("NATIVE_RECOVERY_WAIT_MS")) : 20000;
    long long deadline = monotonic_ms() + wait_ms;
    while (p_recovery_active() && monotonic_ms() < deadline) usleep(50000);
    if (p_recovery_active()) return false;
    fprintf(stderr, "[INFO] guest call %s retried after lease recovery\n", what);
    return attempt(what);
}

#include "../common/storefront_ids.inc"

static std::string read_trimmed(const std::string &path) {
    std::ifstream f(path);
    if (!f) return "";
    std::string s((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ' || s.back() == '\t')) s.pop_back();
    return s;
}

static std::string json_dump(cJSON *root) {
    char *p = cJSON_PrintUnformatted(root);
    if (!p) return "{}";
    std::string s(p);
    cJSON_free(p);
    return s;
}

static std::string json_success(cJSON *data) {
    cJSON *root = cJSON_CreateObject();
    cJSON_AddNumberToObject(root, "code", 0);
    cJSON_AddStringToObject(root, "msg", "SUCCESS");
    if (data) cJSON_AddItemToObject(root, "data", data);
    else cJSON_AddNullToObject(root, "data");
    std::string s = json_dump(root);
    cJSON_Delete(root);
    return s;
}

static std::string json_error(int code, const std::string &msg) {
    cJSON *root = cJSON_CreateObject();
    cJSON_AddNumberToObject(root, "code", code);
    cJSON_AddStringToObject(root, "msg", msg.c_str());
    std::string s = json_dump(root);
    cJSON_Delete(root);
    return s;
}

static std::string b64_encode(const uint8_t *data, size_t len) {
    static const char *tbl = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((len + 2) / 3) * 4);
    for (size_t i = 0; i < len; i += 3) {
        uint32_t n = uint32_t(data[i]) << 16;
        if (i + 1 < len) n |= uint32_t(data[i + 1]) << 8;
        if (i + 2 < len) n |= data[i + 2];
        out += tbl[(n >> 18) & 63];
        out += tbl[(n >> 12) & 63];
        out += (i + 1 < len) ? tbl[(n >> 6) & 63] : '=';
        out += (i + 2 < len) ? tbl[n & 63] : '=';
    }
    return out;
}

static std::string normalize_storefront_id(const std::string &raw) {
    if (raw.empty()) return "";
    if (raw.size() == 2 && std::isalpha((unsigned char)raw[0]) && std::isalpha((unsigned char)raw[1])) {
        std::string s = raw;
        std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c){ return char(std::tolower(c)); });
        return s;
    }
    std::string digits;
    for (char c : raw) {
        if (std::isdigit((unsigned char)c)) digits += c;
        else if (!digits.empty()) break;
    }
    return builtin_storefront_region(digits);
}

struct WebTokens {
    std::string dev_token;
    std::string music_token;
    std::string storefront_id;
    bool valid() const { return !dev_token.empty() && !music_token.empty(); }
};

static int64_t file_mtime(const std::string &path) {
    struct stat st{};
    return stat(path.c_str(), &st) == 0 ? static_cast<int64_t>(st.st_mtime) : 0;
}

static WebTokens get_web_tokens() {
    std::lock_guard<std::mutex> lock(g_tokens_mutex);
    static std::chrono::steady_clock::time_point last_attempt;
    const auto now = std::chrono::steady_clock::now();
    if (g_web_dev_token.empty()) {
        if (last_attempt == std::chrono::steady_clock::time_point{} ||
            now - last_attempt > std::chrono::seconds(60)) {
            last_attempt = now;
            std::string fresh = AppleApi::getDevToken();
            if (!fresh.empty()) g_web_dev_token = fresh;
        }
    } else if (now - last_attempt > std::chrono::hours(24)) {
        last_attempt = now;
        std::string fresh = AppleApi::getDevToken();
        if (!fresh.empty()) g_web_dev_token = fresh;
    }
    WebTokens out;
    out.dev_token = !g_web_dev_token.empty() ? g_web_dev_token : g_android_dev_token;
    out.music_token = g_tokens.music_token;
    out.storefront_id = g_tokens.storefront_id;
    return out;
}

static bool apply_account_tokens_json(const char *json, bool persist_cache) {
    if (!json) return false;
    cJSON *root = cJSON_Parse(json);
    if (!root) return false;
    const char *sf = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(root, "storefront_id"));
    const char *dev = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(root, "dev_token"));
    const char *music = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(root, "music_token"));
    std::string sf_str = sf ? sf : "";
    std::string dev_str = dev ? dev : "";
    std::string music_str = music ? music : "";
    cJSON_Delete(root);
    if (music_str.empty()) return false;
    {
        std::lock_guard<std::mutex> lock(g_tokens_mutex);
        g_android_dev_token = dev_str;
        g_tokens.dev_token = g_android_dev_token;
        g_tokens.music_token = music_str;
        g_tokens.storefront_id = normalize_storefront_id(sf_str);
        g_region = g_tokens.storefront_id;
        g_tokens.base_dir = g_session_dir;
        if (persist_cache) g_tokens.save();
    }
    return true;
}

static int64_t cached_music_token_mtime() {
    int64_t at = file_mtime(g_session_dir + "/MUSIC_TOKEN");
    if (at <= 0) at = file_mtime(g_session_dir + "/token_cache.json");
    return at;
}

static bool load_account_tokens() {
    const int64_t initial_mtime = cached_music_token_mtime();
    char *json = p_get_account();
    if (!json) return false;
    bool ok = apply_account_tokens_json(json, /*persist_cache=*/true);
    free(json);
    if (ok) {
        g_music_token_refreshed_at.store(initial_mtime, std::memory_order_relaxed);
    }
    return ok;
}

static native_lite::TokenRefreshResult refresh_account_tokens_live() {
    if (!p_refresh_account || g_guest_stuck.load()) {
        return native_lite::TokenRefreshResult{false, 0};
    }
    int timeout = g_guest_call_timeout_ms;
    if (const char *t = getenv("NATIVE_GUEST_TOKEN_TIMEOUT_MS")) {
        int v = atoi(t);
        if (v >= 1000 && v <= 300000) timeout = v;
    } else if (timeout < 45000) {
        timeout = 45000;
    }
    fprintf(stderr, "[INFO] background token refresh starting\n");
    struct OwnedStringOut {
        std::mutex mu;
        std::string value;
    };
    auto json_out = std::make_shared<OwnedStringOut>();
    bool ran = guest_call_with_recovery_retry("token-refresh", [json_out]() {
        char *raw = p_refresh_account();
        if (!raw || !*raw) {
            free(raw);
            return false;
        }
        std::string copy(raw);
        free(raw);
        std::lock_guard<std::mutex> lk(json_out->mu);
        json_out->value = std::move(copy);
        return true;
    }, timeout);
    if (!ran) {
        fprintf(stderr, "[WARN] background token refresh failed\n");
        return native_lite::TokenRefreshResult{false, 0};
    }
    std::string json;
    {
        std::lock_guard<std::mutex> lk(json_out->mu);
        json = std::move(json_out->value);
    }
    if (json.empty()) {
        fprintf(stderr, "[WARN] background token refresh failed\n");
        return native_lite::TokenRefreshResult{false, 0};
    }
    bool ok = apply_account_tokens_json(json.c_str(), /*persist_cache=*/true);
    if (!ok) {
        fprintf(stderr, "[WARN] background token refresh returned empty music token\n");
        return native_lite::TokenRefreshResult{false, 0};
    }
    int64_t refreshed_at = file_mtime(g_session_dir + "/MUSIC_TOKEN");
    if (refreshed_at <= 0) refreshed_at = static_cast<int64_t>(time(nullptr));
    g_music_token_refreshed_at.store(refreshed_at, std::memory_order_relaxed);
    fprintf(stderr, "[INFO] background token refresh completed\n");
    return native_lite::TokenRefreshResult{true, refreshed_at};
}

static void *must_sym(void *lib, const char *name, bool auth_mode = false) {
    void *p = dlsym(lib, name);
    if (!p) {
        fprintf(stderr, "missing symbol %s\n", name);
        if (auth_mode) {
            native_lite::cli_v2::emit_auth_result_error("runtime symbol unavailable");
        }
        exit(native_lite::cli_v2::kExitRuntimeError);
    }
    return p;
}

static void handle_m3u8(const httplib::Request &req, httplib::Response &res) {
    std::string adamId = req.get_param_value("adamId");
    if (adamId.empty()) { res.set_content(json_error(400, "missing adamId"), "application/json"); return; }
    uint64_t adam = 0;
    if (!native_lite::parse_adam_id(adamId, &adam)) { res.set_content(json_error(400, "invalid adamId"), "application/json"); return; }
    struct OwnedM3u8Result {
        drm_m3u8_result_t value{};
        bool owns = false;
        ~OwnedM3u8Result() {
            if (!owns) return;
            if (p_m3u8_result_free) p_m3u8_result_free(&value);
            else free(value.m3u8);
        }
    };
    auto holder = std::make_shared<OwnedM3u8Result>();
    bool m3u8_ok = guest_call_with_recovery_retry("m3u8", [adam, holder]() {
        if (holder->owns) {
            if (p_m3u8_result_free) p_m3u8_result_free(&holder->value);
            else free(holder->value.m3u8);
            holder->value = drm_m3u8_result_t{};
            holder->owns = false;
        }
        if (p_get_m3u8_with_sinfs && p_m3u8_result_free) {
            int rc = p_get_m3u8_with_sinfs(adam, &holder->value);
            if (rc == 0) holder->owns = true;
            return rc == 0 && holder->value.m3u8 && *holder->value.m3u8;
        }
        char *raw = p_get_m3u8(adam);
        if (!raw || !*raw) {
            free(raw);
            return false;
        }
        holder->value.m3u8 = raw;
        holder->owns = true;
        return true;
    });
    if (!m3u8_ok && g_guest_stuck.load()) {
        res.status = 504;
        res.set_content(json_error(504, "guest backend unavailable (call timed out)"), "application/json");
        return;
    }
    if (!m3u8_ok || !holder->value.m3u8 || !*holder->value.m3u8) {
        res.set_content(json_error(404, "failed to get m3u8"), "application/json");
        return;
    }
    cJSON *data = cJSON_CreateObject();
    cJSON_AddStringToObject(data, "adamId", adamId.c_str());
    cJSON_AddStringToObject(data, "m3u8", holder->value.m3u8);
    cJSON *asset_arr = cJSON_AddArrayToObject(data, "assets");
    for (size_t i = 0; i < holder->value.asset_count; ++i) {
        const drm_asset_sinf_group_t &group = holder->value.assets[i];
        cJSON *asset_obj = cJSON_CreateObject();
        cJSON_AddStringToObject(asset_obj, "url", group.url ? group.url : "");
        cJSON *sinf_arr = cJSON_AddArrayToObject(asset_obj, "sinfs");
        for (size_t j = 0; j < group.sinf_count; ++j) {
            const drm_sinf_entry_t &entry = group.sinfs[j];
            cJSON *sinf_obj = cJSON_CreateObject();
            cJSON_AddNumberToObject(sinf_obj, "id", (double)entry.id);
            cJSON_AddNumberToObject(sinf_obj, "sinf2Len", (double)entry.sinf2_len);
            const std::string sinf2_b64 = b64_encode(entry.sinf2, entry.sinf2_len);
            cJSON_AddStringToObject(sinf_obj, "sinf2", sinf2_b64.c_str());
            cJSON_AddItemToArray(sinf_arr, sinf_obj);
        }
        cJSON_AddItemToArray(asset_arr, asset_obj);
    }
    res.set_content(json_success(data), "application/json");
}

struct PrefetchTemplateCache {
    std::mutex mu;
    bool valid = false;
    unsigned lease_epoch = 0;
    std::chrono::steady_clock::time_point captured_at{};
    bool has_aes = false;
    native_lite::fairplay::Aes128CbcKey aes_key{};
    std::string compact_response;
    std::string legacy_response;
    std::string content_key;
    uint8_t ctx[0x8000]{};
    uint8_t state[0x2100]{};
    uint64_t rcx = 0, rax = 0, rdx = 0, r9 = 0, rbp = 0;
};
static PrefetchTemplateCache g_prefetch_cache;
static constexpr auto kPrefetchTemplateTTL = std::chrono::hours(6);

static std::string format_key_response(const std::string &adamId, const std::string &uri,
                                       const char *content_key, bool has_template,
                                       const uint8_t *ctx_bytes, const uint8_t *state_bytes,
                                       uint64_t rcx, uint64_t rax, uint64_t rdx,
                                       uint64_t r9, uint64_t rbp,
                                       const native_lite::fairplay::Aes128CbcKey *aes_key,
                                       bool want_compact)
{
    if (want_compact && aes_key) {
        return native_lite::fairplay::format_compact_key_envelope(*aes_key);
    }
    cJSON *data = cJSON_CreateObject();
    cJSON_AddStringToObject(data, "adamId", adamId.c_str());
    cJSON_AddStringToObject(data, "keyUri", uri.c_str());
    cJSON_AddStringToObject(data, "contentKey", content_key);
    cJSON_AddStringToObject(data, "device_id", g_android_id.c_str());
    if (aes_key) {
        std::string aes_key_b64 = native_lite::fairplay::base64_encode_key_or_iv(aes_key->key);
        std::string aes_iv_b64 = native_lite::fairplay::base64_encode_key_or_iv(aes_key->iv);
        cJSON_AddStringToObject(data, "aesKey", aes_key_b64.c_str());
        cJSON_AddStringToObject(data, "aesIv", aes_iv_b64.c_str());
    }
    if (has_template) {
        std::string ctx = b64_encode(ctx_bytes, 0x8000);
        std::string state = b64_encode(state_bytes, 0x2100);
        cJSON_AddStringToObject(data, "ctx", ctx.c_str());
        cJSON_AddStringToObject(data, "state", state.c_str());
        char tmp[64];
        snprintf(tmp, sizeof(tmp), "0x%llx", (unsigned long long)rcx); cJSON_AddStringToObject(data, "rcx", tmp);
        snprintf(tmp, sizeof(tmp), "0x%llx", (unsigned long long)rax); cJSON_AddStringToObject(data, "rax", tmp);
        snprintf(tmp, sizeof(tmp), "0x%llx", (unsigned long long)rdx); cJSON_AddStringToObject(data, "rdx", tmp);
        snprintf(tmp, sizeof(tmp), "0x%llx", (unsigned long long)r9);  cJSON_AddStringToObject(data, "r9", tmp);
        snprintf(tmp, sizeof(tmp), "0x%llx", (unsigned long long)rbp); cJSON_AddStringToObject(data, "rbp", tmp);
    }
    return json_success(data);
}

static void handle_key(const httplib::Request &req, httplib::Response &res) {
    std::string adamId = req.get_param_value("adamId");
    std::string uri = req.get_param_value("uri");
    const bool want_compact = native_lite::fairplay::is_compact_aes128cbc_format(
        req.get_param_value("format"));
    if (adamId.empty()) { res.set_content(json_error(400, "missing adamId"), "application/json"); return; }
    if (uri.empty()) { res.set_content(json_error(400, "missing uri"), "application/json"); return; }
    static const char *kPrefetchUri = "skd://itunes.apple.com/P000000000/s1/e1";
    if (adamId != "0" && uri == kPrefetchUri) {
        res.set_content(json_error(400, "invalid uri for adamId"), "application/json");
        return;
    }

    const bool is_prefetch = (adamId == "0" && uri == kPrefetchUri);
    std::unique_lock<std::mutex> prefetch_lock(g_prefetch_cache.mu, std::defer_lock);
    if (is_prefetch) {
        prefetch_lock.lock();
        const unsigned cur_epoch = p_key_context_epoch ? p_key_context_epoch() : 1;
        const auto now = std::chrono::steady_clock::now();
        if (g_prefetch_cache.valid &&
            g_prefetch_cache.lease_epoch == cur_epoch &&
            (now - g_prefetch_cache.captured_at) < kPrefetchTemplateTTL) {
            if (want_compact && g_prefetch_cache.has_aes && !g_prefetch_cache.compact_response.empty()) {
                res.set_content(g_prefetch_cache.compact_response, "application/json");
                return;
            }
            if (g_prefetch_cache.legacy_response.empty()) {
                g_prefetch_cache.legacy_response = format_key_response(
                    adamId, uri, g_prefetch_cache.content_key.c_str(), true,
                    g_prefetch_cache.ctx, g_prefetch_cache.state,
                    g_prefetch_cache.rcx, g_prefetch_cache.rax,
                    g_prefetch_cache.rdx, g_prefetch_cache.r9,
                    g_prefetch_cache.rbp,
                    g_prefetch_cache.has_aes ? &g_prefetch_cache.aes_key : nullptr,
                    false);
            }
            res.set_content(g_prefetch_cache.legacy_response, "application/json");
            return;
        }
    }

    struct OwnedKeyCapture {
        drm_key_capture_t cap{};
        bool owns = false;
        ~OwnedKeyCapture() {
            if (owns && p_key_capture_free) p_key_capture_free(&cap);
        }
    };
    auto cap_holder = std::make_shared<OwnedKeyCapture>();
    bool key_ok = guest_call_with_recovery_retry("key", [adamId, uri, cap_holder]() {
        if (cap_holder->owns && p_key_capture_free) {
            p_key_capture_free(&cap_holder->cap);
            cap_holder->cap = drm_key_capture_t{};
            cap_holder->owns = false;
        }
        int rc = p_key_capture(adamId.c_str(), uri.c_str(), &cap_holder->cap);
        if (rc == 0) cap_holder->owns = true;
        return rc == 0 && cap_holder->cap.content_key && *cap_holder->cap.content_key;
    });
    if (!key_ok && g_guest_stuck.load()) {
        res.status = 504;
        res.set_content(json_error(504, "guest backend unavailable (call timed out)"), "application/json");
        return;
    }
    if (!key_ok) {
        res.set_content(json_error(500, "key retrieval failed"), "application/json");
        return;
    }
    drm_key_capture_t &cap = cap_holder->cap;

    native_lite::fairplay::Aes128CbcKey aes_key{};
    bool has_aes = false;
    if (cap.has_template && cap.has_verify_plain) {
        has_aes = native_lite::fairplay::extract_and_verify_x86_aes128_cbc(
            cap.ctx, sizeof(cap.ctx), cap.state, sizeof(cap.state),
            cap.rcx, cap.rax, cap.verify_sample, cap.verify_plain,
            sizeof(cap.verify_plain), &aes_key);
        if (!has_aes) {
            fprintf(stderr, "[WARN] fairplay aes128cbc self-verification failed; falling back to x86 template\n");
        }
    }

    std::string body = format_key_response(adamId, uri, cap.content_key, cap.has_template,
                                           cap.ctx, cap.state,
                                           cap.rcx, cap.rax, cap.rdx, cap.r9, cap.rbp,
                                           has_aes ? &aes_key : nullptr, want_compact);

    if (is_prefetch && cap.has_template) {
        g_prefetch_cache.content_key = cap.content_key;
        memcpy(g_prefetch_cache.ctx, cap.ctx, sizeof(cap.ctx));
        memcpy(g_prefetch_cache.state, cap.state, sizeof(cap.state));
        g_prefetch_cache.rcx = cap.rcx;
        g_prefetch_cache.rax = cap.rax;
        g_prefetch_cache.rdx = cap.rdx;
        g_prefetch_cache.r9 = cap.r9;
        g_prefetch_cache.rbp = cap.rbp;
        g_prefetch_cache.has_aes = has_aes;
        g_prefetch_cache.aes_key = aes_key;
        g_prefetch_cache.compact_response = has_aes
            ? native_lite::fairplay::format_compact_key_envelope(aes_key)
            : std::string();
        g_prefetch_cache.legacy_response = (want_compact && has_aes) ? std::string() : body;
        g_prefetch_cache.lease_epoch = p_key_context_epoch ? p_key_context_epoch() : 1;
        g_prefetch_cache.captured_at = std::chrono::steady_clock::now();
        g_prefetch_cache.valid = true;
    }

    res.set_content(body, "application/json");
}

static void handle_lyrics(const httplib::Request &req, httplib::Response &res) {
    std::string adamId = req.get_param_value("adamId");
    std::string language = req.get_param_value("language");
    std::string syllable = req.get_param_value("syllable");
    std::string script = req.get_param_value("script");
    if (adamId.empty()) { res.set_content(json_error(400, "missing adamId"), "application/json"); return; }
    if (language.empty()) language = "en";
    bool use_syllable = true;
    if (!syllable.empty()) {
        std::string s = syllable;
        std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c){ return char(std::tolower(c)); });
        if (s == "0" || s == "false" || s == "no" || s == "off") use_syllable = false;
    }
    WebTokens tokens = get_web_tokens();
    if (!tokens.valid()) { res.set_content(json_error(500, "missing music/dev token, run --authenticate first"), "application/json"); return; }
    std::string lyrics = AppleApi::getLyrics(adamId, tokens.storefront_id, language, use_syllable, script,
                                             tokens.dev_token, tokens.music_token);
    if (lyrics.empty()) { res.set_content(json_error(404, "lyrics not found"), "application/json"); return; }
    cJSON *data = cJSON_CreateObject();
    cJSON_AddStringToObject(data, "adamId", adamId.c_str());
    cJSON_AddStringToObject(data, "syllable", use_syllable ? "true" : "false");
    cJSON_AddStringToObject(data, "lyrics", lyrics.c_str());
    res.set_content(json_success(data), "application/json");
}

static void handle_webplayback(const httplib::Request &req, httplib::Response &res) {
    std::string adamId = req.get_param_value("adamId");
    if (adamId.empty()) { res.set_content(json_error(400, "missing adamId"), "application/json"); return; }
    WebTokens tokens = get_web_tokens();
    if (!tokens.valid()) { res.set_content(json_error(500, "missing music/dev token, run --authenticate first"), "application/json"); return; }
    std::string m3u8 = AppleApi::getWebPlayback(adamId, tokens.dev_token, tokens.music_token);
    if (m3u8.empty()) { res.set_content(json_error(404, "webplayback not available"), "application/json"); return; }
    cJSON *data = cJSON_CreateObject();
    cJSON_AddStringToObject(data, "adamId", adamId.c_str());
    cJSON_AddStringToObject(data, "m3u8", m3u8.c_str());
    res.set_content(json_success(data), "application/json");
}

static void handle_license(const httplib::Request &req, httplib::Response &res) {
    cJSON *req_json = cJSON_Parse(req.body.c_str());
    if (!req_json) { res.set_content(json_error(400, "invalid JSON body"), "application/json"); return; }
    const char *adam_s = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(req_json, "adamId"));
    const char *challenge_s = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(req_json, "challenge"));
    const char *uri_s = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(req_json, "uri"));
    const char *drm_s = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(req_json, "drm-type"));
    std::string adamId = adam_s ? adam_s : "", challenge = challenge_s ? challenge_s : "";
    std::string uri = uri_s ? uri_s : "", drmType = drm_s ? drm_s : "";
    cJSON_Delete(req_json);
    if (adamId.empty() || challenge.empty() || uri.empty()) {
        res.set_content(json_error(400, "missing adamId, challenge, or uri"), "application/json"); return;
    }
    if (drmType.empty()) drmType = "wv";
    if (drmType != "wv" && drmType != "pr") {
        res.set_content(json_error(400, "drm-type must be wv or pr"), "application/json"); return;
    }
    WebTokens tokens = get_web_tokens();
    if (!tokens.valid()) { res.set_content(json_error(500, "missing music/dev token, run --authenticate first"), "application/json"); return; }
    std::string license;
    int renew = 0;
    if (!AppleApi::getLicense(adamId, challenge, uri, tokens.dev_token, tokens.music_token, drmType, license, renew)) {
        res.set_content(json_error(500, "license acquisition failed"), "application/json"); return;
    }
    cJSON *data = cJSON_CreateObject();
    cJSON_AddStringToObject(data, "adamId", adamId.c_str());
    cJSON_AddStringToObject(data, "license", license.c_str());
    cJSON_AddNumberToObject(data, "renew", renew);
    res.set_content(json_success(data), "application/json");
}

static void handle_token(const httplib::Request &, httplib::Response &res) {
    std::string region, music_token;
    {
        std::lock_guard<std::mutex> lock(g_tokens_mutex);
        region = g_tokens.storefront_id;
        music_token = g_tokens.music_token;
    }
    if (music_token.empty()) {
        res.status = 503;
        res.set_content(json_error(503, "music token not available"), "application/json");
        return;
    }
    int64_t refreshed_at = g_token_scheduler ? g_token_scheduler->refreshed_at()
                                             : g_music_token_refreshed_at.load(std::memory_order_relaxed);
    int64_t next_refresh_at = g_token_scheduler ? g_token_scheduler->next_refresh_at() : 0;
    cJSON *data = cJSON_CreateObject();
    cJSON_AddStringToObject(data, "region", region.c_str());
    cJSON_AddStringToObject(data, "music_token", music_token.c_str());
    cJSON_AddNumberToObject(data, "refreshed_at", (double)refreshed_at);
    cJSON_AddNumberToObject(data, "next_refresh_at", (double)next_refresh_at);
    res.set_content(json_success(data), "application/json");
}

struct LoginState {
    std::string base_dir;
    bool interactive = false;
    std::atomic<int> challenge_seq{0};
    std::atomic<bool> timed_out{false};
};

static void native_state_cb(const char *state, void *) {
    fprintf(stderr, "[INFO] wrapper state: %s\n", state ? state : "");
    fflush(stderr);
}

static void native_auth_cb(const char *type, char *out_buf, int out_size, void *userdata) {
    LoginState *login = (LoginState *)userdata;
    if (!type || !out_buf || out_size <= 0 || !login) return;
    if (strcmp(type, "2fa") != 0) return;

    const int seq = ++login->challenge_seq;
    if (login->interactive) {
        std::string code;
        const auto st = native_lite::cli_v2::wait_for_two_factor_code_interactive(
            std::to_string(seq), code, native_lite::cli_v2::kTwoFactorTimeoutSeconds);
        if (st == native_lite::cli_v2::TwoFactorReadStatus::kOk) {
            snprintf(out_buf, (size_t)out_size, "%s", code.c_str());
            native_lite::cli_v2::wipe_string(code);
            fprintf(stderr, "[INFO] 2FA code received from terminal; submitting\n");
            fflush(stderr);
            return;
        }
        if (st == native_lite::cli_v2::TwoFactorReadStatus::kTimedOut) {
            login->timed_out.store(true, std::memory_order_release);
            fprintf(stderr, "[WARN] 2FA code timed out after %ds; cancelling sign-in\n",
                    native_lite::cli_v2::kTwoFactorTimeoutSeconds);
            fflush(stderr);
            return;
        }
        fprintf(stderr, "[WARN] 2FA input cancelled; cancelling sign-in\n");
        fflush(stderr);
        return;
    }

    fprintf(stderr, "[INFO] 2FA required (challenge=%d), waiting for %s/2fa.txt (timeout=%ds)\n",
            seq, login->base_dir.c_str(), native_lite::cli_v2::kTwoFactorTimeoutSeconds);
    fflush(stderr);

    std::string code;
    if (native_lite::cli_v2::wait_for_two_factor_code_file(
            login->base_dir, std::to_string(seq), code,
            native_lite::cli_v2::kTwoFactorTimeoutSeconds,
            native_lite::cli_v2::kTwoFactorPollIntervalMs, stdout)) {
        snprintf(out_buf, (size_t)out_size, "%s", code.c_str());
        native_lite::cli_v2::wipe_string(code);
        fprintf(stderr, "[INFO] 2FA code received from file; submitting\n");
        fflush(stderr);
        return;
    }

    login->timed_out.store(true, std::memory_order_release);
    fprintf(stderr, "[WARN] 2FA code timed out after %ds; cancelling sign-in\n",
            native_lite::cli_v2::kTwoFactorTimeoutSeconds);
    fflush(stderr);
}

static std::string sanitize_error_reason(const char *raw, const std::string &secret_password) {
    std::string msg = (raw && *raw) ? raw : "authentication failed";
    for (char &c : msg) {
        if (c == '\r' || c == '\n' || c == '\t') c = ' ';
    }
    if (!secret_password.empty() && msg.find(secret_password) != std::string::npos) {
        return "authentication failed";
    }
    if (msg.size() > 240) msg.resize(240);
    return msg;
}

static bool write_text_file_atomic(const std::string &path, const std::string &content) {
    std::string tmp = path + ".tmp";
    int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    size_t written = 0;
    while (written < content.size()) {
        ssize_t n = write(fd, content.data() + written, content.size() - written);
        if (n <= 0) {
            close(fd);
            unlink(tmp.c_str());
            return false;
        }
        written += static_cast<size_t>(n);
    }
    bool ok = (fsync(fd) == 0);
    close(fd);
    if (!ok || rename(tmp.c_str(), path.c_str()) != 0) {
        unlink(tmp.c_str());
        return false;
    }
    chmod(path.c_str(), 0600);
    return true;
}

int main(int argc, char **argv) {
    namespace cli_v2 = native_lite::cli_v2;

    cli_v2::CliConfig cli;
    std::string parse_err;
    if (!cli_v2::parse_cli_args(argc, argv, cli, parse_err)) {
        fprintf(stderr, "[ERROR] %s\n%s", parse_err.c_str(), cli_v2::format_usage(argv[0]).c_str());
        return cli_v2::kExitUsageError;
    }
    if (cli.help) {
        std::string usage_text = cli_v2::format_usage(argv[0]);
        fwrite(usage_text.data(), 1, usage_text.size(), stdout);
        fflush(stdout);
        return cli_v2::kExitOk;
    }

    const bool authenticate_mode = cli.authenticate;
    const bool interactive_login = cli.login;
    const bool login_mode = authenticate_mode || interactive_login;
    cli_v2::AuthCredentials creds;
    if (authenticate_mode) {
        std::string cred_err;
        if (!cli_v2::read_auth_credentials_from_stream(stdin, creds, cred_err)) {
            cli_v2::emit_auth_result_error(cred_err);
            return cli_v2::kExitUsageError;
        }
    } else if (interactive_login) {
        std::string cred_err;
        if (!cli_v2::read_auth_credentials_interactive(creds, cred_err)) {
            fprintf(stderr, "[ERROR] %s\n", cred_err.c_str());
            fflush(stderr);
            return cli_v2::kExitUsageError;
        }
    }

    auto fail_startup = [&](int code, const std::string &reason) -> int {
        if (authenticate_mode) {
            cli_v2::emit_auth_result_error(reason);
        }
        return code;
    };

    const std::string host = cli.host;
    const int port = cli.port;
    g_runtime_dir = cli.runtime_dir.empty() ? cli_v2::executable_dir() : cli.runtime_dir;
    g_session_dir = cli.base_dir;
    if (g_runtime_dir.empty() || g_session_dir.empty()) {
        fprintf(stderr, "[ERROR] failed to resolve runtime or session directory\n");
        return fail_startup(cli_v2::kExitUsageError, "failed to resolve runtime or session directory");
    }
    /* Absolute paths only: see absolute_dir(). */
    g_runtime_dir = absolute_dir(g_runtime_dir);
    g_session_dir = absolute_dir(g_session_dir);
    native_lite::tls::set_runtime_dir(g_runtime_dir);
    if (access(g_session_dir.c_str(), W_OK) != 0) {
        if (login_mode) {
            (void)mkdir(g_session_dir.c_str(), 0700);
        }
    }
    if (access(g_session_dir.c_str(), W_OK) != 0) {
        fprintf(stderr, "[ERROR] session directory %s is not writable: %s\n",
                g_session_dir.c_str(), strerror(errno));
        return fail_startup(cli_v2::kExitUsageError, "session directory is not writable");
    }
    if (!cli.proxy.empty()) setenv("all_proxy", cli.proxy.c_str(), 1);
    if (const char *t = getenv("NATIVE_GUEST_TIMEOUT_MS")) g_guest_call_timeout_ms = atoi(t);
    if (const char *t = getenv("NATIVE_INIT_TIMEOUT_MS")) {
        g_init_timeout_ms = atoi(t);
    } else if (login_mode) {
        /* 2FA waiting allows up to 180s; keep the enclosing init deadline above that. */
        g_init_timeout_ms = (cli_v2::kTwoFactorTimeoutSeconds + 60) * 1000;
    }

    std::string lib64 = g_runtime_dir + "/rootfs/system/lib64";
    std::string linker = g_runtime_dir + "/hybris-linker";
    std::string core = g_runtime_dir + "/libhybris-core.so";
    std::string client = g_runtime_dir + "/libdrm_client.so";
    void *lib = dlopen(client.c_str(), RTLD_NOW | RTLD_LOCAL);
    if (!lib) {
        fprintf(stderr, "[ERROR] dlopen client failed: %s\n", dlerror());
        return fail_startup(cli_v2::kExitRuntimeError, "failed to load native runtime client");
    }
    p_backend_init = (backend_init_fn)must_sym(lib, "hybris_backend_init", authenticate_mode);
    p_drm_init = (drm_init_fn)dlsym(lib, "aml_lib_init_guarded");
    if (!p_drm_init) p_drm_init = (drm_init_fn)must_sym(lib, "drm_lib_init", authenticate_mode);
    p_get_m3u8 = (get_m3u8_fn)dlsym(lib, "aml_get_m3u8_guarded");
    if (!p_get_m3u8) p_get_m3u8 = (get_m3u8_fn)must_sym(lib, "drm_lib_get_m3u8", authenticate_mode);
    p_get_m3u8_with_sinfs = (get_m3u8_with_sinfs_fn)dlsym(lib, "aml_get_m3u8_with_sinfs_guarded");
    if (!p_get_m3u8_with_sinfs) p_get_m3u8_with_sinfs = (get_m3u8_with_sinfs_fn)dlsym(lib, "drm_lib_get_m3u8_with_sinfs");
    p_m3u8_result_free = (m3u8_result_free_fn)dlsym(lib, "drm_lib_m3u8_result_free");
    p_get_account = (get_account_fn)must_sym(lib, "drm_lib_get_account", authenticate_mode);
    p_refresh_account = (refresh_account_fn)dlsym(lib, "aml_refresh_account_guarded");
    if (!p_refresh_account) p_refresh_account = (refresh_account_fn)dlsym(lib, "drm_lib_refresh_account");
    /* The guarded wrappers arm a SIGABRT recovery point: Apple throws SVError
     * when a key context is stale, and without one the bionic terminate handler
     * aborts the process. */
    p_key_capture = (key_capture_fn)dlsym(lib, "aml_key_capture_guarded");
    if (!p_key_capture) p_key_capture = (key_capture_fn)must_sym(lib, "drm_lib_get_key_capture", authenticate_mode);
    p_key_capture_free = (key_capture_free_fn)must_sym(lib, "drm_lib_key_capture_free", authenticate_mode);
    p_recovery_active = (recovery_active_fn)dlsym(lib, "drm_lib_is_recovery_active");
    p_key_context_epoch = (key_context_epoch_fn)dlsym(lib, "drm_lib_key_context_epoch");
    p_last_error = (last_error_fn)must_sym(lib, "drm_lib_last_error", authenticate_mode);

    if (p_backend_init(linker.c_str(), lib64.c_str(), core.c_str()) != 0) {
        fprintf(stderr, "[ERROR] backend init failed\n");
        return fail_startup(cli_v2::kExitRuntimeError, "native runtime backend initialization failed");
    }
    std::string android_id = read_trimmed(g_session_dir + "/ANDROID_ID");
    if (login_mode) {
        /* A fresh login starts from the account directory the caller supplied.
         * Keep a stable device identity per account, as wrapper-lite does. */
        if (android_id.empty()) {
            android_id = native_lite::wrapper_compat::hash_android_id(creds.username);
            if (!write_text_file_atomic(g_session_dir + "/ANDROID_ID", android_id + "\n")) {
                fprintf(stderr, "[ERROR] failed to persist ANDROID_ID\n");
                return fail_startup(cli_v2::kExitRuntimeError, "failed to persist device identity");
            }
        }
    }
    if (android_id.empty()) {
        /* Match wrapper-lite service mode: fall back to the built-in default ID
         * when an imported session has no ANDROID_ID file. */
        android_id = native_lite::wrapper_compat::kDefaultAndroidId;
        fprintf(stderr, "[WARN] session has no ANDROID_ID; falling back to default device_id\n");
    }
    g_android_id = android_id;
    std::string device = "Music/5.0.2/Android/10/Pixel 8/7663314/en-US/en-US/" + android_id;
    /* The init call reads this configuration for as long as it runs, and a
     * timed-out init keeps running, so it is never freed. */
    struct InitContext {
        std::string device;
        std::string lib64;
        std::string login_user;
        std::string login_pass;
        LoginState state;
        drm_lib_config_t cfg;
        InitContext(const std::string &d, const std::string &l)
            : device(d), lib64(l) {
            state.base_dir = g_session_dir;
        }
    };
    auto *init_ctx = new InitContext(device, lib64);
    init_ctx->state.interactive = interactive_login;
    init_ctx->login_user = creds.username;
    init_ctx->login_pass = creds.password;
    memset(&init_ctx->cfg, 0, sizeof(init_ctx->cfg));
    drm_lib_config_t &cfg = init_ctx->cfg;
    cfg.base_dir = g_session_dir.c_str();
    cfg.lib64_dir = init_ctx->lib64.c_str();
    cfg.device_info = init_ctx->device.c_str();
    cfg.offline_only = 0;
    if (login_mode) {
        cfg.username = init_ctx->login_user.c_str();
        cfg.password = init_ctx->login_pass.c_str();
        cfg.auth_cb = native_auth_cb;
        cfg.auth_ud = &init_ctx->state;
        fprintf(stderr, "[INFO] native-lite %s mode\n",
                interactive_login ? "interactive login" : "authenticate");
    }
    cfg.state_cb = native_state_cb;
    fprintf(stderr, "[INFO] native-lite initializing FairPlay/session\n");
    auto init_rc = std::make_shared<int>(-1);
    drm_lib_config_t *init_cfg = &init_ctx->cfg;
    bool init_finished = guest_call_bounded("init", [init_cfg, init_rc]() { *init_rc = p_drm_init(init_cfg); },
                                            g_init_timeout_ms);
    if (login_mode) {
        const std::string account_name = creds.username;
        const bool two_factor_timed_out = init_ctx->state.timed_out.load(std::memory_order_acquire);

        if (two_factor_timed_out || !init_finished) {
            /* Do not read p_last_error() or mutate init_ctx while an unfinished
             * guest worker thread may still be touching them. */
            cli_v2::wipe_string(creds.password);
            const char *reason = two_factor_timed_out
                ? "two-factor authentication timed out"
                : "authentication timed out";
            fprintf(stderr, "[ERROR] %s; exiting %d\n", reason, cli_v2::kExitTimeout);
            fflush(stderr);
            if (authenticate_mode) {
                cli_v2::emit_auth_result_error(reason);
            }
            _exit(cli_v2::kExitTimeout);
        }

        const int rc = *init_rc;
        std::string safe_err;
        if (rc != 0) {
            safe_err = sanitize_error_reason(p_last_error(), creds.password);
        }
        cli_v2::wipe_string(init_ctx->login_pass);
        cli_v2::wipe_string(creds.password);

        if (rc != 0) {
            fprintf(stderr, "[ERROR] native-lite authentication failed: %s\n", safe_err.c_str());
            fflush(stderr);
            if (authenticate_mode) {
                cli_v2::emit_auth_result_error(safe_err);
            }
            _exit(cli_v2::kExitRuntimeError);
        }
        if (!load_account_tokens()) {
            fprintf(stderr, "[ERROR] native-lite authentication produced no music token\n");
            fflush(stderr);
            if (authenticate_mode) {
                cli_v2::emit_auth_result_error("authentication produced no music token");
            }
            _exit(cli_v2::kExitRuntimeError);
        }
        if (!write_text_file_atomic(g_session_dir + "/APPLE_ID", account_name + "\n")) {
            fprintf(stderr, "[ERROR] failed to persist APPLE_ID\n");
            fflush(stderr);
            if (authenticate_mode) {
                cli_v2::emit_auth_result_error("failed to persist account metadata");
            }
            _exit(cli_v2::kExitRuntimeError);
        }
        fprintf(stderr, "[INFO] native-lite authentication succeeded region=%s\n", g_region.c_str());
        fflush(stderr);
        if (authenticate_mode) {
            cli_v2::emit_auth_result_ok(account_name, g_region);
        } else {
            cli_v2::print_interactive_login_success(
                account_name, g_region, g_session_dir, argv[0], cli.runtime_dir);
        }
        _exit(cli_v2::kExitOk);
    }

    bool degraded = !init_finished;
    if (init_finished && *init_rc != 0) {
        fprintf(stderr, "[ERROR] native-lite init failed: %s\n", p_last_error());
        return cli_v2::kExitRuntimeError;
    }
    if (degraded) {
        if (!getenv("NATIVE_NO_EXIT_ON_STUCK")) {
            fprintf(stderr, "[ERROR] native-lite init timed out after %d ms; exiting 124\n", g_init_timeout_ms);
            _exit(cli_v2::kExitTimeout);
        }
        /* The guest runtime never returned.  Keep the HTTP surface alive so the
         * process stays supervisable: token/status answers come from the token
         * cache on disk, every guest-backed endpoint answers 504. */
        fprintf(stderr, "[ERROR] native-lite init timed out after %d ms; serving degraded "
                        "(guest endpoints return 504)\n", g_init_timeout_ms);
        g_tokens.base_dir = g_session_dir;
        g_tokens.load();
        if (!g_tokens.storefront_id.empty()) g_region = normalize_storefront_id(g_tokens.storefront_id);
        g_music_token_refreshed_at.store(cached_music_token_mtime(), std::memory_order_relaxed);
    } else if (!load_account_tokens()) {
        fprintf(stderr, "[ERROR] native-lite init produced no music token\n");
        return cli_v2::kExitRuntimeError;
    }
    g_apple_id = read_trimmed(g_session_dir + "/APPLE_ID");
    fprintf(stderr, "[INFO] native-lite ready region=%s\n", g_region.c_str());

    httplib::Server svr;
    if (cli.cors) native_lite::enable_cors(svr);
    svr.set_read_timeout(10, 0);
    svr.set_write_timeout(30, 0);
    svr.set_keep_alive_max_count(256);
    svr.set_keep_alive_timeout(30);
    svr.set_payload_max_length(4 << 20);
    svr.set_tcp_nodelay(true);
    svr.Get("/m3u8", handle_m3u8);
    svr.Get("/key", handle_key);
    svr.Get("/lyrics", handle_lyrics);
    svr.Get("/webplayback", handle_webplayback);
    svr.Get("/token", handle_token);
    svr.Post("/license", handle_license);
    svr.Get("/status", [](const httplib::Request &, httplib::Response &res) {
        cJSON *data = cJSON_CreateObject();
        cJSON *regions = cJSON_CreateArray();
        std::string sf;
        {
            std::lock_guard<std::mutex> lock(g_tokens_mutex);
            sf = g_tokens.storefront_id;
        }
        if (!sf.empty()) cJSON_AddItemToArray(regions, cJSON_CreateString(sf.c_str()));
        cJSON_AddItemToObject(data, "regions", regions);
        cJSON_AddStringToObject(data, "name", g_apple_id.c_str());
        cJSON *capabilities = cJSON_CreateObject();
        cJSON_AddBoolToObject(capabilities, "key", true);
        cJSON *key_formats = cJSON_CreateArray();
        cJSON_AddItemToArray(key_formats, cJSON_CreateString("aes128cbc"));
        cJSON_AddItemToArray(key_formats, cJSON_CreateString("x86"));
        cJSON_AddItemToObject(capabilities, "keyFormats", key_formats);
        cJSON_AddItemToObject(data, "capabilities", capabilities);
        unsigned key_epoch = p_key_context_epoch ? p_key_context_epoch() : 1;
        cJSON_AddNumberToObject(data, "keyEpoch", (double)key_epoch);
        cJSON_AddStringToObject(data, "nativeInit",
                                g_guest_stuck.load() ? "guest_stuck" : "ok");
        res.set_content(json_success(data), "application/json");
    });
    svr.set_error_handler([](const httplib::Request &, httplib::Response &res) {
        if (res.status == 404) res.set_content(json_error(404, "not found"), "application/json");
    });
    svr.set_exception_handler([](const httplib::Request &, httplib::Response &res, std::exception_ptr ep) {
        try {
            if (ep) std::rethrow_exception(ep);
        } catch (const std::exception &e) {
            fprintf(stderr, "[ERROR] handler exception: %s\n", e.what());
        } catch (...) {
            fprintf(stderr, "[ERROR] handler exception: unknown\n");
        }
        fflush(stderr);
        res.set_content(json_error(500, "internal error"), "application/json");
    });
    native_lite::TokenRefreshConfig refresh_cfg;
    refresh_cfg.interval_sec = native_lite::token_refresh_interval_from_env(1800);
    refresh_cfg.max_retry_sec = refresh_cfg.interval_sec;
    native_lite::TokenRefreshScheduler token_scheduler(refresh_cfg, refresh_account_tokens_live);
    if (!degraded && p_refresh_account) {
        bool has_token = false;
        {
            std::lock_guard<std::mutex> lock(g_tokens_mutex);
            has_token = !g_tokens.music_token.empty();
        }
        g_token_scheduler = &token_scheduler;
        token_scheduler.start(g_music_token_refreshed_at.load(std::memory_order_relaxed), has_token);
    }

    std::atomic<bool> shutdown_requested{false};
    std::mutex stats_mu;
    std::condition_variable stats_cv;
    bool stats_stop = false;
    std::thread stats_thread;
    const int stats_interval_ms = native_lite::guest_timeout_ms("NATIVE_STATS_INTERVAL_MS", 60000);
    if (stats_interval_ms > 0) {
        stats_thread = std::thread([&stats_mu, &stats_cv, &stats_stop, stats_interval_ms]() {
            std::unique_lock<std::mutex> lock(stats_mu);
            while (!stats_cv.wait_for(lock, std::chrono::milliseconds(stats_interval_ms),
                                      [&stats_stop]() { return stats_stop; })) {
                const unsigned epoch = p_key_context_epoch ? p_key_context_epoch() : 0;
                fprintf(stderr, "[stats] rss_kb=%lu threads=%u kd_epoch=%u\n",
                        native_lite::process_rss_kb(),
                        native_lite::process_thread_count(),
                        epoch);
                fflush(stderr);
            }
        });
    }

    std::thread shutdown_watcher;
    bool has_shutdown_pipe = (pipe(g_shutdown_pipe) == 0);
    if (has_shutdown_pipe) {
        fcntl(g_shutdown_pipe[0], F_SETFD, FD_CLOEXEC);
        fcntl(g_shutdown_pipe[1], F_SETFD, FD_CLOEXEC);
        fcntl(g_shutdown_pipe[1], F_SETFL, O_NONBLOCK);
        struct sigaction sa{};
        sa.sa_handler = shutdown_signal_handler;
        sigemptyset(&sa.sa_mask);
        sigaction(SIGINT, &sa, nullptr);
        sigaction(SIGTERM, &sa, nullptr);
        shutdown_watcher = std::thread([&svr, &token_scheduler, &shutdown_requested, &stats_mu, &stats_cv, &stats_stop]() {
            struct pollfd pfd{};
            pfd.fd = g_shutdown_pipe[0];
            pfd.events = POLLIN;
            while (poll(&pfd, 1, -1) < 0 && errno == EINTR) {}
            char byte = 0;
            ssize_t n = read(g_shutdown_pipe[0], &byte, 1);
            if (n > 0 && byte == 's') {
                shutdown_requested.store(true, std::memory_order_relaxed);
                fprintf(stderr, "[INFO] shutdown signal received, stopping native-lite\n");
                {
                    std::lock_guard<std::mutex> lock(stats_mu);
                    stats_stop = true;
                }
                stats_cv.notify_all();
                token_scheduler.request_stop();
                svr.stop();
                svr.decommission();
            }
        });
    }

    fprintf(stderr, "[INFO] native-lite listening on %s:%d\n", host.c_str(), port);
    bool listen_ok = !shutdown_requested.load(std::memory_order_relaxed) &&
                     svr.listen(host.c_str(), port);

    {
        std::lock_guard<std::mutex> lock(stats_mu);
        stats_stop = true;
    }
    stats_cv.notify_all();
    if (stats_thread.joinable()) stats_thread.join();

    if (has_shutdown_pipe) {
        char done = 'd';
        ssize_t ignored = write(g_shutdown_pipe[1], &done, 1);
        (void)ignored;
        if (shutdown_watcher.joinable()) shutdown_watcher.join();
        close(g_shutdown_pipe[0]);
        close(g_shutdown_pipe[1]);
        g_shutdown_pipe[0] = g_shutdown_pipe[1] = -1;
    }
    token_scheduler.stop();
    g_token_scheduler = nullptr;
    if (!listen_ok && !shutdown_requested.load(std::memory_order_relaxed)) {
        fprintf(stderr, "[ERROR] listen failed on %s:%d\n", host.c_str(), port);
        return 1;
    }
    return 0;
}
