// native_lite_server.cpp — host-native wrapper-lite compatible HTTP server.
// Loads libdrm_client.so in-process and exposes wrapper-lite's HTTP envelope.
#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iostream>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <thread>
#include <vector>
#ifdef _WIN32
#include <io.h>
#include <windows.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <process.h>
#else
#include <unistd.h>
#endif

#include "cJSON.h"
#include "third_party/adam-drm/native/drm_lib.h"
#include "native_apple_api.h"
#include "../common/adam_id.hpp"
#include "../common/cli_v2.hpp"
#include "../common/fairplay_aes_extract.hpp"
#include "../common/logger.h"
#include "../common/tls_config.hpp"
#include "../common/token_refresh_scheduler.hpp"
#include "../common/wrapper_compat.hpp"
#include "platform_dl.h"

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
typedef const char *(*last_error_fn)(void);
typedef int (*key_context_count_fn)(void);
typedef unsigned (*key_context_epoch_fn)(void);
typedef unsigned (*lease_epoch_fn)(void);
typedef int (*recovery_active_fn)(void);
typedef void (*schedule_recovery_fn)(int);
typedef int (*recovery_pending_fn)(void);


#ifdef _WIN32
static int portable_setenv(const char *name, const char *value, int overwrite) {
    if (!overwrite && getenv(name) != nullptr) return 0;
    return _putenv_s(name, value ? value : "");
}
#define portable_unlink _unlink
#else
static int portable_setenv(const char *name, const char *value, int overwrite) {
    return setenv(name, value, overwrite);
}
#define portable_unlink unlink
#endif

static backend_init_fn p_backend_init;
static drm_init_fn p_drm_init;
static get_m3u8_fn p_get_m3u8;
static get_m3u8_with_sinfs_fn p_get_m3u8_with_sinfs;
static m3u8_result_free_fn p_m3u8_result_free;
static get_account_fn p_get_account;
static refresh_account_fn p_refresh_account;
static key_capture_fn p_key_capture;
static key_capture_free_fn p_key_capture_free;
static last_error_fn p_last_error;
static key_context_count_fn p_key_context_count;
static key_context_epoch_fn p_key_context_epoch;
static lease_epoch_fn p_lease_epoch;
static recovery_active_fn p_recovery_active;
static schedule_recovery_fn p_schedule_recovery;
static recovery_pending_fn p_recovery_pending;

static std::string g_runtime_dir;
static std::string g_session_dir;
static std::string g_android_id;
static std::string g_apple_id;
static std::string g_region;
static std::string g_android_dev_token;
static std::string g_web_dev_token;
static std::mutex g_tokens_mutex;
static std::atomic<int64_t> g_music_token_refreshed_at{0};
static native_lite::TokenRefreshScheduler *g_token_scheduler = nullptr;
static std::mutex g_shutdown_mutex;
static httplib::Server *g_shutdown_server = nullptr;
static native_lite::TokenRefreshScheduler *g_shutdown_scheduler = nullptr;
static std::atomic<bool> g_shutdown_requested{false};

#ifdef _WIN32
static BOOL WINAPI console_ctrl_handler(DWORD ctrl_type) {
    switch (ctrl_type) {
    case CTRL_C_EVENT:
    case CTRL_BREAK_EVENT:
    case CTRL_CLOSE_EVENT:
    case CTRL_SHUTDOWN_EVENT: {
        g_shutdown_requested.store(true, std::memory_order_relaxed);
        fprintf(stderr, "[INFO] shutdown control event %lu received, stopping native-lite\n",
                (unsigned long)ctrl_type);
        fflush(stderr);
        std::lock_guard<std::mutex> lock(g_shutdown_mutex);
        if (g_shutdown_scheduler) g_shutdown_scheduler->request_stop();
        if (g_shutdown_server) {
            g_shutdown_server->stop();
            g_shutdown_server->decommission();
        }
        return TRUE;
    }
    default:
        return FALSE;
    }
}
#endif

#include "../common/storefront_ids.inc"

/* Absolute paths only.  The guest receives the session directory through
 * drm_posix_path(), which turns "C:\\a\\b" into "/C:/a/b" and relies on the
 * libhybris path shim to strip that leading slash again; a *relative* path stays
 * relative and the bionic side roots it at the current drive (open("session")
 * becomes "\\session" = "C:\\session"), where the account store cannot be
 * created.  Linux lost a day to the same argument (docs/linux.md phase 5).
 * Resolve here so a launcher that passes a relative path still works, and refuse
 * an unwritable directory instead of starting into a session with no bag cache. */
static std::string absolute_dir(const std::string &path) {
#ifdef _WIN32
    char full[MAX_PATH * 4];
    if (!path.empty() && _fullpath(full, path.c_str(), sizeof(full))) return std::string(full);
#endif
    return path;
}

static bool dir_writable(const std::string &path) {
    std::string probe = path + "/.native-lite-write-probe";
    FILE *f = fopen(probe.c_str(), "wb");
    if (!f) return false;
    fclose(f);
    portable_unlink(probe.c_str());
    return true;
}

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

/* Guest calls are synchronous and have no safe cancellation primitive.  Run
 * each network/lease-sensitive operation on a detached worker, bound the HTTP
 * wait, and recycle the per-account process shortly after a timeout.  The
 * supervisor contract owns the actual restart; exiting is the only safe way
 * to abandon a thread that may still hold Apple's non-reentrant runtime state. */
static std::atomic<bool> g_recycle_scheduled{false};

static void schedule_process_recycle(const std::string &operation) {
    if (g_recycle_scheduled.exchange(true)) return;
    std::thread([operation] {
        std::this_thread::sleep_for(std::chrono::seconds(2));
        fprintf(stderr, "[ERROR] guest call timeout in %s; exiting for supervisor restart\n", operation.c_str());
        fflush(stderr);
#ifdef _WIN32
        _exit(124);
#else
        _Exit(124);
#endif
    }).detach();
}

template <typename T, typename F>
static bool run_guest_bounded(const std::string &operation, int timeout_ms, F fn, T *out) {
    struct State {
        std::mutex mutex;
        std::condition_variable cv;
        bool done = false;
        std::optional<T> value;
    };
    auto state = std::make_shared<State>();
    /* Never detach a completed worker: a detached winpthread thread leaks one
     * OS handle (and its retained stack) at exit on this toolchain, which is
     * one handle per served guest call.  The success path joins; only the
     * dying-process timeout path detaches, and that process is exiting anyway. */
    std::thread worker([state, fn]() mutable {
        T value = fn();
        {
            std::lock_guard<std::mutex> lock(state->mutex);
            state->value = std::move(value);
            state->done = true;
        }
        state->cv.notify_one();
    });

    bool finished;
    {
        std::unique_lock<std::mutex> lock(state->mutex);
        finished = state->cv.wait_for(lock, std::chrono::milliseconds(timeout_ms),
                                      [&] { return state->done; });
    }
    if (finished) {
        worker.join();
        if (out) *out = std::move(*state->value);
        return true;
    }
    fprintf(stderr, "[ERROR] guest call timed out: %s (%d ms)\n", operation.c_str(), timeout_ms);
    worker.detach();
    schedule_process_recycle(operation);
    return false;
}

static int guest_timeout_ms(const char *name, int fallback) {
    const char *raw = getenv(name);
    if (!raw || !*raw) return fallback;
    char *end = nullptr;
    long v = strtol(raw, &end, 10);
    if (end == raw || v < 1000 || v > 300000) return fallback;
    return (int)v;
}

/* ── lease rotation is not an error the client should see ────────────────────
 * A rotated playback lease invalidates every content key context, and the guest
 * reports that by throwing SVError; the guarded entry points turn it into a
 * failure return and schedule a lease refresh.  Serving a guest call *during* a
 * refresh returns stale keys, so calls are deferred while one runs, and a call
 * that failed for that reason is retried once after the refresh completed.  The
 * client sees one slow request instead of a 500/503 per lease period. */
static bool recovery_active() { return p_recovery_active && p_recovery_active() != 0; }

static long long now_ms() {
    return (long long)std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
}

static int recovery_wait_ms() {
    const char *raw = getenv("NATIVE_RECOVERY_WAIT_MS");
    if (!raw || !*raw) return 20000;
    int v = atoi(raw);
    return (v < 1000 || v > 120000) ? 20000 : v;
}

/* Returns false when the refresh did not finish inside the budget. */
static bool wait_for_recovery() {
    const long long deadline = now_ms() + recovery_wait_ms();
    while (recovery_active() && now_ms() < deadline) Sleep(50);
    return !recovery_active();
}

enum class GuestOutcome { Ok, Failed, Busy };

/* Runs one guest call with the lease-rotation rules above.  `Failed` keeps the
 * existing meaning: the watchdog fired (and the process is on its way out) or
 * the call could not be dispatched; the caller answers 503.  A call that
 * completed but returned a failure is still `Ok` — the caller reads its own
 * result struct and decides, exactly as before. */
template <typename T, typename F>
static GuestOutcome run_guest_recovering(const std::string &operation, int timeout_ms, F fn, T *out) {
    if (recovery_active()) {
        fprintf(stderr, "[INFO] guest call %s deferred: lease recovery in progress\n", operation.c_str());
        if (!wait_for_recovery()) return GuestOutcome::Busy;
        return run_guest_bounded<T>(operation, timeout_ms, fn, out) ? GuestOutcome::Ok
                                                                   : GuestOutcome::Failed;
    }
    if (!run_guest_bounded<T>(operation, timeout_ms, fn, out)) return GuestOutcome::Failed;

    /* The guard sets a flag at the moment it catches a stale-context abort, so
     * the decision does not depend on winning a race against the recovery
     * worker, and a successful call pays nothing. */
    if (!p_recovery_pending || !p_recovery_pending()) return GuestOutcome::Ok;

    fprintf(stderr, "[INFO] guest call %s failed while a lease refresh invalidated its context\n",
            operation.c_str());
    if (!wait_for_recovery()) return GuestOutcome::Busy;
    fprintf(stderr, "[INFO] guest call %s retried after lease recovery\n", operation.c_str());
    return run_guest_bounded<T>(operation, timeout_ms, fn, out) ? GuestOutcome::Ok
                                                               : GuestOutcome::Failed;
}

/* ── process watchdog log ────────────────────────────────────────────────────
 * A long soak needs a bounded, periodic record of the things that can creep:
 * resident memory, OS thread count, handle count, and the FairPlay kd cache.
 * Values only; nothing account-specific is printed. */
#ifdef _WIN32
static unsigned process_thread_count() {
    unsigned count = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    THREADENTRY32 entry;
    entry.dwSize = sizeof(entry);
    const DWORD pid = GetCurrentProcessId();
    if (Thread32First(snap, &entry)) {
        do {
            if (entry.th32OwnerProcessID == pid) count++;
        } while (Thread32Next(snap, &entry));
    }
    CloseHandle(snap);
    return count;
}

static unsigned long process_rss_kb() {
    PROCESS_MEMORY_COUNTERS counters;
    memset(&counters, 0, sizeof(counters));
    counters.cb = sizeof(counters);
    if (!K32GetProcessMemoryInfo(GetCurrentProcess(), &counters, sizeof(counters))) return 0;
    return (unsigned long)(counters.WorkingSetSize / 1024);
}
#else
static unsigned process_thread_count() { return 0; }
static unsigned long process_rss_kb() { return 0; }
#endif

static void start_stats_logger() {
    int seconds = guest_timeout_ms("NATIVE_STATS_INTERVAL_MS", 60000) / 1000;
    if (seconds <= 0) return;
    std::thread([seconds] {
        for (;;) {
            std::this_thread::sleep_for(std::chrono::seconds(seconds));
            unsigned handles = 0;
#ifdef _WIN32
            GetProcessHandleCount(GetCurrentProcess(), (LPDWORD)&handles);
#endif
            int ctx = p_key_context_count ? p_key_context_count() : -1;
            unsigned epoch = p_key_context_epoch ? p_key_context_epoch() : 0;
            fprintf(stderr, "[stats] rss_kb=%lu threads=%u handles=%u key_ctx=%d kd_epoch=%u\n",
                    process_rss_kb(), process_thread_count(), handles, ctx, epoch);
            fflush(stderr);
        }
    }).detach();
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
    if (!p_refresh_account) return native_lite::TokenRefreshResult{false, 0};
    int timeout = guest_timeout_ms("NATIVE_GUEST_TOKEN_TIMEOUT_MS", 45000);
    fprintf(stderr, "[INFO] background token refresh starting\n");
    fflush(stderr);
    char *json = nullptr;
    GuestOutcome outcome = run_guest_recovering<char *>(
        "token-refresh", timeout, [] { return p_refresh_account(); }, &json);
    if (outcome != GuestOutcome::Ok || !json || !*json) {
        if (json) free(json);
        fprintf(stderr, "[WARN] background token refresh failed\n");
        fflush(stderr);
        return native_lite::TokenRefreshResult{false, 0};
    }
    bool ok = apply_account_tokens_json(json, /*persist_cache=*/true);
    free(json);
    if (!ok) {
        fprintf(stderr, "[WARN] background token refresh returned empty music token\n");
        fflush(stderr);
        return native_lite::TokenRefreshResult{false, 0};
    }
    int64_t refreshed_at = file_mtime(g_session_dir + "/MUSIC_TOKEN");
    if (refreshed_at <= 0) refreshed_at = static_cast<int64_t>(time(nullptr));
    g_music_token_refreshed_at.store(refreshed_at, std::memory_order_relaxed);
    fprintf(stderr, "[INFO] background token refresh completed\n");
    fflush(stderr);
    return native_lite::TokenRefreshResult{true, refreshed_at};
}

static void *must_sym(void *lib, const char *name, bool auth_mode = false) {
    void *p = platform_dlsym(lib, name);
    if (!p) {
        fprintf(stderr, "missing symbol %s\n", name);
        fflush(stderr);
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
    struct M3u8CallResult {
        int rc = -1;
        drm_m3u8_result_t value{};
    } call;
    int timeout = guest_timeout_ms("NATIVE_GUEST_M3U8_TIMEOUT_MS", 30000);
    GuestOutcome outcome = run_guest_recovering<M3u8CallResult>(
        "m3u8", timeout,
        [adam] {
            M3u8CallResult r;
            if (p_get_m3u8_with_sinfs && p_m3u8_result_free) {
                r.rc = p_get_m3u8_with_sinfs(adam, &r.value);
            } else {
                char *raw = p_get_m3u8(adam);
                if (raw && *raw) {
                    r.value.m3u8 = raw;
                    r.rc = 0;
                } else {
                    free(raw);
                }
            }
            return r;
        },
        &call);
    if (outcome != GuestOutcome::Ok) {
        res.status = 503;
        res.set_content(json_error(503, outcome == GuestOutcome::Busy
                                            ? "lease recovery in progress"
                                            : "guest m3u8 timed out"), "application/json");
        return;
    }
    if (call.rc != 0 || !call.value.m3u8 || !*call.value.m3u8) {
        if (call.rc == 0) {
            if (p_m3u8_result_free) p_m3u8_result_free(&call.value);
            else free(call.value.m3u8);
        }
        res.set_content(json_error(404, "failed to get m3u8"), "application/json");
        return;
    }
    cJSON *data = cJSON_CreateObject();
    cJSON_AddStringToObject(data, "adamId", adamId.c_str());
    cJSON_AddStringToObject(data, "m3u8", call.value.m3u8);
    cJSON *asset_arr = cJSON_AddArrayToObject(data, "assets");
    for (size_t i = 0; i < call.value.asset_count; ++i) {
        const drm_asset_sinf_group_t &group = call.value.assets[i];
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
    if (p_m3u8_result_free) p_m3u8_result_free(&call.value);
    else free(call.value.m3u8);
    res.set_content(json_success(data), "application/json");
}

static unsigned current_lease_epoch() {
    return p_lease_epoch ? p_lease_epoch() : 1u;
}

struct CachedPrefetchKey {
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
static CachedPrefetchKey g_prefetch_key_cache;
static constexpr auto kPrefetchTemplateTTL = std::chrono::hours(6);

static void add_key_template_fields(cJSON *data, const uint8_t *ctx_buf, size_t ctx_len,
                                    const uint8_t *state_buf, size_t state_len,
                                    uint64_t rcx, uint64_t rax, uint64_t rdx,
                                    uint64_t r9, uint64_t rbp) {
    std::string ctx = b64_encode(ctx_buf, ctx_len);
    std::string state = b64_encode(state_buf, state_len);
    cJSON_AddStringToObject(data, "ctx", ctx.c_str());
    cJSON_AddStringToObject(data, "state", state.c_str());
    char tmp[64];
    snprintf(tmp, sizeof(tmp), "0x%llx", (unsigned long long)rcx); cJSON_AddStringToObject(data, "rcx", tmp);
    snprintf(tmp, sizeof(tmp), "0x%llx", (unsigned long long)rax); cJSON_AddStringToObject(data, "rax", tmp);
    snprintf(tmp, sizeof(tmp), "0x%llx", (unsigned long long)rdx); cJSON_AddStringToObject(data, "rdx", tmp);
    snprintf(tmp, sizeof(tmp), "0x%llx", (unsigned long long)r9);  cJSON_AddStringToObject(data, "r9", tmp);
    snprintf(tmp, sizeof(tmp), "0x%llx", (unsigned long long)rbp); cJSON_AddStringToObject(data, "rbp", tmp);
}

static std::string format_key_capture(const std::string &adamId,
                                      const std::string &uri, const char *content_key,
                                      bool has_template, const uint8_t *ctx_buf,
                                      const uint8_t *state_buf, uint64_t rcx, uint64_t rax,
                                      uint64_t rdx, uint64_t r9, uint64_t rbp,
                                      const native_lite::fairplay::Aes128CbcKey *aes_key,
                                      bool want_compact) {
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
        add_key_template_fields(data, ctx_buf, 0x8000, state_buf, 0x2100,
                                rcx, rax, rdx, r9, rbp);
    }
    return json_success(data);
}

static bool extract_verified_aes_key(const drm_key_capture_t &cap,
                                     native_lite::fairplay::Aes128CbcKey *out) {
    if (!cap.has_template || !cap.has_verify_plain) return false;
    bool ok = native_lite::fairplay::extract_and_verify_x86_aes128_cbc(
        cap.ctx, sizeof(cap.ctx), cap.state, sizeof(cap.state),
        cap.rcx, cap.rax, cap.verify_sample, cap.verify_plain,
        sizeof(cap.verify_plain), out);
    if (!ok) {
        fprintf(stderr, "[WARN] fairplay aes128cbc self-verification failed; falling back to x86 template\n");
        fflush(stderr);
    }
    return ok;
}

static bool run_key_capture(httplib::Response &res, const std::string &adamId,
                            const std::string &uri, int timeout,
                            drm_key_capture_t *out_cap) {
    struct KeyCallResult {
        int rc = -1;
        drm_key_capture_t cap{};
    } call;
    std::string adam_copy = adamId, uri_copy = uri;
    GuestOutcome outcome = run_guest_recovering<KeyCallResult>(
        "key", timeout,
        [adam_copy, uri_copy] {
            KeyCallResult r;
            r.rc = p_key_capture(adam_copy.c_str(), uri_copy.c_str(), &r.cap);
            return r;
        },
        &call);
    if (outcome != GuestOutcome::Ok) {
        res.status = 503;
        res.set_content(json_error(503, outcome == GuestOutcome::Busy
                                            ? "lease recovery in progress"
                                            : "guest key capture timed out"),
                        "application/json");
        return false;
    }
    if (call.rc != 0 || !call.cap.content_key || !*call.cap.content_key) {
        if (call.rc == 0) p_key_capture_free(&call.cap);
        res.set_content(json_error(500, "key retrieval failed"), "application/json");
        return false;
    }
    *out_cap = call.cap;
    return true;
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
    const int timeout = guest_timeout_ms("NATIVE_GUEST_KEY_TIMEOUT_MS", 45000);
    drm_key_capture_t cap{};

    if (is_prefetch) {
        std::lock_guard<std::mutex> lock(g_prefetch_key_cache.mu);
        const auto now = std::chrono::steady_clock::now();
        const unsigned cur_epoch = current_lease_epoch();
        if (g_prefetch_key_cache.valid &&
            g_prefetch_key_cache.lease_epoch == cur_epoch &&
            (now - g_prefetch_key_cache.captured_at) < kPrefetchTemplateTTL) {
            if (want_compact && g_prefetch_key_cache.has_aes &&
                !g_prefetch_key_cache.compact_response.empty()) {
                res.set_content(g_prefetch_key_cache.compact_response, "application/json");
                return;
            }
            if (g_prefetch_key_cache.legacy_response.empty()) {
                g_prefetch_key_cache.legacy_response = format_key_capture(
                    adamId, uri, g_prefetch_key_cache.content_key.c_str(),
                    true, g_prefetch_key_cache.ctx, g_prefetch_key_cache.state,
                    g_prefetch_key_cache.rcx, g_prefetch_key_cache.rax,
                    g_prefetch_key_cache.rdx, g_prefetch_key_cache.r9,
                    g_prefetch_key_cache.rbp,
                    g_prefetch_key_cache.has_aes ? &g_prefetch_key_cache.aes_key : nullptr,
                    false);
            }
            res.set_content(g_prefetch_key_cache.legacy_response, "application/json");
            return;
        }
        if (!run_key_capture(res, adamId, uri, timeout, &cap)) return;
        native_lite::fairplay::Aes128CbcKey aes_key{};
        const bool has_aes = extract_verified_aes_key(cap, &aes_key);
        std::string body = format_key_capture(
            adamId, uri, cap.content_key, cap.has_template != 0,
            cap.ctx, cap.state, cap.rcx, cap.rax, cap.rdx, cap.r9, cap.rbp,
            has_aes ? &aes_key : nullptr, want_compact);
        if (cap.has_template) {
            g_prefetch_key_cache.content_key = cap.content_key;
            memcpy(g_prefetch_key_cache.ctx, cap.ctx, sizeof(g_prefetch_key_cache.ctx));
            memcpy(g_prefetch_key_cache.state, cap.state, sizeof(g_prefetch_key_cache.state));
            g_prefetch_key_cache.rcx = cap.rcx;
            g_prefetch_key_cache.rax = cap.rax;
            g_prefetch_key_cache.rdx = cap.rdx;
            g_prefetch_key_cache.r9 = cap.r9;
            g_prefetch_key_cache.rbp = cap.rbp;
            g_prefetch_key_cache.has_aes = has_aes;
            g_prefetch_key_cache.aes_key = aes_key;
            g_prefetch_key_cache.compact_response = has_aes
                ? native_lite::fairplay::format_compact_key_envelope(aes_key)
                : std::string();
            g_prefetch_key_cache.legacy_response = (want_compact && has_aes) ? std::string() : body;
            g_prefetch_key_cache.lease_epoch = current_lease_epoch();
            g_prefetch_key_cache.captured_at = std::chrono::steady_clock::now();
            g_prefetch_key_cache.valid = true;
        }
        res.set_content(body, "application/json");
        p_key_capture_free(&cap);
        return;
    }

    if (!run_key_capture(res, adamId, uri, timeout, &cap)) return;
    native_lite::fairplay::Aes128CbcKey aes_key{};
    const bool has_aes = extract_verified_aes_key(cap, &aes_key);
    res.set_content(format_key_capture(
                        adamId, uri, cap.content_key, cap.has_template != 0,
                        cap.ctx, cap.state, cap.rcx, cap.rax, cap.rdx, cap.r9, cap.rbp,
                        has_aes ? &aes_key : nullptr, want_compact),
                    "application/json");
    p_key_capture_free(&cap);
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
    FILE *fp = fopen(tmp.c_str(), "wb");
    if (!fp) return false;
    const size_t wrote = fwrite(content.data(), 1, content.size(), fp);
    const int flush_rc = fflush(fp);
    const int close_rc = fclose(fp);
    if (wrote != content.size() || flush_rc != 0 || close_rc != 0) {
        portable_unlink(tmp.c_str());
        return false;
    }
#ifdef _WIN32
    if (!MoveFileExA(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        portable_unlink(tmp.c_str());
        return false;
    }
#else
    if (rename(tmp.c_str(), path.c_str()) != 0) {
        portable_unlink(tmp.c_str());
        return false;
    }
#endif
    return true;
}

static void portable_exit_now(int code) {
#ifdef _WIN32
    _exit(code);
#else
    _Exit(code);
#endif
}

int main(int argc, char **argv) {
    namespace cli_v2 = native_lite::cli_v2;

    cli_v2::CliConfig cli;
    std::string parse_err;
    if (!cli_v2::parse_cli_args(argc, argv, cli, parse_err)) {
        fprintf(stderr, "[ERROR] %s\n%s", parse_err.c_str(), cli_v2::format_usage(argv[0]).c_str());
        fflush(stderr);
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
        fflush(stderr);
        return fail_startup(cli_v2::kExitUsageError, "failed to resolve runtime or session directory");
    }
    g_runtime_dir = absolute_dir(g_runtime_dir);
    g_session_dir = absolute_dir(g_session_dir);
    native_lite::tls::set_runtime_dir(g_runtime_dir);
    if (!dir_writable(g_session_dir)) {
        if (login_mode) {
#ifdef _WIN32
            (void)CreateDirectoryA(g_session_dir.c_str(), nullptr);
#else
            (void)mkdir(g_session_dir.c_str(), 0700);
#endif
        }
    }
    if (!dir_writable(g_session_dir)) {
        fprintf(stderr, "[ERROR] session directory %s is not writable (the guest needs it for mpl_db)\n",
                g_session_dir.c_str());
        fflush(stderr);
        return fail_startup(cli_v2::kExitUsageError, "session directory is not writable");
    }
    if (!cli.proxy.empty()) portable_setenv("all_proxy", cli.proxy.c_str(), 1);

    std::string lib64 = g_runtime_dir + "/rootfs/system/lib64";
    std::string linker = g_runtime_dir + "/hybris-linker";
    std::string core = g_runtime_dir + "/" + PLATFORM_CORE_LIBRARY;
    std::string client = g_runtime_dir + "/" + PLATFORM_CLIENT_LIBRARY;
    void *lib = platform_dlopen(client.c_str());
    if (!lib) {
        fprintf(stderr, "[ERROR] load client failed: %s\n", platform_dlerror());
        fflush(stderr);
        return fail_startup(cli_v2::kExitRuntimeError, "failed to load native runtime client");
    }
    p_backend_init = (backend_init_fn)must_sym(lib, "hybris_backend_init", authenticate_mode);
    p_drm_init = (drm_init_fn)platform_dlsym(lib, "aml_lib_init_guarded");
    if (!p_drm_init) p_drm_init = (drm_init_fn)must_sym(lib, "drm_lib_init", authenticate_mode);
    /* The guarded wrappers arm an abort recovery point: the guest throws SVError
     * when a key context is stale, and without one its terminate handler aborts
     * the process. */
    p_get_m3u8 = (get_m3u8_fn)platform_dlsym(lib, "aml_get_m3u8_guarded");
    if (!p_get_m3u8) p_get_m3u8 = (get_m3u8_fn)must_sym(lib, "drm_lib_get_m3u8", authenticate_mode);
    p_get_m3u8_with_sinfs = (get_m3u8_with_sinfs_fn)platform_dlsym(lib, "aml_get_m3u8_with_sinfs_guarded");
    if (!p_get_m3u8_with_sinfs) p_get_m3u8_with_sinfs = (get_m3u8_with_sinfs_fn)platform_dlsym(lib, "drm_lib_get_m3u8_with_sinfs");
    p_m3u8_result_free = (m3u8_result_free_fn)platform_dlsym(lib, "drm_lib_m3u8_result_free");
    p_get_account = (get_account_fn)must_sym(lib, "drm_lib_get_account", authenticate_mode);
    p_refresh_account = (refresh_account_fn)platform_dlsym(lib, "aml_refresh_account_guarded");
    if (!p_refresh_account) p_refresh_account = (refresh_account_fn)platform_dlsym(lib, "drm_lib_refresh_account");
    p_key_capture = (key_capture_fn)platform_dlsym(lib, "aml_key_capture_guarded");
    if (!p_key_capture) p_key_capture = (key_capture_fn)must_sym(lib, "drm_lib_get_key_capture", authenticate_mode);
    p_key_capture_free = (key_capture_free_fn)must_sym(lib, "drm_lib_key_capture_free", authenticate_mode);
    p_last_error = (last_error_fn)must_sym(lib, "drm_lib_last_error", authenticate_mode);
    p_recovery_active = (recovery_active_fn)platform_dlsym(lib, "drm_lib_is_recovery_active");
    p_recovery_pending = (recovery_pending_fn)platform_dlsym(lib, "aml_recovery_pending_take");
    p_schedule_recovery = (schedule_recovery_fn)platform_dlsym(lib, "drm_lib_schedule_recovery");
    p_key_context_count = (key_context_count_fn)platform_dlsym(lib, "drm_lib_key_context_count");
    p_key_context_epoch = (key_context_epoch_fn)platform_dlsym(lib, "drm_lib_key_context_epoch");
    p_lease_epoch = (lease_epoch_fn)platform_dlsym(lib, "drm_lib_lease_epoch");

    if (p_backend_init(linker.c_str(), lib64.c_str(), core.c_str()) != 0) {
        fprintf(stderr, "[ERROR] backend init failed\n");
        fflush(stderr);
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
                fflush(stderr);
                return fail_startup(cli_v2::kExitRuntimeError, "failed to persist device identity");
            }
        }
    }
    if (android_id.empty()) {
        /* Match wrapper-lite service mode: fall back to the built-in default ID
         * when an imported session has no ANDROID_ID file. */
        android_id = native_lite::wrapper_compat::kDefaultAndroidId;
        fprintf(stderr, "[WARN] session has no ANDROID_ID; falling back to default device_id\n");
        fflush(stderr);
    }
    g_android_id = android_id;
    std::string device = "Music/5.0.2/Android/10/Pixel 8/7663314/en-US/en-US/" + android_id;
    /* Keep the login/init payload heap-allocated so an abandoned timed-out
     * guest thread never references destroyed stack storage before _exit(). */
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
        fflush(stderr);
    }
    cfg.state_cb = native_state_cb;
    fprintf(stderr, "[INFO] native-lite initializing FairPlay/session\n");
    fflush(stderr);
    int init_rc = -1;
    const int default_init_timeout = login_mode
        ? (cli_v2::kTwoFactorTimeoutSeconds + 60) * 1000
        : 90000;
    int init_timeout = guest_timeout_ms("NATIVE_GUEST_INIT_TIMEOUT_MS", default_init_timeout);
    bool init_finished = run_guest_bounded<int>("init", init_timeout, [&cfg] { return p_drm_init(&cfg); }, &init_rc);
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
            portable_exit_now(cli_v2::kExitTimeout);
        }

        std::string safe_err;
        if (init_rc != 0) {
            safe_err = sanitize_error_reason(p_last_error(), creds.password);
        }
        cli_v2::wipe_string(init_ctx->login_pass);
        cli_v2::wipe_string(creds.password);

        if (init_rc != 0) {
            fprintf(stderr, "[ERROR] native-lite authentication failed: %s\n", safe_err.c_str());
            fflush(stderr);
            if (authenticate_mode) {
                cli_v2::emit_auth_result_error(safe_err);
            }
            portable_exit_now(cli_v2::kExitRuntimeError);
        }
        if (!load_account_tokens()) {
            fprintf(stderr, "[ERROR] native-lite authentication produced no music token\n");
            fflush(stderr);
            if (authenticate_mode) {
                cli_v2::emit_auth_result_error("authentication produced no music token");
            }
            portable_exit_now(cli_v2::kExitRuntimeError);
        }
        if (!write_text_file_atomic(g_session_dir + "/APPLE_ID", account_name + "\n")) {
            fprintf(stderr, "[ERROR] failed to persist APPLE_ID\n");
            fflush(stderr);
            if (authenticate_mode) {
                cli_v2::emit_auth_result_error("failed to persist account metadata");
            }
            portable_exit_now(cli_v2::kExitRuntimeError);
        }
        fprintf(stderr, "[INFO] native-lite authentication succeeded region=%s\n", g_region.c_str());
        fflush(stderr);
        if (authenticate_mode) {
            cli_v2::emit_auth_result_ok(account_name, g_region);
        } else {
            cli_v2::print_interactive_login_success(
                account_name, g_region, g_session_dir, argv[0], cli.runtime_dir);
        }
        portable_exit_now(cli_v2::kExitOk);
    }

    if (!init_finished) {
        fprintf(stderr, "[ERROR] native-lite init timed out; exiting for supervisor restart\n");
        fflush(stderr);
        return cli_v2::kExitTimeout;
    }
    if (init_rc != 0) {
        fprintf(stderr, "[ERROR] native-lite init failed: %s\n", p_last_error());
        fflush(stderr);
        return cli_v2::kExitRuntimeError;
    }
    if (!load_account_tokens()) {
        fprintf(stderr, "[ERROR] native-lite init produced no music token\n");
        fflush(stderr);
        return cli_v2::kExitRuntimeError;
    }
    g_apple_id = read_trimmed(g_session_dir + "/APPLE_ID");
    /* Research knob: force a lease rotation on demand.  A real rotation happens
     * after one playback-lease period and invalidates every content key context;
     * waiting ~11 minutes for it makes a soak expensive, and this triggers the
     * same refresh_decrypt_ctx() cycle a playback error starts. */
    if (const char *raw = getenv("NATIVE_ROTATE_LEASE_MS")) {
        int ms = atoi(raw);
        if (ms >= 5000 && p_schedule_recovery) {
            std::thread([ms] {
                for (;;) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(ms));
                    fprintf(stderr, "[INFO] forcing a lease rotation (NATIVE_ROTATE_LEASE_MS=%d)\n", ms);
                    fflush(stderr);
                    p_schedule_recovery(-3);
                }
            }).detach();
        }
    }
    fprintf(stderr, "[INFO] native-lite ready region=%s (base_dir=%s)\n", g_region.c_str(),
            g_session_dir.c_str());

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
        /* A lease refresh invalidates every key template; clients cache a
         * template only while this epoch stays unchanged. */
        cJSON_AddNumberToObject(data, "keyEpoch", (double)current_lease_epoch());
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
    if (p_refresh_account) {
        bool has_token = false;
        {
            std::lock_guard<std::mutex> lock(g_tokens_mutex);
            has_token = !g_tokens.music_token.empty();
        }
        g_token_scheduler = &token_scheduler;
        token_scheduler.start(g_music_token_refreshed_at.load(std::memory_order_relaxed), has_token);
    }

    {
        std::lock_guard<std::mutex> lock(g_shutdown_mutex);
        g_shutdown_server = &svr;
        g_shutdown_scheduler = &token_scheduler;
    }
#ifdef _WIN32
    SetConsoleCtrlHandler(console_ctrl_handler, TRUE);
#endif

    fprintf(stderr, "[INFO] native-lite listening on %s:%d\n", host.c_str(), port);
    start_stats_logger();
    bool listen_ok = !g_shutdown_requested.load(std::memory_order_relaxed) &&
                     svr.listen(host.c_str(), port);

#ifdef _WIN32
    SetConsoleCtrlHandler(console_ctrl_handler, FALSE);
#endif
    {
        std::lock_guard<std::mutex> lock(g_shutdown_mutex);
        g_shutdown_server = nullptr;
        g_shutdown_scheduler = nullptr;
    }
    token_scheduler.stop();
    g_token_scheduler = nullptr;
    if (!listen_ok && !g_shutdown_requested.load(std::memory_order_relaxed)) {
        fprintf(stderr, "[ERROR] listen failed on %s:%d\n", host.c_str(), port);
        return 1;
    }
    return 0;
}
