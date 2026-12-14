#include "native_server.h"
#include "crash_probe.h"
#include "native_apple_api.h"
#include "native_tokens.h"
#include "key_context.h"
#include "template_capture.h"
#include "arm64_r1_extract.hpp"
#include "guest_threads.h"
#include "../../../../common/adam_id.hpp"
#include "../../../../common/fairplay_aes_extract.hpp"
#include "../../../../common/guest_watchdog.hpp"
#include "../../../../common/key_lane_cache.hpp"
#include "../../../../common/process_stats.hpp"
#include "../../../../common/purchase_vector_guard.h"
#include "../../../../common/token_refresh_scheduler.hpp"
#include "../../../../common/wrapper_compat.hpp"
#include "../../../../common/cors.hpp"
#include "cJSON.h"
#include <atomic>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <mutex>
#include <poll.h>
#include <sstream>
#include <sys/stat.h>
#include <thread>
#include <time.h>
#include <unistd.h>
#include <vector>

extern "C" void* __loader_dlsym(void*, const char*, const void*);
extern "C" void native_call_sret1(void*, void*, void*);

namespace {
std::mutex playbackMutex;

struct PrefetchTemplateCache {
    std::mutex mu;
    bool valid = false;
    unsigned long long leaseEpoch = 0;
    std::chrono::steady_clock::time_point capturedAt{};
    NativeArm64Template tmpl;
    bool hasAes = false;
    native_lite::fairplay::Aes128CbcKey aesKey{};
    std::string compactResponse;
    std::string legacyResponse;
};
PrefetchTemplateCache prefetchTemplateCache;
constexpr auto prefetchTemplateTTL = std::chrono::hours(6);

std::string jsonString(cJSON* root) {
    char* text = cJSON_PrintUnformatted(root);
    std::string out = text ? text : "{}";
    if (text) free(text);
    cJSON_Delete(root);
    return out;
}
std::string jsonError(int code, const char* message) {
    cJSON* root = cJSON_CreateObject();
    cJSON_AddNumberToObject(root, "code", code);
    cJSON_AddStringToObject(root, "msg", message);
    return jsonString(root);
}
std::string jsonSuccess(cJSON* data) {
    cJSON* root = cJSON_CreateObject();
    cJSON_AddNumberToObject(root, "code", 0);
    cJSON_AddStringToObject(root, "msg", "SUCCESS");
    cJSON_AddItemToObject(root, "data", data);
    return jsonString(root);
}
std::string readFile(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    std::ostringstream ss; ss << in.rdbuf();
    std::string value = ss.str();
    while (!value.empty() && (value.back() == '\n' || value.back() == '\r' || value.back() == ' ' || value.back() == '\t')) value.pop_back();
    return value;
}
time_t fileTime(const std::string& path) {
    struct stat st{};
    return stat(path.c_str(), &st) == 0 ? st.st_mtime : 0;
}
std::string b64encode(const unsigned char* data, size_t len) {
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    for (size_t i = 0; i < len; i += 3) {
        unsigned n = data[i] << 16;
        if (i + 1 < len) n |= data[i + 1] << 8;
        if (i + 2 < len) n |= data[i + 2];
        out += tbl[(n >> 18) & 63]; out += tbl[(n >> 12) & 63];
        out += (i + 1 < len) ? tbl[(n >> 6) & 63] : '=';
        out += (i + 2 < len) ? tbl[n & 63] : '=';
    }
    return out;
}

bool extractVerifiedArm64AesKey(const NativeArm64Template& tmpl,
                                native_lite::fairplay::Aes128CbcKey* out) {
    if (!out || tmpl.frame.empty()) return false;
    uint8_t r1_idx[16]{};
    const auto* frame_bytes = reinterpret_cast<const uint8_t*>(tmpl.frame.data());
    if (!native_lite::fairplay::capture_arm64_r1_indices(
            frame_bytes, tmpl.frame.size(), tmpl.registers,
            tmpl.sp_base, tmpl.blk_base, r1_idx)) {
        return false;
    }
    const bool ok = native_lite::fairplay::extract_and_verify_arm64_aes128_cbc(
        frame_bytes, tmpl.frame.size(), tmpl.sp_base, r1_idx,
        reinterpret_cast<const uint8_t*>(tmpl.verify_sample),
        reinterpret_cast<const uint8_t*>(tmpl.verify_plain),
        sizeof(tmpl.verify_plain), out);
    if (!ok) {
        std::fprintf(stderr, "[WARN] fairplay arm64 aes128cbc self-verification failed; falling back to arm64 template\n");
        std::fflush(stderr);
    }
    return ok;
}

std::string formatArm64KeyResponse(const std::string& adamId, const std::string& keyUri,
                                   const std::string& deviceId,
                                   const NativeArm64Template& tmpl,
                                   const native_lite::fairplay::Aes128CbcKey* aesKey,
                                   bool wantCompact) {
    if (wantCompact && aesKey) {
        return native_lite::fairplay::format_compact_key_envelope(*aesKey);
    }
    cJSON* data = cJSON_CreateObject();
    cJSON_AddStringToObject(data, "arch", "arm64");
    cJSON_AddStringToObject(data, "adamId", adamId.c_str());
    cJSON_AddStringToObject(data, "keyUri", keyUri.c_str());
    cJSON_AddStringToObject(data, "contentKey", tmpl.content_key.c_str());
    cJSON_AddStringToObject(data, "device_id", deviceId.c_str());
    if (aesKey) {
        const std::string aesKeyB64 = native_lite::fairplay::base64_encode_key_or_iv(aesKey->key);
        const std::string aesIvB64 = native_lite::fairplay::base64_encode_key_or_iv(aesKey->iv);
        cJSON_AddStringToObject(data, "aesKey", aesKeyB64.c_str());
        cJSON_AddStringToObject(data, "aesIv", aesIvB64.c_str());
    }
    cJSON_AddStringToObject(data, "ctx", b64encode(tmpl.ctx.data(), tmpl.ctx.size()).c_str());
    cJSON_AddStringToObject(data, "frame", b64encode(tmpl.frame.data(), tmpl.frame.size()).c_str());
    cJSON* regs = cJSON_CreateArray();
    for (int i = 0; i < 31; i++) {
        char text[32];
        std::snprintf(text, sizeof(text), "0x%llx", (unsigned long long)tmpl.registers[i]);
        cJSON_AddItemToArray(regs, cJSON_CreateString(text));
    }
    cJSON_AddItemToObject(data, "x", regs);
    char buf[32];
    std::snprintf(buf, sizeof(buf), "0x%llx", (unsigned long long)tmpl.sp_base);
    cJSON_AddStringToObject(data, "spBase", buf);
    std::snprintf(buf, sizeof(buf), "0x%llx", (unsigned long long)tmpl.ctx_base);
    cJSON_AddStringToObject(data, "ctxBase", buf);
    std::snprintf(buf, sizeof(buf), "0x%llx", (unsigned long long)tmpl.blk_base);
    cJSON_AddStringToObject(data, "blkBase", buf);
    if (std::getenv("NATIVE_KEY_VERIFY")) {
        cJSON* verify = cJSON_CreateObject();
        cJSON_AddStringToObject(verify, "sample", b64encode(tmpl.verify_sample, sizeof(tmpl.verify_sample)).c_str());
        cJSON_AddStringToObject(verify, "plain", b64encode(tmpl.verify_plain, sizeof(tmpl.verify_plain)).c_str());
        cJSON_AddItemToObject(data, "verify", verify);
    }
    return jsonSuccess(data);
}

const char* cstr(cJSON* root, const char* name) {
    return cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(root, name));
}

struct WebTokenBundle {
    std::string dev;
    std::string music;
    std::string region;
    bool valid() const { return !dev.empty() && !music.empty(); }
};

/* Periodic process record for long runs: resident memory, OS threads, the
 * guest thread audit, and the FairPlay key cache.  Values only. */
void startStatsLogger() {
    const int seconds = native_lite::guest_timeout_ms("NATIVE_STATS_INTERVAL_MS", 60000) / 1000;
    if (seconds <= 0) return;
    std::thread([seconds] {
        for (;;) {
            std::this_thread::sleep_for(std::chrono::seconds(seconds));
            unsigned live = 0, peak = 0, total = 0, refused = 0;
            native_guest_thread_stats(&live, &peak, &total, &refused);
            std::fprintf(stderr,
                         "[stats] rss_kb=%lu threads=%u key_ctx=%d kd_epoch=%llu prefetch=%d\n",
                         native_lite::process_rss_kb(), native_lite::process_thread_count(),
                         native_key_contexts_count(), native_key_contexts_epoch(),
                         native_key_contexts_prefetch_cached());
            std::fprintf(stderr, "[threads] guest total=%u live=%u peak=%u refused=%u\n",
                         total, live, peak, refused);
            std::fflush(stderr);
        }
    }).detach();
}

std::mutex webTokenMutex;
std::string cachedWebDevToken;
std::chrono::steady_clock::time_point lastWebDevAttempt;
std::mutex appleIdMutex;
std::string cachedAppleId;
int shutdownPipe[2] = {-1, -1};

void shutdownSignalHandler(int /*sig*/) {
    char byte = 's';
    if (shutdownPipe[1] >= 0) {
        ssize_t ignored = write(shutdownPipe[1], &byte, 1);
        (void)ignored;
    }
}

void initAccountTokenCache(const std::string& sessionDir) {
    std::lock_guard<std::mutex> lock(webTokenMutex);
    g_tokens.base_dir = sessionDir;
    g_tokens.load();
    std::string music = readFile(sessionDir + "/MUSIC_TOKEN");
    if (!music.empty()) g_tokens.music_token = music;
    std::string storefront = readFile(sessionDir + "/STOREFRONT_ID");
    if (!storefront.empty()) g_tokens.storefront_id = normalize_native_storefront(storefront);
    else if (!g_tokens.storefront_id.empty()) g_tokens.storefront_id = normalize_native_storefront(g_tokens.storefront_id);
    std::string dev = readFile(sessionDir + "/DEVELOPER_TOKEN");
    if (dev.empty()) dev = readFile(sessionDir + "/DEV_TOKEN");
    if (!dev.empty()) g_tokens.dev_token = dev;
    if (!g_tokens.music_token.empty()) g_tokens.save();
}

int64_t cachedMusicTokenMtime(const std::string& sessionDir) {
    time_t at = fileTime(sessionDir + "/MUSIC_TOKEN");
    if (at <= 0) at = fileTime(sessionDir + "/token_cache.json");
    return static_cast<int64_t>(at);
}

/* Lyrics, webplayback and acquireWebPlaybackLicense use the WebPlay developer
 * token embedded in music.apple.com's JavaScript.  The Android storeservices
 * token in DEVELOPER_TOKEN is only a fallback; Apple rejects it for license. */
WebTokenBundle readWebTokens(const std::string& sessionDir) {
    WebTokenBundle out;

    std::lock_guard<std::mutex> lock(webTokenMutex);
    if (g_tokens.music_token.empty()) {
        g_tokens.music_token = readFile(sessionDir + "/MUSIC_TOKEN");
    }
    if (g_tokens.storefront_id.empty()) {
        g_tokens.storefront_id = normalize_native_storefront(readFile(sessionDir + "/STOREFRONT_ID"));
    }
    out.music = g_tokens.music_token;
    out.region = g_tokens.storefront_id;

    const auto now = std::chrono::steady_clock::now();
    if (cachedWebDevToken.empty()) {
        if (lastWebDevAttempt == std::chrono::steady_clock::time_point{} ||
            now - lastWebDevAttempt > std::chrono::seconds(60)) {
            lastWebDevAttempt = now;
            cachedWebDevToken = AppleApi::getDevToken();
        }
    } else if (now - lastWebDevAttempt > std::chrono::hours(24)) {
        lastWebDevAttempt = now;
        std::string fresh = AppleApi::getDevToken();
        if (!fresh.empty()) cachedWebDevToken = fresh;
    }

    out.dev = cachedWebDevToken;
    if (out.dev.empty()) {
        out.dev = g_tokens.dev_token;
        if (out.dev.empty()) out.dev = readFile(sessionDir + "/DEVELOPER_TOKEN");
        if (out.dev.empty()) out.dev = readFile(sessionDir + "/DEV_TOKEN");
    }
    return out;
}

struct GuestStringBuf {
    alignas(8) unsigned char bytes[24]{};
};

struct GuestVectorBuf {
    void* begin = nullptr;
    void* end = nullptr;
    void* end_capacity = nullptr;
};

template <typename F>
F dlsymFn(void* lib, const char* name) {
    return reinterpret_cast<F>(__loader_dlsym(lib, name, nullptr));
}

class GuestOwnedString {
public:
    GuestOwnedString(void* lib, const std::string& value) : lib_(lib) {
        if (auto assign = dlsymFn<void* (*)(void*, const char*, size_t)>(
                lib_, "_ZNSt6__ndk112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6assignEPKcm")) {
            assign(&buf_, value.data(), value.size());
            ok_ = true;
        }
    }
    ~GuestOwnedString() {
        if (!ok_) return;
        if (auto dtor = dlsymFn<void (*)(void*)>(
                lib_, "_ZNSt6__ndk112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEED1Ev")) {
            dtor(&buf_);
        }
    }
    GuestOwnedString(const GuestOwnedString&) = delete;
    GuestOwnedString& operator=(const GuestOwnedString&) = delete;
    bool ok() const { return ok_; }
    GuestStringBuf* get() { return &buf_; }

private:
    void* lib_;
    GuestStringBuf buf_{};
    bool ok_ = false;
};

std::string consumeGuestString(void* lib, GuestStringBuf* buf) {
    std::string out;
    if (buf) {
        const unsigned char* p = buf->bytes;
        if ((p[0] & 1u) == 0) {
            const size_t n = p[0] >> 1;
            if (n <= 22) {
                out.assign(reinterpret_cast<const char*>(p + 1), n);
            }
        } else {
            struct LongLayout { size_t cap, size; const char* data; };
            LongLayout l{};
            std::memcpy(&l, p, sizeof(l));
            if (l.data && l.size > 0 && l.size <= 65536u) {
                out.assign(l.data, l.size);
            }
        }
        if (auto dtor = dlsymFn<void (*)(void*)>(
                lib, "_ZNSt6__ndk112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEED1Ev")) {
            dtor(buf);
        }
    }
    return out;
}

class GuestSharedVectorGuard {
public:
    explicit GuestSharedVectorGuard(void* lib)
        : release_(dlsymFn<void (*)(void*)>(lib, "_ZNSt6__ndk119__shared_weak_count16__release_sharedEv")),
          del_(dlsymFn<void (*)(void*)>(lib, "_ZdlPv")) {}
    ~GuestSharedVectorGuard() {
        drm_release_shared_vector(&vec.begin, &vec.end, &vec.end_capacity, release_, del_);
    }
    GuestSharedVectorGuard(const GuestSharedVectorGuard&) = delete;
    GuestSharedVectorGuard& operator=(const GuestSharedVectorGuard&) = delete;
    GuestVectorBuf vec{};

private:
    void (*release_)(void*);
    void (*del_)(void*);
};

class PurchaseRequestGuard {
public:
    explicit PurchaseRequestGuard(void* lib)
        : lib_(lib), buf_(std::calloc(1, 2048)) {}
    ~PurchaseRequestGuard() {
        if (constructed_ && buf_) {
            if (auto dtor = dlsymFn<void (*)(void*)>(lib_, "_ZN17storeservicescore15PurchaseRequestD2Ev")) {
                dtor(buf_);
            }
        }
        std::free(buf_);
    }
    PurchaseRequestGuard(const PurchaseRequestGuard&) = delete;
    PurchaseRequestGuard& operator=(const PurchaseRequestGuard&) = delete;
    void markConstructed() { constructed_ = true; }
    void* get() const { return buf_; }

private:
    void* lib_;
    void* buf_;
    bool constructed_ = false;
};

struct M3u8FetchResult {
    std::string m3u8;
    std::vector<native_lite::wrapper_compat::AssetSinfGroup> assets;
};

bool fetchM3u8DownloadWithSinfs(void* lib, NativeShared context, uint64_t adam,
                                M3u8FetchResult* out) {
    if (!lib || !context.object || !out) return false;
    out->m3u8.clear();
    out->assets.clear();

    auto reqCtor = dlsymFn<void (*)(void*, NativeShared*)>(
        lib, "_ZN17storeservicescore15PurchaseRequestC2ERKNSt6__ndk110shared_ptrINS_14RequestContextEEE");
    auto setDialog = dlsymFn<void (*)(void*, int)>(
        lib, "_ZN17storeservicescore15PurchaseRequest23setProcessDialogActionsEb");
    auto setBagKey = dlsymFn<void (*)(void*, GuestStringBuf*)>(
        lib, "_ZN17storeservicescore15PurchaseRequest12setURLBagKeyERKNSt6__ndk112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEE");
    auto setBuyParams = dlsymFn<void (*)(void*, GuestStringBuf*)>(
        lib, "_ZN17storeservicescore15PurchaseRequest16setBuyParametersERKNSt6__ndk112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEE");
    auto runReq = dlsymFn<void (*)(void*)>(
        lib, "_ZN17storeservicescore15PurchaseRequest3runEv");
    auto getResp = dlsymFn<NativeShared* (*)(void*)>(
        lib, "_ZNK17storeservicescore15PurchaseRequest8responseEv");
    auto respErr = dlsymFn<NativeShared* (*)(void*)>(
        lib, "_ZN17storeservicescore16PurchaseResponse5errorEv");
    void* respItems = __loader_dlsym(lib, "_ZNK17storeservicescore16PurchaseResponse5itemsEv", nullptr);
    void* itemAssets = __loader_dlsym(lib, "_ZNK17storeservicescore12PurchaseItem6assetsEv", nullptr);
    void* assetUrlFn = __loader_dlsym(lib, "_ZNK17storeservicescore13PurchaseAsset3URLEv", nullptr);
    void* assetSinfsFn = __loader_dlsym(lib, "_ZNK17storeservicescore13PurchaseAsset5sinfsEv", nullptr);
    auto sinfIdFn = dlsymFn<int64_t (*)(void*)>(
        lib, "_ZNK17storeservicescore12FairPlaySinf10identifierEv");
    auto sinf2DataFn = dlsymFn<NativeShared* (*)(void*)>(
        lib, "_ZNK17storeservicescore12FairPlaySinf9sinf2DataEv");
    auto dataLenFn = dlsymFn<size_t (*)(void*)>(
        lib, "_ZNK13mediaplatform4Data6lengthEv");
    auto dataBytesFn = dlsymFn<const uint8_t* (*)(void*)>(
        lib, "_ZNK13mediaplatform4Data5bytesEv");

    if (!reqCtor || !setDialog || !setBagKey || !setBuyParams || !runReq ||
        !getResp || !respErr || !respItems || !itemAssets || !assetUrlFn ||
        !assetSinfsFn || !sinfIdFn || !sinf2DataFn || !dataLenFn || !dataBytesFn) {
        return false;
    }

    PurchaseRequestGuard req(lib);
    if (!req.get()) return false;
    reqCtor(req.get(), &context);
    req.markConstructed();
    setDialog(req.get(), 1);

    GuestOwnedString bagKey(lib, "subDownload");
    std::string buyParamsStr =
        "salableAdamId=" + std::to_string(adam) + "&price=0&pricingParameters=SUBS&productType=S";
    GuestOwnedString buyParams(lib, buyParamsStr);
    if (!bagKey.ok() || !buyParams.ok()) return false;
    setBagKey(req.get(), bagKey.get());
    setBuyParams(req.get(), buyParams.get());
    runReq(req.get());

    NativeShared* response = getResp(req.get());
    if (!response || !response->object) return false;
    NativeShared* error = respErr(response->object);
    if (error && error->object) return false;

    GuestSharedVectorGuard items(lib);
    native_call_sret1(respItems, &items.vec, response->object);
    const drm_shared_ptr_layout_t* firstItem = drm_shared_vector_first(items.vec.begin, items.vec.end);
    if (!firstItem || !firstItem->obj) return false;

    GuestSharedVectorGuard assets(lib);
    native_call_sret1(itemAssets, &assets.vec, firstItem->obj);
    const drm_shared_ptr_layout_t* lastAsset = drm_shared_vector_last(assets.vec.begin, assets.vec.end);
    if (!lastAsset || !lastAsset->obj) return false;

    GuestStringBuf m3u8Buf{};
    native_call_sret1(assetUrlFn, &m3u8Buf, lastAsset->obj);
    std::string m3u8Url = consumeGuestString(lib, &m3u8Buf);
    if (m3u8Url.empty()) return false;

    std::vector<native_lite::wrapper_compat::AssetSinfGroup> collected;
    const size_t assetCount = drm_shared_vector_count(assets.vec.begin, assets.vec.end);
    const auto* assetArr = static_cast<const drm_shared_ptr_layout_t*>(assets.vec.begin);
    for (size_t ai = 0; ai < assetCount; ++ai) {
        if (!assetArr[ai].obj) continue;
        GuestStringBuf urlBuf{};
        native_call_sret1(assetUrlFn, &urlBuf, assetArr[ai].obj);
        std::string url = consumeGuestString(lib, &urlBuf);
        if (native_lite::wrapper_compat::should_skip_sinf_asset_url(url)) continue;

        GuestSharedVectorGuard sinfs(lib);
        native_call_sret1(assetSinfsFn, &sinfs.vec, assetArr[ai].obj);
        const size_t sinfCount = drm_shared_vector_count(sinfs.vec.begin, sinfs.vec.end);
        const auto* sinfArr = static_cast<const drm_shared_ptr_layout_t*>(sinfs.vec.begin);
        native_lite::wrapper_compat::AssetSinfGroup group;
        group.url = std::move(url);
        for (size_t si = 0; si < sinfCount; ++si) {
            if (!sinfArr[si].obj) continue;
            NativeShared* sinf2 = sinf2DataFn(sinfArr[si].obj);
            if (!sinf2 || !sinf2->object) continue;
            const size_t len = dataLenFn(sinf2->object);
            const uint8_t* bytes = dataBytesFn(sinf2->object);
            if (!bytes || len == 0 || len > (16u << 20)) continue;
            native_lite::wrapper_compat::SinfEntry entry;
            entry.id = sinfIdFn(sinfArr[si].obj);
            entry.sinf2.assign(bytes, bytes + len);
            group.sinfs.push_back(std::move(entry));
        }
        if (!group.sinfs.empty()) {
            collected.push_back(std::move(group));
        }
    }

    out->m3u8 = std::move(m3u8Url);
    out->assets = std::move(collected);
    return true;
}
}

int native_server_run(void* library, uintptr_t base, NativeShared context, const std::string& sessionDir,
                      const std::string& runtimeDir, const std::string& deviceId,
                      const std::string& bindHost, int port, bool cors) {
    const std::string runtime_dir = runtimeDir;
    if (runtime_dir.empty()) {
        std::fprintf(stderr, "[WARN] no runtime directory: /key capture will be unavailable\n");
    }
    auto play = reinterpret_cast<char*(*)(void*, uint64_t)>(base + 0xf4c0);
    if (!native_key_contexts_init(library, base, runtime_dir.c_str())) {
        std::fprintf(stderr, "native server: key-context bridge unavailable\n");
        return 1;
    }

    const int64_t initialRefreshedAt = cachedMusicTokenMtime(sessionDir);
    initAccountTokenCache(sessionDir);
    {
        std::lock_guard<std::mutex> lock(appleIdMutex);
        cachedAppleId = readFile(sessionDir + "/APPLE_ID");
    }

    native_lite::TokenRefreshConfig refreshCfg;
    refreshCfg.interval_sec = native_lite::token_refresh_interval_from_env(1800);
    refreshCfg.max_retry_sec = refreshCfg.interval_sec;
    native_lite::TokenRefreshScheduler tokenScheduler(
        refreshCfg,
        [library, base, context, sessionDir]() -> native_lite::TokenRefreshResult {
            if (!context.object) {
                return native_lite::TokenRefreshResult{false, 0};
            }
            const int timeout = native_lite::guest_timeout_ms("NATIVE_GUEST_TOKEN_TIMEOUT_MS", 45000);
            std::fprintf(stderr, "[INFO] background token refresh starting\n");
            std::fflush(stderr);
            struct TokenRefreshCall {
                bool ok = false;
                NativeTokens tokens;
            } call;
            bool finished = false;
            {
                std::lock_guard<std::mutex> lock(playbackMutex);
                finished = native_lite::run_guest_bounded<TokenRefreshCall>(
                    "token-refresh", timeout,
                    [library, base, context]() -> TokenRefreshCall {
                        TokenRefreshCall out;
                        struct GuardedTokensArgs {
                            void* library;
                            uintptr_t base;
                            NativeShared context;
                            NativeTokens* tokens;
                            bool ok;
                        } args{library, base, context, &out.tokens, false};
                        bool guardedOk = crash_probe_call_guarded(
                            [](void* raw) {
                                auto* a = static_cast<GuardedTokensArgs*>(raw);
                                a->ok = native_account_tokens(a->library, a->base, a->context, *a->tokens);
                            },
                            &args);
                        out.ok = guardedOk && args.ok;
                        return out;
                    },
                    &call);
            }
            if (!finished || !call.ok || call.tokens.user.empty()) {
                std::fprintf(stderr, "[WARN] background token refresh failed\n");
                std::fflush(stderr);
                return native_lite::TokenRefreshResult{false, 0};
            }
            if (!save_native_tokens(sessionDir.c_str(), call.tokens)) {
                std::fprintf(stderr, "[WARN] background token refresh failed to persist token files\n");
                std::fflush(stderr);
            }
            {
                std::lock_guard<std::mutex> lock(webTokenMutex);
                g_tokens.base_dir = sessionDir;
                g_tokens.storefront_id = normalize_native_storefront(call.tokens.storefront);
                g_tokens.dev_token = call.tokens.developer;
                g_tokens.music_token = call.tokens.user;
                g_tokens.save();
            }
            int64_t refreshedAt = cachedMusicTokenMtime(sessionDir);
            if (refreshedAt <= 0) refreshedAt = static_cast<int64_t>(std::time(nullptr));
            std::fprintf(stderr, "[INFO] background token refresh completed\n");
            std::fflush(stderr);
            return native_lite::TokenRefreshResult{true, refreshedAt};
        });

    {
        bool hasToken = false;
        {
            std::lock_guard<std::mutex> lock(webTokenMutex);
            hasToken = !g_tokens.music_token.empty();
        }
        tokenScheduler.start(initialRefreshedAt, hasToken);
    }

    httplib::Server server;
    if (cors) native_lite::enable_cors(server);
    server.set_read_timeout(10, 0);
    server.set_write_timeout(30, 0);
    server.set_keep_alive_max_count(256);
    server.set_keep_alive_timeout(30);
    server.set_payload_max_length(4 << 20);
    server.set_tcp_nodelay(true);

    server.Get("/status", [sessionDir](const httplib::Request&, httplib::Response& res) {
        cJSON* data = cJSON_CreateObject();
        cJSON* regions = cJSON_CreateArray();
        std::string storefront;
        {
            std::lock_guard<std::mutex> lock(webTokenMutex);
            storefront = g_tokens.storefront_id;
        }
        if (storefront.empty()) {
            storefront = normalize_native_storefront(readFile(sessionDir + "/STOREFRONT_ID"));
        }
        if (!storefront.empty()) cJSON_AddItemToArray(regions, cJSON_CreateString(storefront.c_str()));
        cJSON_AddItemToObject(data, "regions", regions);
        std::string appleId;
        {
            std::lock_guard<std::mutex> lock(appleIdMutex);
            if (cachedAppleId.empty()) {
                cachedAppleId = readFile(sessionDir + "/APPLE_ID");
            }
            appleId = cachedAppleId;
        }
        cJSON_AddStringToObject(data, "name", appleId.c_str());
        cJSON* capabilities = cJSON_CreateObject();
        /* /key serves an arm64 template that amcore-go decrypts with a lifted
         * chain. MACOS_KEY_ARM64=0 turns /key off for experiments. */
        const char* keyEnv = std::getenv("MACOS_KEY_ARM64");
        const bool arm64Key = keyEnv == nullptr || std::string(keyEnv) != "0";
        cJSON_AddBoolToObject(capabilities, "key", arm64Key);
        cJSON* keyFormats = cJSON_CreateArray();
        if (arm64Key) {
            cJSON_AddItemToArray(keyFormats, cJSON_CreateString("aes128cbc"));
            cJSON_AddItemToArray(keyFormats, cJSON_CreateString("arm64"));
        }
        cJSON_AddItemToObject(capabilities, "keyFormats", keyFormats);
        cJSON_AddItemToObject(data, "capabilities", capabilities);
        /* A lease refresh invalidates every key template, the arm64 ones included:
         * clients cache a template only while this epoch stays the same. */
        cJSON_AddNumberToObject(data, "keyEpoch", double(native_key_contexts_lease_epoch()));
        res.set_content(jsonSuccess(data), "application/json");
    });

    server.Get("/token", [sessionDir, &tokenScheduler](const httplib::Request&, httplib::Response& res) {
        std::string region;
        std::string music;
        {
            std::lock_guard<std::mutex> lock(webTokenMutex);
            region = g_tokens.storefront_id;
            music = g_tokens.music_token;
        }
        if (music.empty()) {
            region = normalize_native_storefront(readFile(sessionDir + "/STOREFRONT_ID"));
            music = readFile(sessionDir + "/MUSIC_TOKEN");
        }
        if (music.empty()) {
            res.status = 503;
            res.set_content(jsonError(503, "music token not available"), "application/json");
            return;
        }
        cJSON* data = cJSON_CreateObject();
        cJSON_AddStringToObject(data, "region", region.c_str());
        cJSON_AddStringToObject(data, "music_token", music.c_str());
        cJSON_AddNumberToObject(data, "refreshed_at", double(tokenScheduler.refreshed_at()));
        cJSON_AddNumberToObject(data, "next_refresh_at", double(tokenScheduler.next_refresh_at()));
        res.set_content(jsonSuccess(data), "application/json");
    });

    server.Get("/m3u8", [library, base, context, play](const httplib::Request& req, httplib::Response& res) {
        std::string adamId = req.get_param_value("adamId");
        if (adamId.empty()) { res.set_content(jsonError(400, "missing adamId"), "application/json"); return; }
        uint64_t adam = 0;
        if (!native_lite::parse_adam_id(adamId, &adam)) { res.set_content(jsonError(400, "invalid adamId"), "application/json"); return; }
        std::lock_guard<std::mutex> lock(playbackMutex);
        M3u8FetchResult m3u8Out;
        const int timeout = native_lite::guest_timeout_ms("NATIVE_GUEST_M3U8_TIMEOUT_MS", 30000);
        bool finished = native_lite::run_guest_bounded<M3u8FetchResult>(
            "m3u8", timeout,
            [library, base, context, play, adam]() -> M3u8FetchResult {
            M3u8FetchResult out;
            /* Run the purchase/download path first so per-asset sinf2 blobs are
             * collected from the same response; fall back to the lease play path
             * only if download fails. */
            struct GuardedDownloadArgs {
                void* lib;
                NativeShared ctx;
                uint64_t adam;
                M3u8FetchResult* out;
                bool ok;
            } dlArgs{library, context, adam, &out, false};
            bool dlGuardedOk = crash_probe_call_guarded(
                [](void* raw) {
                    auto* a = static_cast<GuardedDownloadArgs*>(raw);
                    a->ok = fetchM3u8DownloadWithSinfs(a->lib, a->ctx, a->adam, a->out);
                },
                &dlArgs);
            if (dlGuardedOk && dlArgs.ok && !out.m3u8.empty()) {
                return out;
            }
            out.m3u8.clear();
            out.assets.clear();
            struct GuardedPlayArgs {
                char* (*play)(void*, uint64_t);
                uintptr_t base;
                uint64_t adam;
                char* value;
            } playArgs{play, base, adam, nullptr};
            bool playGuardedOk = crash_probe_call_guarded(
                [](void* raw) {
                    auto* a = static_cast<GuardedPlayArgs*>(raw);
                    a->value = a->play(reinterpret_cast<void*>(a->base + 0x22d40), a->adam);
                },
                &playArgs);
            if (playGuardedOk && playArgs.value && *playArgs.value) {
                out.m3u8 = playArgs.value;
            }
            std::free(playArgs.value);
            return out;
        }, &m3u8Out);
        if (!finished) { res.status = 503; res.set_content(jsonError(503, "guest m3u8 timed out"), "application/json"); return; }
        if (m3u8Out.m3u8.empty()) { res.set_content(jsonError(404, "failed to get m3u8"), "application/json"); return; }
        cJSON* data = cJSON_CreateObject();
        cJSON_AddStringToObject(data, "adamId", adamId.c_str());
        cJSON_AddStringToObject(data, "m3u8", m3u8Out.m3u8.c_str());
        cJSON* assetArr = cJSON_AddArrayToObject(data, "assets");
        for (const auto& group : m3u8Out.assets) {
            cJSON* assetObj = cJSON_CreateObject();
            cJSON_AddStringToObject(assetObj, "url", group.url.c_str());
            cJSON* sinfArr = cJSON_AddArrayToObject(assetObj, "sinfs");
            for (const auto& entry : group.sinfs) {
                cJSON* sinfObj = cJSON_CreateObject();
                cJSON_AddNumberToObject(sinfObj, "id", double(entry.id));
                cJSON_AddNumberToObject(sinfObj, "sinf2Len", double(entry.sinf2.size()));
                const std::string sinf2B64 = native_lite::wrapper_compat::base64_encode(
                    entry.sinf2.data(), entry.sinf2.size());
                cJSON_AddStringToObject(sinfObj, "sinf2", sinf2B64.c_str());
                cJSON_AddItemToArray(sinfArr, sinfObj);
            }
            cJSON_AddItemToArray(assetArr, assetObj);
        }
        res.set_content(jsonSuccess(data), "application/json");
    });


    auto webTokens=[sessionDir]() {
        return readWebTokens(sessionDir);
    };

    server.Get("/lyrics", [webTokens](const httplib::Request& req, httplib::Response& res) {
        std::string adamId=req.get_param_value("adamId"), language=req.get_param_value("language"), syllable=req.get_param_value("syllable"), script=req.get_param_value("script");
        if(adamId.empty()){res.set_content(jsonError(400,"missing adamId"),"application/json");return;}
        if(language.empty())language="en";
        bool useSyllable=true;for(char& c:syllable)c=char(tolower((unsigned char)c));if(syllable=="0"||syllable=="false"||syllable=="no"||syllable=="off")useSyllable=false;
        auto tokens=webTokens();if(!tokens.valid()){res.set_content(jsonError(500,"missing music/dev token"),"application/json");return;}
        std::string lyrics=AppleApi::getLyrics(adamId,tokens.region,language,useSyllable,script,tokens.dev,tokens.music);
        if(lyrics.empty()){res.set_content(jsonError(404,"lyrics not found"),"application/json");return;}
        cJSON* data=cJSON_CreateObject();cJSON_AddStringToObject(data,"adamId",adamId.c_str());cJSON_AddStringToObject(data,"syllable",useSyllable?"true":"false");cJSON_AddStringToObject(data,"lyrics",lyrics.c_str());res.set_content(jsonSuccess(data),"application/json");
    });

    server.Get("/webplayback", [webTokens](const httplib::Request& req, httplib::Response& res) {
        std::string adamId=req.get_param_value("adamId");if(adamId.empty()){res.set_content(jsonError(400,"missing adamId"),"application/json");return;}
        auto tokens=webTokens();if(!tokens.valid()){res.set_content(jsonError(500,"missing music/dev token"),"application/json");return;}
        std::string m3u8=AppleApi::getWebPlayback(adamId,tokens.dev,tokens.music);
        if(m3u8.empty()){res.set_content(jsonError(404,"webplayback not available"),"application/json");return;}
        cJSON* data=cJSON_CreateObject();cJSON_AddStringToObject(data,"adamId",adamId.c_str());cJSON_AddStringToObject(data,"m3u8",m3u8.c_str());res.set_content(jsonSuccess(data),"application/json");
    });

    server.Post("/license", [webTokens](const httplib::Request& req, httplib::Response& res) {
        cJSON* root=cJSON_ParseWithLength(req.body.data(),req.body.size());if(!root){res.set_content(jsonError(400,"invalid JSON body"),"application/json");return;}
        const char* adam=cstr(root,"adamId");const char* challenge=cstr(root,"challenge");const char* uri=cstr(root,"uri");const char* drm=cstr(root,"drm-type");
        if(!adam||!*adam||!challenge||!*challenge||!uri||!*uri){cJSON_Delete(root);res.set_content(jsonError(400,"missing adamId, challenge, or uri"),"application/json");return;}
        std::string drmType=(drm&&*drm)?drm:"wv";if(drmType!="wv"&&drmType!="pr"){cJSON_Delete(root);res.set_content(jsonError(400,"drm-type must be wv or pr"),"application/json");return;}
        auto tokens=webTokens();if(!tokens.valid()){cJSON_Delete(root);res.set_content(jsonError(500,"missing music/dev token"),"application/json");return;}
        std::string license;int renew=0;
        bool ok=AppleApi::getLicense(adam,challenge,uri,tokens.dev,tokens.music,drmType,license,renew);
        if(!ok){cJSON_Delete(root);res.set_content(jsonError(500,"license acquisition failed"),"application/json");return;}
        cJSON* data=cJSON_CreateObject();cJSON_AddStringToObject(data,"adamId",adam);cJSON_AddStringToObject(data,"license",license.c_str());cJSON_AddNumberToObject(data,"renew",renew);res.set_content(jsonSuccess(data),"application/json");cJSON_Delete(root);
    });

    // /key serves the arm64 white-box state itself: the table, the frame image at
    // the capture site, the registers there and the base addresses they were
    // measured against. amcore-go/fairplay decrypts it with a lifted chain, so
    // clients get local, parallel decryption instead of per-sample calls.
    server.Get("/key", [sessionDir, library, base, runtime_dir, deviceId](const httplib::Request& req, httplib::Response& res) {
        std::string adamId = req.has_param("adamId") ? req.get_param_value("adamId") : std::string();
        std::string keyUri = req.has_param("uri") ? req.get_param_value("uri") : std::string();
        const bool wantCompact = native_lite::fairplay::is_compact_aes128cbc_format(
            req.has_param("format") ? req.get_param_value("format") : std::string());
        if (adamId.empty()) {
            res.set_content(jsonError(400, "missing adamId"), "application/json");
            return;
        }
        if (keyUri.empty()) {
            res.set_content(jsonError(400, "missing uri"), "application/json");
            return;
        }
        if (!native_lite::isPrefetchLane(adamId.c_str()) && keyUri == native_lite::kPrefetchUri) {
            res.set_content(jsonError(400, "invalid uri for adamId"), "application/json");
            return;
        }
        const int timeout = native_lite::guest_timeout_ms("NATIVE_GUEST_KEY_TIMEOUT_MS", 30000);
        const bool isPrefetch = native_lite::isPrefetchLane(adamId.c_str()) &&
                                keyUri == native_lite::kPrefetchUri;
        NativeArm64Template tmpl;
        std::string failure;
        bool ok = false;
        bool finished = true;
        if (isPrefetch) {
            std::lock_guard<std::mutex> lock(prefetchTemplateCache.mu);
            const auto now = std::chrono::steady_clock::now();
            const unsigned long long curLease = native_key_contexts_lease_epoch();
            if (prefetchTemplateCache.valid &&
                prefetchTemplateCache.leaseEpoch == curLease &&
                (now - prefetchTemplateCache.capturedAt) < prefetchTemplateTTL) {
                if (wantCompact && prefetchTemplateCache.hasAes &&
                    !prefetchTemplateCache.compactResponse.empty()) {
                    res.set_content(prefetchTemplateCache.compactResponse, "application/json");
                    return;
                }
                if (prefetchTemplateCache.legacyResponse.empty()) {
                    prefetchTemplateCache.legacyResponse = formatArm64KeyResponse(
                        adamId, keyUri, deviceId, prefetchTemplateCache.tmpl,
                        prefetchTemplateCache.hasAes ? &prefetchTemplateCache.aesKey : nullptr,
                        false);
                }
                res.set_content(prefetchTemplateCache.legacyResponse, "application/json");
                return;
            }
            finished = native_lite::run_guest_bounded<int>("key", timeout,
                [&]() { ok = native_capture_arm64_template(library, base, runtime_dir.c_str(),
                                                          adamId.c_str(), keyUri.c_str(), &tmpl, &failure);
                        return 0; },
                nullptr);
            if (!finished) {
                res.status = 503;
                res.set_content(jsonError(503, "guest key capture timed out"), "application/json");
                return;
            }
            if (!ok) {
                std::fprintf(stderr, "[WARN] /key capture failed: %s\n", failure.c_str());
                std::fflush(stderr);
                res.set_content(jsonError(500, "key retrieval failed"), "application/json");
                return;
            }
            native_lite::fairplay::Aes128CbcKey aesKey{};
            const bool hasAes = extractVerifiedArm64AesKey(tmpl, &aesKey);
            std::string body = formatArm64KeyResponse(
                adamId, keyUri, deviceId, tmpl, hasAes ? &aesKey : nullptr, wantCompact);
            prefetchTemplateCache.tmpl = std::move(tmpl);
            prefetchTemplateCache.hasAes = hasAes;
            prefetchTemplateCache.aesKey = aesKey;
            prefetchTemplateCache.compactResponse = hasAes
                ? native_lite::fairplay::format_compact_key_envelope(aesKey)
                : std::string();
            prefetchTemplateCache.legacyResponse = (wantCompact && hasAes) ? std::string() : body;
            prefetchTemplateCache.leaseEpoch = native_key_contexts_lease_epoch();
            prefetchTemplateCache.capturedAt = std::chrono::steady_clock::now();
            prefetchTemplateCache.valid = true;
            res.set_content(body, "application/json");
            return;
        }
        finished = native_lite::run_guest_bounded<int>("key", timeout,
            [&]() { ok = native_capture_arm64_template(library, base, runtime_dir.c_str(),
                                                      adamId.c_str(), keyUri.c_str(), &tmpl, &failure);
                    return 0; },
            nullptr);
        if (!finished) {
            res.status = 503;
            res.set_content(jsonError(503, "guest key capture timed out"), "application/json");
            return;
        }
        if (!ok) {
            res.set_content(jsonError(500, failure.c_str()), "application/json");
            return;
        }
        native_lite::fairplay::Aes128CbcKey aesKey{};
        const bool hasAes = extractVerifiedArm64AesKey(tmpl, &aesKey);
        res.set_content(formatArm64KeyResponse(adamId, keyUri, deviceId, tmpl,
                                               hasAes ? &aesKey : nullptr, wantCompact),
                        "application/json");
    });

    server.set_error_handler([](const httplib::Request&, httplib::Response& res) {
        if (res.status == 404) res.set_content(jsonError(404, "not found"), "application/json");
    });
    server.set_exception_handler([](const httplib::Request&, httplib::Response& res, std::exception_ptr ep) {
        try {
            if (ep) std::rethrow_exception(ep);
        } catch (const std::exception& e) {
            std::fprintf(stderr, "[ERROR] handler exception: %s\n", e.what());
        } catch (...) {
            std::fprintf(stderr, "[ERROR] handler exception: unknown\n");
        }
        std::fflush(stderr);
        res.set_content(jsonError(500, "internal error"), "application/json");
    });

    const std::string host = bindHost.empty() ? "127.0.0.1" : bindHost;
    if (!server.bind_to_port(host.c_str(), port)) {
        std::fprintf(stderr, "[ERROR] listen failed on %s:%d\n", host.c_str(), port);
        tokenScheduler.stop();
        return 1;
    }

    std::atomic<bool> shutdownRequested{false};
    std::thread shutdownWatcher;
    bool hasShutdownPipe = (pipe(shutdownPipe) == 0);
    if (hasShutdownPipe) {
        fcntl(shutdownPipe[0], F_SETFD, FD_CLOEXEC);
        fcntl(shutdownPipe[1], F_SETFD, FD_CLOEXEC);
        fcntl(shutdownPipe[1], F_SETFL, O_NONBLOCK);
        struct sigaction sa{};
        sa.sa_handler = shutdownSignalHandler;
        sigemptyset(&sa.sa_mask);
        sigaction(SIGINT, &sa, nullptr);
        sigaction(SIGTERM, &sa, nullptr);
        shutdownWatcher = std::thread([&server, &tokenScheduler, &shutdownRequested]() {
            struct pollfd pfd{};
            pfd.fd = shutdownPipe[0];
            pfd.events = POLLIN;
            while (poll(&pfd, 1, -1) < 0 && errno == EINTR) {}
            char byte = 0;
            ssize_t n = read(shutdownPipe[0], &byte, 1);
            if (n > 0 && byte == 's') {
                shutdownRequested.store(true, std::memory_order_relaxed);
                std::fprintf(stderr, "[INFO] shutdown signal received, stopping native-lite\n");
                std::fflush(stderr);
                tokenScheduler.request_stop();
                server.stop();
                server.decommission();
            }
        });
    }

    startStatsLogger();
    /* Bound reached: the port is bound, so GET /status is now what the
     * supervisor should treat as readiness. */
    native_lite::startup_watchdog_complete();
    std::fprintf(stderr, "[INFO] native-lite listening on %s:%d\n", host.c_str(), port);
    std::fflush(stderr);
    bool listenOk = !shutdownRequested.load(std::memory_order_relaxed) &&
                    server.listen_after_bind();

    if (hasShutdownPipe) {
        char done = 'd';
        ssize_t ignored = write(shutdownPipe[1], &done, 1);
        (void)ignored;
        if (shutdownWatcher.joinable()) shutdownWatcher.join();
        close(shutdownPipe[0]);
        close(shutdownPipe[1]);
        shutdownPipe[0] = shutdownPipe[1] = -1;
    }
    tokenScheduler.stop();
    return (listenOk || shutdownRequested.load(std::memory_order_relaxed)) ? 0 : 1;
}
