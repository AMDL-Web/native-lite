#include "native_server.h"
#include "native_apple_api.h"
#include "key_context.h"
#include "template_capture.h"
#include "guest_threads.h"
#include "../../../../common/guest_watchdog.hpp"
#include "../../../../common/key_lane_cache.hpp"
#include "../../../../common/process_stats.hpp"
#include "httplib.h"
#include "arm-reference/cJSON.h"
#include <mutex>
#include <fstream>
#include <sstream>
#include <vector>
#include <cstring>
#include <cstdlib>
#include <cstdio>
#include <sys/stat.h>
#include <time.h>
#include <chrono>
#include <thread>
#include <cctype>

extern "C" void* __loader_dlsym(void*, const char*, const void*);

namespace {
std::mutex playbackMutex;

struct PrefetchTemplateCache {
    std::mutex mu;
    bool valid = false;
    unsigned long long leaseEpoch = 0;
    std::chrono::steady_clock::time_point capturedAt{};
    NativeArm64Template tmpl;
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
    cJSON_AddStringToObject(root, "message", message);
    return jsonString(root);
}
std::string jsonSuccess(cJSON* data) {
    cJSON* root = cJSON_CreateObject();
    cJSON_AddNumberToObject(root, "code", 0);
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
int b64value(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}
bool b64decode(const std::string& in, std::vector<unsigned char>& out) {
    out.clear(); int val = 0, bits = -8;
    for (char c : in) {
        if (c == '=' || c == '\n' || c == '\r') continue;
        int v = b64value(c); if (v < 0) return false;
        val = (val << 6) | v; bits += 6;
        if (bits >= 0) { out.push_back((unsigned char)((val >> bits) & 0xff)); bits -= 8; }
    }
    return true;
}

#include "storefront_ids.inc"

/* Android writes storefront identifiers like "143462-1,31"; Apple Music's
 * web API expects the two-letter country code. */
static std::string normalizeStorefrontId(const std::string& raw) {
    if (raw.empty()) return "";
    if (raw.size() == 2 && std::isalpha((unsigned char)raw[0]) &&
        std::isalpha((unsigned char)raw[1])) {
        return raw;
    }
    return builtin_storefront_region(raw.substr(0, raw.find('-')));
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

/* Lyrics, webplayback and acquireWebPlaybackLicense use the WebPlay developer
 * token embedded in music.apple.com's JavaScript.  The Android storeservices
 * token in DEVELOPER_TOKEN is only a fallback; Apple rejects it for license. */
WebTokenBundle readWebTokens(const std::string& sessionDir) {
    WebTokenBundle out;
    out.music = readFile(sessionDir + "/MUSIC_TOKEN");
    out.region = normalizeStorefrontId(readFile(sessionDir + "/STOREFRONT_ID"));

    std::lock_guard<std::mutex> lock(webTokenMutex);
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
        out.dev = readFile(sessionDir + "/DEVELOPER_TOKEN");
        if (out.dev.empty()) out.dev = readFile(sessionDir + "/DEV_TOKEN");
    }
    return out;
}
}

int native_server_run(void* library, uintptr_t base, NativeShared, const std::string& sessionDir,
                      const std::string& runtimeDir, int port) {
    /* The runtime directory comes from the command line; the environment variable
     * is only a fallback for a launcher that cannot pass it. */
    std::string runtime_dir = runtimeDir;
    if (runtime_dir.empty()) {
        const char* env = std::getenv("NATIVE_RUNTIME_DIR");
        if (env) runtime_dir = env;
    }
    if (runtime_dir.empty()) {
        std::fprintf(stderr, "[WARN] no runtime directory: /key capture will be unavailable\n");
    }
    auto play = reinterpret_cast<char*(*)(void*, unsigned long)>(base + 0xf4c0);
    auto download = reinterpret_cast<char*(*)(void*, void*, unsigned long)>(base + 0xf310);
    if (!native_key_contexts_init(library, base)) {
        std::fprintf(stderr, "native server: key-context bridge unavailable\n");
        return 1;
    }

    httplib::Server server;
    server.set_read_timeout(10, 0);
    server.set_write_timeout(30, 0);
    server.set_keep_alive_max_count(256);
    server.set_keep_alive_timeout(30);
    server.set_payload_max_length(4 << 20);
    server.set_tcp_nodelay(true);

    server.Get("/status", [sessionDir](const httplib::Request&, httplib::Response& res) {
        cJSON* data = cJSON_CreateObject();
        cJSON* regions = cJSON_CreateArray();
        std::string storefront = normalizeStorefrontId(readFile(sessionDir + "/STOREFRONT_ID"));
        if (!storefront.empty()) cJSON_AddItemToArray(regions, cJSON_CreateString(storefront.c_str()));
        cJSON_AddItemToObject(data, "regions", regions);
        cJSON_AddStringToObject(data, "name", "");
        /* Non-breaking capability block: a supervisor/amhelper can choose the
         * verified x86 Temari /key path or this backend's /decrypt-sample
         * without guessing from the platform.  See docs/native-backend.md. */
        cJSON* capabilities = cJSON_CreateObject();
        /* /key serves an arm64 template that amcore-go decrypts with a lifted
         * chain, verified byte-exactly against /decrypt-sample on long samples
         * across licenses. It is on by default; /decrypt-sample stays as the
         * fallback. MACOS_KEY_ARM64=0 turns /key off for experiments. */
        const char* keyEnv = std::getenv("MACOS_KEY_ARM64");
        const bool arm64Key = keyEnv == nullptr || std::string(keyEnv) != "0";
        cJSON_AddBoolToObject(capabilities, "key", arm64Key);
        cJSON_AddBoolToObject(capabilities, "decryptSample", true);
        cJSON_AddItemToObject(data, "capabilities", capabilities);
        /* A lease refresh invalidates every key template, the arm64 ones included:
         * clients cache a template only while this epoch stays the same. */
        cJSON_AddNumberToObject(data, "keyEpoch", double(native_key_contexts_lease_epoch()));
        res.set_content(jsonSuccess(data), "application/json");
    });

    server.Get("/token", [sessionDir](const httplib::Request&, httplib::Response& res) {
        std::string region = normalizeStorefrontId(readFile(sessionDir + "/STOREFRONT_ID"));
        std::string music = readFile(sessionDir + "/MUSIC_TOKEN");
        if (music.empty()) {
            res.status = 503;
            res.set_content(jsonError(503, "music token not available"), "application/json");
            return;
        }
        time_t refreshed = fileTime(sessionDir + "/MUSIC_TOKEN");
        cJSON* data = cJSON_CreateObject();
        cJSON_AddStringToObject(data, "region", region.c_str());
        cJSON_AddStringToObject(data, "music_token", music.c_str());
        cJSON_AddNumberToObject(data, "refreshed_at", double(refreshed));
        cJSON_AddNumberToObject(data, "next_refresh_at", 0);
        res.set_content(jsonSuccess(data), "application/json");
    });

    server.Get("/m3u8", [base, play, download](const httplib::Request& req, httplib::Response& res) {
        std::string adamId = req.get_param_value("adamId");
        if (adamId.empty()) { res.set_content(jsonError(400, "missing adamId"), "application/json"); return; }
        unsigned long adam = strtoul(adamId.c_str(), nullptr, 10);
        if (!adam) { res.set_content(jsonError(400, "invalid adamId"), "application/json"); return; }
        std::lock_guard<std::mutex> lock(playbackMutex);
        char* m3u8 = nullptr;
        const int timeout = native_lite::guest_timeout_ms("NATIVE_GUEST_M3U8_TIMEOUT_MS", 30000);
        bool finished = native_lite::run_guest_bounded<char*>("m3u8", timeout, [&]() -> char* {
            char* value = play(reinterpret_cast<void*>(base + 0x22d40), adam);
            if (!value) {
                void* object = *reinterpret_cast<void**>(base + 0x22d30);
                void* control = *reinterpret_cast<void**>(base + 0x22d38);
                if (object) value = download(object, control, adam);
            }
            return value;
        }, &m3u8);
        if (!finished) { res.status = 503; res.set_content(jsonError(503, "guest m3u8 timed out"), "application/json"); return; }
        if (!m3u8) { res.set_content(jsonError(404, "failed to get m3u8"), "application/json"); return; }
        cJSON* data = cJSON_CreateObject();
        cJSON_AddStringToObject(data, "adamId", adamId.c_str());
        cJSON_AddStringToObject(data, "m3u8", m3u8);
        free(m3u8);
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
        if(!adam||!challenge||!uri){cJSON_Delete(root);res.set_content(jsonError(400,"missing adamId, challenge, or uri"),"application/json");return;}
        std::string drmType=drm?drm:"wv";if(drmType!="wv"&&drmType!="pr"){cJSON_Delete(root);res.set_content(jsonError(400,"drm-type must be wv or pr"),"application/json");return;}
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
    server.Get("/key", [sessionDir, library, base, runtime_dir](const httplib::Request& req, httplib::Response& res) {
        std::string adamId = req.has_param("adamId") ? req.get_param_value("adamId") : std::string();
        std::string keyUri = req.has_param("uri") ? req.get_param_value("uri") : std::string();
        if (adamId.empty() || keyUri.rfind("skd://", 0) != 0) {
            res.set_content(jsonError(400, "missing adamId or uri"), "application/json");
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
                tmpl = prefetchTemplateCache.tmpl;
                ok = true;
            } else {
                finished = native_lite::run_guest_bounded<int>("key", timeout,
                    [&]() { ok = native_capture_arm64_template(library, base, runtime_dir.c_str(),
                                                              adamId.c_str(), keyUri.c_str(), &tmpl, &failure);
                            return 0; },
                    nullptr);
                if (finished && ok) {
                    prefetchTemplateCache.tmpl = tmpl;
                    prefetchTemplateCache.leaseEpoch = native_key_contexts_lease_epoch();
                    prefetchTemplateCache.capturedAt = std::chrono::steady_clock::now();
                    prefetchTemplateCache.valid = true;
                }
            }
        } else {
            finished = native_lite::run_guest_bounded<int>("key", timeout,
                [&]() { ok = native_capture_arm64_template(library, base, runtime_dir.c_str(),
                                                          adamId.c_str(), keyUri.c_str(), &tmpl, &failure);
                        return 0; },
                nullptr);
        }
        if (!finished) {
            res.status = 503;
            res.set_content(jsonError(503, "guest key capture timed out"), "application/json");
            return;
        }
        if (!ok) {
            res.set_content(jsonError(500, failure.c_str()), "application/json");
            return;
        }
        cJSON* data = cJSON_CreateObject();
        cJSON_AddStringToObject(data, "arch", "arm64");
        cJSON_AddStringToObject(data, "adamId", adamId.c_str());
        cJSON_AddStringToObject(data, "keyUri", keyUri.c_str());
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
        res.set_content(jsonSuccess(data), "application/json");
    });

    // Explicit native backend endpoint for consumers that cannot use x86 /key
    // templates. Input and output samples are base64. Decryption follows the
    // proven cbcs audio shape: the 16-byte-aligned prefix is transformed.
    server.Post("/decrypt-sample", [](const httplib::Request& req, httplib::Response& res) {
        cJSON* root = cJSON_ParseWithLength(req.body.data(), req.body.size());
        if (!root) { res.set_content(jsonError(400, "invalid JSON body"), "application/json"); return; }
        const char* adam = cstr(root, "adamId");
        const char* uri = cstr(root, "uri");
        const char* sample64 = cstr(root, "sample");
        std::vector<unsigned char> sample;
        bool valid = adam && uri && sample64 && b64decode(sample64, sample) && !sample.empty();
        if (!valid) {
            cJSON_Delete(root);
            res.set_content(jsonError(400, "missing adamId, uri, or sample"), "application/json");
            return;
        }
        size_t aligned = sample.size() & ~size_t(15);
        if (!aligned) {
            cJSON_Delete(root);
            res.set_content(jsonError(400, "sample too short"), "application/json");
            return;
        }
        std::string adamId(adam), keyUri(uri);
        const int timeout = native_lite::guest_timeout_ms("NATIVE_GUEST_DECRYPT_TIMEOUT_MS", 30000);
        int decryptRc = -1;
        bool finished = native_lite::run_guest_bounded<int>("decrypt-sample", timeout,
            [&]() { return native_key_context_decrypt(adamId.c_str(), keyUri.c_str(), sample.data(), aligned); },
            &decryptRc);
        if (!finished) {
            cJSON_Delete(root);
            res.status = 503;
            res.set_content(jsonError(503, "guest decrypt timed out"), "application/json");
            return;
        }
        if (decryptRc != 0) {
            cJSON_Delete(root);
            res.set_content(jsonError(500, "key context creation failed"), "application/json");
            return;
        }
        cJSON* data = cJSON_CreateObject();
        cJSON_AddStringToObject(data, "adamId", adam);
        cJSON_AddStringToObject(data, "keyUri", uri);
        cJSON_AddNumberToObject(data, "decryptedBytes", double(aligned));
        cJSON_AddStringToObject(data, "sample", b64encode(sample.data(), sample.size()).c_str());
        res.set_content(jsonSuccess(data), "application/json");
        cJSON_Delete(root);
    });

    server.set_error_handler([](const httplib::Request&, httplib::Response& res) {
        if (res.status == 404) res.set_content(jsonError(404, "not found"), "application/json");
    });

    const char* hostEnv = std::getenv("NATIVE_BIND_HOST");
    const std::string host = hostEnv && *hostEnv ? hostEnv : "127.0.0.1";
    if (!server.bind_to_port(host.c_str(), port)) {
        std::fprintf(stderr, "[ERROR] listen failed on %s:%d\n", host.c_str(), port);
        return 1;
    }
    startStatsLogger();
    /* Bound reached: the port is bound, so GET /status is now what the
     * supervisor should treat as readiness. */
    native_lite::startup_watchdog_complete();
    std::printf("{\"event\":\"nativeServerReady\",\"host\":\"%s\",\"port\":%d}\n", host.c_str(), port);
    std::fflush(stdout);
    return server.listen_after_bind() ? 0 : 1;
}
