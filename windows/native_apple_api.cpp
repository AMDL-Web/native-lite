#include "native_apple_api.h"
#include "cJSON.h"
#include "../common/logger.h"
#include "../common/tls_config.hpp"
#include <atomic>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include "platform_dl.h"
#include <vector>
#include <regex>
#include <fstream>
#include <string>
#include <mutex>

#ifdef _WIN32
#include <windows.h>
#include <winhttp.h>
#ifndef WINHTTP_OPTION_DECOMPRESSION
#define WINHTTP_OPTION_DECOMPRESSION 118
#endif
#ifndef WINHTTP_DECOMPRESSION_FLAG_ALL
#define WINHTTP_DECOMPRESSION_FLAG_ALL 0x00000003
#endif
#ifndef WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY
#define WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY 4
#endif
#ifndef WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL
#define WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL 133
#endif
#ifndef WINHTTP_PROTOCOL_FLAG_HTTP2
#define WINHTTP_PROTOCOL_FLAG_HTTP2 0x1
#endif
#ifndef WINHTTP_OPTION_SECURE_PROTOCOLS
#define WINHTTP_OPTION_SECURE_PROTOCOLS 84
#endif
#ifndef WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3
#define WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3 0x00002000
#endif
#ifndef WINHTTP_OPTION_SECURITY_FLAGS
#define WINHTTP_OPTION_SECURITY_FLAGS 31
#endif
#ifndef SECURITY_FLAG_IGNORE_UNKNOWN_CA
#define SECURITY_FLAG_IGNORE_UNKNOWN_CA 0x00000100
#endif
#ifndef SECURITY_FLAG_IGNORE_CERT_CN_INVALID
#define SECURITY_FLAG_IGNORE_CERT_CN_INVALID 0x00001000
#endif
#ifndef SECURITY_FLAG_IGNORE_CERT_DATE_INVALID
#define SECURITY_FLAG_IGNORE_CERT_DATE_INVALID 0x00002000
#endif
#ifndef ERROR_WINHTTP_SECURE_FAILURE
#define ERROR_WINHTTP_SECURE_FAILURE 12175
#endif

struct WinHttpState {
    std::string url;
    std::string user_agent;
    std::string post_fields;
    int post_size = -1;
    bool is_post = false;
    int timeout_ms = 15000;
    bool verify_peer = true;
    bool verify_host = true;
    long ssl_version = CURL_SSLVERSION_DEFAULT;
    CurlWriteCallback write_cb = nullptr;
    void* write_data = nullptr;
    std::vector<std::string> headers;
    long status_code = 0;
};

static std::wstring utf8ToWide(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    if (n <= 0) return {};
    std::wstring w((size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), &w[0], n);
    return w;
}

CurlEasy::CurlEasy() : handle(new WinHttpState()), ok(true) {}
CurlEasy::~CurlEasy() { delete static_cast<WinHttpState*>(handle); handle = nullptr; }

bool CurlEasy::setOptLong(int opt, long val) {
    auto* st = static_cast<WinHttpState*>(handle);
    if (!st) return false;
    switch (opt) {
        case CURLOPT_POST: st->is_post = (val != 0); return true;
        case CURLOPT_TIMEOUT_MS: st->timeout_ms = val > 0 ? (int)val : 15000; return true;
        case CURLOPT_POSTFIELDSIZE: st->post_size = (int)val; return true;
        case CURLOPT_SSL_VERIFYPEER: st->verify_peer = (val != 0); return true;
        case CURLOPT_SSL_VERIFYHOST: st->verify_host = (val != 0); return true;
        case CURLOPT_SSLVERSION: st->ssl_version = val; return true;
        default: return true;
    }
}

bool CurlEasy::setOptInt(int opt, int val) {
    return setOptLong(opt, static_cast<long>(val));
}

bool CurlEasy::setOptStr(int opt, const char* str) {
    auto* st = static_cast<WinHttpState*>(handle);
    if (!st) return false;
    std::string v = str ? str : "";
    switch (opt) {
        case CURLOPT_URL: st->url = v; return true;
        case CURLOPT_USERAGENT: st->user_agent = v; return true;
        case CURLOPT_POSTFIELDS:
            if (st->post_size >= 0 && str) st->post_fields.assign(str, (size_t)st->post_size);
            else st->post_fields = v;
            return true;
        default: return true;
    }
}

bool CurlEasy::setOptPtr(int opt, void* ptr) {
    auto* st = static_cast<WinHttpState*>(handle);
    if (!st) return false;
    switch (opt) {
        case CURLOPT_WRITEFUNCTION: st->write_cb = (CurlWriteCallback)ptr; return true;
        case CURLOPT_WRITEDATA: st->write_data = ptr; return true;
        case CURLOPT_HTTPHEADER:
            st->headers.clear();
            if (ptr) {
                auto* vec = static_cast<std::vector<std::string>*>(ptr);
                st->headers = *vec;
            }
            return true;
        default: return true;
    }
}

static HINTERNET openWinHttpSession(bool tls13Only) {
    DWORD accessType = WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY;
    std::wstring proxyW;
    const char* envProxy = getenv("all_proxy");
    if (!envProxy || !*envProxy) envProxy = getenv("ALL_PROXY");
    if (envProxy && *envProxy) {
        std::string ps = envProxy;
        size_t scheme = ps.find("://");
        if (scheme != std::string::npos) ps = ps.substr(scheme + 3);
        while (!ps.empty() && ps.back() == '/') ps.pop_back();
        if (!ps.empty()) {
            accessType = WINHTTP_ACCESS_TYPE_NAMED_PROXY;
            proxyW = utf8ToWide(ps);
        }
    }

    HINTERNET h = WinHttpOpen(
        L"native-lite/1.0",
        accessType,
        accessType == WINHTTP_ACCESS_TYPE_NAMED_PROXY ? proxyW.c_str() : WINHTTP_NO_PROXY_NAME,
        WINHTTP_NO_PROXY_BYPASS,
        0);
    if (!h) return nullptr;
    DWORD http2 = WINHTTP_PROTOCOL_FLAG_HTTP2;
    WinHttpSetOption(h, WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL, &http2, sizeof(http2));
    if (tls13Only) {
        DWORD protos = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
        if (!WinHttpSetOption(h, WINHTTP_OPTION_SECURE_PROTOCOLS, &protos, sizeof(protos))) {
            WinHttpCloseHandle(h);
            return nullptr;
        }
    }
    return h;
}

static HINTERNET getSharedWinHttpSession(bool tls13Only) {
    static std::mutex mu;
    static HINTERNET sharedDefault = nullptr;
    static HINTERNET sharedTls13 = nullptr;
    static bool tls13Probed = false;
    std::lock_guard<std::mutex> lk(mu);
    if (tls13Only) {
        if (!tls13Probed) {
            tls13Probed = true;
            sharedTls13 = openWinHttpSession(true);
        }
        if (sharedTls13) return sharedTls13;
        // Fall back to OS-default session when SChannel TLS 1.3 flag is unsupported.
    }
    if (!sharedDefault) {
        sharedDefault = openWinHttpSession(false);
    }
    return sharedDefault;
}

int CurlEasy::performCode() {
    auto* st = static_cast<WinHttpState*>(handle);
    if (!st || st->url.empty()) return -1;
    st->status_code = 0;

    std::wstring urlW = utf8ToWide(st->url);
    URL_COMPONENTSW uc{};
    uc.dwStructSize = sizeof(uc);
    uc.dwSchemeLength = (DWORD)-1;
    uc.dwHostNameLength = (DWORD)-1;
    uc.dwUrlPathLength = (DWORD)-1;
    uc.dwExtraInfoLength = (DWORD)-1;
    if (!WinHttpCrackUrl(urlW.c_str(), (DWORD)urlW.size(), 0, &uc)) {
        LOG_WARN("winhttp crack url failed (%lu)", GetLastError());
        return -1;
    }
    std::wstring host(uc.lpszHostName, uc.dwHostNameLength);
    std::wstring path(uc.lpszUrlPath ? uc.lpszUrlPath : L"/", uc.dwUrlPathLength);
    if (uc.lpszExtraInfo && uc.dwExtraInfoLength > 0) {
        path.append(uc.lpszExtraInfo, uc.dwExtraInfoLength);
    }
    if (path.empty()) path = L"/";

    const bool wantTls13 = (st->ssl_version == CURL_SSLVERSION_TLSv1_3);
    HINTERNET hSession = getSharedWinHttpSession(wantTls13);
    if (!hSession) {
        LOG_WARN("WinHttpOpen failed (%lu)", GetLastError());
        return -1;
    }

    HINTERNET hConn = WinHttpConnect(hSession, host.c_str(), uc.nPort, 0);
    if (!hConn) {
        LOG_WARN("WinHttpConnect failed (%lu)", GetLastError());
        return -1;
    }

    const wchar_t* verb = (st->is_post || !st->post_fields.empty()) ? L"POST" : L"GET";
    DWORD flags = (uc.nScheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0;
    HINTERNET hReq = WinHttpOpenRequest(hConn, verb, path.c_str(), nullptr,
                                        WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
    if (!hReq) {
        LOG_WARN("WinHttpOpenRequest failed (%lu)", GetLastError());
        WinHttpCloseHandle(hConn);
        return -1;
    }

    WinHttpSetTimeouts(hReq, st->timeout_ms, st->timeout_ms, st->timeout_ms, st->timeout_ms);
    DWORD decomp = WINHTTP_DECOMPRESSION_FLAG_ALL;
    WinHttpSetOption(hReq, WINHTTP_OPTION_DECOMPRESSION, &decomp, sizeof(decomp));
    if (uc.nScheme == INTERNET_SCHEME_HTTPS && (!st->verify_peer || !st->verify_host)) {
        DWORD secFlags = SECURITY_FLAG_IGNORE_UNKNOWN_CA |
                         SECURITY_FLAG_IGNORE_CERT_CN_INVALID |
                         SECURITY_FLAG_IGNORE_CERT_DATE_INVALID;
        WinHttpSetOption(hReq, WINHTTP_OPTION_SECURITY_FLAGS, &secFlags, sizeof(secFlags));
    }

    {
        std::string joined;
        if (!st->user_agent.empty()) {
            joined += "User-Agent: ";
            joined += st->user_agent;
            joined += "\r\n";
        }
        for (const auto& h : st->headers) {
            if (h.empty()) continue;
            joined += h;
            joined += "\r\n";
        }
        if (!joined.empty()) {
            std::wstring hdrW = utf8ToWide(joined);
            WinHttpAddRequestHeaders(hReq, hdrW.c_str(), (DWORD)hdrW.size(),
                                     WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE);
        }
    }

    const void* bodyPtr = st->post_fields.empty() ? WINHTTP_NO_REQUEST_DATA : st->post_fields.data();
    DWORD bodyLen = (DWORD)st->post_fields.size();
    BOOL sent = WinHttpSendRequest(hReq, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                   (LPVOID)bodyPtr, bodyLen, bodyLen, 0);
    if (!sent || !WinHttpReceiveResponse(hReq, nullptr)) {
        DWORD err = GetLastError();
        LOG_WARN("WinHttpSendRequest/ReceiveResponse failed (%lu)", err);
        WinHttpCloseHandle(hReq);
        WinHttpCloseHandle(hConn);
        return (err == ERROR_WINHTTP_SECURE_FAILURE) ? CURLE_SSL_CONNECT_ERROR : -1;
    }

    DWORD status = 0, statusSize = sizeof(status);
    if (WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &status, &statusSize,
                            WINHTTP_NO_HEADER_INDEX)) {
        st->status_code = (long)status;
    }

    char buf[16384];
    for (;;) {
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(hReq, &avail) || avail == 0) break;
        while (avail > 0) {
            DWORD toRead = avail < sizeof(buf) ? avail : (DWORD)sizeof(buf);
            DWORD got = 0;
            if (!WinHttpReadData(hReq, buf, toRead, &got) || got == 0) {
                avail = 0;
                break;
            }
            if (st->write_cb) st->write_cb(buf, 1, (size_t)got, st->write_data);
            avail -= got;
        }
    }

    WinHttpCloseHandle(hReq);
    WinHttpCloseHandle(hConn);
    return 0;
}

bool CurlEasy::perform() {
    return performCode() == 0;
}

long CurlEasy::getResponseCode() {
    auto* st = static_cast<WinHttpState*>(handle);
    return st ? st->status_code : -1;
}

CurlSlist::~CurlSlist() {
    delete static_cast<std::vector<std::string>*>(list);
    list = nullptr;
}

void CurlSlist::append(const char* str) {
    if (!list) list = new std::vector<std::string>();
    if (str) static_cast<std::vector<std::string>*>(list)->emplace_back(str);
}
#else
/* ---- dlopen-based libcurl wrapper ---- */
static void* curl_lib = nullptr;
static std::mutex g_curl_mutex;
static void* getCurl() {
    std::lock_guard<std::mutex> lock(g_curl_mutex);
    if (!curl_lib) {
        curl_lib = platform_dlopen("libcurl.so");
        if (!curl_lib) curl_lib = platform_dlopen("libcurl.so.4");
        if (!curl_lib) {
            LOG_WARN("failed to dlopen libcurl.so: %s", platform_dlerror());
        }
    }
    return curl_lib;
}
CurlEasy::CurlEasy() : handle(nullptr), ok(false) {
    void* lib = getCurl();
    if (!lib) return;
    typedef void* (*curl_easy_init_t)();
    curl_easy_init_t init = (curl_easy_init_t)platform_dlsym(lib, "curl_easy_init");
    if (!init) { LOG_WARN("curl_easy_init not found"); return; }
    handle = init();
    ok = (handle != nullptr);
}

CurlEasy::~CurlEasy() {
    if (handle) {
        void* lib = getCurl();
        if (!lib) return;
        typedef void (*curl_easy_cleanup_t)(void*);
        curl_easy_cleanup_t cleanup = (curl_easy_cleanup_t)platform_dlsym(lib, "curl_easy_cleanup");
        if (cleanup) cleanup(handle);
    }
}

bool CurlEasy::setOptLong(int opt, long val) {
    if (!handle) return false;
    void* lib = getCurl();
    if (!lib) return false;
    typedef int (*curl_easy_setopt_t)(void*, int, ...);
    curl_easy_setopt_t setopt = (curl_easy_setopt_t)platform_dlsym(lib, "curl_easy_setopt");
    return setopt && setopt(handle, opt, val) == 0;
}

bool CurlEasy::setOptInt(int opt, int val) {
    return setOptLong(opt, static_cast<long>(val));
}

bool CurlEasy::setOptStr(int opt, const char* str) {
    if (!handle) return false;
    void* lib = getCurl();
    if (!lib) return false;
    typedef int (*curl_easy_setopt_t)(void*, int, ...);
    curl_easy_setopt_t setopt = (curl_easy_setopt_t)platform_dlsym(lib, "curl_easy_setopt");
    return setopt && setopt(handle, opt, str) == 0;
}

bool CurlEasy::setOptPtr(int opt, void* ptr) {
    if (!handle) return false;
    void* lib = getCurl();
    if (!lib) return false;
    typedef int (*curl_easy_setopt_t)(void*, int, ...);
    curl_easy_setopt_t setopt = (curl_easy_setopt_t)platform_dlsym(lib, "curl_easy_setopt");
    return setopt && setopt(handle, opt, ptr) == 0;
}

int CurlEasy::performCode() {
    if (!handle) return -1;
    void* lib = getCurl();
    if (!lib) return -1;
    typedef int (*curl_easy_perform_t)(void*);
    curl_easy_perform_t perf = (curl_easy_perform_t)platform_dlsym(lib, "curl_easy_perform");
    return perf ? perf(handle) : -1;
}

bool CurlEasy::perform() {
    return performCode() == 0;
}

long CurlEasy::getResponseCode() {
    if (!handle) return -1;
    void* lib = getCurl();
    if (!lib) return -1;
    typedef int (*curl_easy_getinfo_t)(void*, int, ...);
    curl_easy_getinfo_t gi = (curl_easy_getinfo_t)platform_dlsym(lib, "curl_easy_getinfo");
    if (!gi) return -1;
    long code = 0;
    if (gi(handle, CURLINFO_RESPONSE_CODE, &code) != 0) return -1;
    return code;
}

CurlSlist::~CurlSlist() {
    if (list) {
        void* lib = getCurl();
        if (!lib) return;
        typedef void (*curl_slist_free_all_t)(void*);
        curl_slist_free_all_t sf = (curl_slist_free_all_t)platform_dlsym(lib, "curl_slist_free_all");
        if (sf) sf(list);
    }
}

void CurlSlist::append(const char* str) {
    void* lib = getCurl();
    if (!lib) return;
    typedef void* (*curl_slist_append_t)(void*, const char*);
    curl_slist_append_t sa = (curl_slist_append_t)platform_dlsym(lib, "curl_slist_append");
    if (sa) list = sa(list, str);
}
#endif

void CurlEasy::applyDefaultTls() {
    const auto policy = native_lite::tls::current_policy();
    if (!policy.verify_peer) {
        static std::atomic<bool> warned{false};
        if (!warned.exchange(true)) {
            LOG_WARN("TLS certificate verification disabled via NATIVE_LITE_INSECURE_TLS");
        }
        setOptLong(CURLOPT_SSL_VERIFYPEER, 0);
        setOptLong(CURLOPT_SSL_VERIFYHOST, 0);
        return;
    }
    setOptLong(CURLOPT_SSL_VERIFYPEER, 1);
    setOptLong(CURLOPT_SSL_VERIFYHOST, 2);
    if (!policy.ca_bundle.empty()) {
        setOptStr(CURLOPT_CAINFO, policy.ca_bundle.c_str());
    }
}

bool CurlEasy::performWithTlsFallback() {
    const auto mode = native_lite::tls::current_tls_mode();
    if (mode != native_lite::tls::TlsMode::Default) {
        setOptLong(CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_3);
    }
    int rc = performCode();
    if (rc == CURLE_SSL_CONNECT_ERROR && mode == native_lite::tls::TlsMode::Auto) {
        LOG_DEBUG("tls: TLS 1.3 handshake failed (rc=%d), retrying with default TLS", rc);
        setOptLong(CURLOPT_SSLVERSION, CURL_SSLVERSION_DEFAULT);
        rc = performCode();
    }
    return rc == 0;
}

/* ---- Write callback: append to string ---- */
static size_t writeCallback(char* data, size_t size, size_t nmemb, void* userp) {
    size_t total = size * nmemb;
    auto* str = (std::string*)userp;
    str->append(data, total);
    return total;
}

/* ---- Token management (base_dir-aware, atomic writes) ---- */
void TokenCache::load() {
    std::string path = (base_dir.empty() ? "data" : base_dir) + "/token_cache.json";
    std::ifstream f(path);
    if (!f) return;
    std::string content((std::istreambuf_iterator<char>(f)),
                         std::istreambuf_iterator<char>());
    cJSON* root = cJSON_Parse(content.c_str());
    if (!root) return;
    cJSON* dev = cJSON_GetObjectItemCaseSensitive(root, "dev_token");
    cJSON* music = cJSON_GetObjectItemCaseSensitive(root, "music_token");
    cJSON* storefront = cJSON_GetObjectItemCaseSensitive(root, "storefront_id");
    if (cJSON_IsString(dev)) dev_token = dev->valuestring;
    if (cJSON_IsString(music)) music_token = music->valuestring;
    if (cJSON_IsString(storefront)) storefront_id = storefront->valuestring;
    loaded = !dev_token.empty() || !music_token.empty();
    cJSON_Delete(root);
    if (loaded)
        LOG_INFO("token cache loaded (dev_len=%zu music_len=%zu)",
                dev_token.size(), music_token.size());
}

void TokenCache::save() {
    cJSON* root = cJSON_CreateObject();
    cJSON_AddStringToObject(root, "dev_token", dev_token.c_str());
    cJSON_AddStringToObject(root, "music_token", music_token.c_str());
    cJSON_AddStringToObject(root, "storefront_id", storefront_id.c_str());
    char* printed = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    if (!printed) {
        LOG_WARN("failed to serialize token cache");
        return;
    }

    std::string path = (base_dir.empty() ? "data" : base_dir) + "/token_cache.json";
    std::string tmp = path + ".tmp";
    FILE* fp = fopen(tmp.c_str(), "w");
    if (!fp) {
        LOG_WARN("failed to write token cache");
        cJSON_free(printed);
        return;
    }
    fwrite(printed, 1, strlen(printed), fp);
    fclose(fp);
    cJSON_free(printed);

#ifdef _WIN32
    if (!MoveFileExA(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING)) {
        LOG_WARN("failed to replace token cache");
        remove(tmp.c_str());
        return;
    }
#else
    if (rename(tmp.c_str(), path.c_str()) != 0) {
        LOG_WARN("failed to replace token cache");
        remove(tmp.c_str());
        return;
    }
#endif
    LOG_INFO("token cache saved");
}

TokenCache g_tokens;

/* ---- Dev token scraping (from music.apple.com) ---- */
std::string AppleApi::getDevToken() {
    CurlEasy curl;
    if (!curl.ok) return "";

    std::string html;
    curl.setOptStr(CURLOPT_URL, "https://music.apple.com");
    curl.setOptPtr(CURLOPT_WRITEFUNCTION, (void*)&writeCallback);
    curl.setOptPtr(CURLOPT_WRITEDATA, &html);
    curl.applyDefaultTls();
    curl.setOptInt(CURLOPT_FOLLOWLOCATION, 1);
    curl.setOptInt(CURLOPT_TIMEOUT_MS, 15000);
    curl.setOptStr(CURLOPT_USERAGENT, "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36");
    curl.setOptStr(CURLOPT_ACCEPT_ENCODING, "");
    if (!curl.performWithTlsFallback()) { LOG_WARN("devtoken: fetch music.apple.com failed"); return ""; }
    long hstatus = curl.getResponseCode();
    if (hstatus != 200 && hstatus != 0) {
        LOG_WARN("devtoken: music.apple.com http status=%ld", hstatus);
        return "";
    }
    LOG_DEBUG("devtoken: html size=%zu", html.size());

    std::regex jsRe("/assets/index~[^/]+\\.js");
    std::smatch match;
    if (!std::regex_search(html, match, jsRe)) { LOG_WARN("devtoken: no js asset in html"); return ""; }
    std::string jsPath = match.str();
    LOG_DEBUG("devtoken: js path=%s", jsPath.c_str());

    std::string js;
    CurlEasy jsCurl;
    if (!jsCurl.ok) return "";
    jsCurl.setOptStr(CURLOPT_URL, ("https://music.apple.com" + jsPath).c_str());
    jsCurl.setOptPtr(CURLOPT_WRITEFUNCTION, (void*)&writeCallback);
    jsCurl.setOptPtr(CURLOPT_WRITEDATA, &js);
    jsCurl.applyDefaultTls();
    jsCurl.setOptInt(CURLOPT_FOLLOWLOCATION, 1);
    jsCurl.setOptInt(CURLOPT_TIMEOUT_MS, 15000);
    jsCurl.setOptStr(CURLOPT_ACCEPT_ENCODING, "");
    if (!jsCurl.performWithTlsFallback()) { LOG_WARN("devtoken: fetch js failed"); return ""; }
    long jstatus = jsCurl.getResponseCode();
    if (jstatus != 200 && jstatus != 0) {
        LOG_WARN("devtoken: js http status=%ld", jstatus);
        return "";
    }
    LOG_DEBUG("devtoken: js size=%zu", js.size());

    std::regex tokenRe("eyJ[A-Za-z0-9-_=]+\\.[A-Za-z0-9-_=]+\\.[A-Za-z0-9-_=]+");
    std::smatch tokenMatch;
    if (!std::regex_search(js, tokenMatch, tokenRe)) { LOG_WARN("devtoken: no JWT in js"); return ""; }
    LOG_DEBUG("devtoken: got token len=%zu", tokenMatch.str().size());
    return tokenMatch.str();
}

/* ---- Lyrics ---- */
/* Convert word-timed syllable TTML into line-timed form:
 *   1) itunes:timing="Word" -> "Line"
 *   2) strip per-word <span> wrappers everywhere (main <p> lines as well as
 *      the <text> entries inside <translations> and <transliterations>), so
 *      translations/transliterations stay available in the line-timed output
 *      as whole-sentence text keyed by the same itunes:key (L1..) as the
 *      main lyrics.
 *   3) collapse runs of 2+ spaces to a single space inside <p> and <text>
 *      content (Apple's romanization spans keep double spaces between words;
 *      the main lyrics text is unchanged). */
static std::string collapseSpaces(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    bool prevSpace = false;
    for (char c : s) {
        if (c == ' ') {
            if (!prevSpace) out += c;
            prevSpace = true;
        } else {
            out += c;
            prevSpace = false;
        }
    }
    return out;
}

static std::string syllableTtmlToPlain(std::string tt) {
    size_t p;
    if ((p = tt.find("itunes:timing=\"Word\"")) != std::string::npos) {
        tt.replace(p, strlen("itunes:timing=\"Word\""), "itunes:timing=\"Line\"");
    }
    /* strip <span ...> and </span> */
    std::string out;
    out.reserve(tt.size());
    for (size_t i = 0; i < tt.size();) {
        if (tt.compare(i, 6, "<span ") == 0) {
            size_t close = tt.find('>', i);
            i = (close == std::string::npos) ? tt.size() : close + 1;
        } else if (tt.compare(i, 7, "</span>") == 0) {
            i += 7;
        } else {
            out += tt[i++];
        }
    }
    tt.swap(out);
    /* normalize spaces inside tag content (<p>, <text>, <span> remnants gone) */
    size_t pos = 0;
    while (pos < tt.size()) {
        size_t open = tt.find('<', pos);
        if (open == std::string::npos) { tt.replace(pos, std::string::npos, collapseSpaces(tt.substr(pos))); break; }
        size_t close = tt.find('>', open);
        if (close == std::string::npos) break;
        /* text between previous '>' and this '<' */
        if (open > pos) tt.replace(pos, open - pos, collapseSpaces(tt.substr(pos, open - pos)));
        pos = close + 1;
    }
    return tt;
}

/* syllable=true  -> word-timed TTML from /syllable-lyrics
 * syllable=false -> line-timed TTML converted in-wrapper from the syllable
 *                   response (Apple's /lyrics endpoint output) */
std::string AppleApi::getLyrics(const std::string& adamId,
                                  const std::string& region,
                                  const std::string& language,
                                  bool syllable,
                                  const std::string& script,
                                  const std::string& devToken,
                                  const std::string& musicToken) {
    CurlEasy curl;
    if (!curl.ok) return "";

    /* Always request the word-timed /syllable-lyrics endpoint; for the
       line-timed form we convert locally (identical to /lyrics). */
    std::string url = strfmt(
        "https://amp-api.music.apple.com/v1/catalog/%s/songs/%s/syllable-lyrics"
        "?l[lyrics]=%s&extend=ttmlLocalizations&l[script]=%s",
        region.c_str(), adamId.c_str(),
        language.c_str(),
        script.empty() ? "en-Latn" : script.c_str());

    std::string resp;
    curl.setOptStr(CURLOPT_URL, url.c_str());
    curl.setOptPtr(CURLOPT_WRITEFUNCTION, (void*)&writeCallback);
    curl.setOptPtr(CURLOPT_WRITEDATA, &resp);
    curl.applyDefaultTls();
    curl.setOptInt(CURLOPT_TIMEOUT_MS, 15000);
    curl.setOptStr(CURLOPT_USERAGENT, "Music/5.7 Android/10 model/Pixel6GR1YH build/1234 (dt:66)");

    CurlSlist headers;
    headers.append(strfmt("Authorization: Bearer %s", devToken.c_str()).c_str());
    headers.append(strfmt("media-user-token: %s", musicToken.c_str()).c_str());
    headers.append("Origin: https://music.apple.com");
    curl.setOptPtr(CURLOPT_HTTPHEADER, headers.list);

    if (!curl.performWithTlsFallback()) { LOG_WARN("lyrics curl perform failed"); return ""; }
    long lstatus = curl.getResponseCode();
    if (lstatus != 200 && lstatus != 0) {
        LOG_WARN("lyrics http status=%ld body=%.300s", lstatus, resp.c_str());
        return "";
    }

    cJSON* root = cJSON_Parse(resp.c_str());
    if (!root) { LOG_WARN("lyrics bad json: %.200s", resp.c_str()); return ""; }
    std::string lyrics;
    cJSON* errors = cJSON_GetObjectItemCaseSensitive(root, "errors");
    if (errors && cJSON_GetArraySize(errors) > 0) {
        cJSON_Delete(root);
        LOG_WARN("lyrics API errors: %.200s", resp.c_str());
        return "";
    }
    cJSON* data = cJSON_GetObjectItemCaseSensitive(root, "data");
    if (cJSON_IsArray(data) && cJSON_GetArraySize(data) > 0) {
        cJSON* first = cJSON_GetArrayItem(data, 0);
        cJSON* attrs = cJSON_GetObjectItemCaseSensitive(first, "attributes");
        cJSON* ttml = cJSON_GetObjectItemCaseSensitive(attrs, "ttmlLocalizations");
        if (cJSON_IsString(ttml) && cJSON_GetStringValue(ttml)) {
            std::string raw = ttml->valuestring;
            if (syllable) {
                lyrics = raw;
            } else {
                /* convert word-timed syllable TTML to the line-timed form
                   that Apple's /lyrics endpoint returns */
                lyrics = syllableTtmlToPlain(raw);
            }
        }
        if (lyrics.empty() && !syllable) {
            /* some tracks only expose plain-text lyrics */
            cJSON* text = cJSON_GetObjectItemCaseSensitive(attrs, "text");
            if (cJSON_IsString(text)) lyrics = text->valuestring;
        }
    }
    cJSON_Delete(root);
    return lyrics;
}

/* ---- WebPlayback ---- */
std::string AppleApi::getWebPlayback(const std::string& adamId,
                                      const std::string& devToken,
                                      const std::string& musicToken) {
    CurlEasy curl;
    if (!curl.ok) return "";

    cJSON* req = cJSON_CreateObject();
    cJSON_AddStringToObject(req, "salableAdamId", adamId.c_str());
    char* printed = cJSON_PrintUnformatted(req);
    cJSON_Delete(req);
    std::string postBody = printed ? printed : "";
    if (printed) cJSON_free(printed);
    std::string resp;
    curl.setOptStr(CURLOPT_URL, "https://play.music.apple.com/WebObjects/MZPlay.woa/wa/webPlayback");
    curl.setOptPtr(CURLOPT_WRITEFUNCTION, (void*)&writeCallback);
    curl.setOptPtr(CURLOPT_WRITEDATA, &resp);
    curl.applyDefaultTls();
    curl.setOptInt(CURLOPT_TIMEOUT_MS, 15000);
    curl.setOptStr(CURLOPT_POSTFIELDS, postBody.c_str());
    curl.setOptInt(CURLOPT_POST, 1);

    CurlSlist headers;
    /* The webPlayback endpoint requires the media dev token in the
       Authorization header plus the account's music user token. Omitting
       Authorization makes Apple reject the request with
       {"failureType":"2002","customerMessage":"Your session has ended..."}. */
    headers.append(strfmt("Authorization: Bearer %s", devToken.c_str()).c_str());
    headers.append(strfmt("X-Apple-Music-User-Token: %s", musicToken.c_str()).c_str());
    headers.append("Content-Type: application/json");
    headers.append("User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36");
    curl.setOptPtr(CURLOPT_HTTPHEADER, headers.list);

    if (!curl.performWithTlsFallback()) { LOG_WARN("webplayback curl perform failed"); return ""; }
    long wstatus = curl.getResponseCode();
    if (wstatus != 200 && wstatus != 0) {
        LOG_WARN("webplayback http status=%ld body=%.300s", wstatus, resp.c_str());
        return "";
    }

    cJSON* root = cJSON_Parse(resp.c_str());
    if (!root) { LOG_WARN("webplayback bad json: %.200s", resp.c_str()); return ""; }
    std::string m3u8;

    cJSON* failureType = cJSON_GetObjectItemCaseSensitive(root, "failureType");
    if (cJSON_IsString(failureType)) {
        LOG_WARN("webplayback rejected failureType=%s body=%.200s",
                 failureType->valuestring, resp.c_str());
        cJSON_Delete(root);
        return "";
    }

    cJSON* errors = cJSON_GetObjectItemCaseSensitive(root, "errors");
    if (errors && cJSON_GetArraySize(errors) > 0) {
        cJSON_Delete(root);
        LOG_WARN("webplayback API errors: %.200s", resp.c_str());
        return "";
    }

    cJSON* songList = cJSON_GetObjectItemCaseSensitive(root, "songList");
    if (cJSON_IsArray(songList) && cJSON_GetArraySize(songList) > 0) {
        cJSON* first = cJSON_GetArrayItem(songList, 0);
        cJSON* hls = cJSON_GetObjectItemCaseSensitive(first, "hls-playlist-url");
        if (cJSON_IsString(hls)) m3u8 = hls->valuestring;

        if (m3u8.empty()) {
            cJSON* assets = cJSON_GetObjectItemCaseSensitive(first, "assets");
            if (cJSON_IsArray(assets)) {
                int n = cJSON_GetArraySize(assets);
                for (int i = 0; i < n; i++) {
                    cJSON* asset = cJSON_GetArrayItem(assets, i);
                    cJSON* flavor = cJSON_GetObjectItemCaseSensitive(asset, "flavor");
                    if (cJSON_IsString(flavor) && strcmp(flavor->valuestring, "28:ctrp256") == 0) {
                        cJSON* url = cJSON_GetObjectItemCaseSensitive(asset, "URL");
                        if (cJSON_IsString(url)) {
                            m3u8 = url->valuestring;
                            break;
                        }
                    }
                }
            }
        }
    }
    cJSON_Delete(root);
    return m3u8;
}

/* ---- License ---- */
bool AppleApi::getLicense(const std::string& adamId,
                           const std::string& challenge,
                           const std::string& uri,
                           const std::string& devToken,
                           const std::string& musicToken,
                           const std::string& drmType,
                           std::string& outLicense,
                           int& outRenew) {
    CurlEasy curl;
    if (!curl.ok) return false;

    cJSON* req = cJSON_CreateObject();
    cJSON_AddStringToObject(req, "challenge", challenge.c_str());
    cJSON_AddStringToObject(req, "uri", uri.c_str());
    /* Only two DRM systems are supported: wv (default) and pr. */
    const char* keySystem = (drmType == "pr") ? "com.microsoft.playready" : "com.widevine.alpha";
    cJSON_AddStringToObject(req, "key-system", keySystem);
    cJSON_AddStringToObject(req, "adamId", adamId.c_str());
    cJSON_AddBoolToObject(req, "isLibrary", 0);
    cJSON_AddBoolToObject(req, "user-initiated", 1);
    char* printed = cJSON_PrintUnformatted(req);
    cJSON_Delete(req);
    std::string postBody = printed ? printed : "";
    if (printed) cJSON_free(printed);

    std::string resp;
    curl.setOptStr(CURLOPT_URL, "https://play.itunes.apple.com/WebObjects/MZPlay.woa/wa/acquireWebPlaybackLicense");
    curl.setOptPtr(CURLOPT_WRITEFUNCTION, (void*)&writeCallback);
    curl.setOptPtr(CURLOPT_WRITEDATA, &resp);
    curl.applyDefaultTls();
    curl.setOptInt(CURLOPT_TIMEOUT_MS, 15000);
    curl.setOptStr(CURLOPT_POSTFIELDS, postBody.c_str());
    curl.setOptInt(CURLOPT_POST, 1);
    curl.setOptLong(CURLOPT_POSTFIELDSIZE, static_cast<long>(postBody.size()));

    CurlSlist headers;
    headers.append(strfmt("Authorization: Bearer %s", devToken.c_str()).c_str());
    headers.append(strfmt("X-Apple-Music-User-Token: %s", musicToken.c_str()).c_str());
    headers.append("Content-Type: application/json");
    curl.setOptPtr(CURLOPT_HTTPHEADER, headers.list);

    if (!curl.performWithTlsFallback()) { LOG_WARN("license curl perform failed"); return false; }
    long lcode = curl.getResponseCode();
    LOG_DEBUG("license: dev_len=%zu music_len=%zu uri=%.60s",
              devToken.size(), musicToken.size(), uri.c_str());
    /* A 0 means curl_easy_getinfo could not report the status at all; treat
       it as unknown rather than as a failure. */
    if (lcode != 200 && lcode != 0) {
        LOG_WARN("license http status=%ld body=%.300s", lcode, resp.c_str());
        return false;
    }

    cJSON* root = cJSON_Parse(resp.c_str());
    if (!root) { LOG_WARN("license bad json: %.200s", resp.c_str()); return false; }

    bool ok = false;
    cJSON* errors = cJSON_GetObjectItemCaseSensitive(root, "errors");
    cJSON* license = cJSON_GetObjectItemCaseSensitive(root, "license");
    cJSON* renewAfter = cJSON_GetObjectItemCaseSensitive(root, "renew-after");
    if ((!errors || cJSON_GetArraySize(errors) == 0) && cJSON_IsString(license)) {
        outLicense = license->valuestring;
        outRenew = renewAfter ? (int)cJSON_GetNumberValue(renewAfter) : 0;
        ok = true;
    } else {
        LOG_WARN("license response without license field: %.200s", resp.c_str());
    }
    cJSON_Delete(root);
    return ok;
}

/* ---- strfmt ---- */
std::string strfmt(const char* fmt, ...) {
    char buf[4096];
    va_list args;
    va_start(args, fmt);
    vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);
    return std::string(buf);
}
