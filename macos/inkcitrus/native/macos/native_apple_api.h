#pragma once
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <mutex>

/* ---- JSON response helpers ---- */
struct LiteResponse {
    int code;
    std::string msg;
    std::string body; /* JSON body for data field, or empty */
};

/* ---- Token cache (persisted to disk) ---- */
struct TokenCache {
    std::string dev_token;
    std::string music_token;
    std::string storefront_id;
    std::string base_dir;
    bool loaded = false;

    void load();
    void save();
};

extern TokenCache g_tokens;

/* ---- Minimal libcurl declarations ---- */
/* We dlopen host libcurl.dylib at runtime to avoid compile-time header dependency. */
struct CurlHandle;
using CurlWriteCallback = size_t (*)(char*, size_t, size_t, void*);

struct CurlEasy {
    void* handle;
    bool ok;
    CurlEasy();
    ~CurlEasy();
    bool setOptInt(int opt, long val);
    bool setOptLong(int opt, long val);
    bool setOptPtr(int opt, void* ptr);
    bool setOptStr(int opt, const char* str);
    void applyDefaultTls();
    int performCode();
    bool perform();
    bool performWithTlsFallback();
    long getResponseCode();
};

/* CURL option constants */
constexpr int CURLOPT_URL             = 10002;
constexpr int CURLOPT_WRITEFUNCTION   = 20011;
constexpr int CURLOPT_WRITEDATA       = 10001;
constexpr int CURLOPT_HTTPHEADER      = 10023;
constexpr int CURLOPT_POSTFIELDS      = 10015;
constexpr int CURLOPT_POSTFIELDSIZE   = 60;
constexpr int CURLOPT_USERAGENT       = 10018;
constexpr int CURLOPT_POST            = 47;
constexpr int CURLOPT_TIMEOUT_MS      = 155;
constexpr int CURLOPT_SSLVERSION      = 32;
constexpr int CURLOPT_SSL_VERIFYPEER  = 64;
constexpr int CURLOPT_SSL_VERIFYHOST  = 81;
constexpr int CURLOPT_FOLLOWLOCATION  = 52;
constexpr int CURLOPT_ACCEPT_ENCODING = 10102;
constexpr int CURLOPT_CAINFO          = 10065;
constexpr int CURLINFO_RESPONSE_CODE  = 0x200002;
constexpr int CURLE_SSL_CONNECT_ERROR = 35;
constexpr long CURL_SSLVERSION_DEFAULT = 0;
constexpr long CURL_SSLVERSION_TLSv1_3 = 7;

struct CurlSlist {
    void* list;
    CurlSlist() : list(nullptr) {}
    ~CurlSlist();
    void append(const char* str);
};

/* ---- Apple API helpers ---- */
struct AppleApi {
    static std::string getDevToken();
    static std::string getLyrics(const std::string& adamId,
                                  const std::string& region,
                                  const std::string& language,
                                  bool syllable,
                                  const std::string& script,
                                  const std::string& devToken,
                                  const std::string& musicToken);
    static std::string getWebPlayback(const std::string& adamId,
                                       const std::string& devToken,
                                       const std::string& musicToken);
    static bool getLicense(const std::string& adamId,
                            const std::string& challenge,
                            const std::string& uri,
                            const std::string& devToken,
                            const std::string& musicToken,
                            const std::string& drmType,
                            std::string& outLicense,
                            int& outRenew);
};

/* ---- sprintf-style safe string builder ---- */
std::string strfmt(const char* fmt, ...);

