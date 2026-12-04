// Host probe used by linux/tls_curl_live_test.py to exercise the real
// CurlEasy TLS verification, CURLINFO_RESPONSE_CODE, and TLS 1.3 fallback
// paths in linux/native_apple_api.cpp against local mock HTTPS servers.
#include "native_apple_api.h"
#include "../common/tls_config.hpp"

#include <cstdio>
#include <cstring>
#include <string>

static size_t append_cb(char* data, size_t size, size_t nmemb, void* userp) {
    size_t n = size * nmemb;
    static_cast<std::string*>(userp)->append(data, n);
    return n;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: %s <url> [--runtime-dir DIR]\n", argv[0]);
        return 2;
    }
    const char* url = argv[1];
    for (int i = 2; i < argc; ++i) {
        if (std::strcmp(argv[i], "--runtime-dir") == 0 && i + 1 < argc) {
            native_lite::tls::set_runtime_dir(argv[++i]);
        }
    }

    CurlEasy curl;
    if (!curl.ok) {
        std::fprintf(stderr, "curl_init_failed\n");
        return 3;
    }

    std::string body;
    curl.setOptStr(CURLOPT_URL, url);
    curl.setOptPtr(CURLOPT_WRITEFUNCTION, reinterpret_cast<void*>(&append_cb));
    curl.setOptPtr(CURLOPT_WRITEDATA, &body);
    curl.applyDefaultTls();
    curl.setOptInt(CURLOPT_TIMEOUT_MS, 5000);

    bool ok = curl.performWithTlsFallback();
    long status = curl.getResponseCode();
    std::printf("ok=%d status=%ld body=%s\n", ok ? 1 : 0, status, body.c_str());
    return ok ? 0 : 1;
}
