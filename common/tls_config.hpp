#pragma once

#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#elif defined(__APPLE__)
#include <limits.h>
#include <mach-o/dyld.h>
#include <unistd.h>
#else
#include <limits.h>
#include <unistd.h>
#endif

namespace native_lite {
namespace tls {

enum class TlsMode {
    Auto = 0,      // Prefer TLS 1.3; fall back once to libcurl/OS default on handshake error.
    Tls13Only = 1, // Force TLS 1.3 only.
    Default = 2,   // Leave TLS version selection untouched.
};

struct Policy {
    bool verify_peer = true;
    TlsMode mode = TlsMode::Auto;
    std::string ca_bundle;
};

namespace detail {

inline std::mutex& state_mutex() {
    static std::mutex mu;
    return mu;
}

inline std::string& runtime_dir_storage() {
    static std::string dir;
    return dir;
}

inline std::string& ca_override_storage() {
    static std::string path;
    return path;
}

inline std::string lowercase_ascii(const char* raw) {
    std::string out;
    if (!raw) return out;
    while (*raw) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(*raw))));
        ++raw;
    }
    return out;
}

inline bool is_file_readable(const std::string& path) {
    if (path.empty()) return false;
    FILE* f = std::fopen(path.c_str(), "rb");
    if (!f) return false;
    std::fclose(f);
    return true;
}

inline std::string join_path(const std::string& base, const char* rel) {
    if (base.empty()) return rel ? std::string(rel) : std::string();
    std::string out = base;
    while (!out.empty() && (out.back() == '/' || out.back() == '\\')) {
        out.pop_back();
    }
    if (rel && *rel) {
        out.push_back('/');
        out += rel;
    }
    return out;
}

inline std::string current_executable_dir() {
#if defined(_WIN32)
    std::string buf(MAX_PATH, '\0');
    for (;;) {
        DWORD n = GetModuleFileNameA(nullptr, &buf[0], static_cast<DWORD>(buf.size()));
        if (n == 0) return "";
        if (n < buf.size() - 1) {
            buf.resize(n);
            size_t slash = buf.find_last_of("\\/");
            return slash == std::string::npos ? "." : buf.substr(0, slash);
        }
        if (buf.size() >= 32768) return "";
        buf.resize(buf.size() * 2);
    }
#elif defined(__APPLE__)
    uint32_t size = 0;
    _NSGetExecutablePath(nullptr, &size);
    if (size == 0) return "";
    std::string raw(size, '\0');
    if (_NSGetExecutablePath(&raw[0], &size) != 0) return "";
    char resolved[PATH_MAX];
    std::string path = raw.c_str();
    if (realpath(path.c_str(), resolved) != nullptr) {
        path = resolved;
    }
    size_t slash = path.find_last_of('/');
    return slash == std::string::npos ? "." : path.substr(0, slash);
#else
    char buf[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n <= 0) return "";
    buf[n] = '\0';
    std::string s(buf);
    size_t slash = s.find_last_of('/');
    return slash == std::string::npos ? "." : s.substr(0, slash);
#endif
}

} // namespace detail

inline TlsMode parse_tls_mode(const char* raw) {
    const std::string v = detail::lowercase_ascii(raw);
    if (v.empty() || v == "auto") return TlsMode::Auto;
    if (v == "1.3" || v == "13" || v == "tls1.3" || v == "tlsv1.3") return TlsMode::Tls13Only;
    if (v == "default" || v == "off") return TlsMode::Default;
    return TlsMode::Auto;
}

inline const char* tls_mode_name(TlsMode mode) {
    switch (mode) {
        case TlsMode::Tls13Only: return "1.3";
        case TlsMode::Default: return "default";
        case TlsMode::Auto:
        default: return "auto";
    }
}

inline bool is_truthy_env(const char* raw) {
    const std::string v = detail::lowercase_ascii(raw);
    return v == "1" || v == "true" || v == "yes" || v == "on";
}

inline TlsMode current_tls_mode() {
    return parse_tls_mode(std::getenv("NATIVE_LITE_TLS_MODE"));
}

inline bool is_insecure_tls_enabled() {
    return is_truthy_env(std::getenv("NATIVE_LITE_INSECURE_TLS"));
}

inline void set_runtime_dir(const std::string& dir) {
    std::lock_guard<std::mutex> lock(detail::state_mutex());
    detail::runtime_dir_storage() = dir;
}

inline std::string get_runtime_dir() {
    std::lock_guard<std::mutex> lock(detail::state_mutex());
    return detail::runtime_dir_storage();
}

inline void set_ca_bundle_override(const std::string& path) {
    std::lock_guard<std::mutex> lock(detail::state_mutex());
    detail::ca_override_storage() = path;
}

inline std::string resolve_ca_bundle() {
    // 1. Explicit environment override always wins (fail closed if unreadable).
    if (const char* env_ca = std::getenv("NATIVE_LITE_CA_BUNDLE")) {
        if (*env_ca) return std::string(env_ca);
    }

    std::string override_path;
    std::string rt_dir;
    {
        std::lock_guard<std::mutex> lock(detail::state_mutex());
        override_path = detail::ca_override_storage();
        rt_dir = detail::runtime_dir_storage();
    }
    if (!override_path.empty()) {
        return override_path;
    }

    // 2. Bundled Mozilla CA bundle inside the runtime directory.
    if (!rt_dir.empty()) {
        const std::string bundled = detail::join_path(rt_dir, "certs/cacert.pem");
        if (detail::is_file_readable(bundled)) return bundled;
        const std::string rootfs_ca = detail::join_path(rt_dir, "rootfs/system/etc/security/cacert.pem");
        if (detail::is_file_readable(rootfs_ca)) return rootfs_ca;
    }

    // 3. Bundled Mozilla CA bundle next to the executable.
    const std::string exe_dir = detail::current_executable_dir();
    if (!exe_dir.empty() && exe_dir != rt_dir) {
        const std::string bundled = detail::join_path(exe_dir, "certs/cacert.pem");
        if (detail::is_file_readable(bundled)) return bundled;
    }

    // 4. Common host system CA bundle paths (Linux / macOS).
#if !defined(_WIN32)
    static const char* const kHostCaPaths[] = {
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",
        "/etc/ssl/cert.pem",
    };
    for (const char* p : kHostCaPaths) {
        if (detail::is_file_readable(p)) return std::string(p);
    }
#endif

    // 5. Fall back to libcurl's compiled-in default CA store.
    return "";
}

inline Policy current_policy() {
    Policy p;
    p.verify_peer = !is_insecure_tls_enabled();
    p.mode = current_tls_mode();
    if (p.verify_peer) {
        p.ca_bundle = resolve_ca_bundle();
    }
    return p;
}

// libcurl error codes relevant to TLS 1.3 preference fallback.
constexpr int kCurleNotBuiltIn = 4;        // e.g. macOS SecureTransport rejecting CURL_SSLVERSION_TLSv1_3
constexpr int kCurleSslConnectError = 35;  // TLS handshake failure
constexpr int kCurleUnknownOption = 48;    // Older libcurl rejecting CURLOPT_SSLVERSION

// Returns true when libcurl rejected explicit TLS 1.3 due to backend build capability
// (cacheable per-process so subsequent requests skip the failing attempt).
inline bool is_tls13_unsupported_error(int curl_rc) {
    return curl_rc == kCurleNotBuiltIn || curl_rc == kCurleUnknownOption;
}

// Returns true when TlsMode::Auto should retry once with CURL_SSLVERSION_DEFAULT.
// Certificate verification errors (e.g. CURLE_PEER_FAILED_VERIFICATION=60,
// CURLE_SSL_CACERT_BADFILE=77) deliberately return false to stay fail-closed.
inline bool should_retry_default_tls(int curl_rc, TlsMode mode) {
    if (mode != TlsMode::Auto) return false;
    return curl_rc == kCurleSslConnectError || is_tls13_unsupported_error(curl_rc);
}

} // namespace tls
} // namespace native_lite
