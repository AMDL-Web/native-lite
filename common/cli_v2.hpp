#pragma once

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <mutex>
#include <string>
#include <thread>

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
namespace cli_v2 {

constexpr const char* kDefaultHost = "127.0.0.1";
constexpr int kDefaultPort = 12340;
constexpr const char* kDefaultBaseDir = "data";
constexpr int kTwoFactorTimeoutSeconds = 180;
constexpr int kTwoFactorPollIntervalMs = 200;
constexpr size_t kMaxUsernameLen = 319;
constexpr size_t kMaxPasswordLen = 700;
constexpr size_t kMaxAuthLineBytes = 8192;
constexpr size_t kMaxTwoFactorCodeLen = 64;

constexpr int kExitOk = 0;
constexpr int kExitRuntimeError = 1;
constexpr int kExitUsageError = 2;
constexpr int kExitTimeout = 124;

struct CliConfig {
    std::string runtime_dir;
    std::string base_dir = kDefaultBaseDir;
    std::string host = kDefaultHost;
    int port = kDefaultPort;
    std::string proxy;
    bool authenticate = false;
    bool help = false;
};

inline void wipe_string(std::string& value) {
    if (!value.empty()) {
        volatile char* p = &value[0];
        for (size_t i = 0; i < value.size(); ++i) {
            p[i] = 0;
        }
        value.clear();
    }
}

struct AuthCredentials {
    std::string username;
    std::string password;

    AuthCredentials() = default;
    AuthCredentials(const AuthCredentials&) = default;
    AuthCredentials& operator=(const AuthCredentials&) = default;
    AuthCredentials(AuthCredentials&&) noexcept = default;
    AuthCredentials& operator=(AuthCredentials&&) noexcept = default;

    ~AuthCredentials() {
        wipe_string(username);
        wipe_string(password);
    }
};

inline std::string format_usage(const char* argv0) {
    const std::string prog = (argv0 && *argv0) ? argv0 : "native-lite-server";
    return "Usage:\n"
           "  " + prog + " [--runtime-dir ROOT] [--base-dir SESSION] [--host HOST] [--port PORT] [--proxy URL]\n"
           "  " + prog + " [--runtime-dir ROOT] --base-dir SESSION --authenticate [--proxy URL]\n"
           "\n"
           "Options:\n"
           "  --runtime-dir ROOT   Runtime root directory containing native-lite-server (default: executable directory)\n"
           "  --base-dir SESSION   Account session directory (default: data)\n"
           "  --host HOST          Loopback bind host in server mode (default: 127.0.0.1)\n"
           "  --port PORT          Bind port in server mode, 1-65535 (default: 12340)\n"
           "  --authenticate       Run one-shot login + 2FA mode; reads {\"username\",\"password\"} JSON line from stdin\n"
           "  --proxy URL          Optional outbound proxy URL\n"
           "  -h, --help           Show this help and exit 0\n"
           "\n"
           "Exit codes:\n"
           "  0    Success\n"
           "  1    Authentication failure or runtime error\n"
           "  2    Invalid CLI arguments or stdin JSON input\n"
           "  124  Authentication, 2FA (180s), or guest watchdog timeout\n";
}

inline bool parse_port(const char* raw, int& port_out) {
    if (!raw || !*raw) return false;
    long value = 0;
    for (const char* p = raw; *p; ++p) {
        if (*p < '0' || *p > '9') return false;
        value = value * 10 + (*p - '0');
        if (value > 65535) return false;
    }
    if (value < 1 || value > 65535) return false;
    port_out = static_cast<int>(value);
    return true;
}

inline bool is_known_flag(const std::string& token) {
    return token == "-h" || token == "--help" ||
           token == "--runtime-dir" || token == "--base-dir" ||
           token == "--host" || token == "--port" ||
           token == "--proxy" || token == "--authenticate";
}

inline bool parse_cli_args(int argc, const char* const* argv, CliConfig& out, std::string& error) {
    out = CliConfig{};
    error.clear();

    for (int i = 1; i < argc; ++i) {
        if (!argv[i]) {
            error = "null argument";
            return false;
        }
        std::string arg(argv[i]);
        auto need_value = [&](const char* flag) -> const char* {
            if (i + 1 >= argc || !argv[i + 1]) {
                error = std::string("missing value for ") + flag;
                return nullptr;
            }
            const char* val = argv[i + 1];
            if (*val == '\0') {
                error = std::string("empty value for ") + flag;
                return nullptr;
            }
            if (is_known_flag(val)) {
                error = std::string("missing value for ") + flag;
                return nullptr;
            }
            ++i;
            return val;
        };

        if (arg == "-h" || arg == "--help") {
            out.help = true;
            return true;
        } else if (arg == "--runtime-dir") {
            const char* v = need_value("--runtime-dir");
            if (!v) return false;
            out.runtime_dir = v;
        } else if (arg == "--base-dir") {
            const char* v = need_value("--base-dir");
            if (!v) return false;
            out.base_dir = v;
        } else if (arg == "--host") {
            const char* v = need_value("--host");
            if (!v) return false;
            out.host = v;
        } else if (arg == "--port") {
            const char* v = need_value("--port");
            if (!v) return false;
            int port = 0;
            if (!parse_port(v, port)) {
                error = std::string("invalid port: ") + v;
                return false;
            }
            out.port = port;
        } else if (arg == "--proxy") {
            const char* v = need_value("--proxy");
            if (!v) return false;
            out.proxy = v;
        } else if (arg == "--authenticate") {
            out.authenticate = true;
        } else {
            error = "unknown argument: " + arg;
            return false;
        }
    }
    return true;
}

inline std::string executable_dir() {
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

inline std::string json_escape(const std::string& input) {
    static const char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(input.size() + 8);
    for (unsigned char c : input) {
        switch (c) {
            case '\"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    out += "\\u00";
                    out += kHex[(c >> 4) & 0xF];
                    out += kHex[c & 0xF];
                } else {
                    out += static_cast<char>(c);
                }
                break;
        }
    }
    return out;
}

inline std::string format_two_factor_required_event(
    const std::string& challenge,
    int timeout_seconds = kTwoFactorTimeoutSeconds) {
    return "{\"event\":\"twoFactorRequired\",\"challenge\":\"" +
           json_escape(challenge) + "\",\"timeoutSeconds\":" +
           std::to_string(timeout_seconds) + "}";
}

inline std::string format_auth_result_ok_event(
    const std::string& account,
    const std::string& region) {
    return "{\"event\":\"authResult\",\"ok\":true,\"account\":\"" +
           json_escape(account) + "\",\"region\":\"" +
           json_escape(region) + "\"}";
}

inline std::string format_auth_result_error_event(const std::string& reason) {
    const std::string safe = reason.empty() ? "authentication failed" : reason;
    return "{\"event\":\"authResult\",\"ok\":false,\"reason\":\"" +
           json_escape(safe) + "\"}";
}

inline std::mutex& stdout_event_mutex() {
    static std::mutex mu;
    return mu;
}

inline void emit_json_event(FILE* stream, const std::string& json_line) {
    if (!stream) return;
    std::lock_guard<std::mutex> lock(stdout_event_mutex());
    std::fwrite(json_line.data(), 1, json_line.size(), stream);
    std::fputc('\n', stream);
    std::fflush(stream);
}

inline void emit_two_factor_required(
    const std::string& challenge,
    int timeout_seconds = kTwoFactorTimeoutSeconds,
    FILE* stream = stdout) {
    emit_json_event(stream, format_two_factor_required_event(challenge, timeout_seconds));
}

inline void emit_auth_result_ok(
    const std::string& account,
    const std::string& region,
    FILE* stream = stdout) {
    emit_json_event(stream, format_auth_result_ok_event(account, region));
}

inline void emit_auth_result_error(
    const std::string& reason,
    FILE* stream = stdout) {
    emit_json_event(stream, format_auth_result_error_event(reason));
}

namespace detail {

class JsonParser {
public:
    explicit JsonParser(const std::string& s) : s_(s), pos_(0) {}

    void skip_ws() {
        while (pos_ < s_.size()) {
            char c = s_[pos_];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                ++pos_;
            } else {
                break;
            }
        }
    }

    bool eof() const { return pos_ >= s_.size(); }
    char peek() const { return pos_ < s_.size() ? s_[pos_] : '\0'; }
    char get() { return pos_ < s_.size() ? s_[pos_++] : '\0'; }

    static int hex_val(char c) {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
        if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
        return -1;
    }

    bool parse_hex4(uint32_t& out) {
        if (pos_ + 4 > s_.size()) return false;
        uint32_t v = 0;
        for (int i = 0; i < 4; ++i) {
            int d = hex_val(s_[pos_++]);
            if (d < 0) return false;
            v = (v << 4) | static_cast<uint32_t>(d);
        }
        out = v;
        return true;
    }

    static bool append_utf8(std::string& out, uint32_t cp) {
        if (cp == 0) return false; // reject embedded NUL in credentials
        if (cp <= 0x7F) {
            out.push_back(static_cast<char>(cp));
        } else if (cp <= 0x7FF) {
            out.push_back(static_cast<char>(0xC0 | ((cp >> 6) & 0x1F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp <= 0xFFFF) {
            out.push_back(static_cast<char>(0xE0 | ((cp >> 12) & 0x0F)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp <= 0x10FFFF) {
            out.push_back(static_cast<char>(0xF0 | ((cp >> 18) & 0x07)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else {
            return false;
        }
        return true;
    }

    bool parse_string(std::string& out, bool reject_nul) {
        out.clear();
        skip_ws();
        if (get() != '"') return false;
        while (pos_ < s_.size()) {
            unsigned char c = static_cast<unsigned char>(s_[pos_++]);
            if (c == '"') return true;
            if (c < 0x20) return false; // unescaped control char
            if (c != '\\') {
                out.push_back(static_cast<char>(c));
                continue;
            }
            if (pos_ >= s_.size()) return false;
            char esc = s_[pos_++];
            switch (esc) {
                case '"':  out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/':  out.push_back('/'); break;
                case 'b':  out.push_back('\b'); break;
                case 'f':  out.push_back('\f'); break;
                case 'n':  out.push_back('\n'); break;
                case 'r':  out.push_back('\r'); break;
                case 't':  out.push_back('\t'); break;
                case 'u': {
                    uint32_t cp = 0;
                    if (!parse_hex4(cp)) return false;
                    if (cp >= 0xD800 && cp <= 0xDBFF) {
                        if (pos_ + 2 > s_.size() || s_[pos_] != '\\' || s_[pos_ + 1] != 'u') {
                            return false;
                        }
                        pos_ += 2;
                        uint32_t low = 0;
                        if (!parse_hex4(low) || low < 0xDC00 || low > 0xDFFF) return false;
                        cp = 0x10000 + (((cp - 0xD800) << 10) | (low - 0xDC00));
                    } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                        return false;
                    }
                    if (cp == 0) {
                        if (reject_nul) return false;
                        out.push_back('\0');
                    } else if (!append_utf8(out, cp)) {
                        return false;
                    }
                    break;
                }
                default:
                    return false;
            }
        }
        return false;
    }

    bool skip_value(int depth = 0) {
        if (depth > 32) return false;
        skip_ws();
        if (eof()) return false;
        char c = peek();
        if (c == '"') {
            std::string tmp;
            bool ok = parse_string(tmp, false);
            wipe_string(tmp);
            return ok;
        }
        if (c == '{') {
            get();
            skip_ws();
            if (peek() == '}') { get(); return true; }
            for (;;) {
                std::string k;
                if (!parse_string(k, false)) return false;
                skip_ws();
                if (get() != ':') return false;
                if (!skip_value(depth + 1)) return false;
                skip_ws();
                char next = get();
                if (next == '}') return true;
                if (next != ',') return false;
            }
        }
        if (c == '[') {
            get();
            skip_ws();
            if (peek() == ']') { get(); return true; }
            for (;;) {
                if (!skip_value(depth + 1)) return false;
                skip_ws();
                char next = get();
                if (next == ']') return true;
                if (next != ',') return false;
            }
        }
        if (s_.compare(pos_, 4, "true") == 0) { pos_ += 4; return true; }
        if (s_.compare(pos_, 5, "false") == 0) { pos_ += 5; return true; }
        if (s_.compare(pos_, 4, "null") == 0) { pos_ += 4; return true; }
        if (c == '-' || (c >= '0' && c <= '9')) {
            if (c == '-') get();
            if (eof()) return false;
            if (peek() == '0') {
                get();
            } else if (peek() >= '1' && peek() <= '9') {
                while (!eof() && peek() >= '0' && peek() <= '9') get();
            } else {
                return false;
            }
            if (!eof() && peek() == '.') {
                get();
                if (eof() || peek() < '0' || peek() > '9') return false;
                while (!eof() && peek() >= '0' && peek() <= '9') get();
            }
            if (!eof() && (peek() == 'e' || peek() == 'E')) {
                get();
                if (!eof() && (peek() == '+' || peek() == '-')) get();
                if (eof() || peek() < '0' || peek() > '9') return false;
                while (!eof() && peek() >= '0' && peek() <= '9') get();
            }
            return true;
        }
        return false;
    }

private:
    const std::string& s_;
    size_t pos_;
};

} // namespace detail

inline bool parse_auth_credentials_json(
    const std::string& line,
    AuthCredentials& out,
    std::string& error) {
    wipe_string(out.username);
    wipe_string(out.password);
    error.clear();

    detail::JsonParser parser(line);
    parser.skip_ws();
    if (parser.eof()) {
        error = "missing credentials JSON on stdin";
        return false;
    }
    if (parser.get() != '{') {
        error = "credentials stdin input must be a JSON object";
        return false;
    }

    bool has_user = false;
    bool has_pass = false;
    std::string parsed_user;
    std::string parsed_pass;
    auto fail = [&](const char* msg) {
        wipe_string(parsed_user);
        wipe_string(parsed_pass);
        error = msg;
        return false;
    };

    parser.skip_ws();
    if (parser.peek() == '}') {
        parser.get();
    } else {
        for (;;) {
            std::string key;
            if (!parser.parse_string(key, true)) {
                return fail("invalid JSON in credentials input");
            }
            parser.skip_ws();
            if (parser.get() != ':') {
                return fail("invalid JSON in credentials input");
            }
            parser.skip_ws();
            if (key == "username") {
                if (parser.peek() != '"') {
                    return fail("username must be a string");
                }
                if (!parser.parse_string(parsed_user, true)) {
                    return fail("invalid username string in credentials JSON");
                }
                has_user = true;
            } else if (key == "password") {
                if (parser.peek() != '"') {
                    return fail("password must be a string");
                }
                if (!parser.parse_string(parsed_pass, true)) {
                    return fail("invalid password string in credentials JSON");
                }
                has_pass = true;
            } else {
                if (!parser.skip_value()) {
                    return fail("invalid JSON in credentials input");
                }
            }
            parser.skip_ws();
            char next = parser.get();
            if (next == '}') break;
            if (next != ',') {
                return fail("invalid JSON in credentials input");
            }
        }
    }

    parser.skip_ws();
    if (!parser.eof()) {
        return fail("unexpected trailing data after credentials JSON");
    }
    if (!has_user || parsed_user.empty()) {
        return fail("missing or empty username");
    }
    if (!has_pass || parsed_pass.empty()) {
        return fail("missing or empty password");
    }
    if (parsed_user.size() > kMaxUsernameLen) {
        return fail("username exceeds maximum length");
    }
    if (parsed_pass.size() > kMaxPasswordLen) {
        return fail("password exceeds maximum length");
    }

    out.username = std::move(parsed_user);
    out.password = std::move(parsed_pass);
    wipe_string(parsed_user);
    wipe_string(parsed_pass);
    return true;
}

inline bool read_auth_credentials_from_stream(
    FILE* in,
    AuthCredentials& out,
    std::string& error) {
    wipe_string(out.username);
    wipe_string(out.password);
    error.clear();

    if (!in) {
        error = "stdin is unavailable";
        return false;
    }

    std::string line;
    line.reserve(256);
    int ch = 0;
    while ((ch = std::fgetc(in)) != EOF) {
        if (ch == '\n') break;
        if (ch == '\0') {
            wipe_string(line);
            error = "invalid NUL byte in credentials input";
            return false;
        }
        if (line.size() >= kMaxAuthLineBytes) {
            wipe_string(line);
            error = "credentials input exceeds maximum line length";
            return false;
        }
        line.push_back(static_cast<char>(ch));
    }

    if (line.empty()) {
        error = "missing credentials JSON on stdin";
        return false;
    }
    if (!line.empty() && line.back() == '\r') {
        line.pop_back();
    }

    bool ok = parse_auth_credentials_json(line, out, error);
    wipe_string(line);
    return ok;
}

inline std::string two_factor_file_path(const std::string& session_dir) {
    std::string base = session_dir;
    while (base.size() > 1 && (base.back() == '/' || base.back() == '\\')) {
        base.pop_back();
    }
    if (base.empty()) return "2fa.txt";
    return base + "/2fa.txt";
}

inline void remove_file_quiet(const std::string& path) {
    if (!path.empty()) {
        (void)std::remove(path.c_str());
    }
}

inline std::string trim_ascii_whitespace(const std::string& raw) {
    size_t start = 0;
    while (start < raw.size()) {
        char c = raw[start];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') ++start;
        else break;
    }
    size_t end = raw.size();
    while (end > start) {
        char c = raw[end - 1];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') --end;
        else break;
    }
    return raw.substr(start, end - start);
}

inline bool read_and_consume_two_factor_file(const std::string& path, std::string& code_out) {
    std::string raw;
    {
        std::ifstream f(path, std::ios::binary);
        if (!f) return false;
        char buf[256];
        f.read(buf, sizeof(buf));
        std::streamsize n = f.gcount();
        if (n > 0) {
            raw.assign(buf, static_cast<size_t>(n));
        }
    }
    std::string trimmed = trim_ascii_whitespace(raw);
    wipe_string(raw);
    if (trimmed.empty()) {
        return false;
    }
    remove_file_quiet(path);
    if (trimmed.size() > kMaxTwoFactorCodeLen) {
        trimmed.resize(kMaxTwoFactorCodeLen);
    }
    code_out = std::move(trimmed);
    wipe_string(trimmed);
    return true;
}

inline bool wait_for_two_factor_code_file(
    const std::string& session_dir,
    const std::string& challenge,
    std::string& code_out,
    int timeout_seconds = kTwoFactorTimeoutSeconds,
    int poll_interval_ms = kTwoFactorPollIntervalMs,
    FILE* event_stream = stdout) {
    wipe_string(code_out);
    const std::string path = two_factor_file_path(session_dir);

    // Clear any stale 2fa.txt left by an earlier interrupted attempt before
    // announcing that a fresh code is required.
    remove_file_quiet(path);

    if (event_stream) {
        emit_two_factor_required(challenge, timeout_seconds, event_stream);
    }

    const auto timeout = std::chrono::milliseconds(
        timeout_seconds > 0 ? static_cast<long long>(timeout_seconds) * 1000LL : 0LL);
    const auto poll_step = std::chrono::milliseconds(poll_interval_ms > 0 ? poll_interval_ms : 50);
    const auto deadline = std::chrono::steady_clock::now() + timeout;

    for (;;) {
        if (read_and_consume_two_factor_file(path, code_out)) {
            return true;
        }
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            return false;
        }
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
        std::this_thread::sleep_for(remaining < poll_step ? remaining : poll_step);
    }
}

} // namespace cli_v2
} // namespace native_lite
