#include "adam_id.hpp"
#include "purchase_vector_guard.h"
#include "tls_config.hpp"

#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

#if defined(_WIN32)
#include <direct.h>
#include <process.h>
static int set_env_var(const char* name, const char* val) {
    return _putenv_s(name, val ? val : "");
}
static int unset_env_var(const char* name) {
    return _putenv_s(name, "");
}
static int make_dir(const char* path) {
    return _mkdir(path);
}
static int get_pid_val() {
    return _getpid();
}
#else
#include <sys/stat.h>
#include <unistd.h>
static int set_env_var(const char* name, const char* val) {
    return setenv(name, val ? val : "", 1);
}
static int unset_env_var(const char* name) {
    return unsetenv(name);
}
static int make_dir(const char* path) {
    return mkdir(path, 0700);
}
static int get_pid_val() {
    return static_cast<int>(getpid());
}
#endif

static void test_tls_mode_parsing() {
    using native_lite::tls::TlsMode;
    using native_lite::tls::parse_tls_mode;
    assert(parse_tls_mode(nullptr) == TlsMode::Auto);
    assert(parse_tls_mode("") == TlsMode::Auto);
    assert(parse_tls_mode("auto") == TlsMode::Auto);
    assert(parse_tls_mode("AUTO") == TlsMode::Auto);
    assert(parse_tls_mode("1.3") == TlsMode::Tls13Only);
    assert(parse_tls_mode("13") == TlsMode::Tls13Only);
    assert(parse_tls_mode("tls1.3") == TlsMode::Tls13Only);
    assert(parse_tls_mode("TLSv1.3") == TlsMode::Tls13Only);
    assert(parse_tls_mode("default") == TlsMode::Default);
    assert(parse_tls_mode("OFF") == TlsMode::Default);
    assert(parse_tls_mode("unknown-value") == TlsMode::Auto);
}

static void test_tls_policy_and_ca_resolution() {
    using namespace native_lite::tls;

    unset_env_var("NATIVE_LITE_INSECURE_TLS");
    unset_env_var("NATIVE_LITE_TLS_MODE");
    unset_env_var("NATIVE_LITE_CA_BUNDLE");
    set_ca_bundle_override("");
    set_runtime_dir("");

    Policy def = current_policy();
    assert(def.verify_peer == true);
    assert(def.mode == TlsMode::Auto);

    // Explicit env var wins (even if pointing to a missing file -> fail closed).
    set_env_var("NATIVE_LITE_CA_BUNDLE", "/nonexistent/custom-ca.pem");
    assert(resolve_ca_bundle() == "/nonexistent/custom-ca.pem");
    unset_env_var("NATIVE_LITE_CA_BUNDLE");

    // Runtime-bundled certs/cacert.pem takes priority over host fallbacks.
    const std::string base = "tmp_tls_test_" + std::to_string(get_pid_val());
    const std::string certs_dir = base + "/certs";
    const std::string ca_file = certs_dir + "/cacert.pem";
    make_dir(base.c_str());
    make_dir(certs_dir.c_str());
    {
        std::ofstream f(ca_file, std::ios::binary);
        f << "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n";
    }
    set_runtime_dir(base);
    assert(resolve_ca_bundle() == ca_file);

    // Explicit override beats runtime-dir bundle.
    set_ca_bundle_override("/override/ca.pem");
    assert(resolve_ca_bundle() == "/override/ca.pem");
    set_ca_bundle_override("");

    // Escape hatch NATIVE_LITE_INSECURE_TLS=1 disables verification.
    set_env_var("NATIVE_LITE_INSECURE_TLS", "1");
    Policy insecure = current_policy();
    assert(insecure.verify_peer == false);
    assert(insecure.ca_bundle.empty());

    set_env_var("NATIVE_LITE_INSECURE_TLS", "0");
    assert(current_policy().verify_peer == true);

    set_env_var("NATIVE_LITE_TLS_MODE", "1.3");
    assert(current_policy().mode == TlsMode::Tls13Only);
    set_env_var("NATIVE_LITE_TLS_MODE", "default");
    assert(current_policy().mode == TlsMode::Default);

    // Cleanup temp files and state.
    unset_env_var("NATIVE_LITE_INSECURE_TLS");
    unset_env_var("NATIVE_LITE_TLS_MODE");
    set_runtime_dir("");
    std::remove(ca_file.c_str());
#if defined(_WIN32)
    _rmdir(certs_dir.c_str());
    _rmdir(base.c_str());
#else
    rmdir(certs_dir.c_str());
    rmdir(base.c_str());
#endif
}

static std::vector<void*> g_released_ctrl_blks;
static std::vector<void*> g_deleted_buffers;

static void record_release_ctrl(void* cb) {
    g_released_ctrl_blks.push_back(cb);
}

static void record_delete_buf(void* buf) {
    g_deleted_buffers.push_back(buf);
}

static void test_empty_and_malformed_shared_vectors() {
    // Null pointers -> empty.
    assert(drm_shared_vector_count(nullptr, nullptr) == 0);
    assert(drm_shared_vector_first(nullptr, nullptr) == nullptr);
    assert(drm_shared_vector_last(nullptr, nullptr) == nullptr);

    drm_shared_ptr_layout_t buf[3]{};

    // begin == end -> empty (protects against assets.end - 1 out-of-bounds crash).
    assert(drm_shared_vector_count(&buf[0], &buf[0]) == 0);
    assert(drm_shared_vector_first(&buf[0], &buf[0]) == nullptr);
    assert(drm_shared_vector_last(&buf[0], &buf[0]) == nullptr);

    // end < begin -> empty.
    assert(drm_shared_vector_count(&buf[2], &buf[0]) == 0);
    assert(drm_shared_vector_last(&buf[2], &buf[0]) == nullptr);

    // Partial trailing bytes smaller than one shared_ptr -> empty.
    char* short_end = reinterpret_cast<char*>(&buf[0]) + sizeof(drm_shared_ptr_layout_t) - 1;
    assert(drm_shared_vector_count(&buf[0], short_end) == 0);
    assert(drm_shared_vector_first(&buf[0], short_end) == nullptr);
    assert(drm_shared_vector_last(&buf[0], short_end) == nullptr);

    // Release on empty allocated vector frees buffer without releasing any element.
    g_released_ctrl_blks.clear();
    g_deleted_buffers.clear();
    void* begin = &buf[0];
    void* end = &buf[0];
    void* cap = &buf[3];
    drm_release_shared_vector(&begin, &end, &cap, record_release_ctrl, record_delete_buf);
    assert(g_released_ctrl_blks.empty());
    assert(g_deleted_buffers.size() == 1 && g_deleted_buffers[0] == &buf[0]);
    assert(begin == nullptr && end == nullptr && cap == nullptr);

    // Second release is a safe no-op.
    drm_release_shared_vector(&begin, &end, &cap, record_release_ctrl, record_delete_buf);
    assert(g_deleted_buffers.size() == 1);
}

static void test_non_empty_shared_vector_access_and_release() {
    int objs[3] = {10, 20, 30};
    int cbs[3] = {100, 200, 300};
    auto* arr = new drm_shared_ptr_layout_t[3];
    arr[0] = {&objs[0], &cbs[0]};
    arr[1] = {&objs[1], nullptr}; // element with null ctrl_blk must be skipped safely
    arr[2] = {&objs[2], &cbs[2]};

    void* begin = arr;
    void* end = arr + 3;
    void* cap = arr + 3;

    assert(drm_shared_vector_count(begin, end) == 3);
    const drm_shared_ptr_layout_t* first = drm_shared_vector_first(begin, end);
    const drm_shared_ptr_layout_t* last = drm_shared_vector_last(begin, end);
    assert(first != nullptr && first->obj == &objs[0]);
    assert(last != nullptr && last->obj == &objs[2]);

    g_released_ctrl_blks.clear();
    g_deleted_buffers.clear();
    drm_release_shared_vector(&begin, &end, &cap, record_release_ctrl, record_delete_buf);

    assert(g_released_ctrl_blks.size() == 2);
    assert(g_released_ctrl_blks[0] == &cbs[0]);
    assert(g_released_ctrl_blks[1] == &cbs[2]);
    assert(g_deleted_buffers.size() == 1 && g_deleted_buffers[0] == arr);
    assert(begin == nullptr && end == nullptr && cap == nullptr);
    assert(arr[0].obj == nullptr && arr[0].ctrl_blk == nullptr);
    assert(arr[2].obj == nullptr && arr[2].ctrl_blk == nullptr);
    delete[] arr;
}

static void test_tls13_fallback_classification() {
    using namespace native_lite::tls;

    // macOS SecureTransport (CURLE_NOT_BUILT_IN=4) and older libcurl (48) are unsupported errors.
    assert(is_tls13_unsupported_error(kCurleNotBuiltIn));
    assert(is_tls13_unsupported_error(kCurleUnknownOption));
    assert(!is_tls13_unsupported_error(kCurleSslConnectError));
    assert(!is_tls13_unsupported_error(0));

    // Auto mode retries on handshake error (35) and unsupported TLS 1.3 backend (4, 48).
    assert(should_retry_default_tls(kCurleSslConnectError, TlsMode::Auto));
    assert(should_retry_default_tls(kCurleNotBuiltIn, TlsMode::Auto));
    assert(should_retry_default_tls(kCurleUnknownOption, TlsMode::Auto));

    // Fail-closed: certificate verification & CA bundle errors must NEVER trigger fallback.
    assert(!should_retry_default_tls(60, TlsMode::Auto)); // CURLE_PEER_FAILED_VERIFICATION
    assert(!should_retry_default_tls(77, TlsMode::Auto)); // CURLE_SSL_CACERT_BADFILE
    assert(!should_retry_default_tls(0, TlsMode::Auto));

    // Non-Auto modes never fall back.
    assert(!should_retry_default_tls(kCurleNotBuiltIn, TlsMode::Tls13Only));
    assert(!should_retry_default_tls(kCurleSslConnectError, TlsMode::Tls13Only));
    assert(!should_retry_default_tls(kCurleNotBuiltIn, TlsMode::Default));
}

static void test_adam_id_64bit_parsing() {
    using native_lite::parse_adam_id;

    uint64_t v = 0;
    // Standard 32-bit catalog ID.
    assert(parse_adam_id("1720704575", &v) && v == 1720704575ULL);
    // UINT32_MAX boundary and real Apple Music catalog IDs exceeding 32 bits
    // (must not truncate on Windows LLP64 where sizeof(unsigned long) == 4).
    assert(parse_adam_id("4294967295", &v) && v == 4294967295ULL);
    assert(parse_adam_id("4294967296", &v) && v == 4294967296ULL);
    assert(parse_adam_id("6817668876", &v) && v == 6817668876ULL);
    assert(parse_adam_id(std::string("6817668876"), &v) && v == 6817668876ULL);
    assert(parse_adam_id("18446744073709551615", &v) && v == UINT64_MAX);

    // Reject overflow, zero, signs, whitespace, trailing garbage, embedded NUL, and nulls.
    uint64_t sentinel = 0x123456789abcdef0ULL;
    v = sentinel;
    assert(!parse_adam_id("18446744073709551616", &v) && v == sentinel);
    assert(!parse_adam_id("999999999999999999999", &v) && v == sentinel);
    assert(!parse_adam_id("0", &v) && v == sentinel);
    assert(!parse_adam_id("000", &v) && v == sentinel);
    assert(!parse_adam_id("", &v) && v == sentinel);
    assert(!parse_adam_id(static_cast<const char*>(nullptr), &v) && v == sentinel);
    assert(!parse_adam_id("6817668876", nullptr));
    assert(!parse_adam_id("-6817668876", &v) && v == sentinel);
    assert(!parse_adam_id("+6817668876", &v) && v == sentinel);
    assert(!parse_adam_id(" 6817668876", &v) && v == sentinel);
    assert(!parse_adam_id("6817668876 ", &v) && v == sentinel);
    assert(!parse_adam_id("6817668876abc", &v) && v == sentinel);
    std::string with_nul("6817668876", 10);
    with_nul.push_back('\0');
    with_nul.push_back('1');
    assert(!parse_adam_id(with_nul, &v) && v == sentinel);
}

int main() {
    test_adam_id_64bit_parsing();
    test_tls_mode_parsing();
    test_tls_policy_and_ca_resolution();
    test_tls13_fallback_classification();
    test_empty_and_malformed_shared_vectors();
    test_non_empty_shared_vector_access_and_release();
    std::printf("[PASS] tls_and_vector_tests\n");
    return 0;
}
