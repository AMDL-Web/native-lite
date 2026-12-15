#include <atomic>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <dlfcn.h>
#include <fstream>
#include <limits.h>
#include <memory>
#include <mutex>
#include <signal.h>
#include <string>
#include <sys/file.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <unordered_map>
#include <vector>

#include "android_syscall_bridge.h"
#include "crash_probe.h"
#include "guest_threads.h"
#include "native_auth.h"
#include "native_server.h"
#include "native_tokens.h"
#include "../../../../common/cli_v2.hpp"
#include "../../../../common/guest_watchdog.hpp"
#include "../../../../common/tls_config.hpp"
#include "../../../../common/wrapper_compat.hpp"
#include <libc_shim.h>
#include "z_symbols.inc"
#include "../android-libc-shim/src/file_misc.h"

extern "C" int guest_vsnprintf();
extern "C" int guest_vsprintf();
extern "C" int guest_vprintf();
extern "C" int guest_snprintf();
extern "C" int guest_sprintf();
extern "C" int guest_printf();
extern "C" int guest___snprintf_chk();
extern "C" int guest___vsnprintf_chk();
extern "C" int guest_vsscanf();
extern "C" int guest_sscanf();
extern "C" int guest_fprintf();
extern "C" int guest_vfprintf();
extern "C" int guest_asprintf();
extern "C" int guest_vasprintf();
extern "C" int guest_dprintf();
extern "C" int guest___vsprintf_chk();
extern "C" int guest_swprintf();
extern "C" int guest_fscanf();
extern "C" int guest_scanf();
extern "C" int guest_vfscanf();

void add_platform_symbols(std::unordered_map<std::string, void*>&);

namespace linker {
size_t get_library_base(void*);
void init();
void* load_library(const char*, const std::unordered_map<std::string, void*>&);
void update_LD_LIBRARY_PATH(const char*);
void* dlopen(const char*, int);
void* dlsym(void*, const char*);
char* dlerror();
}

extern "C" void* __loader_dlopen(const char*, int, const void*);
extern "C" void* __loader_dlsym(void*, const char*, const void*);
extern "C" void native_call_sret1(void*, void*, void*);
extern "C" char* __loader_dlerror();
extern "C" void __loader_android_update_LD_LIBRARY_PATH(const char*);

namespace {

void no_finalize(void*) {}
int no_atexit(void (*)(void*), void*, void*) { return 0; }
int fin(double x) { return std::isfinite(x); }
int finl(long double x) { return std::isfinite(x); }
int finf(float x) { return std::isfinite(x); }
int nanf_(float x) { return std::isnan(x); }
int nanl_(long double x) { return std::isnan(x); }
int norm(double x) { return std::isnormal(x); }
int norml(long double x) { return std::isnormal(x); }
void clear_memory(void* p, size_t n) {
    volatile unsigned char* b = static_cast<volatile unsigned char*>(p);
    while (n--) *b++ = 0;
}
void entry_not_supported() { std::abort(); }
void use_host_dns(unsigned, const char**, int, const char*) {}
int android_log_sink() { return 0; }
void assertion(const char*, int, const char*, const char*) { std::abort(); }

std::string resolve_absolute_path(const std::string& path) {
    if (path.empty()) return "";
    char resolved[PATH_MAX];
    if (realpath(path.c_str(), resolved) != nullptr) {
        return std::string(resolved);
    }
    if (path[0] == '/') return path;
    char cwd[PATH_MAX];
    if (getcwd(cwd, sizeof(cwd)) != nullptr) {
        return std::string(cwd) + "/" + path;
    }
    return path;
}

int storage_check(void* library, const char* directory) {
    std::string name = std::string(directory) + "/.storage-check-XXXXXX";
    std::vector<char> file(name.begin(), name.end());
    file.push_back(0);
    int fd = mkstemp(file.data());
    if (fd < 0) return -1;
    close(fd);
    auto openDB = reinterpret_cast<int (*)(const char*, void**)>(
        __loader_dlsym(library, "sqlite3_open", nullptr));
    auto exec = reinterpret_cast<int (*)(void*, const char*, void*, void*, char**)>(
        __loader_dlsym(library, "sqlite3_exec", nullptr));
    auto extended = reinterpret_cast<int (*)(void*)>(
        __loader_dlsym(library, "sqlite3_extended_errcode", nullptr));
    auto closeDB = reinterpret_cast<int (*)(void*)>(
        __loader_dlsym(library, "sqlite3_close", nullptr));
    int code = -1;
    void* db = nullptr;
    if (openDB && exec && extended && closeDB) {
        code = openDB(file.data(), &db);
        if (code == 0) {
            code = exec(db,
                        "CREATE TABLE storage_probe(value INTEGER); "
                        "BEGIN IMMEDIATE; INSERT INTO storage_probe VALUES(42); COMMIT;",
                        nullptr, nullptr, nullptr);
            if (code) code = extended(db);
        }
        if (db) closeDB(db);
    }
    unlink(file.data());
    unlink((std::string(file.data()) + "-journal").c_str());
    return code;
}

struct AuthWatchdog {
    std::mutex mu;
    std::condition_variable cv;
    bool done = false;
    std::thread worker;

    explicit AuthWatchdog(int timeout_ms, bool emit_json_event) {
        worker = std::thread([this, timeout_ms, emit_json_event]() {
            std::unique_lock<std::mutex> lock(mu);
            bool finished = cv.wait_for(
                lock, std::chrono::milliseconds(timeout_ms), [this] { return done; });
            if (!finished) {
                std::fprintf(stderr,
                             "[ERROR] native-lite authentication timed out after %d ms; exiting 124\n",
                             timeout_ms);
                std::fflush(stderr);
                if (emit_json_event) {
                    native_lite::cli_v2::emit_auth_result_error("authentication timed out");
                }
                _exit(native_lite::cli_v2::kExitTimeout);
            }
        });
    }

    void cancel() {
        {
            std::lock_guard<std::mutex> lock(mu);
            done = true;
        }
        cv.notify_all();
        if (worker.joinable()) worker.join();
    }

    ~AuthWatchdog() { cancel(); }
};

void sync_session_layout(const std::string& dir) {
    // wrapper-lite keeps its session as <base>/mpl_db/*.sqlitedb and its device id
    // as ANDROID_ID; lay those out the way this runtime reads them.
    DIR* list = opendir((dir + "/mpl_db").c_str());
    if (list) {
        while (auto* entry = readdir(list)) {
            std::string name = entry->d_name;
            if (name == "." || name == "..") continue;
            std::string from = dir + "/mpl_db/" + name;
            std::string to = dir + "/" + name;
            std::ifstream in(from, std::ios::binary);
            if (!in) continue;
            std::ofstream out(to, std::ios::binary | std::ios::trunc);
            out << in.rdbuf();
        }
        closedir(list);
    }
}

void ensure_device_identity(const std::string& dir, const std::string& username,
                            std::string& identity) {
    auto readIdFile = [](const std::string& path) -> std::string {
        std::ifstream f(path);
        if (!f) return "";
        std::string raw((std::istreambuf_iterator<char>(f)),
                        std::istreambuf_iterator<char>());
        return native_lite::wrapper_compat::normalize_android_id(raw);
    };

    const std::string androidIdPath = dir + "/ANDROID_ID";
    const std::string deviceIdPath = dir + "/device-id";

    // Prefer wrapper-lite's canonical ANDROID_ID (including valid leading-'0'
    // FNV-1a hashes), then fall back to InkCitrus's legacy device-id file.
    const std::string fromAndroid = readIdFile(androidIdPath);
    const std::string fromDevice = readIdFile(deviceIdPath);
    if (!fromAndroid.empty()) {
        identity = fromAndroid;
    } else if (!fromDevice.empty()) {
        identity = fromDevice;
    } else if (!username.empty()) {
        // Match wrapper-lite / Linux / Windows deterministic per-account ID.
        identity = native_lite::wrapper_compat::hash_android_id(username);
    } else {
        // Match wrapper-lite service mode fallback when neither file exists.
        identity = native_lite::wrapper_compat::kDefaultAndroidId;
        std::fprintf(stderr, "[WARN] session has no ANDROID_ID; falling back to default device_id\n");
        std::fflush(stderr);
    }

    if (fromDevice != identity) {
        std::ofstream out(deviceIdPath, std::ios::trunc);
        out << identity;
        chmod(deviceIdPath.c_str(), 0600);
    }
    if (fromAndroid != identity && (!username.empty() || !fromDevice.empty())) {
        std::ofstream out(androidIdPath, std::ios::trunc);
        out << identity << '\n';
        chmod(androidIdPath.c_str(), 0600);
    }
}

std::string resolve_android_runtime_dir(const std::string& runtimeRoot) {
    const std::string packaged = runtimeRoot + "/runtime";
    if (access((packaged + "/libm.so").c_str(), R_OK) == 0) {
        return packaged;
    }
    if (access((runtimeRoot + "/libm.so").c_str(), R_OK) == 0) {
        return runtimeRoot;
    }
    return "";
}

} // namespace

int main(int argc, char** argv) {
    namespace cli_v2 = native_lite::cli_v2;

    cli_v2::CliConfig cli;
    std::string parseErr;
    if (!cli_v2::parse_cli_args(argc, argv, cli, parseErr)) {
        std::fprintf(stderr, "[ERROR] %s\n%s", parseErr.c_str(),
                     cli_v2::format_usage(argv[0]).c_str());
        std::fflush(stderr);
        return cli_v2::kExitUsageError;
    }
    if (cli.help) {
        std::string usageText = cli_v2::format_usage(argv[0]);
        std::fwrite(usageText.data(), 1, usageText.size(), stdout);
        std::fflush(stdout);
        return cli_v2::kExitOk;
    }

    const bool authenticateMode = cli.authenticate;
    const bool interactiveLogin = cli.login;
    const bool authMode = authenticateMode || interactiveLogin;
    cli_v2::AuthCredentials creds;
    if (authenticateMode) {
        std::string credErr;
        if (!cli_v2::read_auth_credentials_from_stream(stdin, creds, credErr)) {
            cli_v2::emit_auth_result_error(credErr);
            return cli_v2::kExitUsageError;
        }
    } else if (interactiveLogin) {
        std::string credErr;
        if (!cli_v2::read_auth_credentials_interactive(creds, credErr)) {
            std::fprintf(stderr, "[ERROR] %s\n", credErr.c_str());
            std::fflush(stderr);
            return cli_v2::kExitUsageError;
        }
    }

    auto failEarly = [&](int exitCode, const std::string& reason) -> int {
        std::fprintf(stderr, "[ERROR] %s\n", reason.c_str());
        std::fflush(stderr);
        if (authenticateMode) {
            cli_v2::emit_auth_result_error(reason);
        }
        return exitCode;
    };

    const std::string runtimeRoot = resolve_absolute_path(
        cli.runtime_dir.empty() ? cli_v2::executable_dir() : cli.runtime_dir);
    if (runtimeRoot.empty()) {
        return failEarly(cli_v2::kExitUsageError, "failed to resolve runtime directory");
    }
    native_lite::tls::set_runtime_dir(runtimeRoot);
    const std::string androidRuntimeDir = resolve_android_runtime_dir(runtimeRoot);
    if (androidRuntimeDir.empty()) {
        return failEarly(cli_v2::kExitRuntimeError,
                         "runtime directory missing Android libraries (expected <runtime-dir>/runtime)");
    }

    const std::string sessionDir = resolve_absolute_path(cli.base_dir);
    if (sessionDir.empty()) {
        return failEarly(cli_v2::kExitUsageError, "failed to resolve session directory");
    }
    if (access(sessionDir.c_str(), W_OK) != 0 && authMode) {
        (void)mkdir(sessionDir.c_str(), 0700);
    }
    if (access(sessionDir.c_str(), W_OK) != 0) {
        return failEarly(cli_v2::kExitUsageError, "session directory is not writable");
    }

    if (!cli.proxy.empty()) {
        std::fprintf(stderr, "[WARN] --proxy is not implemented by this runtime; ignoring\n");
        std::fflush(stderr);
    }

    linker::init();
    std::unordered_map<std::string, void*> libc = {
        {"malloc", reinterpret_cast<void*>(malloc)},
        {"free", reinterpret_cast<void*>(free)},
        {"memset", reinterpret_cast<void*>(memset)},
        {"memmove", reinterpret_cast<void*>(memmove)},
        {"__cxa_finalize", reinterpret_cast<void*>(no_finalize)},
        {"__cxa_atexit", reinterpret_cast<void*>(no_atexit)},
        {"__assert2", reinterpret_cast<void*>(assertion)},
        {"__isfinite", reinterpret_cast<void*>(fin)},
        {"__isfinitef", reinterpret_cast<void*>(finf)},
        {"__isfinitel", reinterpret_cast<void*>(finl)},
        {"__isnanf", reinterpret_cast<void*>(nanf_)},
        {"__isnanl", reinterpret_cast<void*>(nanl_)},
        {"isnanf", reinterpret_cast<void*>(nanf_)},
        {"__isnormal", reinterpret_cast<void*>(norm)},
        {"__isnormall", reinterpret_cast<void*>(norml)},
        {"ldexp", reinterpret_cast<void*>(static_cast<double (*)(double, int)>(ldexp))},
        {"isxdigit", reinterpret_cast<void*>(isxdigit)},
    };
    for (auto& s : shim::get_shimmed_symbols()) libc[s.name] = s.value;
    libc["vsnprintf"] = reinterpret_cast<void*>(guest_vsnprintf);
    libc["vsprintf"] = reinterpret_cast<void*>(guest_vsprintf);
    libc["vprintf"] = reinterpret_cast<void*>(guest_vprintf);
    libc["snprintf"] = reinterpret_cast<void*>(guest_snprintf);
    libc["sprintf"] = reinterpret_cast<void*>(guest_sprintf);
    libc["printf"] = reinterpret_cast<void*>(guest_printf);
    libc["__snprintf_chk"] = reinterpret_cast<void*>(guest___snprintf_chk);
    libc["__vsnprintf_chk"] = reinterpret_cast<void*>(guest___vsnprintf_chk);
    libc["__libc_init"] = reinterpret_cast<void*>(entry_not_supported);
    libc["_resolv_set_nameservers_for_net"] = reinterpret_cast<void*>(use_host_dns);
    libc["scanf"] = reinterpret_cast<void*>(guest_scanf);
    libc["fscanf"] = reinterpret_cast<void*>(guest_fscanf);
    libc["vfscanf"] = reinterpret_cast<void*>(guest_vfscanf);
    libc["swprintf"] = reinterpret_cast<void*>(guest_swprintf);
    libc["sscanf"] = reinterpret_cast<void*>(guest_sscanf);
    libc["vsscanf"] = reinterpret_cast<void*>(guest_vsscanf);
    libc["fprintf"] = reinterpret_cast<void*>(guest_fprintf);
    libc["vfprintf"] = reinterpret_cast<void*>(guest_vfprintf);
    libc["asprintf"] = reinterpret_cast<void*>(guest_asprintf);
    libc["vasprintf"] = reinterpret_cast<void*>(guest_vasprintf);
    libc["dprintf"] = reinterpret_cast<void*>(guest_dprintf);
    libc["__vsprintf_chk"] = reinterpret_cast<void*>(guest___vsprintf_chk);
    add_platform_symbols(libc);
    /* Bound and count guest threads; the shim's own pthread_create is still the
     * implementation, this only interposes it (see guest_threads.cpp). */
    libc["pthread_create"] = reinterpret_cast<void*>(native_guest_pthread_create);
    libc["open"] = reinterpret_cast<void*>(shim::open_3);
    libc["flock"] = reinterpret_cast<void*>(::flock);

    linker::load_library("libc.so", libc);
    void* z = ::dlopen("/usr/lib/libz.1.dylib", RTLD_NOW);
    std::unordered_map<std::string, void*> zm;
    for (auto n = guestZSymbols; *n; ++n) {
        if (void* p = ::dlsym(z, *n)) zm[*n] = p;
    }
    linker::load_library("libz.so", zm);

    std::unordered_map<std::string, void*> cpp;
    for (const char* n : {"__cxa_guard_acquire", "__cxa_guard_release", "__cxa_guard_abort",
                          "__cxa_pure_virtual"}) {
        if (void* p = ::dlsym(RTLD_DEFAULT, n)) cpp[n] = p;
    }
    linker::load_library("libstdc++.so", cpp);

    std::unordered_map<std::string, void*> logs;
    for (const char* n : {"__android_log_print", "__android_log_write", "__android_log_vprint",
                          "__android_log_buf_print", "__android_log_buf_write",
                          "__android_log_assert"}) {
        logs[n] = reinterpret_cast<void*>(android_log_sink);
    }
    linker::load_library("liblog.so", logs);
    linker::load_library("libandroid.so", {});
    linker::load_library("libOpenSLES.so", {});
    __loader_android_update_LD_LIBRARY_PATH(androidRuntimeDir.c_str());

    std::string libmPath = androidRuntimeDir + "/libm.so";
    void* libm = __loader_dlopen(libmPath.c_str(), RTLD_NOW, nullptr);
    if (!libm) {
        std::fprintf(stderr, "[ERROR] libm load failed: %s\n", __loader_dlerror());
        return failEarly(cli_v2::kExitRuntimeError, "failed to load Android libm.so");
    }
    auto sinfn = reinterpret_cast<double (*)(double)>(__loader_dlsym(libm, "sin", nullptr));
    if (!sinfn || std::abs(sinfn(0.5) - std::sin(0.5)) >= 1e-12) {
        return failEarly(cli_v2::kExitRuntimeError, "Android libm sanity check failed");
    }

    std::string blocksPath = androidRuntimeDir + "/libBlocksRuntime.so";
    void* blocks = __loader_dlopen(blocksPath.c_str(), RTLD_NOW, nullptr);
    if (!blocks) {
        std::fprintf(stderr, "[ERROR] libBlocksRuntime load failed: %s\n", __loader_dlerror());
        return failEarly(cli_v2::kExitRuntimeError, "failed to load Android libBlocksRuntime.so");
    }
    auto copy = reinterpret_cast<void* (*)(const void*)>(__loader_dlsym(blocks, "_Block_copy", nullptr));
    if (!copy || copy(nullptr) != nullptr) {
        return failEarly(cli_v2::kExitRuntimeError, "Android BlocksRuntime sanity check failed");
    }

    std::string corePath = androidRuntimeDir + "/wrapper-main";
    void* core = __loader_dlopen(corePath.c_str(), RTLD_NOW, nullptr);
    if (!core) {
        std::fprintf(stderr, "[ERROR] wrapper-main load failed: %s\n", __loader_dlerror());
        return failEarly(cli_v2::kExitRuntimeError, "failed to load Android wrapper-main");
    }

    install_crash_probe(sessionDir.c_str(), androidRuntimeDir.c_str());

    if (!authMode) {
        /* A per-account server that never becomes ready is a supervisor problem, not
         * a healthy process: arm one deadline for the whole startup path. */
        native_lite::startup_watchdog_arm(
            native_lite::guest_timeout_ms("NATIVE_STARTUP_TIMEOUT_MS", 120000));
    }

    std::unique_ptr<AuthWatchdog> authWatchdog;
    if (authMode) {
        const int authTimeoutMs = native_lite::guest_timeout_ms(
            "NATIVE_AUTH_TIMEOUT_MS",
            (cli_v2::kTwoFactorTimeoutSeconds + 60) * 1000);
        authWatchdog = std::make_unique<AuthWatchdog>(authTimeoutMs, authenticateMode);
    }

    sync_session_layout(sessionDir);

    void* mp = __loader_dlopen("libmediaplatform.so", RTLD_NOW, nullptr);
    int storage = mp ? storage_check(mp, sessionDir.c_str()) : -1;
    std::fprintf(stderr, "[INFO] native storage probe ready=%s sqliteCode=%d\n",
                 storage == 0 ? "true" : "false", storage);
    std::fflush(stderr);
    if (storage != 0) {
        return failEarly(cli_v2::kExitRuntimeError, "native session storage check failed");
    }

    auto base = linker::get_library_base(core);
    auto parse = reinterpret_cast<int (*)(int, char**, void*)>(base + 0x11ca0);
    char progName[] = "native-lite-server";
    char baseFlag[] = "--base-dir";
    std::vector<char> sessionArg(sessionDir.begin(), sessionDir.end());
    sessionArg.push_back('\0');
    char* guestArgs[] = {progName, baseFlag, sessionArg.data(), nullptr};
    if (parse(3, guestArgs, reinterpret_cast<void*>(base + 0x22d68)) != 0) {
        return failEarly(cli_v2::kExitRuntimeError, "failed to initialize guest arguments");
    }

    std::string identity;
    ensure_device_identity(sessionDir, authMode ? creds.username : std::string(), identity);
    const char* device[] = {
        "Music", "5.0.2", "Android", "10", "Pixel 8", "7663314", "en-US", "en-US", identity.c_str()
    };
    std::memcpy(reinterpret_cast<void*>(base + 0x22e88), device, sizeof(device));

    auto init = reinterpret_cast<void (*)()>(base + 0x10a90);
    init();

    struct Context { void* obj; void* control; };
    auto create = reinterpret_cast<Context (*)()>(base + 0x10bbc);
    Context context = create();
    std::memcpy(reinterpret_cast<void*>(base + 0x22d30), &context, sizeof(context));
    std::fprintf(stderr, "[INFO] native context created=%s\n",
                 (context.obj && context.control) ? "true" : "false");
    std::fflush(stderr);
    if (!context.obj || !context.control) {
        return failEarly(cli_v2::kExitRuntimeError, "failed to create native request context");
    }

    NativeShared cachedAccount{};
    void* accountFn = __loader_dlsym(core, "_ZNK17storeservicescore14RequestContext7accountEv", nullptr);
    if (accountFn) native_call_sret1(accountFn, &cachedAccount, context.obj);
    std::fprintf(stderr, "[INFO] cached account present=%s\n",
                 cachedAccount.object ? "true" : "false");
    std::fflush(stderr);

    std::vector<char> usernameBuf(cli_v2::kMaxUsernameLen + 1, 0);
    std::vector<char> passwordBuf(cli_v2::kMaxPasswordLen + 1, 0);
    AuthOutcome outcome;
    std::string accountName;

    if (!authMode) {
        if (!cachedAccount.object) {
            return failEarly(cli_v2::kExitRuntimeError, "no cached account in session directory");
        }
        // Reuse the account already accepted by the native runtime; never offer old
        // credentials if the runtime asks to authenticate again during resumption.
        native_auth_setup(core, base, "", "", sessionDir.c_str());
        native_auth_finish();
        outcome.accepted = true;
        outcome.reason = "cached_session";
    } else {
        accountName = creds.username;
        std::memcpy(usernameBuf.data(), creds.username.data(), creds.username.size());
        std::memcpy(passwordBuf.data(), creds.password.data(), creds.password.size());
        cli_v2::wipe_string(creds.password);
        *reinterpret_cast<char**>(base + 0x22ed0) = usernameBuf.data();
        *reinterpret_cast<char**>(base + 0x22ed8) = passwordBuf.data();
        native_auth_setup(core, base, usernameBuf.data(), passwordBuf.data(),
                          sessionDir.c_str(), interactiveLogin);
        outcome = native_auth_run({context.obj, context.control});
        clear_memory(passwordBuf.data(), passwordBuf.size());
        clear_memory(usernameBuf.data(), usernameBuf.size());
        native_auth_finish();
    }

    if (!outcome.accepted) {
        if (authWatchdog) authWatchdog->cancel();
        if (authMode) {
            if (outcome.timedOut) {
                std::fprintf(stderr, "[ERROR] two-factor authentication timed out; exiting %d\n",
                             cli_v2::kExitTimeout);
                std::fflush(stderr);
                if (authenticateMode) {
                    cli_v2::emit_auth_result_error("two-factor authentication timed out");
                }
                _exit(cli_v2::kExitTimeout);
            }
            const std::string reason = outcome.reason.empty() ? "authentication failed" : outcome.reason;
            std::fprintf(stderr, "[ERROR] native-lite authentication failed: %s\n", reason.c_str());
            std::fflush(stderr);
            if (authenticateMode) {
                cli_v2::emit_auth_result_error(reason);
            }
            _exit(cli_v2::kExitRuntimeError);
        }
        return cli_v2::kExitRuntimeError;
    }

    auto ctor = reinterpret_cast<void (*)(void*, void*, void*)>(__loader_dlsym(
        core,
        "_ZN22SVPlaybackLeaseManagerC2ERKNSt6__ndk18functionIFvRKiEEERKNS1_IFvRKNS0_10shared_ptrIN17storeservicescore19StoreErrorConditionEEEEEE",
        nullptr));
    auto refresh = reinterpret_cast<void (*)(void*, uint8_t*)>(
        __loader_dlsym(core, "_ZN22SVPlaybackLeaseManager25refreshLeaseAutomaticallyERKb", nullptr));
    auto lease = reinterpret_cast<void (*)(void*, uint8_t*)>(
        __loader_dlsym(core, "_ZN22SVPlaybackLeaseManager12requestLeaseERKb", nullptr));
    uint8_t yes = 1;
    native_auth_stage("session_lease");
    if (!ctor || !refresh || !lease) {
        if (authWatchdog) authWatchdog->cancel();
        return failEarly(cli_v2::kExitRuntimeError, "required playback lease symbols missing");
    }
    ctor(reinterpret_cast<void*>(base + 0x22d40),
         reinterpret_cast<void*>(base + 0x22ff0),
         reinterpret_cast<void*>(base + 0x23020));
    refresh(reinterpret_cast<void*>(base + 0x22d40), &yes);
    lease(reinterpret_cast<void*>(base + 0x22d40), &yes);
    std::fprintf(stderr, "[INFO] playback lease acquired (translatedSyscalls=%u)\n",
                 android_syscall_count());
    std::fflush(stderr);

    *reinterpret_cast<void**>(base + 0x22ee0) = reinterpret_cast<void* (*)()>(base + 0xe770)();
    native_auth_stage("account_tokens");
    NativeTokens tokens;
    bool tokensOk = native_account_tokens(core, base, {context.obj, context.control}, tokens) &&
                    save_native_tokens(sessionDir.c_str(), tokens);

    if (authMode) {
        if (authWatchdog) authWatchdog->cancel();
        if (!tokensOk) {
            std::fprintf(stderr, "[ERROR] authentication produced no music token\n");
            std::fflush(stderr);
            if (authenticateMode) {
                cli_v2::emit_auth_result_error("authentication produced no music token");
            }
            _exit(cli_v2::kExitRuntimeError);
        }
        if (!save_native_account_name(sessionDir, accountName)) {
            std::fprintf(stderr, "[ERROR] failed to persist account metadata\n");
            std::fflush(stderr);
            if (authenticateMode) {
                cli_v2::emit_auth_result_error("failed to persist account metadata");
            }
            _exit(cli_v2::kExitRuntimeError);
        }
        const std::string region = normalize_native_storefront(tokens.storefront);
        std::fprintf(stderr, "[INFO] native-lite authentication succeeded region=%s\n",
                     region.c_str());
        std::fflush(stderr);
        if (authenticateMode) {
            cli_v2::emit_auth_result_ok(accountName, region);
        } else {
            cli_v2::print_interactive_login_success(
                accountName, region, sessionDir, argv[0], cli.runtime_dir);
        }
        _exit(cli_v2::kExitOk);
    }

    if (!tokensOk) {
        return failEarly(cli_v2::kExitRuntimeError, "failed to fetch or persist account tokens");
    }
    return native_server_run(core, base, {context.obj, context.control},
                             sessionDir, androidRuntimeDir, identity, cli.host, cli.port, cli.cors);
}
