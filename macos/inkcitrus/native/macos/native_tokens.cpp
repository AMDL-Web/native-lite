#include "native_tokens.h"
#include "arm-reference/cJSON.h"
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <new>
#include <stdexcept>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

extern "C" void* __loader_dlsym(void*, const char*, const void*);
extern "C" void native_call_sret1(void*, void*, void*);

namespace {

#include "../../../../common/storefront_ids.inc"

struct String {
    alignas(8) unsigned char bytes[24]{};
};

void probe(const char* step, bool ok, size_t length = 0) {
    std::fprintf(stderr, "[INFO] tokenProbe step=%s ok=%s length=%zu\n",
                 step, ok ? "true" : "false", length);
    std::fflush(stderr);
}

void* lookupOptional(void* lib, const char* name) {
    return __loader_dlsym(lib, name, nullptr);
}

void* lookup(void* lib, const char* name) {
    auto p = lookupOptional(lib, name);
    if (!p) throw std::runtime_error("native token symbol missing");
    return p;
}

template <typename F>
F fn(void* lib, const char* name) {
    return reinterpret_cast<F>(lookup(lib, name));
}

template <typename F>
F fnOptional(void* lib, const char* name) {
    return reinterpret_cast<F>(lookupOptional(lib, name));
}

void releaseShared(void* lib, NativeShared& ptr) {
    if (!ptr.control) {
        ptr.object = nullptr;
        return;
    }
    if (auto release = fnOptional<void (*)(void*)>(
            lib, "_ZNSt6__ndk119__shared_weak_count16__release_sharedEv")) {
        release(ptr.control);
    }
    ptr.object = nullptr;
    ptr.control = nullptr;
}

// RAII wrapper for an Android libc++ std::__ndk1::basic_string<char>.
class GuestString {
public:
    GuestString(void* lib, const std::string& value) : lib_(lib) {
        fn<void* (*)(void*, const char*, size_t)>(
            lib_,
            "_ZNSt6__ndk112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6assignEPKcm")(
            &storage_, value.data(), value.size());
    }

    ~GuestString() {
        if (auto dtor = fnOptional<void (*)(void*)>(
                lib_,
                "_ZNSt6__ndk112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEED1Ev")) {
            dtor(&storage_);
        }
    }

    GuestString(const GuestString&) = delete;
    GuestString& operator=(const GuestString&) = delete;

    String* get() { return &storage_; }

private:
    void* lib_;
    String storage_{};
};

class SharedGuard {
public:
    SharedGuard(void* lib, NativeShared ptr) : lib_(lib), ptr_(ptr) {}
    ~SharedGuard() { releaseShared(lib_, ptr_); }

    SharedGuard(const SharedGuard&) = delete;
    SharedGuard& operator=(const SharedGuard&) = delete;

    NativeShared* get() { return &ptr_; }
    void* object() const { return ptr_.object; }

private:
    void* lib_;
    NativeShared ptr_;
};

class URLRequestGuard {
public:
    explicit URLRequestGuard(void* lib)
        : lib_(lib), buf_(std::calloc(1, 2048)) {
        if (!buf_) throw std::bad_alloc();
    }

    ~URLRequestGuard() {
        if (constructed_) {
            if (auto dtor = fnOptional<void (*)(void*)>(
                    lib_, "_ZN17storeservicescore10URLRequestD2Ev")) {
                dtor(buf_);
            }
        }
        std::free(buf_);
    }

    URLRequestGuard(const URLRequestGuard&) = delete;
    URLRequestGuard& operator=(const URLRequestGuard&) = delete;

    void markConstructed() { constructed_ = true; }
    void* get() const { return buf_; }

private:
    void* lib_;
    void* buf_;
    bool constructed_ = false;
};

void header(void* lib, void* message, const char* name, const char* value) {
    GuestString a(lib, name);
    GuestString b(lib, value);
    fn<void (*)(void*, String*, String*)>(
        lib,
        "_ZN13mediaplatform11HTTPMessage9setHeaderERKNSt6__ndk112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEES9_")(
        message, a.get(), b.get());
}

void parameter(void* lib, void* request, const char* name, const char* value) {
    GuestString a(lib, name);
    GuestString b(lib, value);
    fn<void (*)(void*, String*, String*)>(
        lib,
        "_ZN17storeservicescore10URLRequest19setRequestParameterERKNSt6__ndk112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEES9_")(
        request, a.get(), b.get());
}

// Allocate an emplaced shared_ptr<HTTPMessage> matching Android libc++'s
// __shared_ptr_emplace layout: vtable at +0, __shared_owners_ = 0 at +8
// (1 strong owner), __shared_weak_owners_ = 0 at +16, HTTPMessage at +24.
// Releasing the last shared_ptr runs ~HTTPMessage() and operator delete().
NativeShared makeHTTPMessage(void* lib, const char* url, const char* method) {
    auto opNew = fnOptional<void* (*)(size_t)>(lib, "_Znwm");
    auto opDel = fnOptional<void (*)(void*)>(lib, "_ZdlPv");
    unsigned char* memory = static_cast<unsigned char*>(
        opNew ? opNew(512) : std::malloc(512));
    if (!memory) throw std::bad_alloc();
    std::memset(memory, 0, 512);
    *reinterpret_cast<void**>(memory) =
        static_cast<unsigned char*>(
            lookup(lib,
                   "_ZTVNSt6__ndk120__shared_ptr_emplaceIN13mediaplatform11HTTPMessageENS_9allocatorIS2_EEEE")) +
        16;
    NativeShared message{memory + 24, memory};
    try {
        GuestString address(lib, url);
        GuestString verb(lib, method);
        fn<void (*)(void*, String*, String*)>(
            lib,
            "_ZN13mediaplatform11HTTPMessageC2ENSt6__ndk112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEES7_")(
            message.object, address.get(), verb.get());
    } catch (...) {
        if (opDel) opDel(memory);
        else std::free(memory);
        throw;
    }
    return message;
}

std::string request(void* lib,
                    NativeShared context,
                    const char* url,
                    const char* method,
                    const std::string& body,
                    bool developer) {
    // Declare messageGuard before requestGuard so URLRequest::~URLRequest()
    // drops its shared_ptr<HTTPMessage> before our local reference is released.
    SharedGuard messageGuard(lib, makeHTTPMessage(lib, url, method));
    if (!body.empty()) {
        header(lib, messageGuard.object(), "Content-Type",
               "application/json; charset=UTF-8");
        header(lib, messageGuard.object(), "Expect", "");
        header(lib, messageGuard.object(), "X-Apple-Requesting-Bundle-Id",
               "com.apple.android.music");
        header(lib, messageGuard.object(), "X-Apple-Requesting-Bundle-Version",
               "Music/4.9 Android/10 model/Samsung S9 build/7663313 (dt:66)");
        // HTTPMessage::setBodyData copies into mediaplatform::Data(ptr, len, true).
        fn<void (*)(void*, char*, size_t)>(
            lib, "_ZN13mediaplatform11HTTPMessage11setBodyDataEPcm")(
            messageGuard.object(), const_cast<char*>(body.data()), body.size());
    }

    URLRequestGuard requestGuard(lib);
    fn<void (*)(void*, NativeShared*, NativeShared*)>(
        lib,
        "_ZN17storeservicescore10URLRequestC2ERKNSt6__ndk110shared_ptrIN13mediaplatform11HTTPMessageEEERKNS2_INS_14RequestContextEEE")(
        requestGuard.get(), messageGuard.get(), &context);
    requestGuard.markConstructed();

    if (developer) {
        parameter(lib, requestGuard.get(), "clientId", "musicAndroid");
        parameter(lib, requestGuard.get(), "version", "1");
    }

    fn<void (*)(void*)>(lib, "_ZN17storeservicescore10URLRequest3runEv")(
        requestGuard.get());

    auto error = fn<NativeShared* (*)(void*)>(
        lib, "_ZNK17storeservicescore10URLRequest5errorEv")(requestGuard.get());
    if (error && error->object) {
        probe(developer ? "devToken.errorObject" : "musicToken.errorObject",
              false);
        return {};
    }
    auto response = fn<NativeShared* (*)(void*)>(
        lib, "_ZNK17storeservicescore10URLRequest8responseEv")(
        requestGuard.get());
    if (!response || !response->object) {
        probe(developer ? "devToken.noResponse" : "musicToken.noResponse",
              false);
        return {};
    }
    auto underlying = fn<NativeShared* (*)(void*)>(
        lib, "_ZNK17storeservicescore11URLResponse18underlyingResponseEv")(
        response->object);
    if (!underlying || !underlying->object) {
        probe(developer ? "devToken.noUnderlying" : "musicToken.noUnderlying",
              false);
        return {};
    }
    void* data = *reinterpret_cast<void**>(
        static_cast<unsigned char*>(underlying->object) + 48);
    if (!data) {
        probe(developer ? "devToken.noData" : "musicToken.noData", false);
        return {};
    }
    size_t length = fn<size_t (*)(void*)>(
        lib, "_ZNK13mediaplatform4Data6lengthEv")(data);
    if (length > 2 * 1024 * 1024) {
        probe(developer ? "devToken.oversize" : "musicToken.oversize", false,
              length);
        return {};
    }
    auto bytes = fn<const char* (*)(void*)>(
        lib, "_ZNK13mediaplatform4Data5bytesEv")(data);
    probe(developer ? "devToken.responseBody" : "musicToken.responseBody",
          bytes != nullptr, length);
    return bytes ? std::string(bytes, length) : std::string();
}

std::string field(const std::string& body, const char* name) {
    auto json = cJSON_ParseWithLength(body.data(), body.size());
    if (!json) return {};
    auto item = cJSON_GetObjectItemCaseSensitive(json, name);
    std::string result = cJSON_IsString(item) ? item->valuestring : "";
    cJSON_Delete(json);
    return result;
}

bool store(const std::string& path, const std::string& value) {
    std::string temporary = path + ".tmp";
    int fd = open(temporary.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC,
                  0600);
    if (fd < 0) return false;
    size_t n = 0;
    while (n < value.size()) {
        ssize_t size = write(fd, value.data() + n, value.size() - n);
        if (size <= 0) {
            close(fd);
            unlink(temporary.c_str());
            return false;
        }
        n += size;
    }
    bool ok = fsync(fd) == 0;
    close(fd);
    if (!ok || rename(temporary.c_str(), path.c_str())) {
        unlink(temporary.c_str());
        return false;
    }
    chmod(path.c_str(), 0600);
    return true;
}

} // namespace

bool native_account_tokens(void* lib,
                           uintptr_t base,
                           NativeShared context,
                           NativeTokens& result) {
    if (!lib || !context.object) return false;
    struct CContext {
        void* object;
        void* control;
    };
    char* storefront = reinterpret_cast<char* (*)(CContext)>(base + 0xfacc)(
        {context.object, context.control});
    probe("storefront", storefront && *storefront,
          storefront ? std::strlen(storefront) : 0);
    if (!storefront || !*storefront) {
        std::free(storefront);
        return false;
    }
    result.storefront = storefront;
    std::free(storefront);

    result.developer = field(
        request(lib, context,
                "https://sf-api-token-service.itunes.apple.com/apiToken",
                "GET", {}, true),
        "token");
    probe("devToken.field", !result.developer.empty(),
          result.developer.size());
    if (result.developer.empty()) return false;

    NativeShared guid{};
    native_call_sret1(lookup(lib, "_ZN17storeservicescore10DeviceGUID4guidEv"),
                      &guid,
                      reinterpret_cast<NativeShared*>(base + 0x22e78)->object);
    SharedGuard guidGuard(lib, guid);
    probe("guid.object", guidGuard.object() != nullptr);
    if (!guidGuard.object()) return false;

    size_t size = fn<size_t (*)(void*)>(
        lib, "_ZNK13mediaplatform4Data6lengthEv")(guidGuard.object());
    const char* data = fn<const char* (*)(void*)>(
        lib, "_ZNK13mediaplatform4Data5bytesEv")(guidGuard.object());
    probe("guid.data", data && size <= 4096, size);
    if (!data || size > 4096) return false;
    std::string identifier(data, size);

    timeval now{};
    gettimeofday(&now, nullptr);
    auto json = cJSON_CreateObject();
    cJSON_AddStringToObject(json, "guid", identifier.c_str());
    cJSON_AddStringToObject(json, "assertion", result.developer.c_str());
    std::string timestamp =
        std::to_string(now.tv_sec * 1000LL + now.tv_usec / 1000);
    cJSON_AddStringToObject(json, "tcc-acceptance-date", timestamp.c_str());
    char* body = cJSON_PrintUnformatted(json);
    cJSON_Delete(json);
    if (!body) return false;
    std::string encoded = body;
    std::free(body);

    result.user = field(
        request(lib, context,
                "https://play.itunes.apple.com/WebObjects/MZPlay.woa/wa/createMusicToken",
                "POST", encoded, false),
        "music_token");
    probe("musicToken.field", !result.user.empty(), result.user.size());
    return !result.user.empty();
}

std::string normalize_native_storefront(const std::string& raw) {
    if (raw.empty()) return "";
    if (raw.size() == 2 && std::isalpha(static_cast<unsigned char>(raw[0])) &&
        std::isalpha(static_cast<unsigned char>(raw[1]))) {
        std::string s = raw;
        std::transform(s.begin(), s.end(), s.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        return s;
    }
    std::string digits;
    for (char c : raw) {
        if (std::isdigit(static_cast<unsigned char>(c))) digits += c;
        else if (!digits.empty()) break;
    }
    return builtin_storefront_region(digits);
}

bool save_native_tokens(const char* directory, const NativeTokens& tokens) {
    std::string root = directory;
    std::string normalized = normalize_native_storefront(tokens.storefront);
    cJSON* cache = cJSON_CreateObject();
    cJSON_AddStringToObject(cache, "dev_token", tokens.developer.c_str());
    cJSON_AddStringToObject(cache, "music_token", tokens.user.c_str());
    cJSON_AddStringToObject(cache, "storefront_id", normalized.c_str());
    char* printed = cJSON_PrintUnformatted(cache);
    cJSON_Delete(cache);
    if (!printed) return false;
    std::string cacheJson(printed);
    cJSON_free(printed);
    return store(root + "/STOREFRONT_ID", tokens.storefront) &&
           store(root + "/DEVELOPER_TOKEN", tokens.developer) &&
           store(root + "/MUSIC_TOKEN", tokens.user) &&
           store(root + "/token_cache.json", cacheJson);
}

bool save_native_account_name(const std::string& directory,
                              const std::string& username) {
    return store(directory + "/APPLE_ID", username);
}
