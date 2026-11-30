#include "key_context.h"
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <cstdlib>
#include <list>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>
#include <unistd.h>

extern "C" void* __loader_dlsym(void*, const char*, const void*);

namespace {

struct SharedPtr {
    void* obj = nullptr;
    void* ctrl = nullptr;
};

union StdString {
    struct {
        unsigned char mark;
        char bytes[23];
    } shortMode;
    struct {
        size_t capacity;
        size_t size;
        const char* data;
    } longMode;
};

static_assert(sizeof(StdString) == 24, "Android libc++ string must stay 24 bytes");

StdString androidString(const char* value) {
    StdString out{};
    const size_t n = std::strlen(value);
    /* wrapper-main's new_std_string helper always materialises the libc++
     * long-string representation, even for an empty/short value: qword zero
     * is 1 (the long representation's odd tagged capacity), qword one is the
     * size, and qword two is the character pointer.  Using the normal short
     * representation here makes the guest read the size byte as characters
     * and then dereference nonsense as the data pointer. */
    out.longMode.capacity = 1;
    out.longMode.size = n;
    out.longMode.data = value;
    return out;
}

const char* androidStringData(const StdString* value) {
    if (!value) return nullptr;
    if ((value->shortMode.mark & 1) == 0) return value->shortMode.bytes;
    return value->longMode.data;
}

using GetPersistentKey = void (*)(SharedPtr*, void*, StdString*, StdString*, StdString*,
                                  StdString*, StdString*, StdString*, StdString*, StdString*);
using DecryptContext = void (*)(SharedPtr*, void*, void*);
using KdContext = void** (*)(void*);
using SharedWeakRelease = void (*)(void*);
using PContextDtor = void (*)(SharedPtr*);
using ResetContexts = void (*)(void*);
using RequestLease = void (*)(void*, unsigned char*);
using NfcDecrypt = void (*)(void*, uint32_t, void*, void*, size_t);

struct Symbols {
    GetPersistentKey get_persistent_key = nullptr;
    DecryptContext decrypt_context = nullptr;
    KdContext kd_context = nullptr;
    SharedWeakRelease release_shared = nullptr;
    PContextDtor pcontext_dtor = nullptr;
    ResetContexts reset_contexts = nullptr;
    RequestLease request_lease = nullptr;
    NfcDecrypt nfc = nullptr;
};

struct Entry {
    std::string adam;
    std::string uri;
    SharedPtr key;
    SharedPtr owner;
    void* kd = nullptr;
};

std::mutex fpMutex;
Symbols symbols;
void* guestLibrary = nullptr;
uintptr_t wrapperBase = 0;
bool initialized = false;
unsigned long long epoch = 0;
std::list<Entry> lru;
std::unordered_map<std::string, std::list<Entry>::iterator> lruIndex;
constexpr size_t defaultLruLimit = 16;
constexpr const char* prefetchAdam = "0";
constexpr const char* prefetchUri = "skd://itunes.apple.com/P000000000/s1/e1";

size_t lruLimit() {
    const char* raw = getenv("NATIVE_KD_LRU");
    if (!raw || !*raw) return defaultLruLimit;
    char* end = nullptr;
    unsigned long v = strtoul(raw, &end, 10);
    if (end == raw || v == 0 || v > 128) return defaultLruLimit;
    return static_cast<size_t>(v);
}

std::string cacheKey(const char* adam, const char* uri) {
    std::string key(adam ? adam : "");
    key.push_back('\n');
    key += uri ? uri : "";
    return key;
}

void* fhInstance() {
    return wrapperBase ? *reinterpret_cast<void**>(wrapperBase + 0x22ee0) : nullptr;
}

void* leaseManager() {
    return wrapperBase ? reinterpret_cast<void*>(wrapperBase + 0x22d40) : nullptr;
}

void releasePersistentKey(SharedPtr* key) {
    if (!key) return;
    if (key->ctrl && symbols.release_shared) symbols.release_shared(key->ctrl);
    key->obj = nullptr;
    key->ctrl = nullptr;
}

void releasePContext(SharedPtr* owner) {
    if (!owner) return;
    if (owner->obj && symbols.pcontext_dtor) symbols.pcontext_dtor(owner);
    owner->obj = nullptr;
    owner->ctrl = nullptr;
}

/* Every decryptContext() is referenced twice: by the returned shared_ptr and
 * by SVFootHillSessionCtrl's context map.  Dropping only one side is what
 * allowed upstream wrapper-main to accumulate hundreds of contexts.  Clearing
 * an entry therefore means dropping our owner/key refs and then resetting the
 * controller map; resetAllContexts() invalidates every kd pointer in lru. */
void resetLocked(bool requestLeaseFirst, bool rebuildPrefetch) {
    if (requestLeaseFirst && symbols.request_lease) {
        unsigned char automatic = 1;
        symbols.request_lease(leaseManager(), &automatic);
    }
    for (Entry& entry : lru) releasePContext(&entry.owner);
    if (symbols.reset_contexts && fhInstance()) symbols.reset_contexts(fhInstance());
    for (Entry& entry : lru) releasePersistentKey(&entry.key);
    lru.clear();
    lruIndex.clear();
    ++epoch;
    if (rebuildPrefetch) {
        /* A failed open after reset is left empty; callers retry on demand. */
        Entry entry;
        entry.adam = prefetchAdam;
        entry.uri = prefetchUri;
        StdString adam = androidString(entry.adam.c_str());
        StdString uri = androidString(entry.uri.c_str());
        StdString keyFormat = androidString("com.apple.streamingkeydelivery");
        StdString keyFormatVer = androidString("1");
        StdString serverUri = androidString("https://play.itunes.apple.com/WebObjects/MZPlay.woa/music/fps");
        StdString protocolType = androidString("simplified");
        StdString fpsCert = androidString(reinterpret_cast<const char*>(wrapperBase + 0x5ab4));
        symbols.get_persistent_key(&entry.key, fhInstance(), &adam, &adam, &uri,
                                   &keyFormat, &keyFormatVer, &serverUri,
                                   &protocolType, &fpsCert);
        if (entry.key.obj) {
            symbols.decrypt_context(&entry.owner, fhInstance(), entry.key.obj);
            if (entry.owner.obj && symbols.kd_context) {
                void** slot = symbols.kd_context(entry.owner.obj);
                entry.kd = slot ? *slot : nullptr;
            }
        }
        if (entry.kd) {
            lru.push_front(std::move(entry));
            lruIndex[cacheKey(prefetchAdam, prefetchUri)] = lru.begin();
        } else {
            releasePContext(&entry.owner);
            releasePersistentKey(&entry.key);
        }
    }
}

bool acquireLocked(const char* adam, const char* uri, Entry* out, bool keepKey = false) {
    if (!out || !adam || !uri || !symbols.get_persistent_key || !symbols.decrypt_context ||
        !symbols.kd_context || !fhInstance()) return false;

    StdString adamString = androidString(adam);
    StdString keyUri = androidString(uri);
    StdString keyFormat = androidString("com.apple.streamingkeydelivery");
    StdString keyFormatVer = androidString("1");
    StdString serverUri = androidString("https://play.itunes.apple.com/WebObjects/MZPlay.woa/music/fps");
    StdString protocolType = androidString("simplified");
    StdString fpsCert = androidString(reinterpret_cast<const char*>(wrapperBase + 0x5ab4));

    symbols.get_persistent_key(&out->key, fhInstance(), &adamString, &adamString,
                               &keyUri, &keyFormat, &keyFormatVer, &serverUri,
                               &protocolType, &fpsCert);
    if (!out->key.obj) return false;

    symbols.decrypt_context(&out->owner, fhInstance(), out->key.obj);
    if (!out->owner.obj) {
        releasePersistentKey(&out->key);
        return false;
    }
    void** slot = symbols.kd_context(out->owner.obj);
    out->kd = slot ? *slot : nullptr;
    if (!out->kd) {
        releasePContext(&out->owner);
        releasePersistentKey(&out->key);
        return false;
    }
    /* decryptContext() copies/derives what it needs while constructing the
     * PContext.  wrapper-lite therefore drops non-prefetch persistent keys
     * immediately; the prefetch key alone remains owned so refresh can reuse
     * the same discipline as upstream.  /key capture passes keepKey because
     * it must first read the returned content key from the persistent-key
     * object. */
    if (!keepKey && std::strcmp(adam, prefetchAdam) != 0) releasePersistentKey(&out->key);
    return true;
}

void* openCachedLocked(const char* adam, const char* uri) {
    const std::string key = cacheKey(adam, uri);
    auto found = lruIndex.find(key);
    if (found != lruIndex.end()) {
        lru.splice(lru.begin(), lru, found->second);
        return found->second->kd;
    }

    if (lru.size() >= lruLimit()) {
        /* resetAllContexts() is the only exposed way to drop the session
         * controller's map references; it invalidates every cached kd pointer,
         * so discard the whole bounded LRU before paying for the next license
         * acquisition. Resetting after the acquisition would waste one Apple
         * round trip. */
        resetLocked(false, false);
    }

    Entry entry;
    entry.adam = adam;
    entry.uri = uri;
    if (!acquireLocked(adam, uri, &entry)) return nullptr;

    lru.push_front(std::move(entry));
    lruIndex[key] = lru.begin();
    return lru.front().kd;
}

int readFull(int fd, void* data, size_t size, bool* eof) {
    if (eof) *eof = false;
    unsigned char* out = static_cast<unsigned char*>(data);
    size_t done = 0;
    while (done < size) {
        ssize_t n = read(fd, out + done, size - done);
        if (n == 0) {
            if (eof) *eof = true;
            return done == 0 ? 0 : -1;
        }
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        done += static_cast<size_t>(n);
    }
    return 1;
}

bool writeFull(int fd, const void* data, size_t size) {
    const unsigned char* in = static_cast<const unsigned char*>(data);
    size_t done = 0;
    while (done < size) {
        ssize_t n = write(fd, in + done, size - done);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
}

} // namespace

bool native_key_contexts_init(void* library, uintptr_t base) {
    std::lock_guard<std::mutex> lock(fpMutex);
    if (initialized) return true;
    if (!library || !base) return false;

    guestLibrary = library;
    wrapperBase = base;
    symbols.get_persistent_key = reinterpret_cast<GetPersistentKey>(base + 0xe688);
    symbols.decrypt_context = reinterpret_cast<DecryptContext>(base + 0xe734);
    symbols.kd_context = reinterpret_cast<KdContext>(__loader_dlsym(
        library, "_ZNK18SVFootHillPContext9kdContextEv", nullptr));
    symbols.release_shared = reinterpret_cast<SharedWeakRelease>(__loader_dlsym(
        library, "_ZNSt6__ndk119__shared_weak_count16__release_sharedEv", nullptr));
    symbols.pcontext_dtor = reinterpret_cast<PContextDtor>(__loader_dlsym(
        library, "_ZNSt6__ndk110shared_ptrI18SVFootHillPContextED2Ev", nullptr));
    symbols.reset_contexts = reinterpret_cast<ResetContexts>(__loader_dlsym(
        library, "_ZN21SVFootHillSessionCtrl16resetAllContextsEv", nullptr));
    symbols.request_lease = reinterpret_cast<RequestLease>(__loader_dlsym(
        library, "_ZN22SVPlaybackLeaseManager12requestLeaseERKb", nullptr));
    symbols.nfc = reinterpret_cast<NfcDecrypt>(__loader_dlsym(
        library, "NfcRKVnxuKZy04KWbdFu71Ou", nullptr));

    initialized = symbols.get_persistent_key && symbols.decrypt_context &&
                  symbols.kd_context && symbols.release_shared &&
                  symbols.pcontext_dtor && symbols.reset_contexts &&
                  symbols.request_lease && symbols.nfc && fhInstance();
    return initialized;
}

int native_key_context_decrypt(const char* adam, const char* uri,
                               unsigned char* data, size_t size) {
    if (!adam || !uri || !data || !size || !initialized) return -1;
    std::lock_guard<std::mutex> lock(fpMutex);
    void* kd = openCachedLocked(adam, uri);
    if (!kd) {
        resetLocked(true, true);
        kd = openCachedLocked(adam, uri);
    }
    if (!kd) return -1;
    void* nfcContext = *reinterpret_cast<void**>(kd);
    if (!nfcContext) return -1;
    symbols.nfc(nfcContext, 5, data, data, size);
    return 0;
}

void native_key_contexts_reset() {
    std::lock_guard<std::mutex> lock(fpMutex);
    if (initialized) resetLocked(false, false);
}

void native_key_contexts_refresh() {
    std::lock_guard<std::mutex> lock(fpMutex);
    if (initialized) resetLocked(true, true);
}

unsigned long long native_key_contexts_epoch() {
    std::lock_guard<std::mutex> lock(fpMutex);
    return epoch;
}

int native_key_contexts_count() {
    std::lock_guard<std::mutex> lock(fpMutex);
    return static_cast<int>(lru.size());
}

bool native_key_context_acquire_fresh(const char* adam, const char* uri,
                                      NativeFreshKeyContext* out) {
    if (!out) return false;
    std::lock_guard<std::mutex> lock(fpMutex);
    Entry entry;
    if (!acquireLocked(adam, uri, &entry, true)) return false;
    const char* keyData = androidStringData(reinterpret_cast<const StdString*>(entry.key.obj));
    out->kd_context = entry.kd;
    out->content_key = keyData ? strdup(keyData) : nullptr;
    releasePContext(&entry.owner);
    releasePersistentKey(&entry.key);
    if (!out->content_key) {
        resetLocked(false, false);
        out->kd_context = nullptr;
        return false;
    }
    return true;
}

void native_key_context_release_fresh(NativeFreshKeyContext* context) {
    if (!context) return;
    std::lock_guard<std::mutex> lock(fpMutex);
    resetLocked(false, false);
    free(context->content_key);
    context->content_key = nullptr;
    context->kd_context = nullptr;
}

int native_decrypt_fd(void* library, uintptr_t base, int fd) {
    if (!native_key_contexts_init(library, base) || fd < 0) return 1;

    for (;;) {
        unsigned char adamLen = 0, uriLen = 0;
        bool eof = false;
        int first = readFull(fd, &adamLen, 1, &eof);
        if (first == 0 || (first < 0 && eof)) return 0;
        if (first < 0) return 1;
        if (!adamLen) return 0;

        char adam[256]{};
        char uri[512]{};
        if (readFull(fd, adam, adamLen, &eof) != 1 ||
            readFull(fd, &uriLen, 1, &eof) != 1 ||
            readFull(fd, uri, uriLen, &eof) != 1) return 1;
        adam[adamLen] = 0;
        uri[uriLen] = 0;
        if (!adamLen || !uriLen || strncmp(uri, "skd://", 6) != 0) return 1;

        for (;;) {
            unsigned char rawSize[4];
            if (readFull(fd, rawSize, 4, &eof) != 1) return eof ? 0 : 1;
            uint32_t size = uint32_t(rawSize[0]) |
                            (uint32_t(rawSize[1]) << 8) |
                            (uint32_t(rawSize[2]) << 16) |
                            (uint32_t(rawSize[3]) << 24);
            if (!size) break;
            if (size > (16u << 20)) return 1;
            std::vector<unsigned char> sample(size);
            if (readFull(fd, sample.data(), size, &eof) != 1) return 1;
            if (native_key_context_decrypt(adam, uri, sample.data(), size) != 0) return 1;
            if (!writeFull(fd, sample.data(), size)) return 1;
        }
    }
}
