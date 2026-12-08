#include "key_context.h"
#include "crash_probe.h"
#include "../../../../common/elf_got_hook.hpp"
#include "../../../../common/key_lane_cache.hpp"
#include "../../../../common/wrapper_compat.hpp"
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <dlfcn.h>
#include <list>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>
#include <unistd.h>

extern "C" void* __loader_dlopen(const char*, int, const void*);
extern "C" void* __loader_dlsym(void*, const char*, const void*);
namespace linker { size_t get_library_base(void*); }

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

/* ---- CKC -> short contentKey conversion capture (GOT interposition) ----
 * getPersistentKey() calls MYiCHr2n1RFBPK6tHo (KDPersistFromCKCWithAT) via
 * libandroidappmusic.so's R_AARCH64_JUMP_SLOT PLT/GOT entry and receives the
 * short contentKey (468 B online, 452 B offline) that Rinha consumes. Patching
 * that single GOT slot avoids inline code modification and JIT/W^X issues on
 * macOS arm64. */
using KdPersistFn = int (*)(void* kd_exchange, const void* ckc, uint32_t ckc_len,
                            const void* at, uint32_t at_len,
                            uint8_t** out_buf, uint32_t* out_len);
KdPersistFn gKdPersistOrig = nullptr;
bool gKdHookInstalled = false;
std::mutex gKdCapMutex;
uint64_t gKdSeq = 0;
std::vector<uint8_t> gKdOut;
int gKdRc = -1;

int kdPersistHook(void* kd_exchange, const void* ckc, uint32_t ckc_len,
                  const void* at, uint32_t at_len,
                  uint8_t** out_buf, uint32_t* out_len) {
    int rc = -1;
    if (gKdPersistOrig) {
        rc = gKdPersistOrig(kd_exchange, ckc, ckc_len, at, at_len, out_buf, out_len);
    }
    std::lock_guard<std::mutex> lock(gKdCapMutex);
    gKdRc = rc;
    gKdOut.clear();
    if (rc == 0 && out_buf && *out_buf && out_len && *out_len > 0 && *out_len <= 65536u) {
        gKdOut.assign(*out_buf, *out_buf + *out_len);
    }
    ++gKdSeq;
    return rc;
}

uint64_t kdCaptureSeq() {
    std::lock_guard<std::mutex> lock(gKdCapMutex);
    return gKdSeq;
}

bool takeKdCapture(uint64_t after_seq, std::vector<uint8_t>* out, int* out_rc) {
    std::lock_guard<std::mutex> lock(gKdCapMutex);
    if (gKdSeq == after_seq) return false;
    if (out) *out = gKdOut;
    if (out_rc) *out_rc = gKdRc;
    return true;
}

std::string resolveContentKey(uint64_t after_seq, const char* raw_ckc) {
    std::vector<uint8_t> bin;
    int rc = -1;
    if (takeKdCapture(after_seq, &bin, &rc) && rc == 0 && !bin.empty()) {
        return native_lite::wrapper_compat::base64_encode(bin.data(), bin.size());
    }
    return raw_ckc ? std::string(raw_ckc) : std::string();
}

void installKdPersistGotHook(void* library, const char* runtimeDir) {
    if (gKdHookInstalled) return;
    void* apm = __loader_dlopen("libandroidappmusic.so", RTLD_NOW | RTLD_NOLOAD, nullptr);
    if (!apm && runtimeDir && *runtimeDir) {
        std::string full = std::string(runtimeDir) + "/libandroidappmusic.so";
        apm = __loader_dlopen(full.c_str(), RTLD_NOW | RTLD_NOLOAD, nullptr);
    }
    if (!apm) {
        std::fprintf(stderr, "[WARN] macOS KD persist hook: libandroidappmusic.so handle unavailable\n");
        std::fflush(stderr);
        return;
    }
    const uintptr_t apmBase = linker::get_library_base(apm);
    void* target = __loader_dlsym(apm, "MYiCHr2n1RFBPK6tHo", nullptr);
    if (!target) target = __loader_dlsym(library, "MYiCHr2n1RFBPK6tHo", nullptr);
    if (!apmBase || !target) {
        std::fprintf(stderr, "[WARN] macOS KD persist hook: MYiCHr2n1RFBPK6tHo symbol unavailable\n");
        std::fflush(stderr);
        return;
    }
    uintptr_t slotAddr = 0;
    if (!native_lite::elf_got::find_loaded_jump_slot(
            reinterpret_cast<const void*>(apmBase),
            "MYiCHr2n1RFBPK6tHo",
            native_lite::elf_got::kRelocAArch64JumpSlot,
            &slotAddr) || !slotAddr) {
        std::fprintf(stderr, "[WARN] macOS KD persist hook: R_AARCH64_JUMP_SLOT not found\n");
        std::fflush(stderr);
        return;
    }
    auto* slot = reinterpret_cast<void**>(slotAddr);
    if (*slot != target) {
        std::fprintf(stderr, "[WARN] macOS KD persist hook: GOT slot target mismatch; skipping\n");
        std::fflush(stderr);
        return;
    }

    const long ps = sysconf(_SC_PAGESIZE);
    const mach_vm_size_t pageSize = ps > 0 ? static_cast<mach_vm_size_t>(ps) : 16384u;
    const mach_vm_address_t pageStart =
        static_cast<mach_vm_address_t>(slotAddr) & ~(pageSize - 1);

    // Query existing protection so we only restore non-writable RELRO pages and
    // never strip write permission from a page shared with writable .data.
    mach_vm_address_t regionAddr = pageStart;
    mach_vm_size_t regionSize = 0;
    vm_region_basic_info_data_64_t info{};
    mach_msg_type_number_t infoCount = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t objName = MACH_PORT_NULL;
    vm_prot_t origProt = VM_PROT_READ | VM_PROT_WRITE;
    bool haveRegion = (mach_vm_region(mach_task_self(), &regionAddr, &regionSize,
                                      VM_REGION_BASIC_INFO_64,
                                      reinterpret_cast<vm_region_info_t>(&info),
                                      &infoCount, &objName) == KERN_SUCCESS);
    if (objName != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), objName);
    if (haveRegion) origProt = info.protection;

    bool changedProt = false;
    if ((origProt & VM_PROT_WRITE) == 0) {
        if (mach_vm_protect(mach_task_self(), pageStart, pageSize, FALSE,
                            origProt | VM_PROT_WRITE) != KERN_SUCCESS) {
            std::fprintf(stderr, "[WARN] macOS KD persist hook: mach_vm_protect(+W) failed\n");
            std::fflush(stderr);
            return;
        }
        changedProt = true;
    }

    gKdPersistOrig = reinterpret_cast<KdPersistFn>(target);
    __atomic_store_n(slot, reinterpret_cast<void*>(&kdPersistHook), __ATOMIC_RELEASE);

    if (changedProt) {
        (void)mach_vm_protect(mach_task_self(), pageStart, pageSize, FALSE, origProt);
    }
    gKdHookInstalled = true;
    std::fprintf(stderr, "[INFO] macOS KD persist GOT hook installed\n");
    std::fflush(stderr);
}

// Ordinary lanes live in a bounded LRU; the prefetch lane does not (see
// common/key_lane_cache.hpp for why).  Its owner/key are kept in this
// dedicated slot instead, mirroring wrapper-lite's global prefetch owner.
std::unique_ptr<native_lite::LaneCache<Entry>> lanes;
Entry prefetch;
std::atomic<unsigned long long> leaseEpoch{1};
constexpr size_t defaultLruLimit = 16;
constexpr const char* prefetchAdam = native_lite::kPrefetchAdam;
constexpr const char* prefetchUri = native_lite::kPrefetchUri;

size_t lruLimit() {
    const char* raw = getenv("NATIVE_KD_LRU");
    if (!raw || !*raw) return defaultLruLimit;
    char* end = nullptr;
    unsigned long v = strtoul(raw, &end, 10);
    if (end == raw || v == 0 || v > 128) return defaultLruLimit;
    return static_cast<size_t>(v);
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

void* openPrefetchLocked();

void releasePrefetchLocked() {
    /* Owner before reset, key after it: SVFootHillPContext reads the CKC
     * through the key object, so the key must outlive the context the
     * controller map is still holding until resetAllContexts() empties it. */
    releasePContext(&prefetch.owner);
    prefetch.kd = nullptr;
}

void releasePrefetchKeyLocked() {
    releasePersistentKey(&prefetch.key);
    prefetch.adam.clear();
    prefetch.uri.clear();
}

/* Every decryptContext() is referenced twice: by the returned shared_ptr and
 * by SVFootHillSessionCtrl's context map.  Dropping only one side is what
 * allowed upstream wrapper-main to accumulate hundreds of contexts.  Clearing
 * an entry therefore means dropping our owner/key refs and then resetting the
 * controller map; resetAllContexts() invalidates every kd pointer, including
 * the prefetch owner's. */
void resetLocked(bool requestLeaseFirst, bool rebuildPrefetch) {
    if (requestLeaseFirst && symbols.request_lease) {
        unsigned char automatic = 1;
        struct RequestLeaseCall {
            RequestLease fn;
            void* mgr;
            unsigned char* automatic;
        } call{symbols.request_lease, leaseManager(), &automatic};
        if (crash_probe_call_guarded(
                [](void* raw) {
                    auto* c = static_cast<RequestLeaseCall*>(raw);
                    c->fn(c->mgr, c->automatic);
                },
                &call)) {
            leaseEpoch.fetch_add(1, std::memory_order_release);
        }
    }
    releasePrefetchLocked();
    for (Entry& entry : lanes->entries()) releasePContext(&entry.owner);
    if (symbols.reset_contexts && fhInstance()) symbols.reset_contexts(fhInstance());
    releasePrefetchKeyLocked();
    for (Entry& entry : lanes->entries()) releasePersistentKey(&entry.key);
    lanes->clear();
    lanes->bumpGeneration();
    if (rebuildPrefetch) {
        /* A failed open after reset is left empty; callers retry on demand. */
        void* kd = openPrefetchLocked();
        (void)kd;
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

    struct GetPersistentKeyCall {
        GetPersistentKey fn;
        SharedPtr* outKey;
        void* fh;
        StdString* adam;
        StdString* keyUri;
        StdString* keyFormat;
        StdString* keyFormatVer;
        StdString* serverUri;
        StdString* protocolType;
        StdString* fpsCert;
    } keyCall{symbols.get_persistent_key, &out->key, fhInstance(), &adamString,
              &keyUri, &keyFormat, &keyFormatVer, &serverUri, &protocolType, &fpsCert};
    bool keyGuardedOk = crash_probe_call_guarded(
        [](void* raw) {
            auto* c = static_cast<GetPersistentKeyCall*>(raw);
            c->fn(c->outKey, c->fh, c->adam, c->adam, c->keyUri, c->keyFormat,
                  c->keyFormatVer, c->serverUri, c->protocolType, c->fpsCert);
        },
        &keyCall);
    if (!keyGuardedOk || !out->key.obj) {
        if (!keyGuardedOk) out->key = {};
        return false;
    }

    struct DecryptContextCall {
        DecryptContext fn;
        SharedPtr* outOwner;
        void* fh;
        void* keyObj;
    } ctxCall{symbols.decrypt_context, &out->owner, fhInstance(), out->key.obj};
    bool ctxGuardedOk = crash_probe_call_guarded(
        [](void* raw) {
            auto* c = static_cast<DecryptContextCall*>(raw);
            c->fn(c->outOwner, c->fh, c->keyObj);
        },
        &ctxCall);
    if (!ctxGuardedOk || !out->owner.obj) {
        if (!ctxGuardedOk) out->owner = {};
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

/* The prefetch lane is opened through its dedicated owner every time it is
 * not already valid.  It must never enter the lane LRU: Apple keeps the
 * prefetch PContext in a process-global owner that resetAllContexts() clears,
 * so a cached copy would outlive the context it points at (the Windows soak
 * produced exactly that: correct plaintext until the first prefetch /key,
 * wrong plaintext afterwards).  Opening again is free while the global context
 * is valid and is the correct rebuild when it is not. */
void* openPrefetchLocked() {
    if (prefetch.kd) return prefetch.kd;
    Entry entry;
    entry.adam = prefetchAdam;
    entry.uri = prefetchUri;
    if (!acquireLocked(prefetchAdam, prefetchUri, &entry)) return nullptr;
    if (!entry.kd) return nullptr;
    prefetch = std::move(entry);
    return prefetch.kd;
}

void* openCachedLocked(const char* adam, const char* uri) {
    if (native_lite::isPrefetchLane(adam)) return openPrefetchLocked();

    if (Entry* hit = lanes->find(adam, uri)) return hit->kd;

    if (lanes->needsEviction()) {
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
    void* kd = entry.kd;
    if (!lanes->insert(adam, uri, std::move(entry))) return nullptr;
    return kd;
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

bool native_key_contexts_init(void* library, uintptr_t base, const char* runtime_dir) {
    std::lock_guard<std::mutex> lock(fpMutex);
    if (initialized) {
        if (!gKdHookInstalled) installKdPersistGotHook(library, runtime_dir);
        return true;
    }
    if (!library || !base) return false;

    guestLibrary = library;
    wrapperBase = base;
    if (!lanes) lanes.reset(new native_lite::LaneCache<Entry>(lruLimit()));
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
    if (initialized) {
        installKdPersistGotHook(library, runtime_dir);
    }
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
    struct NfcCall {
        NfcDecrypt fn;
        void* nfcContext;
        unsigned char* data;
        size_t size;
    } nfcCall{symbols.nfc, nfcContext, data, size};
    if (!crash_probe_call_guarded(
            [](void* raw) {
                auto* c = static_cast<NfcCall*>(raw);
                c->fn(c->nfcContext, 5, c->data, c->data, c->size);
            },
            &nfcCall)) {
        return -1;
    }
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
    return lanes ? lanes->generation() : 0;
}

unsigned long long native_key_contexts_lease_epoch() {
    return leaseEpoch.load(std::memory_order_acquire);
}

int native_key_contexts_count() {
    std::lock_guard<std::mutex> lock(fpMutex);
    return lanes ? static_cast<int>(lanes->size()) : 0;
}

int native_key_contexts_prefetch_cached() {
    std::lock_guard<std::mutex> lock(fpMutex);
    return prefetch.kd ? 1 : 0;
}

bool native_key_context_acquire_fresh(const char* adam, const char* uri,
                                      NativeFreshKeyContext* out) {
    if (!out) return false;
    std::lock_guard<std::mutex> lock(fpMutex);
    if (native_lite::isPrefetchLane(adam)) {
        /* The capture probe needs its own owner for the content key; drop the
         * shared prefetch slot (and every cached lane, which the capture's
         * release would reset anyway) before taking that owner. */
        resetLocked(false, false);
    }
    Entry entry;
    const uint64_t kdSeq = kdCaptureSeq();
    if (!acquireLocked(adam, uri, &entry, true)) return false;
    const char* keyData = androidStringData(reinterpret_cast<const StdString*>(entry.key.obj));
    const std::string resolvedKey = resolveContentKey(kdSeq, keyData);
    out->kd_context = entry.kd;
    out->content_key = !resolvedKey.empty() ? strdup(resolvedKey.c_str()) : nullptr;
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

bool native_key_context_with_fresh(const char* adam, const char* uri,
                                   void (*fn)(void* kd_context, void* user),
                                   void* user,
                                   std::string* out_content_key) {
    if (!adam || !uri || !fn || !initialized) return false;
    if (out_content_key) out_content_key->clear();
    std::lock_guard<std::mutex> lock(fpMutex);
    if (native_lite::isPrefetchLane(adam)) {
        resetLocked(false, false);
    }
    Entry entry;
    const uint64_t kdSeq = kdCaptureSeq();
    if (!acquireLocked(adam, uri, &entry, true)) return false;
    const char* keyData = androidStringData(reinterpret_cast<const StdString*>(entry.key.obj));
    void* kd = entry.kd;
    const std::string resolvedKey = resolveContentKey(kdSeq, keyData);
    bool hasKey = (!resolvedKey.empty() && kd != nullptr);
    if (out_content_key && hasKey) {
        *out_content_key = resolvedKey;
    }
    releasePContext(&entry.owner);
    releasePersistentKey(&entry.key);
    if (hasKey) {
        fn(kd, user);
    }
    resetLocked(false, false);
    return hasKey;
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
