// urlrequest_probe_harness.cpp — controlled URLRequest isolation probe.
// Initializes only the request context (not the token refresh path), then runs
// one caller-selected HTTP request and reports status/byte counts/hash only.
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <dlfcn.h>
#include <fstream>
#include <string>
#include <unistd.h>
#include <chrono>
#include <atomic>
#include <pthread.h>
#include <thread>

#include "third_party/adam-drm/native/drm_lib.h"
#include "absolute_path.h"

struct shared_ptr { void *obj; void *ctrl_blk; };
union std_string {
    struct { uint8_t mark; char str[23]; };
    struct { size_t cap; size_t size; const char *data; };
};

static union std_string new_std_string(const char *s) {
    size_t n = strlen(s);
    union std_string str = {};
    if (n <= 22) {
        str.mark = (uint8_t)(n << 1);
        memcpy(str.str, s, n);
        str.str[n] = '\0';
    } else {
        str.cap = ((n + 1) & ~(size_t)1) | (size_t)1;
        str.size = n;
        str.data = s;
    }
    return str;
}

static std::string read_trimmed(const std::string &path) {
    std::ifstream f(path);
    if (!f) return "";
    std::string s((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ' || s.back() == '\t')) s.pop_back();
    return s;
}

static void *sym(void *lib, const char *name) {
    void *p = dlsym(lib, name);
    if (!p) fprintf(stderr, "missing symbol %s\n", name);
    return p;
}

typedef int (*backend_init_fn)(const char *, const char *, const char *);
typedef int (*prepare_fn)(const drm_lib_config_t *);
typedef void (*msg_ctor_fn)(void *, union std_string *, union std_string *);
typedef void (*set_header_fn)(void *, union std_string *, union std_string *);
typedef void (*set_body_fn)(void *, char *, unsigned long);
typedef void (*req_ctor_fn)(void *, struct shared_ptr *, struct shared_ptr *);
typedef void (*run_fn)(void *);
typedef struct shared_ptr *(*err_fn)(void *);
typedef struct shared_ptr *(*resp_fn)(void *);
typedef struct shared_ptr *(*underlying_fn)(void *);
typedef char *(*bytes_fn)(void *);
typedef size_t (*len_fn)(void *);
typedef void (*lease_ctor_fn)(void *, void *, void *);
typedef void (*lease_flag_fn)(void *, uint8_t *);
typedef char *(*guid_fn)(void);
typedef char *(*devtoken_fn)(struct shared_ptr);
typedef void (*set_req_param_fn)(void *, union std_string *, union std_string *);


struct curl_mem { unsigned char *p; size_t n; };
static size_t curl_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
    size_t add = size * nmemb;
    struct curl_mem *m = (struct curl_mem *)userdata;
    unsigned char *np = (unsigned char *)realloc(m->p, m->n + add + 1);
    if (!np) return 0;
    m->p = np;
    memcpy(m->p + m->n, ptr, add);
    m->n += add;
    m->p[m->n] = 0;
    return add;
}

typedef void *(*aml_dlopen_fn)(const char *, int);
typedef void *(*aml_dlsym_fn)(void *, const char *);
typedef void *(*curl_init_fn)(void);
typedef int (*curl_setopt_variadic_fn)(void *, int, ...);
typedef int (*curl_perform_fn)(void *);
typedef void (*curl_cleanup_fn)(void *);
typedef void *(*curl_slist_append_fn)(void *, const char *);
typedef int (*curl_getinfo_fn)(void *, int, ...);

static int direct_guest_curl_post(void *lib, const char *url, const char *body, struct curl_mem *out) {
    auto adl = (aml_dlopen_fn)sym(lib, "aml_android_dlopen");
    auto ads = (aml_dlsym_fn)sym(lib, "aml_android_dlsym");
    if (!adl || !ads) return 90;
    void *hcurl = adl("libcurl.so", 0x102);
    if (!hcurl) hcurl = adl("/system/lib64/libcurl.so", 0x102);
    fprintf(stderr, "probe guest libcurl handle=%p\n", hcurl);
    if (!hcurl) return 91;
    auto init = (curl_init_fn)ads(hcurl, "curl_easy_init");
    auto setopt = (curl_setopt_variadic_fn)ads(hcurl, "curl_easy_setopt");
    auto perform = (curl_perform_fn)ads(hcurl, "curl_easy_perform");
    auto cleanup = (curl_cleanup_fn)ads(hcurl, "curl_easy_cleanup");
    auto getinfo = (curl_getinfo_fn)ads(hcurl, "curl_easy_getinfo");
    auto slappend = (curl_slist_append_fn)ads(hcurl, "curl_slist_append");
    fprintf(stderr, "probe curl syms init=%p setopt=%p perform=%p\n", (void*)init, (void*)setopt, (void*)perform);
    if (!init || !setopt || !perform) return 92;
    void *curl = init();
    if (!curl) return 93;
    void *headers = nullptr;
    if (slappend) {
        headers = slappend(headers, "Content-Type: application/json; charset=UTF-8");
        headers = slappend(headers, "Expect:");
        headers = slappend(headers, "X-Apple-Requesting-Bundle-Id: com.apple.android.music");
        headers = slappend(headers, "X-Apple-Requesting-Bundle-Version: Music/4.9 Android/10 model/Samsung S9 build/7663313 (dt:66)");
    }
    setopt(curl, 10002, url);                 /* URL */
    setopt(curl, 47, 1L);                     /* POST */
    setopt(curl, 10015, body);                /* POSTFIELDS */
    setopt(curl, 60, (long)strlen(body));     /* POSTFIELDSIZE */
    setopt(curl, 20011, (void *)curl_write_cb);
    setopt(curl, 10001, out);
    setopt(curl, 43, 1L);                     /* VERBOSE */
    setopt(curl, 52, 1L);                     /* FOLLOWLOCATION */
    setopt(curl, 155, 10000L);                /* TIMEOUT_MS */
    setopt(curl, 64, 0L);                     /* SSL_VERIFYPEER */
    setopt(curl, 81, 0L);                     /* SSL_VERIFYHOST */
    if (headers) setopt(curl, 10023, headers);
    fprintf(stderr, "probe direct curl perform start\n");
    long long startms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
    int rc = perform(curl);
    long long elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count() - startms;
    long code = -1;
    if (getinfo) getinfo(curl, 2097154, &code);
    fprintf(stderr, "probe direct curl perform rc=%d bytes=%zu code=%ld elapsed_ms=%lld\n", rc, out->n, code, elapsed);
    if (cleanup) cleanup(curl);
    return rc;
}

/* Lease-thread experiments (phase 5): the server runs the whole guest init on a
 * detached helper thread, while this harness ran it on the main thread and did
 * *not* hang.  Run the same requestLease either on the main thread or on a
 * spawned host thread and report whether it ever returns. */
struct lease_call {
    lease_ctor_fn ctor;
    lease_flag_fn refresh;
    lease_flag_fn request;
    uint8_t *mgr;
    uint8_t *endcb;
    uint8_t *pberr;
};

static std::atomic<int> g_lease_returned{0};
static long long steady_ms(void) {
    return (long long)std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
}
static void lease_call_run(const struct lease_call &c, const char *where) {
    long long t0 = steady_ms();
    fprintf(stderr, "probe lease ctor on %s\n", where);
    c.ctor(c.mgr, c.endcb, c.pberr);
    uint8_t autom = 1;
    c.refresh(c.mgr, &autom);
    fprintf(stderr, "probe lease requestLease on %s at +%lld ms\n", where, steady_ms() - t0);
    c.request(c.mgr, &autom);
    fprintf(stderr, "probe lease requestLease RETURNED on %s at +%lld ms\n", where, steady_ms() - t0);
    g_lease_returned = 1;
}

static uint64_t fnv1a(const unsigned char *p, size_t n) {
    uint64_t h = 1469598103934665603ULL;
    for (size_t i = 0; i < n; i++) { h ^= p[i]; h *= 1099511628211ULL; }
    return h;
}

int main(int argc, char **argv) {
    if (argc < 5 || argc > 6) {
        fprintf(stderr, "usage: %s RUNTIME_DIR SESSION_DIR METHOD URL [body|-]\n", argv[0]);
        return 2;
    }
    std::string runtime = absolute_dir(argv[1]), session = absolute_dir(argv[2]);
    const char *method = argv[3], *url = argv[4];
    const char *body = argc == 6 ? argv[5] : nullptr;
    if (body && strcmp(body, "-") == 0) body = "";
    std::string exact_body_storage;

    std::string lib64 = runtime + "/rootfs/system/lib64";
    std::string linker = runtime + "/hybris-linker";
    std::string core = runtime + "/libhybris-core.so";
    std::string client = runtime + (getenv("PROBE_DEBUG_LIB") ? "/libdrm_client_debug.so" : "/libdrm_client.so");
    void *lib = dlopen(client.c_str(), RTLD_NOW | RTLD_LOCAL);
    if (!lib) { fprintf(stderr, "dlopen client failed: %s\n", dlerror()); return 1; }

    auto backend = (backend_init_fn)sym(lib, "hybris_backend_init");
    auto prepare = (prepare_fn)sym(lib, "drm_lib_prepare");
    auto msg_ctor = (msg_ctor_fn)sym(lib, "_ZN13mediaplatform11HTTPMessageC2ENSt6__ndk112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEES7_");
    auto set_header = (set_header_fn)sym(lib, "_ZN13mediaplatform11HTTPMessage9setHeaderERKNSt6__ndk112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEES9_");
    auto set_body = (set_body_fn)sym(lib, "_ZN13mediaplatform11HTTPMessage11setBodyDataEPcm");
    auto req_ctor = (req_ctor_fn)sym(lib, "_ZN17storeservicescore10URLRequestC2ERKNSt6__ndk110shared_ptrIN13mediaplatform11HTTPMessageEEERKNS2_INS_14RequestContextEEE");
    auto run = (run_fn)sym(lib, "_ZN17storeservicescore10URLRequest3runEv");
    auto errfn = (err_fn)sym(lib, "_ZNK17storeservicescore10URLRequest5errorEv");
    auto respfn = (resp_fn)sym(lib, "_ZNK17storeservicescore10URLRequest8responseEv");
    auto underlying = (underlying_fn)sym(lib, "_ZNK17storeservicescore11URLResponse18underlyingResponseEv");
    auto bytes = (bytes_fn)sym(lib, "_ZNK13mediaplatform4Data5bytesEv");
    auto length = (len_fn)sym(lib, "_ZNK13mediaplatform4Data6lengthEv");
    auto vt = (void **)sym(lib, "_ZTVNSt6__ndk120__shared_ptr_emplaceIN13mediaplatform11HTTPMessageENS_9allocatorIS2_EEEE");
    auto reqCtx = (struct shared_ptr *)sym(lib, "reqCtx");
    auto lease_ctor = (lease_ctor_fn)sym(lib, "_ZN22SVPlaybackLeaseManagerC2ERKNSt6__ndk18functionIFvRKiEEERKNS1_IFvRKNS0_10shared_ptrIN17storeservicescore19StoreErrorConditionEEEEEE");
    auto lease_refresh = (lease_flag_fn)sym(lib, "_ZN22SVPlaybackLeaseManager25refreshLeaseAutomaticallyERKb");
    auto lease_request = (lease_flag_fn)sym(lib, "_ZN22SVPlaybackLeaseManager12requestLeaseERKb");
    auto leaseMgr = (uint8_t *)sym(lib, "leaseMgr");
    auto endcb = (uint8_t *)sym(lib, "endLeaseCallback");
    auto pberr = (uint8_t *)sym(lib, "pbErrCallback");
    if (!backend || !prepare || !msg_ctor || !set_header || !set_body || !req_ctor || !run || !errfn || !respfn || !underlying || !bytes || !length || !vt || !reqCtx) return 1;

    typedef void (*install_hooks_fn)(void);
    auto install_hooks = (install_hooks_fn)dlsym(lib, "install_hooks");
    if (install_hooks) { install_hooks(); fprintf(stderr, "probe debug hooks installed\n"); }
    int rc = backend(linker.c_str(), lib64.c_str(), core.c_str());
    if (rc) { fprintf(stderr, "backend init failed rc=%d\n", rc); return 1; }
    std::string android_id = read_trimmed(session + "/ANDROID_ID");
    if (android_id.empty()) { fprintf(stderr, "session has no ANDROID_ID\n"); return 2; }
    std::string device = "Music/5.0.2/Android/10/Pixel 8/7663314/en-US/en-US/" + android_id;
    drm_lib_config_t cfg = {};
    cfg.base_dir = session.c_str();
    cfg.lib64_dir = lib64.c_str();
    cfg.device_info = device.c_str();
    rc = prepare(&cfg);
    if (rc) { fprintf(stderr, "prepare failed rc=%d\n", rc); return 1; }
    fprintf(stderr, "prepare ok reqCtx=%p\n", reqCtx->obj);
    if (getenv("PROBE_LEASE") && lease_ctor && lease_refresh && lease_request && leaseMgr && endcb && pberr) {
        struct lease_call lc = {lease_ctor, lease_refresh, lease_request, leaseMgr, endcb, pberr};
        if (getenv("PROBE_LEASE_THREAD")) {
            int wait_ms = getenv("PROBE_LEASE_WAIT_MS") ? atoi(getenv("PROBE_LEASE_WAIT_MS")) : 40000;
            std::thread t([lc]() { lease_call_run(lc, "spawned-thread"); });
            t.detach();
            long long deadline = steady_ms() + wait_ms;
            while (!g_lease_returned && steady_ms() < deadline) usleep(20000);
            fprintf(stderr, "probe lease thread-mode wait finished returned=%d\n", (int)g_lease_returned);
            if (!g_lease_returned) { fprintf(stderr, "probe lease STUCK in spawned thread\n"); fflush(stderr); _exit(3); }
        } else {
            lease_call_run(lc, "main-thread");
        }
        fprintf(stderr, "probe lease done\n");
    }
    if (getenv("PROBE_LEASE_ONLY")) {
        fprintf(stderr, "probe lease-only, skipping request\n");
        printf("lease_only returned=%d\n", (int)g_lease_returned);
        fflush(stdout); fflush(stderr);
        _exit(0);
    }

    uint8_t *ctrl = (uint8_t *)calloc(1, 512);
    if (!ctrl) return 1;
    *(void **)ctrl = vt + 2;
    *(size_t *)(ctrl + 8) = 1;
    *(size_t *)(ctrl + 16) = 1;
    struct shared_ptr msg = {.obj = ctrl + 32, .ctrl_blk = ctrl};
    if (getenv("PROBE_PREFLIGHT_GET")) {
        auto get_dev_fn = (devtoken_fn)sym(lib, "get_dev_token");
        if (get_dev_fn) {
            char *dt = get_dev_fn(*reqCtx);
            fprintf(stderr, "probe preflight dev token %s\n", dt ? "yes" : "no");
            if (dt) free(dt);
        }
    }
    if (getenv("PROBE_PREFLIGHT_PLAIN")) {
        uint8_t *c2 = (uint8_t *)calloc(1, 512);
        *(void **)c2 = vt + 2;
        *(size_t *)(c2 + 8) = 1;
        *(size_t *)(c2 + 16) = 1;
        struct shared_ptr m2 = {.obj = c2 + 32, .ctrl_blk = c2};
        union std_string u2 = new_std_string(getenv("PROBE_PREFLIGHT_URL") ? getenv("PROBE_PREFLIGHT_URL") : (getenv("PROBE_PREFLIGHT_QUERY") ? "https://sf-api-token-service.itunes.apple.com/apiToken?clientId=musicAndroid&version=1" : "https://sf-api-token-service.itunes.apple.com/apiToken"));
        union std_string me2 = new_std_string("GET");
        msg_ctor(m2.obj, &u2, &me2);
        uint8_t *r2 = (uint8_t *)calloc(1, 2048);
        req_ctor(r2, &m2, reqCtx);
        if (getenv("PROBE_PREFLIGHT_PARAMS")) {
            auto setparam = (set_req_param_fn)sym(lib, "_ZN17storeservicescore10URLRequest19setRequestParameterERKNSt6__ndk112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEES9_");
            union std_string k1 = new_std_string(getenv("PROBE_DUMMY_PARAMS") ? "foo" : "clientId"), v1 = new_std_string(getenv("PROBE_DUMMY_PARAMS") ? "bar" : "musicAndroid");
            union std_string k2 = new_std_string("version"), v2 = new_std_string("1");
            if (setparam) { setparam(r2, &k1, &v1); setparam(r2, &k2, &v2); }
        }
        run(r2);
        fprintf(stderr, "probe plain preflight returned\n");
        if (getenv("PROBE_PREFLIGHT_DESTROY")) {
            auto adl = (aml_dlopen_fn)sym(lib, "aml_android_dlopen");
            auto ads = (aml_dlsym_fn)sym(lib, "aml_android_dlsym");
            void *hssc = adl ? adl("libstoreservicescore.so", 0x102) : nullptr;
            auto dtor = hssc && ads ? (void (*)(void *))ads(hssc, "_ZN17storeservicescore10URLRequestD2Ev") : nullptr;
            fprintf(stderr, "probe preflight dtor=%p\n", (void *)dtor);
            if (dtor) dtor(r2);
        }
        if (getenv("PROBE_PREFLIGHT_INSPECT")) {
            struct shared_ptr *e2 = errfn(r2);
            struct shared_ptr *ur2 = respfn(r2);
            struct shared_ptr *rs2 = ur2 && ur2->obj ? underlying(ur2->obj) : nullptr;
            void *d2 = rs2 && rs2->obj ? *(void **)((char *)rs2->obj + 48) : nullptr;
            size_t n2 = d2 ? length(d2) : 0;
            fprintf(stderr, "probe plain inspect err=%s len=%zu\n", e2 && e2->obj ? "yes" : "no", n2);
            if (d2 && n2 && n2 < 1200) {
                const unsigned char *bb = (const unsigned char *)bytes(d2);
                std::string js((const char *)bb, n2);
                fprintf(stderr, "probe plain json shape:");
                for (size_t pos = 0; pos + 2 < js.size(); pos++) {
                    if (js[pos] != '\"') continue;
                    size_t end = js.find('\"', pos + 1);
                    if (end == std::string::npos || end + 1 >= js.size() || js[end + 1] != ':') continue;
                    std::string key = js.substr(pos + 1, end - pos - 1);
                    size_t vend = js.find_first_of(",}", end + 2);
                    size_t vlen = vend == std::string::npos ? 0 : vend - (end + 2);
                    fprintf(stderr, " %s(vlen~%zu)", key.c_str(), vlen);
                }
                fprintf(stderr, "\n");
            }
        }
    }
    union std_string us = new_std_string(url);
    union std_string ms = new_std_string(method);
    msg_ctor(msg.obj, &us, &ms);
    int exact_create = getenv("PROBE_REAL_CREATE") != nullptr;
    if (exact_create) {
        auto get_guid_fn = (guid_fn)sym(lib, "get_guid");
        auto get_dev_fn = (devtoken_fn)sym(lib, "get_dev_token");
        if (!get_guid_fn || !get_dev_fn) return 1;
        char *guid = get_guid_fn();
        if (guid) {
            size_t gl = strlen(guid);
            int printable = 1, hexlike = 1;
            for (size_t gi = 0; gi < gl; gi++) {
                unsigned char ch = (unsigned char)guid[gi];
                if (ch < 32 || ch > 126) printable = 0;
                if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F') || ch == '-')) hexlike = 0;
            }
            fprintf(stderr, "probe guid len=%zu printable=%d hexlike=%d\n", gl, printable, hexlike);
        }
        char *fresh_dev = get_dev_fn(*reqCtx);
        fprintf(stderr, "probe fresh dev token %s\n", fresh_dev ? "yes" : "no");
        std::string assertion = fresh_dev ? fresh_dev : "";
        if (fresh_dev) free(fresh_dev);
        long long now = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        exact_body_storage = std::string("{\"guid\":\"") + (guid ? guid : "") +
            "\",\"assertion\":\"" + assertion +
            "\",\"tcc-acceptance-date\":\"" + std::to_string(now) + "\"}";
        if (guid) free(guid);
        body = exact_body_storage.c_str();
    }
    if (body) {
        union std_string hn = new_std_string("Content-Type");
        union std_string hv = new_std_string("application/json; charset=UTF-8");
        set_header(msg.obj, &hn, &hv);
        if (exact_create) {
            union std_string eh = new_std_string("Expect");
            union std_string ev = new_std_string("");
            set_header(msg.obj, &eh, &ev);
            union std_string bh = new_std_string("X-Apple-Requesting-Bundle-Id");
            union std_string bv = new_std_string("com.apple.android.music");
            set_header(msg.obj, &bh, &bv);
            union std_string vh = new_std_string("X-Apple-Requesting-Bundle-Version");
            union std_string vv = new_std_string("Music/4.9 Android/10 model/Samsung S9 build/7663313 (dt:66)");
            set_header(msg.obj, &vh, &vv);
            if (getenv("PROBE_STOREFRONT_HEADER")) {
                union std_string sh = new_std_string("X-Apple-Store-Front");
                std::string sfstore = read_trimmed(session + "/STOREFRONT_ID");
                union std_string sv = new_std_string(sfstore.c_str());
                set_header(msg.obj, &sh, &sv);
            }
        }
        set_body(msg.obj, (char *)body, strlen(body));
    }

    if (getenv("PROBE_DIRECT_CURL")) {
        struct curl_mem mem = {};
        int crc = direct_guest_curl_post(lib, url, body ? body : "", &mem);
        printf("direct_curl rc=%d response_bytes=%zu response_fnv=%016llx\n", crc, mem.n,
               mem.p && mem.n ? (unsigned long long)fnv1a(mem.p, mem.n) : 0ULL);
        fflush(stdout); fflush(stderr);
        _exit(crc == 0 ? 0 : 1);
    }

    uint8_t *req = (uint8_t *)calloc(1, 2048);
    if (!req) return 1;
    req_ctor(req, &msg, reqCtx);
    fprintf(stderr, "probe start method=%s body_len=%zu\n", method, body ? strlen(body) : 0);
    run(req);
    fprintf(stderr, "probe run returned\n");

    struct shared_ptr *err = errfn(req);
    printf("run_returned error_obj=%s", err && err->obj ? "yes" : "no");
    if (!err || !err->obj) {
        struct shared_ptr *urlresp = respfn(req);
        if (urlresp && urlresp->obj) {
            struct shared_ptr *resp = underlying(urlresp->obj);
            if (resp && resp->obj) {
                void *data = *(void **)((char *)resp->obj + 48);
                if (data) {
                    size_t n = length(data);
                    const unsigned char *b = (const unsigned char *)bytes(data);
                    printf(" response_bytes=%zu response_fnv=%016llx", n,
                           b && n ? (unsigned long long)fnv1a(b, n) : 0ULL);
                    if (b && n && n < 100) {
                        printf(" small_response=");
                        for (size_t ii = 0; ii < n; ii++) {
                            unsigned char ch = b[ii];
                            putchar((ch >= 32 && ch <= 126) ? ch : '.');
                        }
                    }
                } else printf(" no_response_data");
            } else printf(" no_underlying");
        } else printf(" no_response");
    }
    printf("\n");
    fflush(stdout);
    fflush(stderr);
    _exit(0);
}
