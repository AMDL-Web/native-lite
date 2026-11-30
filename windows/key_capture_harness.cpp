// key_capture_harness.cpp — credentialless research harness for the native
// libdrm_client key-template capture.  Secret key material is written only to
// a caller-selected 0600 file; stdout carries status and sizes, never values.
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <vector>
#ifdef _WIN32
#include <io.h>
#else
#include <unistd.h>
#endif

#include "platform_dl.h"
#include "third_party/adam-drm/native/drm_lib.h"

typedef int (*backend_init_fn)(const char *, const char *, const char *);
typedef int (*fairplay_init_fn)(const char *, const char *, const char *,
                                const char *, const char *, void *, void *);
typedef int (*key_capture_fn)(const char *, const char *, drm_key_capture_t *);
typedef void (*key_capture_free_fn)(drm_key_capture_t *);

static std::string read_trimmed(const std::string &path) {
    std::ifstream f(path);
    if (!f) return "";
    std::string s((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ')) s.pop_back();
    return s;
}

static std::string b64(const uint8_t *data, size_t len) {
    static const char *t = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve((len + 2) / 3 * 4);
    for (size_t i = 0; i < len; i += 3) {
        uint32_t n = uint32_t(data[i]) << 16;
        if (i + 1 < len) n |= uint32_t(data[i + 1]) << 8;
        if (i + 2 < len) n |= data[i + 2];
        out += t[(n >> 18) & 63];
        out += t[(n >> 12) & 63];
        out += (i + 1 < len) ? t[(n >> 6) & 63] : '=';
        out += (i + 2 < len) ? t[n & 63] : '=';
    }
    return out;
}

static std::string json_escape(const std::string &in) {
    std::string out;
    for (unsigned char c : in) {
        if (c == '"' || c == '\\') { out += '\\'; out += char(c); }
        else if (c < 0x20) { char tmp[8]; snprintf(tmp, sizeof(tmp), "\\u%04x", c); out += tmp; }
        else out += char(c);
    }
    return out;
}

static void *sym(void *lib, const char *name) {
    void *p = platform_dlsym(lib, name);
    if (!p) fprintf(stderr, "missing symbol %s\n", name);
    return p;
}

int main(int argc, char **argv) {
    if (argc != 6) {
        fprintf(stderr, "usage: %s RUNTIME_DIR SESSION_DIR ADAM_ID KEY_URI OUT_JSON\n", argv[0]);
        return 2;
    }
    std::string runtime = argv[1], session = argv[2], adam = argv[3], uri = argv[4], outpath = argv[5];
    std::string lib64 = runtime + "/rootfs/system/lib64";
    std::string linker = runtime + "/hybris-linker";
    std::string core = runtime + "/" + PLATFORM_CORE_LIBRARY;
    std::string client = runtime + "/" + PLATFORM_CLIENT_LIBRARY;

    void *lib = platform_dlopen(client.c_str());
    if (!lib) { fprintf(stderr, "load client failed: %s\n", platform_dlerror()); return 1; }
    auto backend = (backend_init_fn)sym(lib, "hybris_backend_init");
    auto fairplay = (fairplay_init_fn)sym(lib, "hybris_fairplay_init");
    auto capture = (key_capture_fn)sym(lib, "drm_lib_get_key_capture");
    auto capture_free = (key_capture_free_fn)sym(lib, "drm_lib_key_capture_free");
    if (!backend || !fairplay || !capture || !capture_free) return 1;

    int rc = backend(linker.c_str(), lib64.c_str(), core.c_str());
    if (rc) { fprintf(stderr, "backend init failed rc=%d\n", rc); return 1; }
    fprintf(stderr, "backend init ok\n");

    std::string android_id = read_trimmed(session + "/ANDROID_ID");
    if (android_id.empty()) { fprintf(stderr, "session has no ANDROID_ID\n"); return 2; }
    std::string device = "Music/5.0.2/Android/10/Pixel 8/7663314/en-US/en-US/" + android_id;
    rc = fairplay(session.c_str(), device.c_str(), lib64.c_str(), nullptr, nullptr, nullptr, nullptr);
    if (rc) { fprintf(stderr, "fairplay init failed rc=%d\n", rc); return 1; }
    fprintf(stderr, "fairplay init ok\n");

    drm_key_capture_t cap;
    rc = capture(adam.c_str(), uri.c_str(), &cap);
    if (rc) { fprintf(stderr, "key capture call failed rc=%d\n", rc); return 1; }
    fprintf(stderr, "key capture call ok has_template=%d content_key_len=%zu\n",
            cap.has_template, cap.content_key ? strlen(cap.content_key) : 0);
    if (!cap.has_template) { capture_free(&cap); return 3; }

    char rcx[32], rax[32], rdx[32], r9[32], rbp[32];
    snprintf(rcx, sizeof(rcx), "0x%llx", (unsigned long long)cap.rcx);
    snprintf(rax, sizeof(rax), "0x%llx", (unsigned long long)cap.rax);
    snprintf(rdx, sizeof(rdx), "0x%llx", (unsigned long long)cap.rdx);
    snprintf(r9, sizeof(r9), "0x%llx", (unsigned long long)cap.r9);
    snprintf(rbp, sizeof(rbp), "0x%llx", (unsigned long long)cap.rbp);

    std::ostringstream json;
    json << "{\"adamId\":\"" << json_escape(adam) << "\","
         << "\"keyUri\":\"" << json_escape(uri) << "\","
         << "\"contentKey\":\"" << json_escape(cap.content_key ? cap.content_key : "") << "\","
         << "\"ctx\":\"" << b64(cap.ctx, sizeof(cap.ctx)) << "\","
         << "\"state\":\"" << b64(cap.state, sizeof(cap.state)) << "\","
         << "\"rcx\":\"" << rcx << "\",\"rax\":\"" << rax << "\",\"rdx\":\"" << rdx
         << "\",\"r9\":\"" << r9 << "\",\"rbp\":\"" << rbp << "\"}";

#ifdef _WIN32
    int fd = _open(outpath.c_str(), _O_WRONLY | _O_CREAT | _O_TRUNC | _O_BINARY, _S_IREAD | _S_IWRITE);
#else
    int fd = open(outpath.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
#endif
    if (fd < 0) { perror("open output"); capture_free(&cap); return 1; }
    std::string body = json.str();
#ifdef _WIN32
    int written = _write(fd, body.data(), (unsigned int)body.size());
    _close(fd);
#else
    ssize_t written = write(fd, body.data(), body.size());
    close(fd);
    chmod(outpath.c_str(), 0600);
#endif
    capture_free(&cap);
    if (written != (int)body.size()) { fprintf(stderr, "short output write\n"); return 1; }
    printf("ok has_template=1 json_bytes=%zu\n", body.size());
    /* The guest runtime has no clean shutdown API and leaves service threads
     * alive; this one-shot harness must not wait for them. */
    fflush(stdout);
    fflush(stderr);
    _exit(0);
}
