// m3u8_url_harness.cpp — credentialless research harness that asks the native
// Apple libraries for one track's signed HLS URL.  The URL is sensitive and is
// written only to a caller-selected 0600 file; stdout carries no URL.
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <string>
#include <sys/stat.h>
#ifdef _WIN32
#include <io.h>
#else
#include <unistd.h>
#endif

#include "../common/adam_id.hpp"
#include "platform_dl.h"

typedef int (*backend_init_fn)(const char *, const char *, const char *);
typedef int (*fairplay_init_fn)(const char *, const char *, const char *,
                                const char *, const char *, void *, void *);
typedef char *(*get_m3u8_fn)(uint64_t);

static std::string read_trimmed(const std::string &path) {
    std::ifstream f(path);
    if (!f) return "";
    std::string s((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ')) s.pop_back();
    return s;
}

static void *sym(void *lib, const char *name) {
    void *p = platform_dlsym(lib, name);
    if (!p) fprintf(stderr, "missing symbol %s\n", name);
    return p;
}

int main(int argc, char **argv) {
    if (argc != 5) {
        fprintf(stderr, "usage: %s RUNTIME_DIR SESSION_DIR ADAM_ID OUT_URL_FILE\n", argv[0]);
        return 2;
    }
    std::string runtime = argv[1], session = argv[2], outpath = argv[4];
    uint64_t adam = 0;
    if (!native_lite::parse_adam_id(argv[3], &adam)) {
        fprintf(stderr, "invalid adamId: %s\n", argv[3]);
        return 2;
    }
    std::string lib64 = runtime + "/rootfs/system/lib64";
    std::string linker = runtime + "/hybris-linker";
    std::string core = runtime + "/" + PLATFORM_CORE_LIBRARY;
    std::string client = runtime + "/" + PLATFORM_CLIENT_LIBRARY;

    void *lib = platform_dlopen(client.c_str());
    if (!lib) { fprintf(stderr, "load client failed: %s\n", platform_dlerror()); return 1; }
    auto backend = (backend_init_fn)sym(lib, "hybris_backend_init");
    auto fairplay = (fairplay_init_fn)sym(lib, "hybris_fairplay_init");
    auto get_m3u8 = (get_m3u8_fn)sym(lib, "drm_lib_get_m3u8");
    if (!backend || !fairplay || !get_m3u8) return 1;

    int rc = backend(linker.c_str(), lib64.c_str(), core.c_str());
    if (rc) { fprintf(stderr, "backend init failed rc=%d\n", rc); return 1; }
    fprintf(stderr, "backend init ok\n");

    std::string android_id = read_trimmed(session + "/ANDROID_ID");
    if (android_id.empty()) { fprintf(stderr, "session has no ANDROID_ID\n"); return 2; }
    std::string device = "Music/5.0.2/Android/10/Pixel 8/7663314/en-US/en-US/" + android_id;
    rc = fairplay(session.c_str(), device.c_str(), lib64.c_str(), nullptr, nullptr, nullptr, nullptr);
    if (rc) { fprintf(stderr, "fairplay init failed rc=%d\n", rc); return 1; }
    fprintf(stderr, "fairplay init ok\n");

    char *url = get_m3u8(adam);
    if (!url) { fprintf(stderr, "m3u8 request failed\n"); return 1; }
    size_t len = strlen(url);
#ifdef _WIN32
    int fd = _open(outpath.c_str(), _O_WRONLY | _O_CREAT | _O_TRUNC | _O_BINARY, _S_IREAD | _S_IWRITE);
#else
    int fd = open(outpath.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
#endif
    if (fd < 0) { perror("open output"); free(url); return 1; }
#ifdef _WIN32
    int written = _write(fd, url, (unsigned int)len);
    _close(fd);
#else
    ssize_t written = write(fd, url, len);
    close(fd);
    chmod(outpath.c_str(), 0600);
#endif
    free(url);
    if (written != (int)len) { fprintf(stderr, "short output write\n"); return 1; }
    printf("ok url_bytes=%zu\n", len);
    /* The guest runtime has no clean shutdown API and leaves service threads
     * alive; this one-shot harness must not wait for them. */
    fflush(stdout);
    fflush(stderr);
    _exit(0);
}
