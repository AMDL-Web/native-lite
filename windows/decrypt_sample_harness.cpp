// decrypt_sample_harness.cpp — credentialless one-shot harness for the native
// FairPlay per-sample decrypt path (drm_lib_open_kd_ctx + drm_lib_decrypt).
//
// It exists to separate two questions the HTTP server cannot answer on its own:
// whether the native decryptor reproduces the media plaintext at all, and
// whether running it on a worker thread (the server runs every guest call on a
// bounded worker) changes the result.  This harness runs the guest call on the
// process main thread, which owns the large committed stack.
//
// Secret material never reaches stdout: the ciphertext and plaintext are files
// in a caller-chosen private directory, and stdout carries sizes and hashes.
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <fstream>
#include <string>
#include <vector>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#include <sys/stat.h>
#else
#include <unistd.h>
#endif

#include "platform_dl.h"
#include "third_party/adam-drm/native/drm_lib.h"

typedef int (*backend_init_fn)(const char *, const char *, const char *);
typedef int (*drm_init_fn)(const drm_lib_config_t *);
typedef void *(*open_kd_ctx_fn)(const char *, const char *);
typedef int (*decrypt_fn)(void *, uint8_t *, uint32_t);

static std::string read_trimmed(const std::string &path) {
    std::ifstream f(path);
    if (!f) return "";
    std::string s((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ')) s.pop_back();
    return s;
}

static std::vector<uint8_t> read_file(const std::string &path) {
    std::ifstream f(path, std::ios::binary);
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}

static bool write_file(const std::string &path, const uint8_t *data, size_t len) {
#ifdef _WIN32
    int fd = _open(path.c_str(), _O_WRONLY | _O_CREAT | _O_TRUNC | _O_BINARY, _S_IREAD | _S_IWRITE);
    if (fd < 0) return false;
    int written = _write(fd, data, (unsigned int)len);
    _close(fd);
    return written == (int)len;
#else
    FILE *f = fopen(path.c_str(), "wb");
    if (!f) return false;
    size_t written = fwrite(data, 1, len, f);
    fclose(f);
    return written == len;
#endif
}

int main(int argc, char **argv) {
    if (argc != 7) {
        fprintf(stderr, "usage: %s RUNTIME_DIR SESSION_DIR ADAM_ID KEY_URI CT_FILE PT_FILE\n", argv[0]);
        return 2;
    }
    std::string runtime = argv[1], session = argv[2], adam = argv[3], uri = argv[4];
    std::string ct_path = argv[5], pt_path = argv[6];
    std::string lib64 = runtime + "/rootfs/system/lib64";
    std::string linker = runtime + "/hybris-linker";
    std::string core = runtime + "/" + PLATFORM_CORE_LIBRARY;
    std::string client = runtime + "/" + PLATFORM_CLIENT_LIBRARY;

    std::vector<uint8_t> sample = read_file(ct_path);
    if (sample.empty()) { fprintf(stderr, "empty ciphertext input\n"); return 2; }
    size_t aligned = sample.size() & ~size_t(15);
    if (!aligned) { fprintf(stderr, "ciphertext shorter than one block\n"); return 2; }

    void *lib = platform_dlopen(client.c_str());
    if (!lib) { fprintf(stderr, "load client failed: %s\n", platform_dlerror()); return 1; }
    auto backend = (backend_init_fn)platform_dlsym(lib, "hybris_backend_init");
    auto drm_init = (drm_init_fn)platform_dlsym(lib, "drm_lib_init");
    auto open_kd = (open_kd_ctx_fn)platform_dlsym(lib, "drm_lib_open_kd_ctx");
    auto decrypt = (decrypt_fn)platform_dlsym(lib, "drm_lib_decrypt");
    if (!backend || !drm_init || !open_kd || !decrypt) { fprintf(stderr, "missing symbols\n"); return 1; }

    if (backend(linker.c_str(), lib64.c_str(), core.c_str())) { fprintf(stderr, "backend init failed\n"); return 1; }
    std::string android_id = read_trimmed(session + "/ANDROID_ID");
    if (android_id.empty()) { fprintf(stderr, "session has no ANDROID_ID\n"); return 2; }
    std::string device = "Music/5.0.2/Android/10/Pixel 8/7663314/en-US/en-US/" + android_id;
    /* Use the full DRM init the server uses: a bare fairplay init has no
     * account tokens or playback lease, so getPersistentKey fails with
     * "Invalid CKC" even though the session is valid. */
    drm_lib_config_t cfg = {};
    cfg.base_dir = session.c_str();
    cfg.lib64_dir = lib64.c_str();
    cfg.device_info = device.c_str();
    if (drm_init(&cfg) != 0) { fprintf(stderr, "drm init failed\n"); return 1; }
    void *kd = open_kd(adam.c_str(), uri.c_str());
    if (!kd) { fprintf(stderr, "open_kd_ctx failed\n"); return 1; }
    std::vector<uint8_t> buf(sample.begin(), sample.begin() + aligned);
    int rc = decrypt(kd, buf.data(), (uint32_t)aligned);
    if (rc) { fprintf(stderr, "decrypt failed rc=%d\n", rc); return 1; }
    if (!write_file(pt_path, buf.data(), buf.size())) { fprintf(stderr, "plaintext write failed\n"); return 1; }
    printf("ok aligned=%zu input_total=%zu\n", aligned, sample.size());
    fflush(stdout);
    fflush(stderr);
    /* The guest runtime has no clean shutdown API and leaves service threads
     * alive; a one-shot harness must not wait for them. */
    _exit(0);
}
