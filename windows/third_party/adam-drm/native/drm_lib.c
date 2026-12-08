/*
 * drm_lib.c — in-process C API implementation.
 *
 * Built with -DDRM_LIB_BUILD alongside main.c (which guards int main() with
 * #ifndef DRM_LIB_BUILD).  The result is libdrm-native.so, loaded by the Go
 * engine via CGO instead of forking drm-native as a subprocess.
 */

#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <sys/stat.h>
#endif

#define IMPORT_H_NO_DATA_DEFS
#include "import.h"
#include "drm_lib.h"
#include "mygo_diagnostics.h"
#include "cmdline.h"
#include "cJSON.h"

#ifdef _WIN32
static int drm_windows_setenv(const char *name, const char *value, int overwrite)
{
    if (!overwrite && getenv(name) != NULL) return 0;
    return _putenv_s(name, value != NULL ? value : "");
}
#define setenv drm_windows_setenv
#endif

/* ── Externs from hybris_stubs.c ────────────────────────────────────────────*/

extern uint8_t endLeaseCallback[32];
extern uint8_t pbErrCallback[32];

/* ── Forward declarations for functions in main.c ──────────────────────────*/

/* init helpers (defined in main.c, de-staticized) */
extern void              drm_init_internal(void);
extern struct shared_ptr drm_init_ctx(void);

/* globals in main.c (de-staticized) */
extern struct shared_ptr apInf;
extern uint8_t           leaseMgr[16];
extern struct shared_ptr reqCtx;
extern struct gengetopt_args_info args_info;
extern char             *amUsername, *amPassword;
extern size_t            amPasswordLen;
extern int               decryptCount;
extern int               offlineFlag;
extern char             *device_infos[9];
extern void             *FHinstance;
extern void             *preshareCtx;
extern struct shared_ptr g_itun_decryptor;
extern uint64_t          g_itun_adam_id;
extern pthread_mutex_t   g_itun_mutex;

extern drm_auth_cb_t  g_drm_auth_cb;
extern void          *g_drm_auth_ud;
extern drm_state_cb_t g_drm_state_cb;
extern void          *g_drm_state_ud;

/* init/codec helpers in main.c / hybris_stubs.c */
extern void hybris_init_callbacks(void);
extern void start_recovery_thread(void);
extern int hybris_init_libs(const char *lib64_path);
#ifdef _WIN32
extern void hybris_guest_fs_enter(void);
extern void hybris_guest_fs_leave(void);
#endif

/* account helpers */
extern char *get_account_storefront_id(struct shared_ptr reqCtx);
extern char *get_dev_token(struct shared_ptr reqCtx);
extern char *get_music_user_token(char *guid, char *authToken, struct shared_ptr reqCtx);
extern char *get_guid(void);
extern void  write_storefront_id(void);
extern void  write_music_token(void);
extern int   offline_available(void);

/* decrypt helpers */
extern void *getKdContext(const char *adam, const char *uri);

/* m3u8 / progressive helpers */
extern const char *get_m3u8_method_play(uint8_t leaseMgr[16], uint64_t adamID, char **dk);
extern const char *get_m3u8_method_download(struct shared_ptr reqCtx, uint64_t adamID, char **dk);
extern const char *get_m3u8_method_download_with_sinfs(struct shared_ptr reqCtx, uint64_t adamID,
                                                       char **dk,
                                                       drm_asset_sinf_group_t **out_assets,
                                                       size_t *out_asset_count);
extern const char *get_progressive_method_play(uint8_t leaseMgr[16], uint64_t adamID, char **dk);

/* NfcRKVnxuKZy04KWbdFu71Ou and _ZN17SVPastisDecryptor13decryptSampleEPKhRKjPj
 * are declared by import.h (included above with IMPORT_H_NO_DATA_DEFS). */

/* cached account info (in main.c) */
extern char *g_storefront_id;
extern char *g_dev_token;
extern char *g_music_token;

/* ── Module state ───────────────────────────────────────────────────────────*/

/* The host frees the strings it passes in as soon as the call returns, but the wrapper reads these
 * later (drm-state file, token files, a second credentials request), so it keeps its own copies. */
static char            g_base_dir_copy[1024];

/* The guest receives base_dir through drm_posix_path(), which only knows how to
 * turn "C:\\a\\b" into "/C:/a/b"; a *relative* path stays relative and the bionic
 * side then treats it as rooted (open("session/mpl_db") -> "\\session\\mpl_db" ->
 * "C:\\session\\mpl_db"), which is not writable.  Linux hit exactly this as
 * "Unable to create directory at '/session': Permission denied" followed by a
 * lease that never acquires.  Resolve the path here so every entry point (server,
 * harnesses, future consumers) hands the guest an absolute one. */
static void base_dir_absolute(const char *in, char *out, size_t cap)
{
#ifdef _WIN32
    char full[_MAX_PATH * 4];
    if (in && in[0] && _fullpath(full, in, sizeof(full))) {
        snprintf(out, cap, "%s", full);
        return;
    }
#endif
    snprintf(out, cap, "%s", in ? in : "");
}
static char            g_device_info_copy[512];
static char            g_username_copy[320];
static char            g_pw_buf[256]; /* the password (and the code appended to it) while a sign-in runs */

/* A sign-in is over: forget the account so a later request for credentials cannot resubmit it. */
static void forget_credentials(void)
{
    memset(g_pw_buf, 0, sizeof(g_pw_buf));
    memset(g_username_copy, 0, sizeof(g_username_copy));
    amPassword = NULL;
    amUsername = NULL;
    amPasswordLen = 0;
}
extern char            g_last_auth_error[];

static int             g_init_result = 0;  /* 0 = success, -1 = failed */
static pthread_mutex_t g_init_mutex  = PTHREAD_MUTEX_INITIALIZER;
static mygo_diagnostic_callback g_diagnostic_callback;
static mygo_error_detail_callback g_error_detail_callback;
void mygo_set_error_detail_callback(mygo_error_detail_callback callback)
{
    g_error_detail_callback = callback;
}
void mygo_publish_error_detail(const mygo_error_detail *detail)
{
    if (g_error_detail_callback) g_error_detail_callback(detail);
}
void mygo_set_diagnostic_callback(mygo_diagnostic_callback callback)
{
    g_diagnostic_callback = callback;
}
void mygo_native_diagnostic(const char *kind, int code)
{
    if (g_diagnostic_callback) g_diagnostic_callback(kind, code);
}

/* ── drm_lib_init ───────────────────────────────────────────────────────────*/

static pthread_mutex_t g_account_mutex = PTHREAD_MUTEX_INITIALIZER;
static int g_music_token_fresh = 0;

static int write_token_file_atomic(const char *base_dir, const char *name, const char *value)
{
    if (!base_dir || !base_dir[0] || !name || !value || !value[0]) return -1;
    char path[1024];
    char tmp[1040];
    int n1 = snprintf(path, sizeof(path), "%s/%s", base_dir, name);
    int n2 = snprintf(tmp, sizeof(tmp), "%s/%s.tmp", base_dir, name);
    if (n1 <= 0 || (size_t)n1 >= sizeof(path) || n2 <= 0 || (size_t)n2 >= sizeof(tmp))
        return -1;
    FILE *fp = fopen(tmp, "wb");
    if (!fp) return -1;
    size_t len = strlen(value);
    size_t written = fwrite(value, 1, len, fp);
    int closed = fclose(fp);
    if (written != len || closed != 0) {
        remove(tmp);
        return -1;
    }
#ifdef _WIN32
    if (!MoveFileExA(tmp, path, MOVEFILE_REPLACE_EXISTING)) {
        remove(tmp);
        return -1;
    }
#else
    if (rename(tmp, path) != 0) {
        remove(tmp);
        return -1;
    }
    chmod(path, 0600);
#endif
    return 0;
}

static char *format_account_json(const char *sf, const char *dev, const char *music)
{
    if (!sf || !sf[0] || !dev || !dev[0] || !music || !music[0]) return NULL;
    cJSON *root = cJSON_CreateObject();
    if (!root) return NULL;
    cJSON_AddStringToObject(root, "storefront_id", sf);
    cJSON_AddStringToObject(root, "dev_token", dev);
    cJSON_AddStringToObject(root, "music_token", music);
    char *printed = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    return printed;
}

static char *read_cached_token(const char *base_dir, const char *name)
{
    if (!base_dir || !name) return NULL;
    char path[1024];
    snprintf(path, sizeof(path), "%s/%s", base_dir, name);
    FILE *f = fopen(path, "r");
    if (!f) return NULL;
    char buf[8192];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    buf[n] = '\0';
    while (n > 0 && (buf[n-1] == '\n' || buf[n-1] == '\r' || buf[n-1] == ' ' || buf[n-1] == '\t'))
        buf[--n] = '\0';
    return n > 0 ? strdup(buf) : NULL;
}

/* Fetch the storefront, developer and music tokens for the signed-in account (0 on success). */
static int fetch_account_tokens(const drm_lib_config_t *cfg, struct shared_ptr reqCtx)
{
    g_music_token_fresh = 0;
    g_storefront_id = get_account_storefront_id(reqCtx);
    if ((!g_storefront_id || !g_storefront_id[0]) && cfg->base_dir) {
        free(g_storefront_id);
        g_storefront_id = read_cached_token(cfg->base_dir, "STOREFRONT_ID");
        if (g_storefront_id)
            fprintf(stderr, "[drm_lib] storefront ID unavailable live; using cached STOREFRONT_ID\n");
    }
    if (!g_storefront_id || !g_storefront_id[0]) {
        fprintf(stderr, "[drm_lib] failed to get storefront ID\n");
        snprintf(g_last_auth_error, 256, "Signed in, but Apple returned no storefront ID");
        return -1;
    }
    DRM_DEBUG("[drm_lib] storefront_id=%s, get_dev_token\n", g_storefront_id);
    g_dev_token = get_dev_token(reqCtx);

    /* Session-reuse init must not depend on createMusicToken succeeding (or
     * even returning) inside the Android networking stack.  A copied wrapper
     * session already carries MUSIC_TOKEN; use it as the initial token and let
     * explicit login/refresh paths replace it.  This also mirrors the Windows
     * fallback and avoids crashing in createMusicToken before the old fallback
     * after the call can run. */
    if (!(cfg->username && cfg->password)) {
        if (!g_dev_token)
            g_dev_token = read_cached_token(cfg->base_dir, "DEV_TOKEN");
        if (!g_music_token)
            g_music_token = read_cached_token(cfg->base_dir, "MUSIC_TOKEN");
    }
    if (g_dev_token)
        fprintf(stderr, "[drm_lib] dev token available (%zu bytes)\n", strlen(g_dev_token));
    if (g_music_token)
        fprintf(stderr, "[drm_lib] using cached MUSIC_TOKEN (%zu bytes)\n", strlen(g_music_token));

#ifdef _WIN32
    if (!g_dev_token && cfg->base_dir && !g_music_token) {
        /* The device-token endpoint can be unavailable while an authenticated
         * Music token from the app session is still usable. Try that cache
         * before failing init. */
        char tok_path[1024];
        snprintf(tok_path, sizeof(tok_path), "%s/MUSIC_TOKEN", cfg->base_dir);
        FILE *tf = fopen(tok_path, "r");
        if (tf) {
            char buf[8192];
            size_t n = fread(buf, 1, sizeof(buf) - 1, tf);
            fclose(tf);
            buf[n] = '\0';
            while (n > 0 && (buf[n-1] == '\n' || buf[n-1] == '\r' || buf[n-1] == ' ')) buf[--n] = '\0';
            if (n > 0) {
                g_music_token = strdup(buf);
                fprintf(stderr, "[drm_lib] dev token unavailable; using cached MUSIC_TOKEN (%zu bytes)\n", n);
            }
        }
    }
    if (!g_dev_token && !g_music_token) {
        fprintf(stderr, "[drm_lib] failed to get dev token and no cached MUSIC_TOKEN is available\n");
        snprintf(g_last_auth_error, 256, "Signed in, but Apple returned no dev token");
        return -1;
    }
    if (g_dev_token && !g_music_token) {
        DRM_DEBUG("[drm_lib] dev_token ok, get_music_token\n");
        char *guid = get_guid();
        if (guid) {
            g_music_token = get_music_user_token(guid, g_dev_token, reqCtx);
            free(guid);
        }
        if (g_music_token) g_music_token_fresh = 1;
    }
#else
    if (!g_dev_token && !g_music_token) {
        fprintf(stderr, "[drm_lib] failed to get dev token and no cached MUSIC_TOKEN is available\n");
        snprintf(g_last_auth_error, 256, "Signed in, but Apple returned no dev token");
        return -1;
    }
    if (g_dev_token) {
        DRM_DEBUG("[drm_lib] dev_token ok, get_music_token\n");
        if (!g_music_token) {
            char *guid = get_guid();
            if (guid) {
                g_music_token = get_music_user_token(guid, g_dev_token, reqCtx);
                free(guid);
            }
            if (g_music_token) g_music_token_fresh = 1;
        }
    } else {
        fprintf(stderr, "[drm_lib] live dev token unavailable; continuing with cached MUSIC_TOKEN\n");
    }
#endif
    if (!g_music_token && cfg->base_dir) {
        /* createMusicToken failed (session may be expired) — fall back to the
         * MUSIC_TOKEN stored in drm/files/ by the web-session path. */
        char tok_path[1024];
        snprintf(tok_path, sizeof(tok_path), "%s/MUSIC_TOKEN", cfg->base_dir);
        FILE *tf = fopen(tok_path, "r");
        if (tf) {
            char buf[8192];
            size_t n = fread(buf, 1, sizeof(buf) - 1, tf);
            fclose(tf);
            buf[n] = '\0';
            while (n > 0 && (buf[n-1] == '\n' || buf[n-1] == '\r' || buf[n-1] == ' ')) buf[--n] = '\0';
            if (n > 0) {
                g_music_token = strdup(buf);
                DRM_DEBUG("[drm_lib] music_token: using stored token from disk (%zu bytes)\n", n);
            }
        }
    }
    if (!g_music_token) {
        fprintf(stderr, "[drm_lib] failed to get music token\n");
        snprintf(g_last_auth_error, 256, "Signed in, but Apple returned no music token");
        return -1;
    }
    return 0;
}

void drm_lib_phase(const char *phase)
{
    if (g_drm_state_cb) g_drm_state_cb(phase, g_drm_state_ud);
}

static int drm_lib_init_impl(const drm_lib_config_t *cfg, int prepare_only)
{
    pthread_mutex_lock(&g_init_mutex);

    /* Store callbacks before any library call so write_drm_state fires them */
    g_drm_auth_cb  = cfg->auth_cb;
    g_drm_auth_ud  = cfg->auth_ud;
    g_drm_state_cb = cfg->state_cb;
    g_drm_state_ud = cfg->state_ud;
    drm_lib_phase("PHASE_WRAPPER_SYMBOLS");

    /* The wrapper keeps its own handles for symbol forwarding.  Initialize
     * those handles here; hybris_init_libs() is idempotent, so this reuses the
     * namespace already opened by the backend rather than reloading it. */
    if (cfg->lib64_dir && cfg->lib64_dir[0]) {
        setenv("HYBRIS_ANDROID_LIB64", cfg->lib64_dir, 1);
        if (hybris_init_libs(cfg->lib64_dir) != 0) {
            g_init_result = -1;
            pthread_mutex_unlock(&g_init_mutex);
            return -1;
        }
    }

    /* Synthesise a fake args_info from cfg so the rest of main.c still works */
    memset(&args_info, 0, sizeof(args_info));
    if (cfg->base_dir) {
        base_dir_absolute(cfg->base_dir, g_base_dir_copy, sizeof(g_base_dir_copy));
        args_info.base_dir_arg = g_base_dir_copy;
        args_info.base_dir_given = 1;
    }
    {
        /* Use provided device_info or fall back to the same default as cmdline.c */
        const char *di = (cfg->device_info && cfg->device_info[0])
            ? cfg->device_info
            : "Music/4.9/Android/10/Samsung S9/7663313/en-US/en-US/dc28071e981c439e";
        snprintf(g_device_info_copy, sizeof(g_device_info_copy), "%s", di);
        args_info.device_info_arg = g_device_info_copy;
        args_info.device_info_given = (cfg->device_info && cfg->device_info[0]) ? 1 : 0;
        /* split device_infos just like main() does */
        static char *di_copy = NULL;
        if (di_copy) free(di_copy);
        di_copy = strdup(di);
        char *tok = strtok(di_copy, "/");
        for (int i = 0; i < 9 && tok; i++) {
            device_infos[i] = tok;
            tok = strtok(NULL, "/");
        }
    }
    offlineFlag = cfg->offline_only ? 1 : 0;

    /* Credentials for fresh login */
    if (cfg->username && cfg->password) {
        snprintf(g_username_copy, sizeof(g_username_copy), "%s", cfg->username);
        amUsername = g_username_copy;
        /* Allocate a mutable buffer (credentialHandler appends the 2FA code) */
        strncpy(g_pw_buf, cfg->password, sizeof(g_pw_buf) - 1);
        g_pw_buf[sizeof(g_pw_buf) - 1] = '\0';
        amPassword = g_pw_buf;
        amPasswordLen = strlen(g_pw_buf);
        args_info.login_arg = NULL; /* not used in library mode */
        args_info.login_given = 0;
    }

    /*
     * Run the exact same sequence as main() up to RUNNING state.
     * hybris_init_libs() was already called by hybris_ctor.c's __attribute__((constructor)).
     */
#ifdef _WIN32
    /* q.so rewrites normal guest TLS accesses to its Windows TLS backend;
     * leave the host TEB installed while entering the wrapper. */
    hybris_guest_fs_leave();
#endif
    drm_lib_phase("PHASE_DEVICE_CONFIG");
    drm_init_internal();
    drm_lib_phase("PHASE_CALLBACKS");
    hybris_init_callbacks();

    drm_lib_phase("PHASE_REQUEST_CONTEXT");
    reqCtx = drm_init_ctx();
    if (reqCtx.obj == NULL) {
        fprintf(stderr, "[drm_lib] drm_init_ctx failed\n");
        g_init_result = -1;
#ifdef _WIN32
        hybris_guest_fs_leave();
#endif
        pthread_mutex_unlock(&g_init_mutex);
        return -1;
    }

    drm_lib_phase("PHASE_CONTEXT_READY");
    if (prepare_only) {
        extern int drm_prepare_auth_flow(struct shared_ptr context);
        if (drm_prepare_auth_flow(reqCtx) != 0) {
            g_init_result = -1;
            pthread_mutex_unlock(&g_init_mutex);
            return -1;
        }
        drm_lib_phase("PHASE_AUTH_FLOW_READY");
        g_init_result = 0;
        pthread_mutex_unlock(&g_init_mutex);
        return 0;
    }

    /* Login if credentials supplied */
    extern uint8_t mygo_native_account_login(struct shared_ptr ctx);
    if (cfg->username && cfg->password) {
        drm_lib_phase("PHASE_ACCOUNT_LOGIN");
        if (!mygo_native_account_login(reqCtx)) {
            fprintf(stderr, "[drm_lib] login failed\n");
            g_init_result = -1;
#ifdef _WIN32
            hybris_guest_fs_leave();
#endif
            pthread_mutex_unlock(&g_init_mutex);
            return -1;
        }
    }

    /* Lease */
    drm_lib_phase("PHASE_PLAYBACK_LEASE");
    DRM_DEBUG("[drm_lib] lease ctor\n");
    _ZN22SVPlaybackLeaseManagerC2ERKNSt6__ndk18functionIFvRKiEEERKNS1_IFvRKNS0_10shared_ptrIN17storeservicescore19StoreErrorConditionEEEEEE(
        leaseMgr, &endLeaseCallback, &pbErrCallback);
    uint8_t autom = 1;
    DRM_DEBUG("[drm_lib] refreshLeaseAutomatically\n");
    _ZN22SVPlaybackLeaseManager25refreshLeaseAutomaticallyERKb(leaseMgr, &autom);
    DRM_DEBUG("[drm_lib] requestLease\n");
    _ZN22SVPlaybackLeaseManager12requestLeaseERKb(leaseMgr, &autom);
    DRM_DEBUG("[drm_lib] requestLease returned\n");

    DRM_DEBUG("[drm_lib] FHinstance\n");
    FHinstance = _ZN21SVFootHillSessionCtrl8instanceEv();
    DRM_DEBUG("[drm_lib] start_recovery_thread\n");
    start_recovery_thread();
    DRM_DEBUG("[drm_lib] offline_available\n");

    offlineFlag = offline_available();
    DRM_DEBUG("[drm_lib] offline=%d, get_storefront_id\n", offlineFlag);

    /* Cache account tokens */
    drm_lib_phase("PHASE_ACCOUNT_TOKENS");
    int trc = fetch_account_tokens(cfg, reqCtx);
    if (trc != 0 && !(cfg->username && cfg->password)) {
        /* No password to offer and the stored session did not give tokens: let the library renew the
         * existing account on its own (AuthenticateFlow::runWithTimeout goes straight to
         * _authenticateUsingExistingAccount when the account is known). Anything that would need the
         * user is cancelled by credentialHandler, which finds no credentials. */
        extern uint8_t mygo_native_account_login(struct shared_ptr ctx);
        fprintf(stderr, "[drm_lib] stored session gave no tokens; trying a silent sign-in\n");
        if (mygo_native_account_login(reqCtx))
            trc = fetch_account_tokens(cfg, reqCtx);
        else
            snprintf(g_last_auth_error, 256, "Your Apple session has expired. Sign in again.");
    }
    if (trc != 0) {
        g_init_result = -1;
#ifdef _WIN32
        hybris_guest_fs_leave();
#endif
        pthread_mutex_unlock(&g_init_mutex);
        return -1;
    }
    DRM_DEBUG("[drm_lib] music_token ok\n");

    if (cfg->base_dir) {
        DRM_DEBUG("[drm_lib] write_storefront_id\n");
        write_token_file_atomic(cfg->base_dir, "STOREFRONT_ID", g_storefront_id);
        if (g_dev_token && g_dev_token[0])
            write_token_file_atomic(cfg->base_dir, "DEV_TOKEN", g_dev_token);
        /* Only write MUSIC_TOKEN when freshly obtained from Apple so its mtime
         * stays an accurate age timestamp for the background refresh scheduler. */
        if (g_music_token_fresh && g_music_token && g_music_token[0]) {
            DRM_DEBUG("[drm_lib] write_music_token\n");
            write_token_file_atomic(cfg->base_dir, "MUSIC_TOKEN", g_music_token);
        }
    }
    DRM_DEBUG("[drm_lib] calling state_cb RUNNING\n");

    if (g_drm_state_cb)
        g_drm_state_cb("RUNNING", g_drm_state_ud);

    g_init_result = 0;
#ifdef _WIN32
    hybris_guest_fs_leave();
#endif
    pthread_mutex_unlock(&g_init_mutex);
    return 0;
}

int drm_lib_init(const drm_lib_config_t *cfg)
{
    int rc = drm_lib_init_impl(cfg, 0);
    forget_credentials();
    return rc;
}

int drm_lib_prepare(const drm_lib_config_t *cfg)
{
    drm_lib_config_t local = *cfg;
    local.username = NULL;
    local.password = NULL;
    local.auth_cb = NULL;
    int rc = drm_lib_init_impl(&local, 1);
    forget_credentials();
    return rc;
}

/* Exercise the actual native flow using a new account-free context. The
 * credential handler must cancel before submitting any account data. */
int drm_lib_probe_auth(const void *config)
{
    const drm_lib_config_t *cfg = config;
    extern int drm_auth_was_cancelled(void);
    extern uint8_t mygo_native_account_login(struct shared_ptr context);
    int rc = drm_lib_prepare(cfg);
    if (rc) return rc;
    pthread_mutex_lock(&g_init_mutex);
    int accepted = mygo_native_account_login(reqCtx);
    int cancelled = drm_auth_was_cancelled();
    pthread_mutex_unlock(&g_init_mutex);
    if (!accepted && cancelled) return 0;
    return -1;
}

/* ── drm_lib_login ──────────────────────────────────────────────────────────*/

static int drm_lib_login_impl(const char *username, const char *password)
{
    if (!username || !password) return -1;

    extern char *amUsername, *amPassword;
    snprintf(g_username_copy, sizeof(g_username_copy), "%s", username);
    amUsername = g_username_copy;
    strncpy(g_pw_buf, password, sizeof(g_pw_buf) - 1);
    g_pw_buf[sizeof(g_pw_buf) - 1] = '\0';
    amPassword = g_pw_buf;
    amPasswordLen = strlen(g_pw_buf);

    extern uint8_t mygo_native_account_login(struct shared_ptr ctx);
    if (!mygo_native_account_login(reqCtx)) {
        fprintf(stderr, "[drm_lib] login failed\n");
        return -1;
    }
    DRM_DEBUG("[drm_lib] login ok\n");

    /* A sign-in into a running wrapper (another account, or one that expired) changes the account the
     * cached tokens belong to: fetch them again, as drm_lib_init does after its own sign-in. */
    char *sf = get_account_storefront_id(reqCtx);
    if (!sf) {
        snprintf(g_last_auth_error, 256, "Signed in, but Apple returned no storefront");
        return -1;
    }
    char *dev = get_dev_token(reqCtx);
    char *guid = dev ? get_guid() : NULL;
    char *mt = (dev && guid) ? get_music_user_token(guid, dev, reqCtx) : NULL;
    free(guid);
    if (!mt) {
        free(sf);
        free(dev);
        snprintf(g_last_auth_error, 256, "Signed in, but Apple returned no music token");
        return -1;
    }
    pthread_mutex_lock(&g_account_mutex);
    free(g_storefront_id);
    free(g_dev_token);
    free(g_music_token);
    g_storefront_id = sf;
    g_dev_token = dev;
    g_music_token = mt;
    g_music_token_fresh = 1;
    if (args_info.base_dir_arg) {
        write_token_file_atomic(args_info.base_dir_arg, "STOREFRONT_ID", g_storefront_id);
        write_token_file_atomic(args_info.base_dir_arg, "DEV_TOKEN", g_dev_token);
        write_token_file_atomic(args_info.base_dir_arg, "MUSIC_TOKEN", g_music_token);
    }
    pthread_mutex_unlock(&g_account_mutex);
    return 0;
}

int drm_lib_login(const char *username, const char *password)
{
    int rc = drm_lib_login_impl(username, password);
    forget_credentials();
    return rc;
}

/* Why the last sign-in failed, in words fit for the sign-in form ("" when there is nothing to say). */
const char *drm_lib_last_error(void)
{
    return g_last_auth_error;
}

/* A C++ exception unwinding out of drm_lib_init (or a SVError recovered by longjmp) skips the unlock calls, which would
 * hang the next init and drm_lib_shutdown on g_init_mutex. The exception barrier calls this when init did not return
 * normally, on the thread that ran it; the trylock keeps it a no-op if the mutex is somehow free. Adapted from PR #1. */
void drm_lib_abort_init(void)
{
    g_init_result = -1;
    forget_credentials();
    pthread_mutex_trylock(&g_init_mutex); /* held by the aborted init, or free: either way it ends unlocked */
    pthread_mutex_unlock(&g_init_mutex);
    if (g_drm_state_cb) g_drm_state_cb("FAILED", g_drm_state_ud);
}

/* ── drm_lib_shutdown ───────────────────────────────────────────────────────*/

void drm_lib_shutdown(void)
{
    /* No clean shutdown API in the underlying library — just reset callbacks
     * so no further callbacks fire after the Go engine destroys its context. */
    pthread_mutex_lock(&g_init_mutex);
    g_drm_auth_cb  = NULL;
    g_drm_state_cb = NULL;
    pthread_mutex_unlock(&g_init_mutex);
}

/* ── drm_lib_get_m3u8 ───────────────────────────────────────────────────────*/

char *drm_lib_get_m3u8(uint64_t adam_id)
{
    const char *url;
    if (offlineFlag)
        url = get_m3u8_method_download(reqCtx, adam_id, NULL);
    else
        url = get_m3u8_method_play(leaseMgr, adam_id, NULL);

    if (!url)
        return NULL;
    char *ret = strdup(url);
    free((void *)url);
    return ret;
}

void drm_lib_m3u8_result_free(drm_m3u8_result_t *result)
{
    if (!result) return;
    free(result->m3u8);
    if (result->assets) {
        for (size_t i = 0; i < result->asset_count; ++i) {
            free(result->assets[i].url);
            if (result->assets[i].sinfs) {
                for (size_t j = 0; j < result->assets[i].sinf_count; ++j) {
                    free(result->assets[i].sinfs[j].sinf2);
                }
                free(result->assets[i].sinfs);
            }
        }
        free(result->assets);
    }
    memset(result, 0, sizeof(*result));
}

int drm_lib_get_m3u8_with_sinfs(uint64_t adam_id, drm_m3u8_result_t *out)
{
    if (!out) return -1;
    memset(out, 0, sizeof(*out));
    /* The sinf2 blobs are re-wrapped on every purchase, so always attempt the
     * download/purchase path first; fall back to the lease play path if it fails. */
    const char *url = get_m3u8_method_download_with_sinfs(
        reqCtx, adam_id, NULL, &out->assets, &out->asset_count);
    if (!url || !*url) {
        free((void *)url);
        drm_lib_m3u8_result_free(out);
        url = get_m3u8_method_play(leaseMgr, adam_id, NULL);
    }
    if (!url || !*url) {
        free((void *)url);
        drm_lib_m3u8_result_free(out);
        return -1;
    }
    out->m3u8 = strdup(url);
    free((void *)url);
    if (!out->m3u8) {
        drm_lib_m3u8_result_free(out);
        return -1;
    }
    return 0;
}

/* ── drm_lib_get_account / drm_lib_refresh_account ──────────────────────────*/

char *drm_lib_get_account(void)
{
    pthread_mutex_lock(&g_account_mutex);
    char *buf = format_account_json(g_storefront_id, g_dev_token, g_music_token);
    pthread_mutex_unlock(&g_account_mutex);
    return buf;
}

char *drm_lib_refresh_account(void)
{
    if (!reqCtx.obj) return NULL;

    char *sf = get_account_storefront_id(reqCtx);
    if (!sf || !sf[0]) {
        free(sf);
        pthread_mutex_lock(&g_account_mutex);
        sf = (g_storefront_id && g_storefront_id[0]) ? strdup(g_storefront_id) : NULL;
        pthread_mutex_unlock(&g_account_mutex);
    }
    if (!sf || !sf[0]) {
        free(sf);
        fprintf(stderr, "[drm_lib] token refresh failed: no storefront ID\n");
        return NULL;
    }

    char *dev = get_dev_token(reqCtx);
    if (!dev || !dev[0]) {
        free(sf);
        free(dev);
        fprintf(stderr, "[drm_lib] token refresh failed: get_dev_token returned empty\n");
        return NULL;
    }

    char *guid = get_guid();
    if (!guid || !guid[0]) {
        free(sf);
        free(dev);
        free(guid);
        fprintf(stderr, "[drm_lib] token refresh failed: get_guid returned empty\n");
        return NULL;
    }

    char *mt = get_music_user_token(guid, dev, reqCtx);
    free(guid);
    if (!mt || !mt[0]) {
        free(sf);
        free(dev);
        free(mt);
        fprintf(stderr, "[drm_lib] token refresh failed: createMusicToken returned empty\n");
        return NULL;
    }

    pthread_mutex_lock(&g_account_mutex);
    free(g_storefront_id);
    free(g_dev_token);
    free(g_music_token);
    g_storefront_id = sf;
    g_dev_token = dev;
    g_music_token = mt;
    g_music_token_fresh = 1;
    if (args_info.base_dir_arg) {
        write_token_file_atomic(args_info.base_dir_arg, "STOREFRONT_ID", g_storefront_id);
        write_token_file_atomic(args_info.base_dir_arg, "DEV_TOKEN", g_dev_token);
        write_token_file_atomic(args_info.base_dir_arg, "MUSIC_TOKEN", g_music_token);
    }
    char *buf = format_account_json(g_storefront_id, g_dev_token, g_music_token);
    pthread_mutex_unlock(&g_account_mutex);
    return buf;
}

/* ── drm_lib_get_mv ─────────────────────────────────────────────────────────*/

int drm_lib_get_mv(uint64_t adam_id, char **out_url, char **out_dk,
                   int *out_has_itun)
{
    char *dk = NULL;
    const char *url = get_progressive_method_play(leaseMgr, adam_id, &dk);
    if (!url) {
        url = get_m3u8_method_play(leaseMgr, adam_id, &dk);
    }
    if (!url)
        return -1;

    *out_url = strdup(url);
    free((void *)url);
    *out_dk = dk ? strdup(dk) : NULL;
    if (dk) free(dk);

    pthread_mutex_lock(&g_itun_mutex);
    *out_has_itun = (g_itun_decryptor.obj != NULL && g_itun_adam_id == adam_id) ? 1 : 0;
    pthread_mutex_unlock(&g_itun_mutex);

    return 0;
}

/* ── bounded FairPlay key-context LRU ──────────────────────────────────────*/

extern pthread_mutex_t g_fp_call_mutex;
extern volatile unsigned g_decrypt_epoch;
extern void *native_open_kd_context_owned(const char *adam, const char *uri,
                                          struct shared_ptr *owner,
                                          struct shared_ptr *key);
extern void native_release_context_owner(struct shared_ptr *owner);
extern void native_reset_decrypt_contexts(void);
extern void native_release_persistent_key(struct shared_ptr *key);
extern int is_recovery_active(void);

typedef struct kd_lru_entry {
    char adam[64];
    char uri[384];
    void *kd;
    /* The context and the persistent key it was derived from are both owned by
     * the entry.  SVFootHillPContext reads the CKC through the key, so dropping
     * the key while the context is cached makes the decryptor produce garbage. */
    struct shared_ptr owner;
    struct shared_ptr key;
    struct kd_lru_entry *next;
} kd_lru_entry;

static kd_lru_entry *g_kd_lru_head;
static int g_kd_lru_count;
/* g_decrypt_epoch value the cache contents belong to.  The lease-recovery
 * worker bumps the epoch and calls resetAllContexts() without knowing about
 * this cache, which invalidates every cached kd pointer; comparing epochs is
 * how the next request notices and drops them instead of decrypting through a
 * context the controller already released. */
static unsigned g_kd_lru_epoch;

static int kd_lru_limit(void)
{
    const char *raw = getenv("NATIVE_KD_LRU");
    if (!raw || !*raw) return 16;
    char *end = NULL;
    long v = strtol(raw, &end, 10);
    if (end == raw || v <= 0 || v > 128) return 16;
    return (int)v;
}

/* Caller must hold g_fp_call_mutex. */
static void kd_lru_drop_entries_locked(void)
{
    kd_lru_entry *e = g_kd_lru_head;
    while (e) {
        kd_lru_entry *next = e->next;
        native_release_context_owner(&e->owner);
        native_release_persistent_key(&e->key);
        free(e);
        e = next;
    }
    g_kd_lru_head = NULL;
    g_kd_lru_count = 0;
}

/* Caller must hold g_fp_call_mutex.  resetAllContexts() invalidates every kd
 * pointer (including the prefetch context), so eviction/reset is whole-cache
 * rather than a single-entry operation. */
static void kd_lru_reset_locked(void)
{
    /* Order matters: drop the context owners, empty the controller map (only
     * resetAllContexts() drops that second reference), then release the keys
     * the contexts were reading. */
    for (kd_lru_entry *e = g_kd_lru_head; e; e = e->next)
        native_release_context_owner(&e->owner);
    native_reset_decrypt_contexts();
    for (kd_lru_entry *e = g_kd_lru_head; e; e = e->next)
        native_release_persistent_key(&e->key);
    kd_lru_entry *e = g_kd_lru_head;
    while (e) {
        kd_lru_entry *next = e->next;
        free(e);
        e = next;
    }
    g_kd_lru_head = NULL;
    g_kd_lru_count = 0;
    g_kd_lru_epoch = __atomic_add_fetch(&g_decrypt_epoch, 1, __ATOMIC_SEQ_CST);
}

/* Caller must hold g_fp_call_mutex.  Someone else (the recovery worker) reset
 * the FairPlay contexts: our cached kd pointers are stale, but the controller
 * map is already empty, so drop our entries without resetting again. */
static void kd_lru_sync_epoch_locked(void)
{
    unsigned epoch = __atomic_load_n(&g_decrypt_epoch, __ATOMIC_SEQ_CST);
    if (epoch == g_kd_lru_epoch) return;
    kd_lru_drop_entries_locked();
    g_kd_lru_epoch = epoch;
}

/* Caller must hold g_fp_call_mutex.  Returns the first-level kd pointer; the
 * decrypt call itself follows wrapper-lite and dereferences it once more. */
static void *kd_lru_open_locked(const char *adam_id, const char *uri)
{
    if (!adam_id || !uri || strlen(adam_id) >= sizeof(((kd_lru_entry*)0)->adam) ||
        strlen(uri) >= sizeof(((kd_lru_entry*)0)->uri))
        return NULL;

    kd_lru_sync_epoch_locked();

    /* The prefetch lane (adamId 0) is not ours to cache: its PContext lives in
     * the global prefetch owner, and every /key capture calls
     * resetAllContexts() and clears that pointer.  A cached kd here would keep
     * pointing at a context nobody owns any more and decrypt with it, which is
     * exactly what a soak saw: correct plaintext until the first prefetch /key,
     * then a constant wrong answer for the rest of the process.  Opening needs
     * no license round trip while the global context is still valid, and
     * rebuilding it is the correct behaviour once it is not. */
    if (strcmp(adam_id, "0") == 0) {
        struct shared_ptr owner = {.obj = NULL, .ctrl_blk = NULL};
        struct shared_ptr key = {.obj = NULL, .ctrl_blk = NULL};
        void *kd = native_open_kd_context_owned(adam_id, uri, &owner, &key);
        native_release_context_owner(&owner);
        native_release_persistent_key(&key);
        return kd;
    }

    /* During lease recovery the recovery worker is rebuilding the prefetch
     * context; a fresh license acquisition would fight it.  Fail fast, which is
     * what the /key and sample paths already do at the HTTP layer. */
    if (is_recovery_active()) {
        fprintf(stderr, "[drm_lib] key context refused: lease recovery in progress\n");
        return NULL;
    }

    kd_lru_entry *prev = NULL;
    for (kd_lru_entry *e = g_kd_lru_head; e; e = e->next) {
        if (!strcmp(e->adam, adam_id) && !strcmp(e->uri, uri)) {
            if (prev) {
                prev->next = e->next;
                e->next = g_kd_lru_head;
                g_kd_lru_head = e;
            }
            return e->kd;
        }
        prev = e;
    }

    if (g_kd_lru_count >= kd_lru_limit())
        kd_lru_reset_locked();

    kd_lru_entry *e = calloc(1, sizeof(*e));
    if (!e) return NULL;
    snprintf(e->adam, sizeof(e->adam), "%s", adam_id);
    snprintf(e->uri, sizeof(e->uri), "%s", uri);
    e->kd = native_open_kd_context_owned(adam_id, uri, &e->owner, &e->key);
    if (!e->kd) {
        native_release_context_owner(&e->owner);
        native_release_persistent_key(&e->key);
        free(e);
        return NULL;
    }
    e->next = g_kd_lru_head;
    g_kd_lru_head = e;
    g_kd_lru_count++;
    return e->kd;
}

/* ── drm_lib_open_kd_ctx ────────────────────────────────────────────────────*/

/* FairPlay call serialisation.  Only one call into Apple's FairPlay code may be
 * in flight, because the runtime's context/lease state is not reentrant.  Until
 * now the wait was unbounded, which is how a wedged (abandoned) guest call used
 * to park every HTTP worker thread: measured on Linux as "connection refused"
 * from the client long before the watchdog fired.  Take the lock with a deadline
 * instead, so a busy guest costs one failed call rather than the worker pool.
 *
 * The holder's thread id is kept alongside so the abort recovery point
 * (guard.cpp) can tell whether *this* thread still owns the mutex: a
 * construction-time longjmp skips the unlock, but winpthread's unlock does not
 * check ownership, so unlocking blind would release someone else's lock. */
static volatile LONG g_fp_owner_tid;

static int fp_lock_timeout_ms(void)
{
    static int cached = -1;
    if (cached >= 0) return cached;
    const char *raw = getenv("NATIVE_FP_LOCK_TIMEOUT_MS");
    int v = (raw && *raw) ? atoi(raw) : 15000;
    if (v < 1000 || v > 120000) v = 15000;
    cached = v;
    return cached;
}

/* 0 = locked, -1 = timed out (the caller must not touch Apple state). */
int fp_call_lock(void)
{
#ifdef _WIN32
    const DWORD me = GetCurrentThreadId();
    int waited = 0;
    for (;;) {
        if (pthread_mutex_trylock(&g_fp_call_mutex) == 0) {
            InterlockedExchange(&g_fp_owner_tid, (LONG)me);
            return 0;
        }
        if (waited >= fp_lock_timeout_ms()) {
            fprintf(stderr, "[drm_lib] FairPlay call lock busy for %d ms; failing this call instead of parking the caller\n",
                    waited);
            return -1;
        }
        Sleep(10);
        waited += 10;
    }
#else
    pthread_mutex_lock(&g_fp_call_mutex);
    return 0;
#endif
}

void fp_call_unlock(void)
{
#ifdef _WIN32
    InterlockedCompareExchange(&g_fp_owner_tid, 0, (LONG)GetCurrentThreadId());
#endif
    pthread_mutex_unlock(&g_fp_call_mutex);
}

/* Called from the abort recovery point in guard.cpp.  The recovered thread is
 * the one whose guest call aborted, so it is the lock holder — but only release
 * the mutex when the owner slot still names this thread. */
void fp_call_release_after_abort(void)
{
#ifdef _WIN32
    const LONG me = (LONG)GetCurrentThreadId();
    if (InterlockedCompareExchange(&g_fp_owner_tid, 0, me) != me) return;
    pthread_mutex_unlock(&g_fp_call_mutex);
    fprintf(stderr, "[guard] released the FairPlay call lock on the recovery path\n");
    fflush(stderr);
#endif
}

void *drm_lib_open_kd_ctx(const char *adam_id, const char *uri)
{
    if (fp_call_lock() != 0) return NULL;
    void *kd = kd_lru_open_locked(adam_id, uri);
    fp_call_unlock();
    return kd;
}

/* ── drm_lib_decrypt ────────────────────────────────────────────────────────*/

int drm_lib_decrypt(void *kd_ctx, uint8_t *sample, uint32_t size)
{
    if (!kd_ctx || !sample)
        return -1;
    if (fp_call_lock() != 0)
        return -1;
    /* wrapper-lite's proven path dereferences the first-level kd pointer once
     * before calling NfcRKVnxuKZy04KWbdFu71Ou. */
    void *ctx = *(void **)kd_ctx;
    if (!ctx) {
        fp_call_unlock();
        return -1;
    }
    NfcRKVnxuKZy04KWbdFu71Ou(ctx, (uint32_t)5, sample, sample, (size_t)size);
    fp_call_unlock();
    return 0;
}

int drm_lib_decrypt_sample(const char *adam_id, const char *uri,
                           uint8_t *sample, uint32_t size)
{
    if (!adam_id || !uri || !sample || !size) return -1;
    if (fp_call_lock() != 0) return -1;
    void *kd = kd_lru_open_locked(adam_id, uri);
    int rc = -1;
    if (kd) {
        void *ctx = *(void **)kd;
        if (ctx) {
            NfcRKVnxuKZy04KWbdFu71Ou(ctx, (uint32_t)5, sample, sample, (size_t)size);
            rc = 0;
        }
    }
    fp_call_unlock();
    return rc;
}

int drm_lib_key_context_count(void)
{
    if (fp_call_lock() != 0) return -1;
    int count = g_kd_lru_count;
    fp_call_unlock();
    return count;
}

unsigned drm_lib_key_context_epoch(void)
{
    return __atomic_load_n(&g_decrypt_epoch, __ATOMIC_SEQ_CST);
}

extern volatile unsigned g_lease_epoch;
unsigned drm_lib_lease_epoch(void)
{
    return __atomic_load_n(&g_lease_epoch, __ATOMIC_SEQ_CST);
}

/* ── drm_lib_get_key_capture ────────────────────────────────────────────────*/

extern pthread_mutex_t g_fp_call_mutex;
extern uint64_t native_kd_capture_seq(void);
extern int native_take_kd_capture(uint64_t after_seq, uint8_t **out_buf, size_t *out_len, int *out_rc);
extern char *native_b64_encode_alloc(const uint8_t *in, size_t len);
extern char *native_get_content_key_persistent(const char *adam, const char *uri,
                                               struct shared_ptr *persistK);
extern void native_release_persistent_key(struct shared_ptr *persistK);
extern int native_capture_content_template_with_key(const char *adam, const char *uri,
                                                    uint8_t *ctx_out, uint8_t *state_out,
                                                    uint64_t *rcx, uint64_t *rax, uint64_t *rdx,
                                                    uint64_t *r9, uint64_t *rbp,
                                                    uint8_t *verify_sample_out,
                                                    uint8_t *verify_plain_out,
                                                    const struct shared_ptr *known,
                                                    int with_refresh,
                                                    uint64_t *kd_seq_after_refresh_out);

static void apply_kd_short_content_key(uint64_t after_seq, char **content_key)
{
    uint8_t *kd_bin = NULL;
    size_t kd_len = 0;
    int kd_rc = -1;
    if (native_take_kd_capture(after_seq, &kd_bin, &kd_len, &kd_rc) &&
        kd_rc == 0 && kd_bin && kd_len > 0) {
        char *short_b64 = native_b64_encode_alloc(kd_bin, kd_len);
        if (short_b64) {
            DRM_DEBUG("[drm_lib] contentKey converted: raw=%zu chars, short=%zu bytes\n",
                      *content_key ? strlen(*content_key) : 0, kd_len);
            free(*content_key);
            *content_key = short_b64;
        }
    } else {
        DRM_DEBUG("[drm_lib] no KD conversion captured; returning raw CKC (%zu chars)\n",
                  *content_key ? strlen(*content_key) : 0);
    }
    free(kd_bin);
}

int drm_lib_get_key_capture(const char *adam_id, const char *uri,
                            drm_key_capture_t *out)
{
    if (!adam_id || !uri || !out) return -1;
    memset(out, 0, sizeof(*out));

    /* Serialize the whole license+capture sequence with sample decryption and
     * recovery.  capture_content_template() may refresh the session; because
     * this thread already owns g_fp_call_mutex, main.c uses the explicit
     * locked refresh variant rather than taking the mutex again. */
    if (fp_call_lock() != 0) return -1;
    const uint64_t kd_seq = native_kd_capture_seq();
    struct shared_ptr persistK = {.obj = NULL, .ctrl_blk = NULL};
    out->content_key = native_get_content_key_persistent(adam_id, uri, &persistK);
    if (!out->content_key) {
        native_release_persistent_key(&persistK);
        fp_call_unlock();
        return -1;
    }
    apply_kd_short_content_key(kd_seq, &out->content_key);

    /* Reuse the persistent key just fetched above: this saves the second
     * license round trip the original adam-drm capture made. */
    int rc = native_capture_content_template_with_key(adam_id, uri, out->ctx, out->state,
                                                      &out->rcx, &out->rax, &out->rdx,
                                                      &out->r9, &out->rbp,
                                                      out->verify_sample, out->verify_plain,
                                                      &persistK, 0, NULL);
    if (rc != 0) {
        fprintf(stderr, "[drm_lib] capture without refresh failed, retry with refresh\n");
        uint64_t retry_seq = native_kd_capture_seq();
        rc = native_capture_content_template_with_key(adam_id, uri, out->ctx, out->state,
                                                      &out->rcx, &out->rax, &out->rdx,
                                                      &out->r9, &out->rbp,
                                                      out->verify_sample, out->verify_plain,
                                                      NULL, 1, &retry_seq);
        if (rc == 0) {
            apply_kd_short_content_key(retry_seq, &out->content_key);
        }
    }
    native_release_persistent_key(&persistK);
    fp_call_unlock();
    out->has_template = (rc == 0);
    out->has_verify_plain = (rc == 0);
    return 0;
}

void drm_lib_key_capture_free(drm_key_capture_t *capture)
{
    if (!capture) return;
    free(capture->content_key);
    capture->content_key = NULL;
    capture->has_template = 0;
    capture->has_verify_plain = 0;
    memset(capture->verify_sample, 0, sizeof(capture->verify_sample));
    memset(capture->verify_plain, 0, sizeof(capture->verify_plain));
}

/* ── drm_lib_decrypt_itun ───────────────────────────────────────────────────*/

int drm_lib_decrypt_itun(uint64_t adam_id, uint8_t *sample,
                          uint32_t in_size, uint32_t *out_size)
{
    pthread_mutex_lock(&g_itun_mutex);
    void *dec_obj   = g_itun_decryptor.obj;
    uint64_t dec_adam = g_itun_adam_id;
    pthread_mutex_unlock(&g_itun_mutex);

    if (!dec_obj) {
        fprintf(stderr, "[drm_lib] itun: no decryptor (call drm_lib_get_mv first)\n");
        return -1;
    }
    if (dec_adam != adam_id) {
        fprintf(stderr, "[drm_lib] itun: adamId mismatch: have %" PRIu64 ", got %" PRIu64 "\n",
                dec_adam, adam_id);
        return -1;
    }

    uint32_t out_len = 0;
    _ZN17SVPastisDecryptor13decryptSampleEPKhRKjPj(dec_obj, sample, &in_size, &out_len);
    *out_size = out_len;
    return 0;
}

/* ── drm_lib_is_recovery_active ─────────────────────────────────────────────*/

int drm_lib_is_recovery_active(void)
{
    extern int is_recovery_active(void);
    return is_recovery_active();
}

/* ── drm_lib_debug_enabled ──────────────────────────────────────────────────*/

int drm_lib_debug_enabled(void)
{
    static int cached = -1;
    if (cached < 0) cached = getenv("ADAM_DRM_DEBUG") != NULL;
    return cached;
}
