/*
 * main.c — Apple Music FairPlay 解密 wrapper 的 Android 层主程序
 * (运行在 rootfs chroot 内, 由 wrapper.c / wrapper-rootless.c 启动)
 *
 * 架构:
 *   持有效 Apple Music 订阅的账户, 通过 Android 原生库
 *   (libandroidappmusic.so / libstoreservicescore.so / libmediaplatform.so /
 *    libCoreLSKD.so) 完成登录 + FairPlay 密钥派生, 再把解密能力暴露为 4 个本地 TCP 服务:
 *
 *     10020 decrypt-port  样本解密服务 (CBC): 收 [1B len][adam][1B len][uri]
 *                          再循环收 [4B size][密文] → NfcR 解密 → 写回等长明文
 *     20020 m3u8-port     歌曲流地址服务:    收 [1B len][adamId] → 返回 M3U8 URL
 *     30020 account-port  账号信息 JSON 服务
 *     40020 key-port      key 服务 (HTTP):  ?adamId=&uri= → 返回
 *                          {contentKey, ctx, state, rcx/rax/rdx/r9/rbp} 解密模板
 *
 *   40020 的 ctx/state/寄存器模板由 R1 入口 (libCoreLSKD+0x1d5709) 的 Dobby hook
 *   捕获, 供纯 Python 离线解密器 (decryption/src/decrypt_tool.py --content-server)
 *   对任意新音轨做完全离线解密。见 decryption/docs/offline-decryption.md。
 *
 * 构建: CMakeLists.txt (NDK clang; cmake -DMYRELEASE=ON 切换 Release) — R1 key-server
 *   hook (Dobby) 两种模式都编译; curl/log debug hook 仅 Debug
 */
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <stdarg.h>
#include <ctype.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#define SOCK_CLOEXEC 0
#ifndef SO_REUSEPORT
#define SO_REUSEPORT SO_REUSEADDR
#endif
#define read(fd, buffer, length) recv((SOCKET)(fd), (char *)(buffer), (int)(length), 0)
#define write(fd, buffer, length) send((SOCKET)(fd), (const char *)(buffer), (int)(length), 0)
#define close(fd) closesocket((SOCKET)(fd))
static inline int hybris_windows_setsockopt(int fd, int level, int option,
                                            const void *value, int length)
{
    return setsockopt((SOCKET)fd, level, option, (const char *)value, length);
}
#define setsockopt hybris_windows_setsockopt
static inline int accept4(int fd, struct sockaddr *address, int *address_length,
                          int flags)
{
    (void)flags;
    return (int)accept((SOCKET)fd, address, address_length);
}
#ifndef EHOSTDOWN
#define EHOSTDOWN ENETDOWN
#endif
#ifndef ENONET
#define ENONET ENETDOWN
#endif
static inline int hybris_windows_setenv(const char *name, const char *value,
                                        int overwrite)
{
    if (!overwrite && getenv(name) != NULL) return 0;
    return _putenv_s(name, value != NULL ? value : "");
}
#define setenv hybris_windows_setenv
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <link.h>
#endif
#include <sys/stat.h>

#include "import.h"
#include "auth_flow.h"
#include "cmdline.h"
#include "cJSON.h"
#include "music_token_request.h"
#include "subscription_status.h"
#include "../../../../common/purchase_vector_guard.h"
#include "dobby.h"

struct shared_ptr apInf;
uint8_t leaseMgr[16];
struct shared_ptr reqCtx;
struct gengetopt_args_info args_info;
char *amUsername, *amPassword;
/* Length of the bare password in amPassword. Apple asks for the 2FA code once
 * per attempt and the code is appended to the password, so it is cut back to
 * this length first; otherwise a second prompt sends password+code1+code2. */
size_t amPasswordLen;
/* The reason the last sign-in failed (Apple's own wording when it gave one), for the host to show. */
char g_last_auth_error[256];
/* Set when the host gave no verification code (the user cancelled or the wait ran out). */
static int g_auth_cancelled;
/* Title and text of the last dialog Apple raised during the sign-in ("Forgot Your Password?: ..."). */
static char g_last_dialog[384];
struct shared_ptr g_GUID;
int decryptCount = 1000;
int offlineFlag;
char *device_infos[9];

char *g_storefront_id = NULL;
char *g_dev_token = NULL;
char *g_music_token = NULL;

// itun FairPlay decryptor for progressive MV
pthread_mutex_t g_itun_mutex = PTHREAD_MUTEX_INITIALIZER;
struct shared_ptr g_itun_decryptor = {.obj = NULL, .ctrl_blk = NULL};
uint64_t g_itun_adam_id = 0;

/* Library-mode callbacks — set by drm_lib_init(), NULL in binary mode. */
#include "drm_lib.h"
#include "mygo_diagnostics.h"
drm_auth_cb_t  g_drm_auth_cb  = NULL;
void          *g_drm_auth_ud  = NULL;
drm_state_cb_t g_drm_state_cb = NULL;
void          *g_drm_state_ud = NULL;

/* Write a single-word state token to base_dir/drm-state.
 * The Go engine reads this file via inotify to track wrapper lifecycle.
 * States: STARTING  LOGIN  WAITING_2FA  INITIALIZING_FAIRPLAY  RUNNING
 *         RECOVERY  FAILED  STOPPED
 * In library mode, also fires g_drm_state_cb if set.
 */
static void write_drm_state(const char *state) {
    if (g_drm_state_cb) g_drm_state_cb(state, g_drm_state_ud);
    if (!args_info.base_dir_arg) return;
    char path[512];
    snprintf(path, sizeof(path), "%s/drm-state", args_info.base_dir_arg);
    FILE *fp = fopen(path, "w");
    if (!fp) return;
    fprintf(fp, "%s\n", state);
    fclose(fp);
}

/* Protects preshareCtx against concurrent access from the main decrypt
 * thread (handle/getKdContext) and the recovery worker (refresh_decrypt_ctx).
 * Using PTHREAD_MUTEX_INITIALIZER avoids the need for an explicit init call. */
static pthread_mutex_t g_ctx_mutex = PTHREAD_MUTEX_INITIALIZER;

#ifndef MyRelease
static int (*orig_debug_log_enabled)(void);
static int (*orig_android_log_print)(int prio, const char *tag, const char *fmt, ...);
static int (*orig_android_log_write)(int prio, const char *tag, const char *text);
static int (*orig_curl_easy_setopt)(void *curl, int option, ...);

int32_t CURLOPT_SSL_VERIFYPEER = 64;
int32_t CURLOPT_SSL_VERIFYHOST = 81;
int32_t CURLOPT_PINNEDPUBLICKEY = 10230;
int32_t CURLOPT_VERBOSE = 43;

int curl_easy_setopt_hook(void *curl, int32_t option, ...) {
    va_list args;
    va_start(args, option);
    void* param = va_arg(args, void*);
    va_end(args);
 
    if (option == CURLOPT_SSL_VERIFYPEER || 
        option == CURLOPT_SSL_VERIFYHOST || 
        option == CURLOPT_PINNEDPUBLICKEY) {
        DRM_DEBUG("[+] hooked curl_easy_setopt %d\n", option);
        orig_curl_easy_setopt(curl, CURLOPT_VERBOSE, 1L);
        return orig_curl_easy_setopt(curl, option, 0L);
    }  else {
        return orig_curl_easy_setopt(curl, option, param);
    }
 
}

int android_log_print_hook(int prio, const char *tag, const char *fmt, ...) {
    char log_buffer[1024];
    va_list args;
    va_start(args, fmt);
    vsnprintf(log_buffer, sizeof(log_buffer), fmt, args);
    va_end(args);
    fprintf(stderr, "[%s] %s\n", tag, log_buffer);
    return 0;
}

int android_log_write_hook(int prio, const char *tag, const char *text) {
    fprintf(stderr, "[%s] %s\n", tag, text);
    return 0;
}

static uint8_t allDebug() { return 1; }

void install_hooks() {
    DobbyHook((void*)_ZN13mediaplatform26DebugLogEnabledForPriorityENS_11LogPriorityE,
              (void*)allDebug,
              (void**)&orig_debug_log_enabled);

    DobbyHook((void*)__android_log_print, 
              (void*)android_log_print_hook, 
              (void**)&orig_android_log_print);

    DobbyHook((void*)__android_log_write, 
              (void*)android_log_write_hook, 
              (void**)&orig_android_log_write);

    DobbyHook((void*)curl_easy_setopt,
              (void*)curl_easy_setopt_hook,
              (void**)&orig_curl_easy_setopt);
}
#endif

int file_exists(char *filename) {
  struct stat buffer;   
  return (stat (filename, &buffer) == 0);
}

char *strcat_b(char *dest, char* src) {
    size_t len1 = strlen(dest);
    size_t len2 = strlen(src);

    char *result = malloc(len1 + len2 + 1);
    if (!result) return NULL; 

    strcpy(result, dest);
    strcat(result, src);

    return result;
}

/* The statically-linked SQLite inside libmediaplatform uses the bionic (unix)
 * VFS, whose unixFullPathname() treats any path not starting with '/' as
 * relative and prepends getcwd(). A Windows path like "C:\Users\..." is thus
 * mangled into "C:\adam-build/C:\Users\...", and the DB open fails ("Database
 * connection lost or invalid."). Hand libmediaplatform a POSIX-absolute path
 * ("/C:/Users/...") so the VFS takes its absolute branch — no getcwd, no lstat
 * symlink loop. The hook table (windows_hook_table.c) strips the leading '/'
 * back off before the real Win32 open(). Backslashes become forward slashes.
 * A path that is already POSIX-absolute is returned unchanged. */
char *drm_posix_path(const char *win) {
    if (!win) return NULL;
    size_t n = strlen(win);
    char *r = malloc(n + 2);
    if (!r) return NULL;
    size_t j = 0;
    if (win[0] != '/') r[j++] = '/';   /* prepend '/' for "C:\..." style */
    for (size_t i = 0; i < n; i++) r[j++] = (win[i] == '\\') ? '/' : win[i];
    r[j] = '\0';
    return r;
}

int split_string_safe(const char *str, const char *delim, char **components, 
                      int max_components, char **out_copy_to_free) 
{
    *out_copy_to_free = NULL;

    char *copy = strdup(str);
    if (copy == NULL) {
        return -1; 
    }

    *out_copy_to_free = copy;

    int count = 0;
    char *saveptr;
    char *token;

    token = strtok_r(copy, delim, &saveptr);

    while (token != NULL && count < max_components) {
        components[count] = token;
        count++;
        token = strtok_r(NULL, delim, &saveptr);
    }

    return count;
}

static void __attribute__((sysv_abi)) dialogHandler(int64_t j, struct shared_ptr *protoDialogPtr,
                          struct shared_ptr *respHandler) {
    const char *const title = std_string_data(
        _ZNK17storeservicescore14ProtocolDialog5titleEv(protoDialogPtr->obj));
    const char *const dialog_text = std_string_data(_ZNK17storeservicescore14ProtocolDialog7messageEv(
        protoDialogPtr->obj));
    DRM_DEBUG("[.] dialogHandler: {title: %s, message: %s}\n", title, dialog_text);
    if (title && *title && strcmp(title, "Sign In") != 0) {
        /* Keep what Apple said: the host shows it, and tells a locked account from a wrong password by it. */
        if (dialog_text && *dialog_text)
            snprintf(g_last_dialog, sizeof(g_last_dialog), "%s: %s", title, dialog_text);
        else
            snprintf(g_last_dialog, sizeof(g_last_dialog), "%s", title);
    }

    /* The library keeps this response (and its control block) after the handler returns and processes it on another
     * thread, so it must not live on this stack frame. Never freed: the library holds shared references. */
    unsigned char *const ptr = calloc(1, 72);
    *(void **)(ptr) =
        &_ZTVNSt6__ndk120__shared_ptr_emplaceIN17storeservicescore22ProtocolDialogResponseENS_9allocatorIS2_EEEE +
        2;
    struct shared_ptr diagResp = {.obj = ptr + 24, .ctrl_blk = ptr};
    _ZN17storeservicescore22ProtocolDialogResponseC1Ev(diagResp.obj);

    struct std_vector *butVec =
        _ZNK17storeservicescore14ProtocolDialog7buttonsEv(protoDialogPtr->obj);
    if (strcmp("Sign In", title) == 0) {
        for (struct shared_ptr *b = butVec->begin; b != butVec->end; ++b) {
            if (strcmp("Use Existing Apple ID",
                       std_string_data(
                           _ZNK17storeservicescore14ProtocolButton5titleEv(
                               b->obj))) == 0) {
                _ZN17storeservicescore22ProtocolDialogResponse17setSelectedButtonERKNSt6__ndk110shared_ptrINS_14ProtocolButtonEEE(
                    diagResp.obj, b);
                break;
            }
        }
    } else {
        // Auto-dismiss: select the first button ("Not Now" for concurrent-stream dialogs, etc.).
        // Without a selected button handleProtocolDialogResponse dereferences NULL → SIGSEGV.
        struct shared_ptr *first_btn = butVec->begin;
        if (first_btn != (struct shared_ptr *)butVec->end) {
            DRM_DEBUG("[.] dialogHandler: auto-dismissing '%s'\n",
                    std_string_data(
                        _ZNK17storeservicescore14ProtocolButton5titleEv(
                            first_btn->obj)));
            _ZN17storeservicescore22ProtocolDialogResponse17setSelectedButtonERKNSt6__ndk110shared_ptrINS_14ProtocolButtonEEE(
                diagResp.obj, first_btn);
        }
    }
    _ZN20androidstoreservices28AndroidPresentationInterface28handleProtocolDialogResponseERKlRKNSt6__ndk110shared_ptrIN17storeservicescore22ProtocolDialogResponseEEE(
        apInf.obj, &j, &diagResp);
}

/* The 2FA code source for native_auth_flow_build().  The ordering mirrors the
 * three wrapper modes: library callback (Go engine), code file (wrapper-manager)
 * and stdin (interactive CLI). */
struct auth_code_source {
    const char *base_dir;
    int code_from_file;
};

static int auth_code_provider(void *userdata, int challenge, char *buf, size_t capacity) {
    struct auth_code_source *src = (struct auth_code_source *)userdata;
    (void)challenge;
    if (!buf || capacity < NATIVE_AUTH_FLOW_CODE_LEN + 1) return 0;
    buf[0] = '\0';
    if (g_drm_auth_cb) {
        /* library mode: ask the Go engine for the 2FA code */
        g_drm_auth_cb("2fa", buf, (int)capacity, g_drm_auth_ud);
        return buf[0] != '\0';
    }
    if (src && src->code_from_file) {
        fprintf(stderr, "[!] Enter your 2FA code into %s/2fa.txt\n", src->base_dir);
        fprintf(stderr, "[!] Waiting for input...\n");
        if (native_auth_flow_wait_code_file(src->base_dir, 90, 1000, buf, capacity)) {
            fprintf(stderr, "[!] Code file detected! Logging in...\n");
            return 1;
        }
        fprintf(stderr, "[!] Failed to get 2FA Code in 90s. Cancelling sign-in...\n");
        return 0;
    }
    printf("2FA code: ");
    fflush(stdout);
    if (scanf("%6s", buf) != 1) buf[0] = '\0';
    return buf[0] != '\0';
}

static void __attribute__((sysv_abi)) credentialHandler(struct shared_ptr *credReqHandler,
                              struct shared_ptr *credRespHandler) {
    const uint8_t need2FA =
        _ZNK17storeservicescore18CredentialsRequest28requiresHSA2VerificationCodeEv(
            credReqHandler->obj);
    mygo_native_diagnostic("credentials_requested", 1);
    if (need2FA) mygo_native_diagnostic("two_factor_requested", 1);
    fprintf(
        stderr, "[.] credentialHandler: {title: %s, message: %s, 2FA: %s}\n",
        std_string_data(_ZNK17storeservicescore18CredentialsRequest5titleEv(
            credReqHandler->obj)),
        std_string_data(_ZNK17storeservicescore18CredentialsRequest7messageEv(
            credReqHandler->obj)),
        need2FA ? "true" : "false");

    if (amPasswordLen && amPassword && strlen(amPassword) > amPasswordLen)
        amPassword[amPasswordLen] = '\0';

    /* Nobody signed in (credentials are dropped once a sign-in ends) means
     * Apple is re-asking mid-session: cancel and let the host prompt.  The
     * answer construction itself is shared with native/auth_fake_sdk_tests. */
    struct auth_code_source src = {args_info.base_dir_arg, args_info.code_from_file_flag};
    native_auth_flow_result answer;
    native_auth_flow_build(&answer, amPassword ? amPassword : "",
                           (amUsername && amPassword) ? 1 : 0, need2FA ? 1 : 0,
                           auth_code_provider, &src);

    if (answer.needs_code && answer.code_requested) write_drm_state("WAITING_2FA");
    if (answer.cancelled) {
        fprintf(stderr, "[.] credentialHandler: cancelling the request (%s)\n",
                answer.code_requested ? "no usable verification code"
                                      : "no sign-in in progress");
        g_auth_cancelled = 1;
        mygo_native_diagnostic("credentials_cancelled", 1);
    }
    if (answer.code_submitted) mygo_native_diagnostic("two_factor_submitted", 1);

    uint8_t *const ptr = malloc(80);
    memset(ptr + 8, 0, 16);
    *(void **)(ptr) =
        &_ZTVNSt6__ndk120__shared_ptr_emplaceIN17storeservicescore19CredentialsResponseENS_9allocatorIS2_EEEE +
        2;
    struct shared_ptr credResp = {.obj = ptr + 24, .ctrl_blk = ptr};
    _ZN17storeservicescore19CredentialsResponseC1Ev(credResp.obj);

    DRM_DEBUG("[.] credential payload lengths: username=%zu password=%zu\n",
              amUsername ? strlen(amUsername) : 0, answer.password_len);
    union std_string username = new_std_string(answer.cancelled || !amUsername ? "" : amUsername);
    _ZN17storeservicescore19CredentialsResponse11setUserNameERKNSt6__ndk112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEE(
        credResp.obj, &username);

    union std_string password = new_std_string(answer.password);
    _ZN17storeservicescore19CredentialsResponse11setPasswordERKNSt6__ndk112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEE(
        credResp.obj, &password);

    _ZN17storeservicescore19CredentialsResponse15setResponseTypeENS0_12ResponseTypeE(
        credResp.obj, answer.response_type);
    /* 2 = the second (OK) button, 0 = the first (Cancel) button: AuthenticateFlow::_buttonActionForResponseType
     * maps them to the dialog's buttons, and 0 ends the flow as cancelled. 1 would read as "no answer". */

    _ZN20androidstoreservices28AndroidPresentationInterface25handleCredentialsResponseERKNSt6__ndk110shared_ptrIN17storeservicescore19CredentialsResponseEEE(
        apInf.obj, &credResp);
}


void drm_init_internal(void) {
    // srand(time(0));

    // raise(SIGSTOP);
    DRM_DEBUG("[+] starting...\n");
    setenv("ANDROID_DNS_MODE", "local", 1);
    if (args_info.proxy_given) {
        DRM_DEBUG("[+] Using proxy %s\n", args_info.proxy_arg);
        setenv("all_proxy", args_info.proxy_arg, 1);
    }

    static const char *resolvers[2] = {"1.1.1.1", "8.8.8.8"};
    _resolv_set_nameservers_for_net(0, resolvers, 2, ".");

    // static char android_id[16];
    // for (int i = 0; i < 16; ++i) {
    //     android_id[i] = "0123456789abcdef"[rand() % 16];
    // }
    drm_lib_phase("PHASE_DEVICE_STRINGS");
    union std_string conf1 = new_std_string(device_infos[8]);
    union std_string conf2 = new_std_string("");
    DRM_DEBUG("[trace] before FootHillConfig\n");
    drm_lib_phase("PHASE_FOOTHILL_CONFIG");
    _ZN14FootHillConfig6configERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE(
        &conf1);
    DRM_DEBUG("[trace] after FootHillConfig\n");

    // union std_string root = new_std_string("/");
    // union std_string natLib = new_std_string("/system/lib64/");
    // void *foothill = malloc(120);
    // _ZN8FootHillC2ERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEES8_(
    //     foothill, &root, &natLib);
    // _ZN8FootHill24defaultContextIdentifierEv(foothill);

    DRM_DEBUG("[trace] before DeviceGUID::instance\n");
    drm_lib_phase("PHASE_DEVICE_GUID");
    _ZN17storeservicescore10DeviceGUID8instanceEv(&g_GUID);
    DRM_DEBUG("[trace] after DeviceGUID::instance obj=%p\n", g_GUID.obj);

    static uint8_t ret[88];
    static unsigned int conf3 = 29;
    static uint8_t conf4 = 1;
    DRM_DEBUG("[trace] before DeviceGUID::configure\n");
    drm_lib_phase("PHASE_DEVICE_GUID_CONFIG");
    _ZN17storeservicescore10DeviceGUID9configureERKNSt6__ndk112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEES9_RKjRKb(
        &ret, g_GUID.obj, &conf1, &conf2, &conf3, &conf4);
    DRM_DEBUG("[trace] after DeviceGUID::configure\n");
}

void install_request_context_callbacks(void *cfg);

struct shared_ptr drm_init_ctx(void) {
    DRM_DEBUG("[+] initializing ctx...\n");
    drm_lib_phase("PHASE_CONTEXT_PATH");
    union std_string strBuf =
        new_std_string(drm_posix_path(strcat_b(args_info.base_dir_arg, "/mpl_db")));

    struct shared_ptr reqCtx;
    DRM_DEBUG("[cp1] make_shared RequestContext\n");
    drm_lib_phase("PHASE_CONTEXT_CREATE");
    _ZNSt6__ndk110shared_ptrIN17storeservicescore14RequestContextEE11make_sharedIJRNS_12basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEEEEES3_DpOT_(
        &reqCtx, &strBuf);

    DRM_DEBUG("[cp2] setup vtable ptr arr=%p arr+2=%p\n",
        &_ZTVNSt6__ndk120__shared_ptr_emplaceIN17storeservicescore20RequestContextConfigENS_9allocatorIS2_EEEE,
        &_ZTVNSt6__ndk120__shared_ptr_emplaceIN17storeservicescore20RequestContextConfigENS_9allocatorIS2_EEEE + 2); fflush(stderr);
    static uint8_t ptr[480];
    *(void **)(ptr) =
        &_ZTVNSt6__ndk120__shared_ptr_emplaceIN17storeservicescore20RequestContextConfigENS_9allocatorIS2_EEEE +
        2;
    struct shared_ptr reqCtxCfg = {.obj = ptr + 32, .ctrl_blk = ptr};
    DRM_DEBUG("[cp3] reqCtxCfg ctrl_blk=%p obj=%p vptr=%p\n", reqCtxCfg.ctrl_blk, reqCtxCfg.obj, *(void**)ptr);

    DRM_DEBUG("[cp4] RequestContextConfigC2\n");
    drm_lib_phase("PHASE_CONTEXT_CONFIG_CREATE");
    _ZN17storeservicescore20RequestContextConfigC2Ev(reqCtxCfg.obj);
    DRM_DEBUG("[cp5] setBaseDirectoryPath\n");
    _ZN17storeservicescore20RequestContextConfig20setBaseDirectoryPathERKNSt6__ndk112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEE(
        reqCtxCfg.obj, &strBuf);
    DRM_DEBUG("[cp6] setClientIdentifier\n");
    strBuf = new_std_string(device_infos[0]);
    _ZN17storeservicescore20RequestContextConfig19setClientIdentifierERKNSt6__ndk112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEE(
        reqCtxCfg.obj, &strBuf);
    DRM_DEBUG("[cp7] setVersionIdentifier\n");
    strBuf = new_std_string(device_infos[1]);
    _ZN17storeservicescore20RequestContextConfig20setVersionIdentifierERKNSt6__ndk112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEE(
        reqCtxCfg.obj, &strBuf);
    DRM_DEBUG("[cp8] setPlatformIdentifier\n");
    strBuf = new_std_string(device_infos[2]);
    _ZN17storeservicescore20RequestContextConfig21setPlatformIdentifierERKNSt6__ndk112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEE(
        reqCtxCfg.obj, &strBuf);
    DRM_DEBUG("[cp9] setProductVersion\n");
    strBuf = new_std_string(device_infos[3]);
    _ZN17storeservicescore20RequestContextConfig17setProductVersionERKNSt6__ndk112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEE(
        reqCtxCfg.obj, &strBuf);
    DRM_DEBUG("[cp10] setDeviceModel\n");
    strBuf = new_std_string(device_infos[4]);
    _ZN17storeservicescore20RequestContextConfig14setDeviceModelERKNSt6__ndk112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEE(
        reqCtxCfg.obj, &strBuf);
    DRM_DEBUG("[cp11] setBuildVersion\n");
    strBuf = new_std_string(device_infos[5]);
    _ZN17storeservicescore20RequestContextConfig15setBuildVersionERKNSt6__ndk112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEE(
        reqCtxCfg.obj, &strBuf);
    DRM_DEBUG("[cp12] setLocaleIdentifier\n");
    strBuf = new_std_string(device_infos[6]);
    _ZN17storeservicescore20RequestContextConfig19setLocaleIdentifierERKNSt6__ndk112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEE(
        reqCtxCfg.obj, &strBuf);
    DRM_DEBUG("[cp13] setLanguageIdentifier\n");
    strBuf = new_std_string(device_infos[7]);
    _ZN17storeservicescore20RequestContextConfig21setLanguageIdentifierERKNSt6__ndk112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEE(
        reqCtxCfg.obj, &strBuf);

    /* Builds that expect host callbacks (4.9.x/5.x) get them here; a no-op when the libs export no such setters. */
    drm_lib_phase("PHASE_CONTEXT_CALLBACKS");
    install_request_context_callbacks(reqCtxCfg.obj);

    DRM_DEBUG("[cp14] RequestContextManager::configure\n");
    drm_lib_phase("PHASE_CONTEXT_MANAGER");
    _ZN21RequestContextManager9configureERKNSt6__ndk110shared_ptrIN17storeservicescore14RequestContextEEE(
        &reqCtx);
    DRM_DEBUG("[cp15] RequestContext::init\n");
    static uint8_t buf[88];
    drm_lib_phase("PHASE_CONTEXT_INIT");
    _ZN17storeservicescore14RequestContext4initERKNSt6__ndk110shared_ptrINS_20RequestContextConfigEEE(
        &buf, reqCtx.obj, &reqCtxCfg);
    DRM_DEBUG("[cp16] setFairPlayDirectoryPath\n");
    strBuf = new_std_string(drm_posix_path(args_info.base_dir_arg));
    drm_lib_phase("PHASE_CONTEXT_FAIRPLAY_PATH");
    _ZN17storeservicescore14RequestContext24setFairPlayDirectoryPathERKNSt6__ndk112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEE(
        reqCtx.obj, &strBuf);

    DRM_DEBUG("[cp17] make_shared AndroidPresentationInterface\n");
    drm_lib_phase("PHASE_PRESENTATION_CREATE");
    _ZNSt6__ndk110shared_ptrIN20androidstoreservices28AndroidPresentationInterfaceEE11make_sharedIJEEES3_DpOT_(
        &apInf);

    DRM_DEBUG("[cp18] setDialogHandler\n");
    _ZN20androidstoreservices28AndroidPresentationInterface16setDialogHandlerEPFvlNSt6__ndk110shared_ptrIN17storeservicescore14ProtocolDialogEEENS2_INS_36AndroidProtocolDialogResponseHandlerEEEE(
        apInf.obj, &dialogHandler);

    DRM_DEBUG("[cp19] setCredentialsHandler\n");
    _ZN20androidstoreservices28AndroidPresentationInterface21setCredentialsHandlerEPFvNSt6__ndk110shared_ptrIN17storeservicescore18CredentialsRequestEEENS2_INS_33AndroidCredentialsResponseHandlerEEEE(
        apInf.obj, &credentialHandler);

    DRM_DEBUG("[cp20] setPresentationInterface\n");
    drm_lib_phase("PHASE_PRESENTATION_BIND");
    _ZN17storeservicescore14RequestContext24setPresentationInterfaceERKNSt6__ndk110shared_ptrINS_21PresentationInterfaceEEE(
        reqCtx.obj, &apInf);

    DRM_DEBUG("[cp21] init_ctx done\n");
    return reqCtx;
}

extern uint8_t endLeaseCallback[32];
extern uint8_t pbErrCallback[32];
extern void hybris_init_callbacks(void);
extern void  start_recovery_thread(void);
extern int   is_recovery_active(void);
/* Returns current RecoveryState as int: 0=Running 1=Scheduled 2=Refreshing 3=Failed */
extern int   get_recovery_state(void);

int drm_auth_was_cancelled(void) { return g_auth_cancelled; }

int drm_prepare_auth_flow(struct shared_ptr context) {
    struct shared_ptr flow = {0};
    drm_lib_phase("PHASE_LOGIN_FLOW_CREATE");
    _ZNSt6__ndk110shared_ptrIN17storeservicescore16AuthenticateFlowEE11make_sharedIJRNS0_INS1_14RequestContextEEEEEES3_DpOT_(&flow, &context);
    return flow.obj ? 0 : -1;
}

#ifndef _WIN32
__attribute__((visibility("hidden")))
#endif
uint8_t mygo_native_account_login(struct shared_ptr reqCtx) {
    DRM_DEBUG("[+] logging in...\n");
    g_last_auth_error[0] = '\0';
    g_auth_cancelled = 0;
    g_last_dialog[0] = '\0';
    struct shared_ptr flow;
    drm_lib_phase("PHASE_LOGIN_FLOW_CREATE");
    _ZNSt6__ndk110shared_ptrIN17storeservicescore16AuthenticateFlowEE11make_sharedIJRNS0_INS1_14RequestContextEEEEEES3_DpOT_(
        &flow, &reqCtx);
    drm_lib_phase("PHASE_LOGIN_FLOW_RUN");
    _ZN17storeservicescore16AuthenticateFlow3runEv(flow.obj);
    drm_lib_phase("PHASE_LOGIN_FLOW_RESPONSE");
    struct shared_ptr *resp =
        _ZNK17storeservicescore16AuthenticateFlow8responseEv(flow.obj);
    if (resp == NULL || resp->obj == NULL) {
        mygo_native_diagnostic("login_empty_response", 1);
        snprintf(g_last_auth_error, sizeof(g_last_auth_error), "Apple did not answer the sign-in request");
        return 0;
    }
    drm_lib_phase("PHASE_LOGIN_RESPONSE_TYPE");
    const int respType =
        _ZNK17storeservicescore20AuthenticateResponse12responseTypeEv(
            resp->obj);
    mygo_native_diagnostic("login_response_type", respType);
    if (respType != 6) {
        const char *customer_msg = std_string_data(
            _ZNK17storeservicescore20AuthenticateResponse15customerMessageEv(resp->obj));
        if (customer_msg && *customer_msg) {
            fprintf(stderr, "[!] server message: %s\n", customer_msg);
            snprintf(g_last_auth_error, sizeof(g_last_auth_error), "%s", customer_msg);
        }
        if (g_last_dialog[0])
            snprintf(g_last_auth_error, sizeof(g_last_auth_error), "%s", g_last_dialog);

        drm_lib_phase("PHASE_LOGIN_RESPONSE_ERROR");
        struct shared_ptr *err = _ZNK17storeservicescore20AuthenticateResponse5errorEv(resp->obj);
        if (err != NULL && err->obj != NULL) {
            int code = store_error_code(err->obj);
            mygo_native_diagnostic("login_error_code", code);
            mygo_capture_error_details(err->obj);
            const char *what = _ZNK17storeservicescore19StoreErrorCondition4whatEv(err->obj);
            fprintf(stderr, "[!] auth error: code=%d, message=%s\n", code, what ? what : "none");
            if (!g_last_auth_error[0])
                snprintf(g_last_auth_error, sizeof(g_last_auth_error), "Apple rejected the sign-in");
        } else {

            fprintf(stderr, "[!] auth failed: response type %d\n", respType);
            if (!g_last_auth_error[0])
                snprintf(g_last_auth_error, sizeof(g_last_auth_error), "Apple rejected the sign-in");
        }
    }
    if (g_auth_cancelled && respType != 6)
        snprintf(g_last_auth_error, sizeof(g_last_auth_error), "Sign-in cancelled");
    if (respType == 6) {
        /* Only a successful sign-in replaces the old tokens: a wrong password must not sign the
         * existing session out. */
        remove(strcat_b(args_info.base_dir_arg, "/STOREFRONT_ID"));
        remove(strcat_b(args_info.base_dir_arg, "/MUSIC_TOKEN"));
    }
    return respType == 6;
    // struct shared_ptr subStatMgr;
    // _ZN20androidstoreservices30SVSubscriptionStatusMgrFactory6createEv(&subStatMgr);
    // struct shared_ptr data;
    // int method = 2;
    // _ZN20androidstoreservices27SVSubscriptionStatusMgrImpl33checkSubscriptionStatusFromSourceERKNSt6__ndk110shared_ptrIN17storeservicescore14RequestContextEEERKNS_23SVSubscriptionStatusMgr26SVSubscriptionStatusSourceE(&data,
    // subStatMgr.obj, &reqCtx, &method);
    // return 1;
}

static inline uint8_t readfull(const int connfd, void *const buf,
                               const size_t size) {
    size_t red = 0;
    while (size > red) {
        const ssize_t b = read(connfd, ((uint8_t *)buf) + red, size - red);
        if (b <= 0)
            return 0;
        red += b;
    }
    return 1;
}

static inline void writefull(const int connfd, void *const buf,
                             const size_t size) {
    size_t red = 0;
    while (size > red) {
        const ssize_t b = write(connfd, ((uint8_t *)buf) + red, size - red);
        if (b <= 0) {
            perror("write");
            break;
        }
        red += b;
    }
}

void *FHinstance = NULL;   /* SVFootHillSessionCtrl 单例 (会话持有者) */
void *preshareCtx = NULL;  /* prefetch 上下文缓存 (adam=="0" 时复用) */

/*
 * 派生某 (adam, uri) 的 kdContext (解密上下文)。
 *
 * 流程:
 *   getPersistentKey() 从 Apple 获取持久密钥 (SVFootHillPKey, 首个字段 ckc=contentKey,
 *   离线场景由服务端账户派生) → decryptContext(persistK) 得到 SVFootHillPContext →
 *   .kdContext() 返回实际 kdContext 指针。
 *
 * 注意:
 *   - 返回的是 void** (指向 kdContext 指针), 调用方需解引用 (如 NfcR(*kdContext,...))。
 *   - adam=="0" 走 prefetch 缓存路径。
 *   - 每次调用都会重新 getPersistentKey (contentKey 每次会话会变),
 *     但 decryptContext 派生的 kdContext 是 per-track 稳定的。
 */
/* getPersistentKey() returns an owning shared_ptr, and nothing in the library
 * drops that reference for us.  wrapper-lite's runtime fixes apply the same
 * rule here: every fetched persistent key must be released explicitly. */
static void release_persistent_key(struct shared_ptr *key) {
    if (!key) return;
    if (key->ctrl_blk) _ZNSt6__ndk119__shared_weak_count16__release_sharedEv(key->ctrl_blk);
    key->obj = NULL;
    key->ctrl_blk = NULL;
}

static void release_context_owner(struct shared_ptr *owner) {
    if (!owner) return;
    if (owner->obj) _ZNSt6__ndk110shared_ptrI18SVFootHillPContextED2Ev(owner);
    owner->obj = NULL;
    owner->ctrl_blk = NULL;
}

/* The prefetch context is cached, so its owning PContext shared_ptr (and the
 * persistent key it was derived from, when this path fetched it) must remain
 * alive until the next reset.  Non-prefetch owners are returned through the
 * caller's owner argument and are released after capture/use. */
static struct shared_ptr preshareOwner = {.obj = NULL, .ctrl_blk = NULL};
static struct shared_ptr preshareKey = {.obj = NULL, .ctrl_blk = NULL};

/* Drop both references every decryptContext() result is held by: the returned
 * shared_ptr and the session controller's context map.  resetAllContexts()
 * empties the latter.  A captured template is a copy, so this is safe once the
 * capture has finished; doing it on every reset keeps the FairPlay context
 * count bounded instead of failing after about 1024 /key captures. */
static void release_decrypt_ctxs(struct shared_ptr *owner) {
    release_context_owner(owner);
    release_context_owner(&preshareOwner);
    pthread_mutex_lock(&g_ctx_mutex);
    preshareCtx = NULL;
    pthread_mutex_unlock(&g_ctx_mutex);
    _ZN21SVFootHillSessionCtrl16resetAllContextsEv(FHinstance);
    release_persistent_key(&preshareKey);
}

/* Extended form of getKdContext.  known, when supplied, is the persistent key
 * the caller already fetched for this adam/uri; reusing it avoids a second
 * license round trip inside /key.  Otherwise the key is fetched into fetched,
 * whose previous contents are released first.  The caller owns *owner and
 * *fetched on return, except that prefetch ownership is moved into the static
 * preshareOwner/preshareKey pair. */
static void *getKdContext_with_owner(const char *const adam,
                                     const char *const uri,
                                     struct shared_ptr *owner,
                                     const struct shared_ptr *known,
                                     struct shared_ptr *fetched) {
    uint8_t isPreshare = (strcmp("0", adam) == 0);

    if (isPreshare) {
        pthread_mutex_lock(&g_ctx_mutex);
        void *cached = preshareCtx;
        pthread_mutex_unlock(&g_ctx_mutex);
        if (cached != NULL)
            return cached;
    }

#ifdef _WIN32
    if (g_dev_token == NULL || g_dev_token[0] == '\0') {
        fprintf(stderr, "[drm] key context unavailable: device token is missing\n");
        return NULL;
    }
    if (!offlineFlag) {
        fprintf(stderr, "[drm] key context unavailable: Windows FairPlay subscription is not active\n");
        return NULL;
    }
#endif
    DRM_DEBUG("[.] adamId: %s, uri: %s\n", adam, uri);

    union std_string defaultId = new_std_string(adam);
    union std_string keyUri = new_std_string(uri);
    union std_string keyFormat =
        new_std_string("com.apple.streamingkeydelivery");
    union std_string keyFormatVer = new_std_string("1");
    union std_string serverUri = new_std_string(
        "https://play.itunes.apple.com/WebObjects/MZPlay.woa/music/fps");
    union std_string protocolType = new_std_string("simplified");
    union std_string fpsCert = new_std_string(fairplayCert);

    const struct shared_ptr *persistK = known;
    struct shared_ptr fetchedKey = {.obj = NULL, .ctrl_blk = NULL};
    if ((!persistK || persistK->obj == NULL) && fetched) {
        release_persistent_key(fetched);
        _ZN21SVFootHillSessionCtrl16getPersistentKeyERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEES8_S8_S8_S8_S8_S8_S8_(
            fetched, FHinstance, &defaultId, &defaultId, &keyUri, &keyFormat,
            &keyFormatVer, &serverUri, &protocolType, &fpsCert);
        persistK = fetched;
    } else if (!persistK || persistK->obj == NULL) {
        _ZN21SVFootHillSessionCtrl16getPersistentKeyERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEES8_S8_S8_S8_S8_S8_S8_(
            &fetchedKey, FHinstance, &defaultId, &defaultId, &keyUri, &keyFormat,
            &keyFormatVer, &serverUri, &protocolType, &fpsCert);
        persistK = &fetchedKey;
    }

    if (!persistK || persistK->obj == NULL) {
        release_persistent_key(&fetchedKey);
        return NULL;
    }

    struct shared_ptr SVFootHillPContext = {.obj = NULL, .ctrl_blk = NULL};
    _ZN21SVFootHillSessionCtrl14decryptContextERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEERKN11SVDecryptor15SVDecryptorTypeERKb(
        &SVFootHillPContext, FHinstance, persistK->obj);

    release_persistent_key(&fetchedKey);
    /* The persistent key stays owned by the caller: SVFootHillPContext reads
     * the CKC through it, so a cached decrypt context has to keep both alive.
     * wrapper-lite holds the key for the duration of a capture the same way,
     * and the macOS key-context cache stores key + owner per cache entry.
     * Keys supplied through `known` belong to the caller and are never
     * consumed here. */
    if (SVFootHillPContext.obj == NULL)
        return NULL;

    void *kdContext =
        *_ZNK18SVFootHillPContext9kdContextEv(SVFootHillPContext.obj);

    if (kdContext != NULL && isPreshare) {
        pthread_mutex_lock(&g_ctx_mutex);
        preshareCtx = kdContext;
        pthread_mutex_unlock(&g_ctx_mutex);
        release_context_owner(&preshareOwner);
        preshareOwner = SVFootHillPContext;
        if (fetched && fetched->obj) {
            release_persistent_key(&preshareKey);
            preshareKey = *fetched;
            fetched->obj = NULL;
            fetched->ctrl_blk = NULL;
        }
    } else if (owner) {
        *owner = SVFootHillPContext;
    } else {
        /* Legacy callers did not retain the owner.  The session controller's
         * context map still holds the context; dropping only this returned
         * reference avoids the extra leak without weakening that map. */
        release_context_owner(&SVFootHillPContext);
    }

    return kdContext;
}

/*
 * 派生某 (adam, uri) 的 kdContext (解密上下文)。  This compatibility wrapper
 * keeps the original two-argument API for the raw decrypt service while using
 * the owning/shared_ptr-aware implementation above.
 */
void *getKdContext(const char *const adam,
                                 const char *const uri) {
    struct shared_ptr owner = {.obj = NULL, .ctrl_blk = NULL};
    struct shared_ptr fetched = {.obj = NULL, .ctrl_blk = NULL};
    void *kd = getKdContext_with_owner(adam, uri, &owner, NULL, &fetched);
    release_context_owner(&owner);
    release_persistent_key(&fetched);
    return kd;
}

/*
 * 刷新解密会话: 重新请求播放租约 + 重置所有上下文 + 重建 prefetch 上下文。
 * 在 40020 key server 捕获 content 模板前调用, 把 FHinstance 会话归一化到
 * 与真实解密流程一致的状态 (否则 standalone 的 ctx/r1_entry 会不一致)。
 */
/* Bumped on every recovery refresh so callers can drop cached key contexts. */
volatile unsigned g_decrypt_epoch = 0;
/* Bumped only when a new Apple playback lease is requested (unlike
 * g_decrypt_epoch which also bumps on local kd LRU eviction). */
volatile unsigned g_lease_epoch = 1;

/* Serialises every call into Apple's FairPlay code (key opens, sample decrypts,
 * this reset), as handle() does by serving one connection at a time. Holding it
 * here also means no decrypt can run on a context resetAllContexts() is freeing. */
pthread_mutex_t g_fp_call_mutex = PTHREAD_MUTEX_INITIALIZER;

/* Caller must hold g_fp_call_mutex.  Having a locked variant lets /key retry
 * with a refresh while already serialised; calling the public locking wrapper
 * there would deadlock. */
static void refresh_decrypt_ctx_locked(void) {
    uint8_t autom = 1;
    __atomic_add_fetch(&g_decrypt_epoch, 1, __ATOMIC_SEQ_CST);

    /* Request a new playback lease from Apple. */
    _ZN22SVPlaybackLeaseManager12requestLeaseERKb(leaseMgr, &autom);
    __atomic_add_fetch(&g_lease_epoch, 1, __ATOMIC_SEQ_CST);

    struct shared_ptr none = {.obj = NULL, .ctrl_blk = NULL};
    release_decrypt_ctxs(&none);

    /* Rebuild the prefetch context.  Ownership of its PContext/key moves into
     * preshareOwner/preshareKey inside getKdContext_with_owner(). */
    struct shared_ptr owner = {.obj = NULL, .ctrl_blk = NULL};
    struct shared_ptr fetched = {.obj = NULL, .ctrl_blk = NULL};
    getKdContext_with_owner("0", "skd://itunes.apple.com/P000000000/s1/e1",
                            &owner, NULL, &fetched);
    release_context_owner(&owner);
    release_persistent_key(&fetched);
}

void refresh_decrypt_ctx(void) {
    /* Bounded and owner-tracking: this runs on the recovery worker, which must
     * not park behind a wedged guest call, and its own abort recovery point
     * needs to know it owns the lock. */
    if (fp_call_lock() != 0) {
        fprintf(stderr, "[recovery] refresh skipped: FairPlay call lock is busy\n");
        return;
    }
    refresh_decrypt_ctx_locked();
    fp_call_unlock();
    fprintf(stderr, "[!] refreshed context\n");
}

/* Called by the recovery worker to determine whether reacquisition produced
 * a usable decrypt context.  Reads preshareCtx under g_ctx_mutex. */
int is_preshare_ctx_ready(void) {
    pthread_mutex_lock(&g_ctx_mutex);
    int ready = (preshareCtx != NULL);
    pthread_mutex_unlock(&g_ctx_mutex);
    return ready;
}

/*
 * 10020 样本解密服务主循环 (与 main.go 测试协议对应):
 *   外层按 (adam, uri) 建立解密上下文 (每首歌一次连接, 每首歌 prefetch+content 两轮),
 *   内层循环收 [4B LE size][密文] → NfcR 解密 → 写回等长明文, size<=0 结束内层。
 * 协议:
 *   [1B len]["0"] + [1B len][prefetchKey]           → prefetch 上下文
 *   [4B size][sample0 密文] → 明文
 *   {0,0,0,0}                                        → 内层 size=0, 回外层
 *   [1B len][adamID] + [1B len][contentKeyURI]      → content 上下文
 *   [4B size][sample1 密文] → 明文
 *   {0,0,0,0,0}                                      → 收尾关闭
 */
void handle(const int connfd) {
    while (1) {
        /* Fail fast during lease recovery: avoid queuing FairPlay key-
         * delivery requests to Apple's servers while the recovery worker
         * is already performing a refresh cycle.  The client receives an
         * EOF/broken-pipe and should retry after a brief pause. */
        if (is_recovery_active()) {
            fprintf(stderr, "[.] decrypt request refused: lease recovery in progress\n");
            return;
        }

        uint8_t adamSize;
        if (!readfull(connfd, &adamSize, sizeof(uint8_t)))
            return;
        if (adamSize <= 0)
            return;

        char adam[adamSize + 1];
        if (!readfull(connfd, adam, adamSize))
            return;
        adam[adamSize] = '\0';

        uint8_t uri_size;
        if (!readfull(connfd, &uri_size, sizeof(uint8_t)))
            return;

        char uri[uri_size + 1];
        if (!readfull(connfd, uri, uri_size))
            return;
        uri[uri_size] = '\0';

        void **const kdContext = getKdContext(adam, uri);
        if (kdContext == NULL)
            return;

        while (1) {
            uint32_t size;
            if (!readfull(connfd, &size, sizeof(uint32_t))) {
                perror("read");
                return;
            }

            if (size <= 0)
                break;

            void *sample = malloc(size);
            if (sample == NULL) {
                perror("malloc");
                return;
            }
            if (!readfull(connfd, sample, size)) {
                free(sample);
                perror("read");
                return;
            }

            NfcRKVnxuKZy04KWbdFu71Ou(*kdContext, 5, sample, sample, size);
            writefull(connfd, sample, size);
            free(sample);
        }
    }
}

extern uint8_t handle_cpp(int);

inline static int new_socket() {
    const int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, IPPROTO_TCP);
    if (fd == -1) {
        perror("socket");
        return EXIT_FAILURE;
    }
    const int optval = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &optval, sizeof(optval));

    static struct sockaddr_in serv_addr = {.sin_family = AF_INET};
    inet_pton(AF_INET, args_info.host_arg, &serv_addr.sin_addr);
    serv_addr.sin_port = htons(args_info.decrypt_port_arg);
    if (bind(fd, (struct sockaddr *)&serv_addr, sizeof(serv_addr)) == -1) {
        perror("bind");
        return EXIT_FAILURE;
    }

    if (listen(fd, 5) == -1) {
        perror("listen");
        return EXIT_FAILURE;
    }

    fprintf(stderr, "[!] listening %s:%d\n", args_info.host_arg, args_info.decrypt_port_arg);
    // close(STDOUT_FILENO);

    static struct sockaddr_in peer_addr;
    static socklen_t peer_addr_size = sizeof(peer_addr);
    while (1) {
        const int connfd = accept4(fd, (struct sockaddr *)&peer_addr,
                                   &peer_addr_size, SOCK_CLOEXEC);
        if (connfd == -1) {
            if (errno == ENETDOWN || errno == EPROTO || errno == ENOPROTOOPT ||
                errno == EHOSTDOWN || errno == ENONET ||
                errno == EHOSTUNREACH || errno == EOPNOTSUPP ||
                errno == ENETUNREACH)
                continue;
            perror("accept4");
            return EXIT_FAILURE;
        }

        if (!handle_cpp(connfd)) {
            uint8_t autom = 1;
            _ZN22SVPlaybackLeaseManager12requestLeaseERKb(leaseMgr, &autom);
        }
        // if (sigsetjmp(catcher.env, 0) == 0) {
        //     catcher.do_jump = 1;
        //     handle(connfd);
        // }
        // catcher.do_jump = 0;

        if (close(connfd) == -1) {
            perror("close");
            return EXIT_FAILURE;
        }
    }
}


static void free_guest_std_string(union std_string *s) {
    if (!s) return;
    _ZNSt6__ndk112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEED1Ev(s);
    free(s);
}

static void release_guest_shared_vector(struct std_vector *v) {
    if (!v) return;
    drm_release_shared_vector(&v->begin, &v->end, &v->end_capacity,
                              _ZNSt6__ndk119__shared_weak_count16__release_sharedEv,
                              guest_operator_delete);
}

static void free_asset_sinf_groups(drm_asset_sinf_group_t *groups, size_t count) {
    if (!groups) return;
    for (size_t i = 0; i < count; ++i) {
        free(groups[i].url);
        for (size_t j = 0; j < groups[i].sinf_count; ++j) {
            free(groups[i].sinfs[j].sinf2);
        }
        free(groups[i].sinfs);
    }
    free(groups);
}

/* out_key: if non-NULL, receives a strdup'd downloadKey string (caller must free).
 * Set to NULL on failure or if the asset carries no downloadKey.
 * out_assets / out_asset_count: if non-NULL, receive per-asset sinf2 blobs from
 * the same PurchaseResponse (skipping empty and HLS .m3u8 assets whose
 * PurchaseAsset::sinfs() crashes inside Apple's library). */
const char* get_m3u8_method_download_with_sinfs(struct shared_ptr reqCtx, uint64_t adam,
                                                char **out_key,
                                                drm_asset_sinf_group_t **out_assets,
                                                size_t *out_asset_count) {
    if (out_key) *out_key = NULL;
    if (out_assets) *out_assets = NULL;
    if (out_asset_count) *out_asset_count = 0;
    void *purchase_request = calloc(1, 1024);
    if (!purchase_request) return NULL;

    struct std_vector items = {0};
    struct std_vector assets = {0};
    char *result = NULL;
    drm_asset_sinf_group_t *groups = NULL;
    size_t group_count = 0;

    _ZN17storeservicescore15PurchaseRequestC2ERKNSt6__ndk110shared_ptrINS_14RequestContextEEE(purchase_request, &reqCtx);
    _ZN17storeservicescore15PurchaseRequest23setProcessDialogActionsEb(purchase_request, 1);
    union std_string urlBagKey = new_std_string("subDownload");
    _ZN17storeservicescore15PurchaseRequest12setURLBagKeyERKNSt6__ndk112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEE(purchase_request, &urlBagKey);
    char buyParametersStr[128];
    snprintf(buyParametersStr, sizeof(buyParametersStr),
             "salableAdamId=%" PRIu64 "&price=0&pricingParameters=SUBS&productType=S", adam);
    union std_string buyParameters = new_std_string(buyParametersStr);
    _ZN17storeservicescore15PurchaseRequest16setBuyParametersERKNSt6__ndk112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEE(purchase_request, &buyParameters);
    _ZN17storeservicescore15PurchaseRequest3runEv(purchase_request);

    struct shared_ptr *response = _ZNK17storeservicescore15PurchaseRequest8responseEv(purchase_request);
    if (response && response->obj) {
        struct shared_ptr *error = _ZN17storeservicescore16PurchaseResponse5errorEv(response->obj);
        if (!error || error->obj == NULL) {
            items = _ZNK17storeservicescore16PurchaseResponse5itemsEv(response->obj);
            const drm_shared_ptr_layout_t *firstItem = drm_shared_vector_first(items.begin, items.end);
            if (firstItem && firstItem->obj) {
                assets = _ZNK17storeservicescore12PurchaseItem6assetsEv(firstItem->obj);
                const drm_shared_ptr_layout_t *lastAsset = drm_shared_vector_last(assets.begin, assets.end);
                if (lastAsset && lastAsset->obj) {
                    union std_string url_str = {0};
                    _ZNK17storeservicescore13PurchaseAsset3URLEv(&url_str, lastAsset->obj);
                    const char *url = std_string_data(&url_str);
                    if (url && *url) {
                        result = strdup(url);
                    }
                    _ZNSt6__ndk112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEED1Ev(&url_str);

                    if (result && out_key) {
                        union std_string key_str = {0};
                        _ZNK17storeservicescore13PurchaseAsset11downloadKeyEv(&key_str, lastAsset->obj);
                        const char *key = std_string_data(&key_str);
                        if (key && *key) {
                            *out_key = strdup(key);
                            DRM_DEBUG("[.] downloadKey for %" PRIu64 ": %.16s...\n", adam, *out_key);
                        } else {
                            DRM_DEBUG("[.] downloadKey for %" PRIu64 ": empty\n", adam);
                        }
                        _ZNSt6__ndk112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEED1Ev(&key_str);
                    }

                    if (result && out_assets && out_asset_count) {
                        const size_t asset_count = drm_shared_vector_count(assets.begin, assets.end);
                        const drm_shared_ptr_layout_t *asset_arr =
                            (const drm_shared_ptr_layout_t *)assets.begin;
                        if (asset_count > 0) {
                            groups = (drm_asset_sinf_group_t *)calloc(asset_count, sizeof(*groups));
                        }
                        for (size_t ai = 0; groups && ai < asset_count; ++ai) {
                            if (!asset_arr[ai].obj) continue;
                            union std_string asset_url = {0};
                            _ZNK17storeservicescore13PurchaseAsset3URLEv(&asset_url, asset_arr[ai].obj);
                            const char *asset_url_str = std_string_data(&asset_url);
                            char *url_copy = (asset_url_str && *asset_url_str) ? strdup(asset_url_str) : NULL;
                            _ZNSt6__ndk112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEED1Ev(&asset_url);

                            /* HLS playlists carry no sinfs; PurchaseAsset::sinfs() dereferences a
                             * missing "sinfs" key and crashes, so skip them unconditionally. */
                            if (!url_copy || !*url_copy || strstr(url_copy, ".m3u8") != NULL) {
                                free(url_copy);
                                continue;
                            }

                            struct std_vector sinfs = _ZNK17storeservicescore13PurchaseAsset5sinfsEv(asset_arr[ai].obj);
                            const size_t sinf_count = drm_shared_vector_count(sinfs.begin, sinfs.end);
                            const drm_shared_ptr_layout_t *sinf_arr =
                                (const drm_shared_ptr_layout_t *)sinfs.begin;
                            drm_sinf_entry_t *entries = NULL;
                            size_t entry_count = 0;
                            if (sinf_count > 0) {
                                entries = (drm_sinf_entry_t *)calloc(sinf_count, sizeof(*entries));
                            }
                            for (size_t si = 0; entries && si < sinf_count; ++si) {
                                if (!sinf_arr[si].obj) continue;
                                struct shared_ptr *sinf2 =
                                    _ZNK17storeservicescore12FairPlaySinf9sinf2DataEv(sinf_arr[si].obj);
                                if (!sinf2 || !sinf2->obj) continue;
                                const size_t len = _ZNK13mediaplatform4Data6lengthEv(sinf2->obj);
                                const uint8_t *bytes =
                                    (const uint8_t *)_ZNK13mediaplatform4Data5bytesEv(sinf2->obj);
                                if (!bytes || len == 0 || len > (16u << 20)) continue;
                                uint8_t *blob = (uint8_t *)malloc(len);
                                if (!blob) continue;
                                memcpy(blob, bytes, len);
                                entries[entry_count].id =
                                    _ZNK17storeservicescore12FairPlaySinf10identifierEv(sinf_arr[si].obj);
                                entries[entry_count].sinf2 = blob;
                                entries[entry_count].sinf2_len = len;
                                entry_count++;
                            }
                            release_guest_shared_vector(&sinfs);

                            if (entry_count > 0) {
                                groups[group_count].url = url_copy;
                                groups[group_count].sinfs = entries;
                                groups[group_count].sinf_count = entry_count;
                                group_count++;
                            } else {
                                free(entries);
                                free(url_copy);
                            }
                        }
                    }
                }
            }
        }
    }

    release_guest_shared_vector(&assets);
    release_guest_shared_vector(&items);
    _ZN17storeservicescore15PurchaseRequestD2Ev(purchase_request);
    free(purchase_request);

    if (result && out_assets && out_asset_count) {
        if (group_count > 0) {
            *out_assets = groups;
            *out_asset_count = group_count;
        } else {
            free_asset_sinf_groups(groups, group_count);
        }
    } else {
        free_asset_sinf_groups(groups, group_count);
    }
    return result;
}

const char* get_m3u8_method_download(struct shared_ptr reqCtx, uint64_t adam, char **out_key) {
    return get_m3u8_method_download_with_sinfs(reqCtx, adam, out_key, NULL, NULL);
}


/* out_key: if non-NULL, receives a strdup'd downloadKey from the lease PlaybackAsset
 * (caller must free). NULL on failure or if the asset carries no downloadKey. */
const char* get_m3u8_method_play(uint8_t leaseMgr[16], uint64_t adam, char **out_key) {
    if (out_key) *out_key = NULL;
    /* Note: new_std_vector(&HLS) borrows stack storage (&HLS); never free HLSParam.begin. */
    union std_string HLS = new_std_string_short_mode("HLS");
    struct std_vector HLSParam = new_std_vector(&HLS);
    static uint8_t z0 = 0;
    struct shared_ptr ptr_result = {0};
    _ZN22SVPlaybackLeaseManager12requestAssetERKmRKNSt6__ndk16vectorINS2_12basic_stringIcNS2_11char_traitsIcEENS2_9allocatorIcEEEENS7_IS9_EEEERKb(
        &ptr_result, leaseMgr, &adam, &HLSParam, &z0
    );

    if (ptr_result.obj == NULL) {
        release_persistent_key(&ptr_result);
        return NULL;
    }

    char *result = NULL;
    if (_ZNK23SVPlaybackAssetResponse13hasValidAssetEv(ptr_result.obj)) {
        struct shared_ptr *playbackAsset = _ZNK23SVPlaybackAssetResponse13playbackAssetEv(ptr_result.obj);
        if (playbackAsset != NULL && playbackAsset->obj != NULL) {
            void *playbackObj = playbackAsset->obj;

            union std_string *m3u8 = calloc(1, sizeof(union std_string));
            if (m3u8 != NULL) {
                _ZNK17storeservicescore13PlaybackAsset9URLStringEv(m3u8, playbackObj);
                const char *m3u8_str = std_string_data(m3u8);
                if (m3u8_str != NULL) {
                    result = strdup(m3u8_str);
                }
                free_guest_std_string(m3u8);
            }

            if (result && out_key) {
                union std_string *key_str = calloc(1, sizeof(union std_string));
                if (key_str) {
                    _ZNK17storeservicescore13PlaybackAsset11downloadKeyEv(key_str, playbackObj);
                    const char *key = std_string_data(key_str);
                    if (key && *key) {
                        *out_key = strdup(key);
                        DRM_DEBUG("[.] lease downloadKey for %" PRIu64 ": %.16s...\n", adam, *out_key);
                    } else {
                        DRM_DEBUG("[.] lease downloadKey for %" PRIu64 ": empty\n", adam);
                    }
                    free_guest_std_string(key_str);
                }
            }
        }
    }

    release_persistent_key(&ptr_result);
    return result;
}

/* Request video flavors from the lease manager matching the real Android app behavior:
 * pass all flavors as a single vector with force=true.
 * Returns strdup'd URL on success, NULL on failure. */
static const char* request_video_flavors(uint8_t leaseMgr[16], uint64_t adam,
                                         char **out_key) {
    if (out_key) *out_key = NULL;
    static const char *flavor_names[] = {"720p", "hdmv", "480p", "sdmv"};
    union std_string flavors[4];
    for (int i = 0; i < 4; i++)
        flavors[i] = new_std_string_short_mode(flavor_names[i]);
    struct std_vector flavParam = {
        .begin = flavors,
        .end = (char*)flavors + sizeof(flavors),
        .end_capacity = (char*)flavors + sizeof(flavors),
    };
    static uint8_t z1 = 1;
    struct shared_ptr ptr_result = {0};
    _ZN22SVPlaybackLeaseManager12requestAssetERKmRKNSt6__ndk16vectorINS2_12basic_stringIcNS2_11char_traitsIcEENS2_9allocatorIcEEEENS7_IS9_EEEERKb(
        &ptr_result, leaseMgr, &adam, &flavParam, &z1
    );

    if (ptr_result.obj == NULL) {
        fprintf(stderr, "[!] video: requestAsset NULL for %" PRIu64 "\n", adam);
        release_persistent_key(&ptr_result);
        return NULL;
    }

    if (!(_ZNK23SVPlaybackAssetResponse13hasValidAssetEv(ptr_result.obj) & 0xFF)) {
        int ec = _ZNK23SVPlaybackAssetResponse9errorCodeEv(ptr_result.obj);
        fprintf(stderr, "[!] video: hasValidAsset=false errorCode=%d for %" PRIu64 "\n", ec, adam);
        release_persistent_key(&ptr_result);
        return NULL;
    }

    int hv = _ZNK23SVPlaybackAssetResponse13hasValidAssetEv(ptr_result.obj);
    struct shared_ptr *playbackAsset = _ZNK23SVPlaybackAssetResponse13playbackAssetEv(ptr_result.obj);
    DRM_DEBUG("[.] video: resp=%p hasValid=%d assetPtr=%p asset.obj=%p for %" PRIu64 "\n",
            ptr_result.obj, hv,
            (void*)playbackAsset,
            playbackAsset ? (void*)playbackAsset->obj : NULL,
            adam);
    if (playbackAsset == NULL || playbackAsset->obj == NULL) {
        fprintf(stderr, "[!] video: playbackAsset NULL for %" PRIu64 "\n", adam);
        release_persistent_key(&ptr_result);
        return NULL;
    }

    void *playbackObj = playbackAsset->obj;

    union std_string *url_str = malloc(sizeof(union std_string));
    if (url_str == NULL) {
        release_persistent_key(&ptr_result);
        return NULL;
    }
    _ZNK17storeservicescore13PlaybackAsset9URLStringEv(url_str, playbackObj);

    const char *url = std_string_data(url_str);
    if (url == NULL || *url == '\0') {
        fprintf(stderr, "[!] video: URLString empty for %" PRIu64 "\n", adam);
        free_guest_std_string(url_str);
        release_persistent_key(&ptr_result);
        return NULL;
    }

    char *result = strdup(url);
    free_guest_std_string(url_str);

    /* Extract downloadKey (may be empty for MV — that's OK) */
    if (result && out_key) {
        union std_string *key_str = malloc(sizeof(union std_string));
        if (key_str) {
            _ZNK17storeservicescore13PlaybackAsset11downloadKeyEv(key_str, playbackObj);
            const char *key = std_string_data(key_str);
            if (key && *key) {
                *out_key = strdup(key);
                DRM_DEBUG("[.] video: downloadKey for %" PRIu64 " len=%zu\n", adam, strlen(*out_key));
            } else {
                DRM_DEBUG("[.] video: downloadKey empty for %" PRIu64 " (expected for MV)\n", adam);
            }
            free_guest_std_string(key_str);
        }
    }

    /* Extract sinfs and create itun decryptor for this asset */
    {
        struct std_vector sinf_vec = {0};
        _ZNK17storeservicescore13PlaybackAsset5sinfsEv(&sinf_vec, playbackObj);

        size_t sinf_count = 0;
        if (sinf_vec.begin && sinf_vec.end > sinf_vec.begin) {
            sinf_count = ((char*)sinf_vec.end - (char*)sinf_vec.begin) / sizeof(struct FairPlaySinf);
        }
        DRM_DEBUG("[.] video: sinfs count=%zu for %" PRIu64 "\n", sinf_count, adam);

        if (sinf_count > 0) {
            struct FairPlaySinf *sinf = (struct FairPlaySinf *)sinf_vec.begin;
            DRM_DEBUG("[.] video: sinf[0] id=%ld sinfData.obj=%p sinf2Data.obj=%p\n",
                    (long)sinf->identifier, sinf->sinfData.obj, sinf->sinf2Data.obj);

            const uint8_t *key_data = NULL;
            uint32_t key_len = 0;
            const uint8_t *iv_data = NULL;
            uint32_t iv_len = 0;

            if (sinf->sinfData.obj) {
                struct FairPlayData *fpd = (struct FairPlayData *)sinf->sinfData.obj;
                key_data = fpd->bytes_ptr;
                key_len = fpd->length;
                DRM_DEBUG("[.] video: sinfData bytes=%p len=%u\n", key_data, key_len);
            }
            if (sinf->sinf2Data.obj) {
                struct FairPlayData *fpd2 = (struct FairPlayData *)sinf->sinf2Data.obj;
                iv_data = fpd2->bytes_ptr;
                iv_len = fpd2->length;
                DRM_DEBUG("[.] video: sinf2Data bytes=%p len=%u\n", iv_data, iv_len);
            }

            if (key_data && key_len > 0) {
                int prot_type = 3;    // itun
                int track_type = 1;   // video
                uint8_t b_true = 1;
                uint8_t b_false = 0;
                struct shared_ptr new_dec = {0};

                DRM_DEBUG("[.] video: creating SVPastisDecryptor protType=%d trackType=%d keyLen=%u ivLen=%u\n",
                        prot_type, track_type, key_len, iv_len);

                _ZN18SVDecryptorFactory6createERKN11SVDecryptor15SVDecryptorTypeEPKhRKjS5_S7_RKNS0_20SVDecryptorTrackTypeERKbSC_(
                    &new_dec, &prot_type, key_data, &key_len,
                    iv_data ? iv_data : (const uint8_t*)"", &iv_len,
                    &track_type, &b_true, &b_false);

                if (new_dec.obj) {
                    DRM_DEBUG("[+] video: SVPastisDecryptor created at %p for %" PRIu64 "\n", new_dec.obj, adam);
                    pthread_mutex_lock(&g_itun_mutex);
                    g_itun_decryptor = new_dec;
                    g_itun_adam_id = adam;
                    pthread_mutex_unlock(&g_itun_mutex);
                } else {
                    fprintf(stderr, "[!] video: SVDecryptorFactory::create returned NULL for %" PRIu64 "\n", adam);
                }
            }
        }
    }

    DRM_DEBUG("[.] video: URL for %" PRIu64 " = %.80s...\n", adam, result);
    release_persistent_key(&ptr_result);
    return result;
}

/* Request progressive MV playback matching the real Android app:
   all video flavors [720p, hdmv, 480p, sdmv] in a single vector call with force=true.
   downloadKey is empty for MV content — the file is itun-encrypted and decrypted client-side. */
const char* get_progressive_method_play(uint8_t leaseMgr[16], uint64_t adam, char **out_key) {
    if (out_key) *out_key = NULL;
    const char *url = request_video_flavors(leaseMgr, adam, out_key);
    if (url) {
        DRM_DEBUG("[.] progressive: got URL for %" PRIu64 "\n", adam);
        return url;
    }
    fprintf(stderr, "[!] progressive: no valid asset for %" PRIu64 "\n", adam);
    return NULL;
}

/*
 * 20020 M3U8 流地址服务: 收 [1B len][adamId 数字串] → 返回该歌的 M3U8 URL + 换行。
 * 由 get_m3u8_method_download/play 经 PlaybackAsset 从 Apple 获取。
 */

void handle_m3u8(const int connfd) {
    while (1)
    {
        uint8_t adamSize;
        if (!readfull(connfd, &adamSize, sizeof(uint8_t))) {
            return;
        }
        if (adamSize <= 0) {
            return;
        }
        char adam[adamSize + 1];
        for (int i=0; i<adamSize; i=i+1) {
            readfull(connfd, &adam[i], sizeof(uint8_t));
        }
        adam[adamSize] = '\0';
        char *ptr;
        uint64_t adamID = strtoull(adam, &ptr, 10);
        const char *m3u8;

        /* During lease recovery the decrypt context is being rebuilt.
         * Return an empty line (same as a failed asset request) so the
         * client can detect the condition and retry rather than waiting
         * on a network call that will fail anyway. */
        if (is_recovery_active()) {
            fprintf(stderr, "[.] m3u8 request refused: lease recovery in progress\n");
            writefull(connfd, "\n", 1);
            continue;
        }

        if (offlineFlag) {
            m3u8 = get_m3u8_method_download(reqCtx, adamID, NULL);
        } else {
            m3u8 = get_m3u8_method_play(leaseMgr, adamID, NULL);
        }
        if (m3u8 == NULL) {
            fprintf(stderr, "[.] failed to get m3u8 of adamId: %" PRIu64 "\n", adamID);
            writefull(connfd, "\n", sizeof("\n"));
        } else {
            DRM_DEBUG("[.] m3u8 adamId: %" PRIu64 ", url: %s\n", adamID, m3u8);
            char *with_newline = malloc(strlen(m3u8) + 2);
            if (with_newline) {
                strcpy(with_newline, m3u8);
                strcat(with_newline, "\n");
                writefull(connfd, with_newline, strlen(with_newline));
                free(with_newline);
            }
            free((void *)m3u8);
        }
    }
}

static inline void *new_socket_m3u8(void *args) {
    const int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, IPPROTO_TCP);
    if (fd == -1) {
        perror("socket");
    }
    const int optval = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &optval, sizeof(optval));

    static struct sockaddr_in serv_addr = {.sin_family = AF_INET};
    inet_pton(AF_INET, args_info.host_arg, &serv_addr.sin_addr);
    serv_addr.sin_port = htons(args_info.m3u8_port_arg);
    if (bind(fd, (struct sockaddr *)&serv_addr, sizeof(serv_addr)) == -1) {
        perror("bind");
    }

    if (listen(fd, 5) == -1) {
        perror("listen");
    }

    fprintf(stderr, "[!] listening m3u8 request on %s:%d\n", args_info.host_arg, args_info.m3u8_port_arg);
    // close(STDOUT_FILENO);

    static struct sockaddr_in peer_addr;
    static socklen_t peer_addr_size = sizeof(peer_addr);
    while (1) {
        const int connfd = accept4(fd, (struct sockaddr *)&peer_addr,
                                   &peer_addr_size, SOCK_CLOEXEC);
        if (connfd == -1) {
            if (errno == ENETDOWN || errno == EPROTO || errno == ENOPROTOOPT ||
                errno == EHOSTDOWN || errno == ENONET ||
                errno == EHOSTUNREACH || errno == EOPNOTSUPP ||
                errno == ENETUNREACH)
                continue;
            perror("accept4");
            
        }

        handle_m3u8(connfd);

        if (close(connfd) == -1) {
            perror("close");
        }
    }
}

/* ==================== Key delivery HTTP service ====================
 * GET /key?adamId=<id>[&uri=<skd://...>]
 *   返回 { "adamId":..., "keyUri":..., "contentKey":... }
 *   contentKey = 离线 persistentKey（服务端持账号派生，不含账号凭据）
 */

static char *url_decode(const char *src) {
    size_t len = strlen(src);
    char *dst = malloc(len + 1);
    if (!dst) return NULL;
    size_t j = 0;
    for (size_t i = 0; i < len; i++) {
        if (src[i] == '%' && i + 2 < len && isxdigit((unsigned char)src[i+1]) && isxdigit((unsigned char)src[i+2])) {
            char hi = src[i+1], lo = src[i+2];
            int h = (hi <= '9') ? hi - '0' : (tolower((unsigned char)hi) - 'a' + 10);
            int l = (lo <= '9') ? lo - '0' : (tolower((unsigned char)lo) - 'a' + 10);
            dst[j++] = (char)((h << 4) | l);
            i += 2;
        } else {
            dst[j++] = src[i];
        }
    }
    dst[j] = '\0';
    return dst;
}

/* ---- CKC -> short contentKey conversion capture ----
 * getPersistentKey() hands the CKC from /fps to the KD engine's
 * KDPersistFromCKCWithAT (exported as MYiCHr2n1RFBPK6tHo in
 * libandroidappmusic.so) and receives the short contentKey (468 B online,
 * 452 B offline) that Rinha consumes. SVFootHillPKey keeps only the original
 * CKC, so hook the entry once (SysV AMD64 ABI on Windows x64!) and copy the
 * converted output buffer. */
typedef int (__attribute__((sysv_abi)) *kd_persist_fn)(
    void *kd_exchange, const void *ckc, uint32_t ckc_len,
    const void *at, uint32_t at_len,
    uint8_t **out_buf, uint32_t *out_len);

static kd_persist_fn g_kd_persist_orig = NULL;
static int g_kd_hooked = 0;
static pthread_mutex_t g_kd_cap_mutex = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_kd_seq = 0;
static uint8_t *g_kd_out = NULL;
static size_t g_kd_out_len = 0;
static int g_kd_rc = -1;

extern void *hybris_guest_symbol_global(const char *name);

static int __attribute__((sysv_abi)) kd_persist_hook(
    void *kd_exchange, const void *ckc, uint32_t ckc_len,
    const void *at, uint32_t at_len,
    uint8_t **out_buf, uint32_t *out_len) {
    int rc = -1;
    if (g_kd_persist_orig) {
        rc = g_kd_persist_orig(kd_exchange, ckc, ckc_len, at, at_len, out_buf, out_len);
    }
    pthread_mutex_lock(&g_kd_cap_mutex);
    g_kd_rc = rc;
    free(g_kd_out);
    g_kd_out = NULL;
    g_kd_out_len = 0;
    if (rc == 0 && out_buf && *out_buf && out_len && *out_len > 0 && *out_len <= 65536u) {
        g_kd_out = (uint8_t *)malloc(*out_len);
        if (g_kd_out) {
            memcpy(g_kd_out, *out_buf, *out_len);
            g_kd_out_len = *out_len;
        }
    }
    ++g_kd_seq;
    pthread_mutex_unlock(&g_kd_cap_mutex);
    return rc;
}

static void setup_kd_persist_hook(void) {
    if (g_kd_hooked) return;
    void *fn = hybris_guest_symbol_global("MYiCHr2n1RFBPK6tHo");
    if (!fn) {
        fprintf(stderr, "[WARN] KDPersistFromCKCWithAT (MYiCHr2n1RFBPK6tHo) not found\n");
        return;
    }
    if (DobbyHook(fn, (void *)kd_persist_hook, (void **)&g_kd_persist_orig) == 0 &&
        g_kd_persist_orig != NULL) {
        g_kd_hooked = 1;
        DRM_DEBUG("[+] KD persist hook installed @ %p\n", fn);
    } else {
        fprintf(stderr, "[WARN] KD persist hook install failed @ %p\n", fn);
    }
}

uint64_t native_kd_capture_seq(void) {
    setup_kd_persist_hook();
    pthread_mutex_lock(&g_kd_cap_mutex);
    uint64_t seq = g_kd_seq;
    pthread_mutex_unlock(&g_kd_cap_mutex);
    return seq;
}

int native_take_kd_capture(uint64_t after_seq, uint8_t **out_buf, size_t *out_len, int *out_rc) {
    if (out_buf) *out_buf = NULL;
    if (out_len) *out_len = 0;
    if (out_rc) *out_rc = -1;
    pthread_mutex_lock(&g_kd_cap_mutex);
    if (g_kd_seq == after_seq) {
        pthread_mutex_unlock(&g_kd_cap_mutex);
        return 0;
    }
    if (out_rc) *out_rc = g_kd_rc;
    if (out_buf && out_len && g_kd_out && g_kd_out_len > 0) {
        uint8_t *copy = (uint8_t *)malloc(g_kd_out_len);
        if (copy) {
            memcpy(copy, g_kd_out, g_kd_out_len);
            *out_buf = copy;
            *out_len = g_kd_out_len;
        }
    }
    pthread_mutex_unlock(&g_kd_cap_mutex);
    return 1;
}

/* Fetch a persistent key and copy out its content key.  The owning shared_ptr
 * is handed to the caller so template capture can derive its decrypt context
 * from the same key instead of making a second license round trip.  The caller
 * must release_persistent_key() it. */
static char *get_content_key_persistent(const char *adamId, const char *keyUri,
                                        struct shared_ptr *persistK) {
    setup_kd_persist_hook();
    union std_string defaultId = new_std_string(adamId);
    union std_string keyUriStr = new_std_string(keyUri);
    union std_string keyFormat = new_std_string("com.apple.streamingkeydelivery");
    union std_string keyFormatVer = new_std_string("1");
    union std_string serverUri = new_std_string("https://play.itunes.apple.com/WebObjects/MZPlay.woa/music/fps");
    union std_string protocolType = new_std_string("simplified");
    union std_string fpsCertStr = new_std_string(fairplayCert);

    release_persistent_key(persistK);
    _ZN21SVFootHillSessionCtrl16getPersistentKeyERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEES8_S8_S8_S8_S8_S8_S8_(
        persistK, FHinstance, &defaultId, &defaultId, &keyUriStr, &keyFormat,
        &keyFormatVer, &serverUri, &protocolType, &fpsCertStr);

    if (persistK->obj == NULL)
        return NULL;

    /* SVFootHillPKey: first field is std::string ckc (= contentKey when offline) */
    union std_string *pkey = (union std_string *)persistK->obj;
    const char *data = std_string_data(pkey);
    if (!data || !*data) {
        release_persistent_key(persistK);
        return NULL;
    }
    return strdup(data);
}

static char *get_content_key(const char *adamId, const char *keyUri) {
    struct shared_ptr persistK = {.obj = NULL, .ctrl_blk = NULL};
    char *ret = get_content_key_persistent(adamId, keyUri, &persistK);
    release_persistent_key(&persistK);
    return ret;
}

static void key_json_error(const int connfd, const char *code, const char *msg) {
    size_t body_len = strlen("{\"error\":\"\",\"code\":\"\"}") + strlen(msg) + strlen(code) + 4;
    char *body = malloc(body_len);
    if (!body) return;
    snprintf(body, body_len, "{\"error\":\"%s\",\"code\":\"%s\"}", msg, code);
    char *resp = malloc(512);
    if (!resp) { free(body); return; }
    snprintf(resp, 512, "HTTP/1.1 %s\r\nContent-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
             strcmp(code, "400") == 0 ? "400 Bad Request" : "500 Internal Server Error", strlen(body));
    writefull(connfd, resp, strlen(resp));
    writefull(connfd, body, strlen(body));
    free(resp); free(body);
}


/* =====================================================================
 * content 解密模板捕获 (供 40020 key server 返回)
 * ---------------------------------------------------------------------
 * 背景: 纯 Python 离线解密器需要 (ctx, st_init, r1_entry) 三件套才能解密
 *   content 样本。ctx = kdContext(0x8000B)，st_init = R1 入口初始状态
 *   (rbp-0x2000 起 0x2100B)，r1_entry = R1 入口寄存器 (rcx/rax/rdx/r9/rbp)。
 *   这些只在 R1 函数 (libCoreLSKD+0x1d5709) 入口那一刻存在，因此用 Dobby
 *   在该入口下 hook，主动触发一次 NfcR 解密来捕获。
 *
 * R1 入口语义 (sub_1D5709, 见 decryption/src/round1_mid.py):
 *   第一条指令 `movzx ecx, byte ptr [r9+rcx+2EE0h]`:
 *     r9  = ctx 基址 (kdContext)          → dump 0x8000B
 *     rcx = S-box 索引 (随密钥变化)        → r1_entry
 *     rax = 另一入口常量 (随密钥变化)      → r1_entry
 *     rsi = 块游标 (block0 时 == 8)       → 用于过滤只捕获 block 0
 *     rbp = R1 栈帧 → rbp-0x2000 为初始状态 → dump 0x2100B
 * ===================================================================== */
static volatile void *g_cap_target = NULL;   /* 预留 (原按 r9 匹配, 后改为按 block0) */
static volatile int g_cap_armed = 0;         /* 1=捕获窗口开启 */
static volatile int g_cap_done = 0;          /* 1=已成功捕获 */
static uint8_t g_cap_ctx[0x8000];            /* 捕获的 ctx */
static uint8_t g_cap_state[0x2100];          /* 捕获的原始 state (rbp-0x2000) */
static uint64_t g_cap_rcx, g_cap_rax, g_cap_rdx, g_cap_r9, g_cap_rbp;
static int g_r1_hooked = 0;                  /* R1 hook 是否已安装 */

/* R1 入口 Dobby hook 回调: 捕获 block0 的 ctx/state/寄存器到全局缓冲 */
static void r1_capture_cb(RegisterContext *ctx, const HookEntryInfo *info) {
    (void)info;
    uint64_t r9 = ctx->general.regs.r9;
    if (!g_cap_armed || g_cap_done) return;
    if ((ctx->general.regs.rsi & 0xff) != 8) return;  /* 只捕获 block 0 (rsi==8) */
    uint64_t rbp = ctx->general.regs.rbp;
    memcpy(g_cap_ctx, (void *)(uintptr_t)r9, 0x8000);
    memcpy(g_cap_state, (void *)(uintptr_t)(rbp - 0x2000), 0x2100);
    g_cap_rcx = ctx->general.regs.rcx;
    g_cap_rax = ctx->general.regs.rax;
    g_cap_rdx = ctx->general.regs.rdx;
    g_cap_r9 = r9;
    g_cap_rbp = rbp;
    g_cap_done = 1;
}

/* 返回 libCoreLSKD.so 的运行时加载基址 (失败返回 0) */
extern void *hybris_guest_symbol_global(const char *name);
static uintptr_t get_lib_core_lskd_base(void) {
#ifdef _WIN32
    /* Windows has no /proc/self/maps for ELF images loaded inside q.so.
     * eVUCZ4SeNTKAd2o is exported at libCoreLSKD.so vaddr 0x1b08b0 in the
     * pinned x86_64 Apple library, so recover the load bias from its runtime
     * address.  The symbol is in the Android linker's default namespace even
     * though libCoreLSKD is only a dependency of libandroidappmusic. */
    void *ev = hybris_guest_symbol_global("eVUCZ4SeNTKAd2o");
    if (!ev) return 0;
    return (uintptr_t)ev - 0x1b08b0;
#else
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f) return 0;
    char line[512];
    uintptr_t base = 0;
    while (fgets(line, sizeof line, f)) {
        if (!strstr(line, "libCoreLSKD.so")) continue;
        unsigned long start, off;
        if (sscanf(line, "%lx-%*lx %*4s %lx", &start, &off) == 2 && off == 0) {
            base = start;
            break;
        }
    }
    fclose(f);
    return base;
#endif
}

/* 在 libCoreLSKD+0x1d5709 (R1 入口) 安装 Dobby hook (仅一次) */
static void setup_r1_hook(void) {
    if (g_r1_hooked) return;
    uintptr_t base = get_lib_core_lskd_base();
    if (!base) { fprintf(stderr, "[!] libCoreLSKD not loaded\n"); return; }
    void *r1 = (void *)(base + 0x1d5709);
    if (DobbyInstrument(r1, r1_capture_cb) == 0) {
        g_r1_hooked = 1;
        DRM_DEBUG("[+] R1 hook installed @ %p (base 0x%lx)\n", r1, base);
    } else {
        fprintf(stderr, "[!] R1 hook install failed @ %p\n", r1);
    }
}

/*
 * 捕获某 (adam, uri) 的 content 解密模板: ctx + 原始 state + R1 入口寄存器。
 *
 * 流程:
 *   1. (可选 with_refresh) refresh_decrypt_ctx() 复刻真实解密会话 —— 会话是
 *      安全网: 首次尝试不刷新 (实测大多成功), 失败后调用方带 refresh 重试。
 *   2. getKdContext(adam, uri) 派生 kdContext (注意: 返回值是 void**, 需解引用)
 *   3. 开启捕获窗口, 对 64B 全零 dummy 跑一次 NfcR 触发 R1 hook
 *   4. 若捕获成功, 拷贝 ctx/state/寄存器到输出; 否则返回 -1
 *
 * 返回 0 成功, -1 失败 (getKdContext 失败 / hook 未装 / R1 未触发)。
 */
static int capture_content_template(const char *adam, const char *uri,
                                    uint8_t *ctx_out, uint8_t *state_out,
                                    uint64_t *rcx, uint64_t *rax, uint64_t *rdx,
                                    uint64_t *r9, uint64_t *rbp,
                                    uint8_t *verify_sample_out,
                                    uint8_t *verify_plain_out,
                                    const struct shared_ptr *known,
                                    int with_refresh,
                                    uint64_t *kd_seq_after_refresh_out) {
    /* 会话刷新是安全网: 首次尝试不刷新, 失败后带 refresh 重试.  Caller must
     * hold g_fp_call_mutex; the locked refresh variant avoids self-deadlock. */
    static const uint8_t k_verify_input[64] = {
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        0x20, 0x31, 0x42, 0x53, 0x64, 0x75, 0x86, 0x97,
        0xa8, 0xb9, 0xca, 0xdb, 0xec, 0xfd, 0x0e, 0x1f,
        0x3a, 0x4b, 0x5c, 0x6d, 0x7e, 0x8f, 0x90, 0xa1,
        0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18, 0x29,
    };
    int rc = -1;
    struct shared_ptr owner = {.obj = NULL, .ctrl_blk = NULL};
    struct shared_ptr fetched = {.obj = NULL, .ctrl_blk = NULL};

    setup_kd_persist_hook();
    const uint64_t seq_before_refresh = native_kd_capture_seq();
    if (with_refresh) refresh_decrypt_ctx_locked();
    const uint64_t seq_after_refresh = native_kd_capture_seq();
    if (kd_seq_after_refresh_out) {
        const int is_prefetch = (adam && strcmp(adam, "0") == 0);
        *kd_seq_after_refresh_out = is_prefetch ? seq_before_refresh : seq_after_refresh;
    }
    void **kd_ptr = (void **)getKdContext_with_owner(adam, uri, &owner, known, &fetched);
    if (!kd_ptr || !*kd_ptr) {
        fprintf(stderr, "[!] getKdContext failed\n");
        goto out;
    }
    void *kd = *kd_ptr;
    setup_r1_hook();
    if (!g_r1_hooked) goto out;
    g_cap_target = kd;
    g_cap_armed = 1;
    g_cap_done = 0;
    uint8_t dummy[64];
    memcpy(dummy, k_verify_input, sizeof(dummy));
    NfcRKVnxuKZy04KWbdFu71Ou(kd, 5, dummy, dummy, 64);  /* 触发 R1 hook + 生成 4-block 自验真值 */
    g_cap_armed = 0;
    if (!g_cap_done) {
        fprintf(stderr, "[!] R1 capture not triggered\n");
        goto out;
    }
    memcpy(ctx_out, g_cap_ctx, 0x8000);
    memcpy(state_out, g_cap_state, 0x2100);
    *rcx = g_cap_rcx; *rax = g_cap_rax; *rdx = g_cap_rdx;
    *r9 = g_cap_r9; *rbp = g_cap_rbp;
    if (verify_sample_out) memcpy(verify_sample_out, k_verify_input, sizeof(k_verify_input));
    if (verify_plain_out) memcpy(verify_plain_out, dummy, sizeof(dummy));
    rc = 0;

out:
    /* The template is a copy.  Drop both the caller-visible context reference
     * and the session controller's context-map reference after every capture
     * so sustained /key load does not exhaust FairPlay contexts. */
    release_decrypt_ctxs(&owner);
    release_persistent_key(&fetched);
    return rc;
}

/* Library-mode bridges to the key-server internals.  These functions assume
 * the caller already holds g_fp_call_mutex. */
char *native_get_content_key_persistent(const char *adam, const char *uri,
                                        struct shared_ptr *persistK) {
    return get_content_key_persistent(adam, uri, persistK);
}

void native_release_persistent_key(struct shared_ptr *persistK) {
    release_persistent_key(persistK);
}

char *native_get_content_key(const char *adam, const char *uri) {
    return get_content_key(adam, uri);
}

int native_capture_content_template_with_key(const char *adam, const char *uri,
                                             uint8_t *ctx_out, uint8_t *state_out,
                                             uint64_t *rcx, uint64_t *rax, uint64_t *rdx,
                                             uint64_t *r9, uint64_t *rbp,
                                             uint8_t *verify_sample_out,
                                             uint8_t *verify_plain_out,
                                             const struct shared_ptr *known,
                                             int with_refresh,
                                             uint64_t *kd_seq_after_refresh_out) {
    return capture_content_template(adam, uri, ctx_out, state_out,
                                    rcx, rax, rdx, r9, rbp,
                                    verify_sample_out, verify_plain_out,
                                    known, with_refresh, kd_seq_after_refresh_out);
}

int native_capture_content_template(const char *adam, const char *uri,
                                    uint8_t *ctx_out, uint8_t *state_out,
                                    uint64_t *rcx, uint64_t *rax, uint64_t *rdx,
                                    uint64_t *r9, uint64_t *rbp, int with_refresh) {
    return capture_content_template(adam, uri, ctx_out, state_out,
                                    rcx, rax, rdx, r9, rbp,
                                    NULL, NULL, NULL, with_refresh, NULL);
}

/* Owned-context bridge used by the library-mode bounded LRU.  The caller must
 * serialize this with g_fp_call_mutex.  On success *owner retains the returned
 * PContext reference unless the prefetch path moved that ownership into the
 * static prefetch owner; fetched keys for ordinary lanes are released inside
 * getKdContext_with_owner(); *key receives the persistent key that must stay
 * alive while the context is used. */
void *native_open_kd_context_owned(const char *adam, const char *uri,
                                   struct shared_ptr *owner,
                                   struct shared_ptr *key) {
    struct shared_ptr fetched = {.obj = NULL, .ctrl_blk = NULL};
    void *kd = getKdContext_with_owner(adam, uri, owner, NULL, &fetched);
    /* The caller keeps the persistent key alive next to the context.  For the
     * prefetch lane getKdContext_with_owner() already moved both references
     * into the static prefetch owner and cleared `fetched`. */
    if (key) {
        *key = fetched;
    } else {
        release_persistent_key(&fetched);
    }
    return kd;
}

void native_release_context_owner(struct shared_ptr *owner) {
    release_context_owner(owner);
}

void native_reset_decrypt_contexts(void) {
    struct shared_ptr none = {.obj = NULL, .ctrl_blk = NULL};
    release_decrypt_ctxs(&none);
}


/* 极简 base64 编码 (无第三方依赖, 用于 JSON 响应中编码 ctx/state 二进制) */
static void b64encode(const uint8_t *in, size_t len, char *out) {
    static const char *t = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i = 0, o = 0;
    for (; i + 2 < len; i += 3) {
        uint32_t v = (in[i] << 16) | (in[i+1] << 8) | in[i+2];
        out[o++] = t[(v >> 18) & 63]; out[o++] = t[(v >> 12) & 63];
        out[o++] = t[(v >> 6) & 63]; out[o++] = t[v & 63];
    }
    if (i + 1 == len) {
        uint32_t v = in[i] << 16;
        out[o++] = t[(v >> 18) & 63]; out[o++] = t[(v >> 12) & 63]; out[o++] = '='; out[o++] = '=';
    } else if (i + 2 == len) {
        uint32_t v = (in[i] << 16) | (in[i+1] << 8);
        out[o++] = t[(v >> 18) & 63]; out[o++] = t[(v >> 12) & 63];
        out[o++] = t[(v >> 6) & 63]; out[o++] = '=';
    }
    out[o] = 0;
}

char *native_b64_encode_alloc(const uint8_t *in, size_t len) {
    if (!in || len == 0) return NULL;
    size_t out_len = ((len + 2) / 3) * 4;
    char *out = (char *)malloc(out_len + 1);
    if (!out) return NULL;
    b64encode(in, len, out);
    return out;
}

/*
 * 40020 key 服务 (HTTP GET): 解析 ?adamId=&uri= 参数。
 * 返回 JSON: {adamId, keyUri, contentKey, ctx, state, rcx, rax, rdx, r9, rbp}
 *   - contentKey: 该 (adam,uri) 的 contentKey (base64 字符串)
 *   - ctx/state:  content 解密模板 (base64) — 供 Python 离线解密器
 *   - rcx/rax/rdx/r9/rbp: R1 入口寄存器 (hex)
 * 首次捕获不刷新会话, 失败后带 refresh 重试 (见 capture_content_template)。
 */
void handle_key_request(const int connfd) {
    char buffer[4096];
    ssize_t n = read(connfd, buffer, sizeof(buffer) - 1);
    if (n <= 0) return;
    buffer[n] = '\0';

    if (strncmp(buffer, "GET", 3) != 0) {
        key_json_error(connfd, "405", "method not allowed");
        return;
    }

    char *adamId = NULL;
    char *uri = NULL;
    char *query = strchr(buffer, '?');
    if (query) {
        query++;
        char *sp = strchr(query, ' ');
        if (sp) *sp = '\0';
        char *saveptr;
        char *token = strtok_r(query, "&", &saveptr);
        while (token) {
            if (strncmp(token, "adamId=", 7) == 0) {
                adamId = url_decode(token + 7);
            } else if (strncmp(token, "uri=", 4) == 0) {
                uri = url_decode(token + 4);
            }
            token = strtok_r(NULL, "&", &saveptr);
        }
    }

    if (!adamId) {
        key_json_error(connfd, "400", "missing adamId");
        return;
    }

    /* Apple Music uses a single prefetch key URI for all tracks
       (m3u8 #EXT-X-KEY). Default to it unless an explicit uri is given. */
    if (!uri) {
        uri = strdup("skd://itunes.apple.com/P000000000/s1/e1");
        if (!uri) { free(adamId); key_json_error(connfd, "500", "oom"); return; }
    }

    DRM_DEBUG("[.] key request: adamId=%s uri=%s\n", adamId, uri);
    struct shared_ptr persistK = {.obj = NULL, .ctrl_blk = NULL};
    pthread_mutex_lock(&g_fp_call_mutex);
    char *contentKey = get_content_key_persistent(adamId, uri, &persistK);
    if (!contentKey) {
        release_persistent_key(&persistK);
        pthread_mutex_unlock(&g_fp_call_mutex);
        free(adamId); free(uri);
        key_json_error(connfd, "500", "key retrieval failed");
        return;
    }

    cJSON *root = cJSON_CreateObject();
    cJSON_AddStringToObject(root, "adamId", adamId);
    cJSON_AddStringToObject(root, "keyUri", uri);
    cJSON_AddStringToObject(root, "contentKey", contentKey);
    {
        uint8_t cap_ctx[0x8000], cap_state[0x2100];
        uint64_t rcx = 0, rax = 0, rdx = 0, r9 = 0, rbp = 0;
        int cap_ok = capture_content_template(adamId, uri, cap_ctx, cap_state,
                                              &rcx, &rax, &rdx, &r9, &rbp,
                                              NULL, NULL, &persistK, 0, NULL);
        if (cap_ok != 0) {
            /* 首次失败: 带会话刷新重试; the refresh path fetches a fresh key. */
            fprintf(stderr, "[.] capture without refresh failed, retry with refresh\n");
            cap_ok = capture_content_template(adamId, uri, cap_ctx, cap_state,
                                              &rcx, &rax, &rdx, &r9, &rbp,
                                              NULL, NULL, NULL, 1, NULL);
        }
        if (cap_ok == 0) {
            char ctx_b64[0x8000 * 4 / 3 + 8];
            char state_b64[0x2100 * 4 / 3 + 8];
            char tmp[64];
            b64encode(cap_ctx, 0x8000, ctx_b64);
            b64encode(cap_state, 0x2100, state_b64);
            cJSON_AddStringToObject(root, "ctx", ctx_b64);
            cJSON_AddStringToObject(root, "state", state_b64);
            snprintf(tmp, sizeof(tmp), "0x%llx", (unsigned long long)rcx);
            cJSON_AddStringToObject(root, "rcx", tmp);
            snprintf(tmp, sizeof(tmp), "0x%llx", (unsigned long long)rax);
            cJSON_AddStringToObject(root, "rax", tmp);
            snprintf(tmp, sizeof(tmp), "0x%llx", (unsigned long long)rdx);
            cJSON_AddStringToObject(root, "rdx", tmp);
            snprintf(tmp, sizeof(tmp), "0x%llx", (unsigned long long)r9);
            cJSON_AddStringToObject(root, "r9", tmp);
            snprintf(tmp, sizeof(tmp), "0x%llx", (unsigned long long)rbp);
            cJSON_AddStringToObject(root, "rbp", tmp);
            DRM_DEBUG("[.] key response +ctx template (adamId=%s)\n", adamId);
        }
    }
    release_persistent_key(&persistK);
    pthread_mutex_unlock(&g_fp_call_mutex);
    char *json_body = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    if (!json_body) { free(contentKey); free(adamId); free(uri); return; }

    char *http_response = malloc(1024);
    if (!http_response) { free(json_body); free(contentKey); free(adamId); free(uri); return; }
    snprintf(http_response, 1024, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
             strlen(json_body));
    DRM_DEBUG("[.] key response: adamId=%s contentKey len=%zu body=%zu\n", adamId, strlen(contentKey), strlen(json_body));
    writefull(connfd, http_response, strlen(http_response));
    writefull(connfd, json_body, strlen(json_body));

    free(http_response); free(json_body); free(contentKey);
    free(adamId); free(uri);
}

static inline void *new_socket_key(void *args) {
    const int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, IPPROTO_TCP);
    if (fd == -1) { perror("socket"); return NULL; }
    const int optval = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &optval, sizeof(optval));

    static struct sockaddr_in serv_addr = {.sin_family = AF_INET};
    inet_pton(AF_INET, args_info.host_arg, &serv_addr.sin_addr);
    serv_addr.sin_port = htons(args_info.key_port_arg);
    if (bind(fd, (struct sockaddr *)&serv_addr, sizeof(serv_addr)) == -1) { perror("bind"); return NULL; }
    if (listen(fd, 5) == -1) { perror("listen"); return NULL; }

    fprintf(stderr, "[!] listening key request on %s:%d\n", args_info.host_arg, args_info.key_port_arg);
    static struct sockaddr_in peer_addr;
    static socklen_t peer_addr_size = sizeof(peer_addr);
    while (1) {
        const int connfd = accept4(fd, (struct sockaddr *)&peer_addr, &peer_addr_size, SOCK_CLOEXEC);
        if (connfd == -1) {
            if (errno == ENETDOWN || errno == EPROTO || errno == ENOPROTOOPT ||
                errno == EHOSTDOWN || errno == ENONET || errno == EHOSTUNREACH ||
                errno == EOPNOTSUPP || errno == ENETUNREACH)
                continue;
            perror("accept4");
        }
        extern uint8_t handle_key_request_cpp(int);
        handle_key_request_cpp(connfd);
        if (close(connfd) == -1) { perror("close"); }
    }
}

void handle_account(const int connfd)
{
    char buffer[4096];
    ssize_t n = read(connfd, buffer, sizeof(buffer) - 1);
    if (n <= 0) {
        return;
    }
    buffer[n] = '\0';

    // Parse HTTP request (simple check for GET)
    if (strncmp(buffer, "GET", 3) != 0 && strncmp(buffer, "POST", 4) != 0) {
        const char *error_response = "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: 0\r\n\r\n";
        writefull(connfd, (void *)error_response, strlen(error_response));
        return;
    }

    // Format JSON response body
    size_t json_size = 1024;
    char *json_body = (char *)malloc(json_size);
    if (json_body == NULL)
    {
        fprintf(stderr, "[.] failed to allocate memory for account response\n");
        const char *error_response = "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: 0\r\n\r\n";
        writefull(connfd, (void *)error_response, strlen(error_response));
        return;
    }

    snprintf(json_body, json_size, "{\"storefront_id\":\"%s\",\"dev_token\":\"%s\",\"music_token\":\"%s\"}",
             g_storefront_id, g_dev_token, g_music_token);

    int json_len = strlen(json_body);

    // Format HTTP response with headers
    size_t response_size = 512;
    char *http_response = (char *)malloc(response_size);
    if (http_response == NULL)
    {
        fprintf(stderr, "[.] failed to allocate memory for HTTP response\n");
        free(json_body);
        const char *error_response = "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: 0\r\n\r\n";
        writefull(connfd, (void *)error_response, strlen(error_response));
        return;
    }

    snprintf(http_response, response_size, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",
             json_len);

    DRM_DEBUG("[.] returning account info, storefront: %s\n", g_storefront_id);
    writefull(connfd, http_response, strlen(http_response));
    writefull(connfd, json_body, json_len);

    free(http_response);
    free(json_body);
}

void handle_progressive_mv(const int connfd)
{
    while (1) {
        uint8_t adamSize;
        if (!readfull(connfd, &adamSize, sizeof(uint8_t))) {
            return;
        }
        if (adamSize <= 0) {
            return;
        }
        char adam[adamSize + 1];
        for (int i = 0; i < adamSize; i++) {
            readfull(connfd, &adam[i], sizeof(uint8_t));
        }
        adam[adamSize] = '\0';
        char *ptr;
        uint64_t adamID = strtoull(adam, &ptr, 10);

        char *dk = NULL;
        /* Try HQ flavor first — returns progressive MP4 URL + downloadKey for
         * CDN server-side decryption. Fall back to HLS flavor if HQ fails. */
        const char *url = get_progressive_method_play(leaseMgr, adamID, &dk);
        if (url == NULL) {
            fprintf(stderr, "[.] mv HQ flavor failed for %" PRIu64 ", falling back to HLS\n", adamID);
            url = get_m3u8_method_play(leaseMgr, adamID, &dk);
        }
        if (url == NULL) {
            fprintf(stderr, "[.] mv progressive failed for adamId: %" PRIu64 "\n", adamID);
            writefull(connfd, "\n\n\n", 3);
        } else {
            /* Check if itun decryptor was created for this adamId */
            pthread_mutex_lock(&g_itun_mutex);
            int has_itun = (g_itun_decryptor.obj != NULL && g_itun_adam_id == adamID);
            pthread_mutex_unlock(&g_itun_mutex);

            const char *itun_flag = has_itun ? "ITUN" : "";
            DRM_DEBUG("[.] mv progressive adamId: %" PRIu64 ", url: %.80s..., key: %s, itun: %s\n",
                    adamID, url, dk ? dk : "(none)", has_itun ? "yes" : "no");

            /* protocol: URL\n KEY\n ITUN_FLAG\n */
            size_t url_len = strlen(url);
            size_t key_len = dk ? strlen(dk) : 0;
            size_t flag_len = strlen(itun_flag);
            size_t buf_len = url_len + 1 + key_len + 1 + flag_len + 1 + 1;
            char *buf = malloc(buf_len);
            if (buf) {
                snprintf(buf, buf_len, "%s\n%s\n%s\n", url, dk ? dk : "", itun_flag);
                writefull(connfd, buf, strlen(buf));
                free(buf);
            }
            free((void *)url);
            if (dk) free(dk);
        }
    }
}

static inline void *new_socket_mv(void *args)
{
    const int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, IPPROTO_TCP);
    if (fd == -1) {
        perror("socket");
        return NULL;
    }
    const int optval = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &optval, sizeof(optval));

    static struct sockaddr_in serv_addr = {.sin_family = AF_INET};
    inet_pton(AF_INET, args_info.host_arg, &serv_addr.sin_addr);
    serv_addr.sin_port = htons(args_info.mv_port_arg);

    if (bind(fd, (struct sockaddr *)&serv_addr, sizeof(serv_addr)) == -1) {
        perror("bind mv");
        return NULL;
    }
    listen(fd, 1);
    fprintf(stderr, "[!] listening mv progressive request on %s:%d\n",
            args_info.host_arg, args_info.mv_port_arg);

    while (1) {
        const int connfd = accept(fd, NULL, NULL);
        if (connfd == -1) continue;
        handle_progressive_mv(connfd);
        close(connfd);
    }
}

/* itun sample decryption handler (port 50020).
 * Protocol:
 *   1. Client sends adamId_len (1 byte) + adamId string
 *   2. Loop: client sends sample_size (4 bytes LE) + sample_data
 *            server decrypts in-place, sends decrypted_size (4 bytes LE) + decrypted_data
 *   3. sample_size == 0 signals end of stream */
void handle_itun_decrypt(const int connfd) {
    while (1) {
        uint8_t adamSize;
        if (!readfull(connfd, &adamSize, sizeof(uint8_t)))
            return;
        if (adamSize <= 0)
            return;

        char adam[adamSize + 1];
        if (!readfull(connfd, adam, adamSize))
            return;
        adam[adamSize] = '\0';

        char *ptr;
        uint64_t adamID = strtoull(adam, &ptr, 10);

        pthread_mutex_lock(&g_itun_mutex);
        void *dec_obj = g_itun_decryptor.obj;
        uint64_t dec_adam = g_itun_adam_id;
        pthread_mutex_unlock(&g_itun_mutex);

        if (dec_obj == NULL) {
            fprintf(stderr, "[!] itun: no decryptor available (request MV URL first)\n");
            return;
        }
        if (dec_adam != adamID) {
            fprintf(stderr, "[!] itun: decryptor adamId mismatch: have %" PRIu64 ", got %" PRIu64 "\n", dec_adam, adamID);
            return;
        }

        DRM_DEBUG("[+] itun: decrypting samples for adamId %" PRIu64 "\n", adamID);

        while (1) {
            uint32_t size;
            if (!readfull(connfd, &size, sizeof(uint32_t))) {
                perror("itun read size");
                return;
            }

            if (size == 0)
                break;

            uint8_t *sample = malloc(size);
            if (sample == NULL) {
                perror("itun malloc");
                return;
            }
            if (!readfull(connfd, sample, size)) {
                free(sample);
                perror("itun read data");
                return;
            }

            uint32_t out_len = 0;
            _ZN17SVPastisDecryptor13decryptSampleEPKhRKjPj(
                dec_obj, sample, &size, &out_len);

            writefull(connfd, &out_len, sizeof(uint32_t));
            if (out_len > 0) {
                writefull(connfd, sample, out_len);
            }
            free(sample);
        }
    }
}

static inline void *new_socket_itun(void *args) {
    const int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, IPPROTO_TCP);
    if (fd == -1) {
        perror("socket itun");
        return NULL;
    }
    const int optval = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &optval, sizeof(optval));

    static struct sockaddr_in serv_addr = {.sin_family = AF_INET};
    inet_pton(AF_INET, args_info.host_arg, &serv_addr.sin_addr);
    serv_addr.sin_port = htons(args_info.mv_port_arg + 10000);  // 60020

    if (bind(fd, (struct sockaddr *)&serv_addr, sizeof(serv_addr)) == -1) {
        perror("bind itun");
        return NULL;
    }
    listen(fd, 1);
    fprintf(stderr, "[!] listening itun decrypt on %s:%d\n",
            args_info.host_arg, args_info.mv_port_arg + 10000);

    while (1) {
        const int connfd = accept(fd, NULL, NULL);
        if (connfd == -1) continue;
        handle_itun_decrypt(connfd);
        close(connfd);
    }
}

static inline void *new_socket_account(void *args)
{
    const int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, IPPROTO_TCP);
    if (fd == -1)
    {
        perror("socket");
        return NULL;
    }
    const int optval = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &optval, sizeof(optval));

    static struct sockaddr_in serv_addr = {.sin_family = AF_INET};
    inet_pton(AF_INET, args_info.host_arg, &serv_addr.sin_addr);
    serv_addr.sin_port = htons(args_info.account_port_arg);
    if (bind(fd, (struct sockaddr *)&serv_addr, sizeof(serv_addr)) == -1)
    {
        perror("bind");
        return NULL;
    }

    if (listen(fd, 5) == -1)
    {
        perror("listen");
        return NULL;
    }

    fprintf(stderr, "[!] listening account info request on %s:%d\n", args_info.host_arg, args_info.account_port_arg);

    static struct sockaddr_in peer_addr;
    static socklen_t peer_addr_size = sizeof(peer_addr);
    while (1)
    {
        const int connfd = accept4(fd, (struct sockaddr *)&peer_addr,
                                   &peer_addr_size, SOCK_CLOEXEC);
        if (connfd == -1)
        {
            if (errno == ENETDOWN || errno == EPROTO || errno == ENOPROTOOPT ||
                errno == EHOSTDOWN || errno == ENONET ||
                errno == EHOSTUNREACH || errno == EOPNOTSUPP ||
                errno == ENETUNREACH)
                continue;
            perror("accept4");
        }

        handle_account(connfd);

        if (close(connfd) == -1)
        {
            perror("close");
        }
    }
}

char* get_account_storefront_id(struct shared_ptr reqCtx) {
    union std_string *region = malloc(sizeof(union std_string));
    if (!region) return NULL;
    memset(region, 0, sizeof(union std_string));
    struct shared_ptr urlbag = {.obj = 0x0, .ctrl_blk = 0x0};
    _ZNK17storeservicescore14RequestContext20storeFrontIdentifierERKNSt6__ndk110shared_ptrINS_6URLBagEEE(region, reqCtx.obj, &urlbag);
    const char *region_str = std_string_data(region);
    char *result = (region_str && region_str[0]) ? strdup(region_str) : NULL;
    free_guest_std_string(region);
    return result;
}

void write_storefront_id(void) {
    if (!g_storefront_id || !g_storefront_id[0]) return;
    FILE *fp = fopen(strcat_b(args_info.base_dir_arg, "/STOREFRONT_ID"), "w");
    if (!fp) { perror("[!] write_storefront_id: fopen"); return; }
    DRM_DEBUG("[+] StoreFront ID: %s\n", g_storefront_id);
    fprintf(fp, "%s", g_storefront_id);
    fclose(fp);
}

char *get_guid() {
    struct shared_ptr ret = {0, 0};
    _ZN17storeservicescore10DeviceGUID4guidEv(&ret, g_GUID.obj);
    if (!ret.obj) {
        release_persistent_key(&ret);
        return NULL;
    }
    char *raw = _ZNK13mediaplatform4Data5bytesEv(ret.obj);
    size_t len = _ZNK13mediaplatform4Data6lengthEv(ret.obj);
    /* Data::bytes() is NOT null-terminated — copy to a null-terminated buffer */
    char *guid = NULL;
    if (raw && len > 0) {
        guid = malloc(len + 1);
        if (guid) {
            memcpy(guid, raw, len);
            guid[len] = '\0';
        }
    }
    release_persistent_key(&ret);
    return guid;
}

long long getCurrentTimeMillis() {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return tv.tv_sec * 1000LL + tv.tv_usec / 1000;
}

/* Build a libc++-compatible shared_ptr<HTTPMessage> whose emplaced object sits
 * at offset +0x18 (matching __shared_ptr_emplace<HTTPMessage>::__on_zero_shared)
 * with __shared_owners_ = 0 and __shared_weak_owners_ = 0 (1 strong ref). */
static struct shared_ptr make_http_message_refcounted(const char *urlstr, const char *methodstr) {
    uint8_t *ptr = (uint8_t *)guest_operator_new(512);
    if (!ptr) return (struct shared_ptr){.obj = NULL, .ctrl_blk = NULL};
    memset(ptr, 0, 512);
    *(void **)(ptr) =
        &_ZTVNSt6__ndk120__shared_ptr_emplaceIN13mediaplatform11HTTPMessageENS_9allocatorIS2_EEEE +
        2;
    struct shared_ptr httpMessage = {.obj = ptr + 24, .ctrl_blk = ptr};
    union std_string url = {0};
    union std_string method = {0};
    _ZNSt6__ndk112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6assignEPKcm(&url, urlstr, strlen(urlstr));
    _ZNSt6__ndk112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6assignEPKcm(&method, methodstr, strlen(methodstr));
    _ZN13mediaplatform11HTTPMessageC2ENSt6__ndk112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEES7_(httpMessage.obj, &url, &method);
    _ZNSt6__ndk112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEED1Ev(&method);
    _ZNSt6__ndk112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEED1Ev(&url);
    return httpMessage;
}

char *get_music_user_token(char *guid, char *authToken, struct shared_ptr reqCtx){
    if (!guid || !authToken) return NULL;
    struct shared_ptr httpMessage = make_http_message_refcounted(
        "https://play.itunes.apple.com/WebObjects/MZPlay.woa/wa/createMusicToken", "POST");
    if (!httpMessage.obj) return NULL;
    union std_string contentTypeHeader = new_std_string("Content-Type");
    union std_string contentTypeValue = new_std_string("application/json; charset=UTF-8");
    _ZN13mediaplatform11HTTPMessage9setHeaderERKNSt6__ndk112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEES9_(httpMessage.obj, &contentTypeHeader, &contentTypeValue);
    union std_string expectHeader = new_std_string("Expect");
    union std_string expectValue = new_std_string("");
    _ZN13mediaplatform11HTTPMessage9setHeaderERKNSt6__ndk112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEES9_(httpMessage.obj, &expectHeader, &expectValue);
    union std_string bundleIdHeader = new_std_string("X-Apple-Requesting-Bundle-Id");
    union std_string bundleIdValue = new_std_string("com.apple.android.music");
    _ZN13mediaplatform11HTTPMessage9setHeaderERKNSt6__ndk112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEES9_(httpMessage.obj, &bundleIdHeader, &bundleIdValue);
    union std_string bundleVersionHeader = new_std_string("X-Apple-Requesting-Bundle-Version");
    union std_string bundleVersionValue = new_std_string("Music/4.9 Android/10 model/Samsung S9 build/7663313 (dt:66)");
    _ZN13mediaplatform11HTTPMessage9setHeaderERKNSt6__ndk112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEES9_(httpMessage.obj, &bundleVersionHeader, &bundleVersionValue);
    /* The assertion is a JWT that can exceed any fixed buffer; serialise it with cJSON (PR #1). */
    char *body = drm_music_token_request(guid, authToken, getCurrentTimeMillis());
    if (body == NULL) {
        release_persistent_key(&httpMessage);
        return NULL;
    }

    /* HTTPMessage::setBodyData copies into mediaplatform::Data(ptr, len, true). */
    _ZN13mediaplatform11HTTPMessage11setBodyDataEPcm(httpMessage.obj, body, strlen(body));
    cJSON_free(body);

    uint8_t *urlRequest = (uint8_t *)calloc(1, 2048);
    if (!urlRequest) {
        release_persistent_key(&httpMessage);
        return NULL;
    }
    _ZN17storeservicescore10URLRequestC2ERKNSt6__ndk110shared_ptrIN13mediaplatform11HTTPMessageEEERKNS2_INS_14RequestContextEEE(urlRequest, &httpMessage, &reqCtx);
    _ZN17storeservicescore10URLRequest3runEv(urlRequest);

    char *result = NULL;
    struct shared_ptr *err = _ZNK17storeservicescore10URLRequest5errorEv(urlRequest);
    if (err && err->obj != NULL) {
        int code = store_error_code(err->obj);
        const char *what = _ZNK17storeservicescore19StoreErrorCondition4whatEv(err->obj);
        fprintf(stderr, "[!] createMusicToken error: code=%d, message=%s\n", code, what ? what : "none");
    } else {
        struct shared_ptr *urlResp = _ZNK17storeservicescore10URLRequest8responseEv(urlRequest);
        struct shared_ptr *resp = (urlResp && urlResp->obj) ? _ZNK17storeservicescore11URLResponse18underlyingResponseEv(urlResp->obj) : NULL;
        void *http_message_obj = resp ? resp->obj : NULL;
        void *data_ptr = http_message_obj ? *(void **)((char *)http_message_obj + 48) : NULL;
        char *respBody = data_ptr ? _ZNK13mediaplatform4Data5bytesEv(data_ptr) : NULL;
        cJSON *json = respBody ? cJSON_Parse(respBody) : NULL;
        cJSON *token_obj = json ? cJSON_GetObjectItemCaseSensitive(json, "music_token") : NULL;
        char *token = cJSON_GetStringValue(token_obj);
        if (token != NULL && token[0] != '\0') {
            result = strdup(token);
        } else {
            const char *err_desc = json ? cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(json, "error_description")) : NULL;
            const char *err_code = json ? cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(json, "error")) : NULL;
            fprintf(stderr, "[!] createMusicToken failed: %s (%s)\n",
                    err_desc ? err_desc : "unknown error",
                    err_code ? err_code : "?");
        }
        if (json) cJSON_Delete(json);
    }

    _ZN17storeservicescore10URLRequestD2Ev(urlRequest);
    free(urlRequest);
    release_persistent_key(&httpMessage);
    return result;
}


char* get_dev_token(struct shared_ptr reqCtx) {
    struct shared_ptr httpMessage = make_http_message_refcounted(
        "https://sf-api-token-service.itunes.apple.com/apiToken", "GET");
    if (!httpMessage.obj) return NULL;
    uint8_t *urlRequest = (uint8_t *)calloc(1, 2048);
    if (!urlRequest) {
        release_persistent_key(&httpMessage);
        return NULL;
    }
    _ZN17storeservicescore10URLRequestC2ERKNSt6__ndk110shared_ptrIN13mediaplatform11HTTPMessageEEERKNS2_INS_14RequestContextEEE(urlRequest, &httpMessage, &reqCtx);
    union std_string clientIdName = new_std_string("clientId");
    union std_string clientIdValue = new_std_string("musicAndroid");
    _ZN17storeservicescore10URLRequest19setRequestParameterERKNSt6__ndk112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEES9_(urlRequest, &clientIdName, &clientIdValue);
    union std_string versionName = new_std_string("version");
    union std_string versionValue = new_std_string("1");
    _ZN17storeservicescore10URLRequest19setRequestParameterERKNSt6__ndk112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEES9_(urlRequest, &versionName, &versionValue);
    _ZN17storeservicescore10URLRequest3runEv(urlRequest);

    char *result = NULL;
    struct shared_ptr *err = _ZNK17storeservicescore10URLRequest5errorEv(urlRequest);
    if (err && err->obj != NULL) {
        int code = store_error_code(err->obj);
        const char *what = _ZNK17storeservicescore19StoreErrorCondition4whatEv(err->obj);
        fprintf(stderr, "[!] devToken error: code=%d, message=%s\n", code, what ? what : "none");
    } else {
        struct shared_ptr *urlResp = _ZNK17storeservicescore10URLRequest8responseEv(urlRequest);
        struct shared_ptr *resp = (urlResp && urlResp->obj) ? _ZNK17storeservicescore11URLResponse18underlyingResponseEv(urlResp->obj) : NULL;
        void *http_message_obj = resp ? resp->obj : NULL;
        void *data_ptr = http_message_obj ? *(void **)((char *)http_message_obj + 48) : NULL;
        char *respBody = data_ptr ? _ZNK13mediaplatform4Data5bytesEv(data_ptr) : NULL;
        cJSON *json = respBody ? cJSON_Parse(respBody) : NULL;
        cJSON *token_obj = json ? cJSON_GetObjectItemCaseSensitive(json, "token") : NULL;
        char *token = cJSON_GetStringValue(token_obj);
        if (token != NULL && token[0] != '\0') {
            result = strdup(token);
        } else {
            fprintf(stderr, "[!] devToken error: token field missing in response\n");
        }
        if (json) cJSON_Delete(json);
    }

    _ZN17storeservicescore10URLRequestD2Ev(urlRequest);
    free(urlRequest);
    release_persistent_key(&httpMessage);
    return result;
}

void write_music_token(void) {
    if (!g_music_token || !g_music_token[0]) return;
    FILE *fp = fopen(strcat_b(args_info.base_dir_arg, "/MUSIC_TOKEN"), "w");
    if (!fp) { perror("[!] write_music_token: fopen"); return; }
    DRM_DEBUG("[+] Music-Token: %.14s...\n", g_music_token);
    fprintf(fp, "%s", g_music_token);
    fclose(fp);
}

int offline_available() {
    struct shared_ptr fairplay = {.obj = NULL, .ctrl_blk = NULL};
    _ZN17storeservicescore14RequestContext8fairPlayEv(&fairplay, reqCtx.obj);
    if (!fairplay.obj) {
        /* Account may lack a FairPlay subscription object — treat as offline-unavailable. */
        fprintf(stderr, "[drm] offline_available: FairPlay obj is null\n"); fflush(stderr);
        release_persistent_key(&fairplay);
        return 0;
    }
    struct std_vector fairplay_status = _ZN17storeservicescore8FairPlay21getSubscriptionStatusEv(fairplay.obj);
    release_persistent_key(&fairplay);
    /* Empty or partial status is common before sign-in; never read past the vector (PR #1). */
    const int available = drm_subscription_offline_available(fairplay_status.begin, fairplay_status.end);
    guest_operator_delete(fairplay_status.begin);
    if (available) { // kFPSubscriptionCanPlayContent, kFPSubscriptionCanStreamAndPlayContent
        return 1;
    }
    return 0;
}

#ifndef DRM_LIB_BUILD
int main(int argc, char *argv[]) {
    cmdline_parser(argc, argv, &args_info);
    char *copy_that_needs_to_be_freed = NULL;
    split_string_safe(args_info.device_info_arg, "/", device_infos, 9, &copy_that_needs_to_be_freed);

    #ifndef MyRelease
    install_hooks();
    #endif

    drm_init_internal();
    hybris_init_callbacks();
    fprintf(stderr, "[main-cp1] calling init_ctx\n"); fflush(stderr);
    reqCtx = drm_init_ctx();
    fprintf(stderr, "[main-cp2] init_ctx returned reqCtx.obj=%p ctrl=%p\n", reqCtx.obj, reqCtx.ctrl_blk); fflush(stderr);
    write_drm_state("STARTING");
    fprintf(stderr, "[main-cp3] write_drm_state done\n"); fflush(stderr);
    if (args_info.login_given) {
        amUsername = strtok(args_info.login_arg, ":");
        amPassword = strtok(NULL, ":");
    }
    if (args_info.login_given && !mygo_native_account_login(reqCtx)) {
        fprintf(stderr, "[!] login failed\n");
        write_drm_state("FAILED");
        return EXIT_FAILURE;
    }
    fprintf(stderr, "[main-cp4] SVPlaybackLeaseManagerC2\n"); fflush(stderr);
    _ZN22SVPlaybackLeaseManagerC2ERKNSt6__ndk18functionIFvRKiEEERKNS1_IFvRKNS0_10shared_ptrIN17storeservicescore19StoreErrorConditionEEEEEE(
        leaseMgr, &endLeaseCallback, &pbErrCallback);
    fprintf(stderr, "[main-cp5] refreshLeaseAutomatically\n"); fflush(stderr);
    uint8_t autom = 1;
    _ZN22SVPlaybackLeaseManager25refreshLeaseAutomaticallyERKb(leaseMgr, &autom);
    fprintf(stderr, "[main-cp6] requestLease\n"); fflush(stderr);
    _ZN22SVPlaybackLeaseManager12requestLeaseERKb(leaseMgr, &autom);
    fprintf(stderr, "[main-cp7] SVFootHillSessionCtrl::instance\n"); fflush(stderr);
    FHinstance = _ZN21SVFootHillSessionCtrl8instanceEv();
    fprintf(stderr, "[main-cp8] start_recovery_thread\n"); fflush(stderr);

    /* Start the async recovery thread.  Must be started after leaseMgr and
     * FHinstance are initialised so that refresh_decrypt_ctx() is safe to call
     * from the worker at any point after this. */
    start_recovery_thread();
    fprintf(stderr, "[main-cp9] write_drm_state INITIALIZING_FAIRPLAY\n"); fflush(stderr);
    write_drm_state("INITIALIZING_FAIRPLAY");
    fprintf(stderr, "[main-cp10] offline_available\n"); fflush(stderr);
    offlineFlag = offline_available();
    fprintf(stderr, "[main-cp11] offline_available returned %d\n", offlineFlag); fflush(stderr);
    if (offlineFlag) {
        DRM_DEBUG("[+] This account supports offline channel\n");
    }

    // Cache account info
    g_storefront_id = get_account_storefront_id(reqCtx);
    if (g_storefront_id == NULL) {
        fprintf(stderr, "[!] failed to get storefront ID\n");
        write_drm_state("FAILED");
        return EXIT_FAILURE;
    }
    g_dev_token = get_dev_token(reqCtx);
    if (g_dev_token == NULL) {
        fprintf(stderr, "[!] failed to get dev token\n");
        write_drm_state("FAILED");
        return EXIT_FAILURE;
    }
    g_music_token = get_music_user_token(get_guid(), g_dev_token, reqCtx);
    if (g_music_token == NULL) {
        // [qemu-wl] refresh failed (e.g. expired session); fall back to cached MUSIC_TOKEN
        fprintf(stderr, "[!] failed to get music token (refresh); trying cached MUSIC_TOKEN\n");
        FILE *tf = fopen(strcat_b(args_info.base_dir_arg, "/MUSIC_TOKEN"), "r");
        if (tf != NULL) {
            char tbuf[256];
            size_t n = fread(tbuf, 1, sizeof(tbuf) - 1, tf);
            fclose(tf);
            tbuf[n] = '\0';
            char *s = tbuf;
            while (*s == ' ' || *s == '\n' || *s == '\r') s++;
            if (*s != '\0') {
                g_music_token = strdup(s);
                fprintf(stderr, "[!] using cached MUSIC_TOKEN (%.14s...)\n", g_music_token);
            }
        }
        if (g_music_token == NULL) {
            fprintf(stderr, "[!] failed to get music token\n");
            write_drm_state("FAILED");
            return EXIT_FAILURE;
        }
    }

    DRM_DEBUG("[+] account info cached successfully\n");

    write_storefront_id();
    write_music_token();
    write_drm_state("RUNNING");

    pthread_t m3u8_thread;
    pthread_create(&m3u8_thread, NULL, &new_socket_m3u8, NULL);
    pthread_detach(m3u8_thread);

    pthread_t account_thread;
    pthread_create(&account_thread, NULL, &new_socket_account, NULL);
    pthread_detach(account_thread);

    pthread_t key_thread;
    pthread_create(&key_thread, NULL, &new_socket_key, NULL);
    pthread_detach(key_thread);

    pthread_t mv_thread;
    pthread_create(&mv_thread, NULL, &new_socket_mv, NULL);
    pthread_detach(mv_thread);

    pthread_t itun_thread;
    pthread_create(&itun_thread, NULL, &new_socket_itun, NULL);
    pthread_detach(itun_thread);


    return new_socket();
}
#endif /* DRM_LIB_BUILD */
