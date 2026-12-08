/*
 * drm_lib.h — in-process C API for drm-native.
 *
 * When drm-native is built as a shared library (-DDRM_LIB_BUILD), the Go
 * engine loads it via CGO and calls these functions directly instead of
 * communicating over TCP sockets.
 *
 * Thread safety: all functions are safe to call from multiple goroutines.
 * drm_lib_init() must complete before any other call.
 */

#pragma once
#include <stdint.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ── Callback types ──────────────────────────────────────────────────────────
 *
 * drm_auth_cb_t — called when the DRM library needs a credential or 2FA code.
 *   type:     "credentials" → write "user:pass\0" into out_buf
 *             "2fa"         → write 6-digit code string into out_buf
 *   out_buf:  caller-provided buffer, out_size bytes
 *   userdata: opaque pointer passed to drm_lib_init
 *
 * drm_state_cb_t — called when DRM state transitions.
 *   state:    one of "STARTING", "LOGIN", "WAITING_2FA", "RUNNING",
 *             "INITIALIZING_FAIRPLAY", "FAILED"
 */
typedef void (*drm_auth_cb_t)(const char *type, char *out_buf, int out_size,
                               void *userdata);
typedef void (*drm_state_cb_t)(const char *state, void *userdata);

/* ── Init config ─────────────────────────────────────────────────────────────*/
typedef struct {
    const char *base_dir;     /* path containing mpl_db/ (e.g. drm/rootfs/…) */
    const char *lib64_dir;    /* path to system/lib64/ with Android .so files  */
    const char *username;     /* NULL → session-reuse; set for fresh login      */
    const char *password;     /* NULL → session-reuse; set for fresh login      */
    const char *device_info;  /* 9-field slash-separated device string, or NULL */
    int offline_only;         /* 1 = force download method; 0 = play method     */
    drm_auth_cb_t  auth_cb;   /* called for credential/2FA challenges            */
    void          *auth_ud;
    drm_state_cb_t state_cb;  /* called on state transitions                     */
    void          *state_ud;
} drm_lib_config_t;

/* ── Lifecycle ───────────────────────────────────────────────────────────────*/

/* drm_lib_init — run the full DRM initialisation sequence and return.
 * Blocks until the FairPlay lease is acquired and account tokens are cached.
 * Returns 0 on success, -1 on failure (check stderr for details).
 * Must be called exactly once before any other drm_lib_* function. */
int drm_lib_init(const drm_lib_config_t *cfg);

/* Request-context preflight only; no account authentication or playback lease. */
int drm_lib_prepare(const drm_lib_config_t *cfg);
void drm_lib_phase(const char *phase);

/* drm_lib_abort_init — release the init lock after drm_lib_init did not return (exception barrier only). */
void drm_lib_abort_init(void);

/* drm_lib_shutdown — stop background threads and free global state.
 * After this returns, no further calls to drm_lib_* are valid. */
void drm_lib_shutdown(void);

/* ── DRM operations ──────────────────────────────────────────────────────────*/

/* drm_lib_get_m3u8 — return the HLS m3u8 URL for adamId.
 * Returns a malloc'd string the caller must free(), or NULL on error. */
char *drm_lib_get_m3u8(uint64_t adam_id);

/* Per-asset FairPlay sinf2 blobs collected from the same PurchaseRequest
 * response as /m3u8 (wrapper-lite / Rinha compatibility). */
typedef struct {
    int64_t id;
    uint8_t *sinf2;
    size_t sinf2_len;
} drm_sinf_entry_t;

typedef struct {
    char *url;
    drm_sinf_entry_t *sinfs;
    size_t sinf_count;
} drm_asset_sinf_group_t;

typedef struct {
    char *m3u8;
    drm_asset_sinf_group_t *assets;
    size_t asset_count;
} drm_m3u8_result_t;

/* drm_lib_get_m3u8_with_sinfs — fetch m3u8 URL and per-asset sinf2 blobs via
 * the download/purchase path (falling back to the play lease path if the
 * purchase request fails). Caller must release with drm_lib_m3u8_result_free().
 * Returns 0 on success, -1 on error. */
int drm_lib_get_m3u8_with_sinfs(uint64_t adam_id, drm_m3u8_result_t *out);
void drm_lib_m3u8_result_free(drm_m3u8_result_t *result);

/* drm_lib_get_account — return {"storefront_id":…,"dev_token":…,"music_token":…}.
 * Returns a malloc'd JSON string the caller must free(), or NULL on error. */
char *drm_lib_get_account(void);

/* drm_lib_refresh_account — fetch fresh storefront/dev/music tokens from Apple
 * for the active session, persist STOREFRONT_ID / DEV_TOKEN / MUSIC_TOKEN
 * atomically, update the in-memory account state, and return
 * {"storefront_id":…,"dev_token":…,"music_token":…}.
 * Returns a malloc'd JSON string the caller must free(), or NULL on error
 * (leaving the previously cached tokens intact). */
char *drm_lib_refresh_account(void);

/* drm_lib_get_mv — progressive MV URL + download key for adamId.
 * out_url, out_dk: set to malloc'd strings; caller must free both.
 * out_has_itun: set to 1 if an itun decryptor is ready for this adamId.
 * Returns 0 on success, -1 on error. */
int drm_lib_get_mv(uint64_t adam_id, char **out_url, char **out_dk,
                   int *out_has_itun);

/* drm_lib_open_kd_ctx — acquire a FairPlay key-delivery context for
 * (adam_id, uri).  The context is internally cached; the returned pointer
 * is valid until drm_lib_shutdown().  Returns NULL on failure. */
void *drm_lib_open_kd_ctx(const char *adam_id, const char *uri);

/* drm_lib_decrypt — decrypt one FP-encrypted sample in-place.
 * kd_ctx: value returned by drm_lib_open_kd_ctx.
 * Returns 0 on success. */
int drm_lib_decrypt(void *kd_ctx, uint8_t *sample, uint32_t size);

/* Atomic cache-open + decrypt operation used by the HTTP backend.  Keeping
 * both halves under one FairPlay mutex prevents a lease recovery/cache reset
 * from invalidating the context between open and use. */
int drm_lib_decrypt_sample(const char *adam_id, const char *uri,
                           uint8_t *sample, uint32_t size);

/* Introspection for diagnostics and tests; values are counts only. */
int drm_lib_key_context_count(void);
unsigned drm_lib_key_context_epoch(void);
/* Lease refresh epoch: increments only when a new Apple playback lease is
 * requested, unlike drm_lib_key_context_epoch() which also bumps on local LRU resets. */
unsigned drm_lib_lease_epoch(void);

/* Key-template capture for wrapper-lite /key parity.  content_key is malloc'd
 * and owned by the caller when non-NULL.  has_template is set only when the
 * Dobby R1 instrumentation captured ctx/state/registers successfully. */
typedef struct {
    char *content_key;
    int has_template;
    uint8_t ctx[0x8000];
    uint8_t state[0x2100];
    uint64_t rcx, rax, rdx, r9, rbp;
    int has_verify_plain;
    uint8_t verify_sample[64];
    uint8_t verify_plain[64];
} drm_key_capture_t;

int drm_lib_get_key_capture(const char *adam_id, const char *uri,
                            drm_key_capture_t *out);
void drm_lib_key_capture_free(drm_key_capture_t *capture);

/* drm_lib_decrypt_itun — decrypt one itun-encrypted sample in-place.
 * Must call drm_lib_get_mv first (creates the itun decryptor).
 * out_size: number of output bytes (may differ from in_size).
 * Returns 0 on success, -1 on error. */
int drm_lib_decrypt_itun(uint64_t adam_id, uint8_t *sample,
                          uint32_t in_size, uint32_t *out_size);

/* drm_lib_is_recovery_active — 1 if lease recovery is in progress. */
int drm_lib_is_recovery_active(void);

/* drm_lib_schedule_recovery — start the same lease-reacquisition cycle a
 * playback error starts.  Called when a key context turns out to be stale (the
 * guest throws SVError "Invalid CKC") and from the server's forced-rotation
 * knob, so a rotation can be exercised on demand instead of waited for. */
void drm_lib_schedule_recovery(int code);

/* FairPlay call serialisation, exposed so the abort recovery point can release
 * the lock a longjmp skipped (the mutex type does not record its owner). */
int  fp_call_lock(void);
void fp_call_unlock(void);
void fp_call_release_after_abort(void);

/* Verbose wrapper tracing (init checkpoints, per-key and per-asset details),
 * printed only when the ADAM_DRM_DEBUG environment variable is set. */
int drm_lib_debug_enabled(void);
#define DRM_DEBUG(...) \
    do { if (drm_lib_debug_enabled()) fprintf(stderr, __VA_ARGS__); } while (0)

/* drm_lib_login — authenticate with Apple ID after drm_lib_init() has
 * already run (session-reuse path).  Calls login() on the existing reqCtx.
 * Returns 0 on success, -1 on failure. */
int drm_lib_login(const char *username, const char *password);

/* Why the last sign-in or init failed, in words fit for the sign-in form ("" when unknown). */
const char *drm_lib_last_error(void);

#ifdef __cplusplus
}
#endif
