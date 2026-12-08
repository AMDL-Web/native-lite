#pragma once
#include <cstddef>
#include <cstdint>
#include <string>

bool native_key_contexts_init(void* library, uintptr_t wrapper_main_base,
                              const char* runtime_dir = nullptr);
int native_key_context_decrypt(const char* adam_id, const char* key_uri,
                               unsigned char* data, size_t size);
void native_key_contexts_reset();
void native_key_contexts_refresh();
unsigned long long native_key_contexts_epoch();
/* Lease refresh epoch: increments only when a new Apple lease is requested,
 * unlike native_key_contexts_epoch() which also bumps on local map resets. */
unsigned long long native_key_contexts_lease_epoch();
int native_key_contexts_count();
/* 1 when the shared prefetch lane currently holds a live owner+context. */
int native_key_contexts_prefetch_cached();
int native_decrypt_fd(void* library, uintptr_t wrapper_main_base, int fd);

struct NativeFreshKeyContext {
    void* kd_context = nullptr;
    char* content_key = nullptr;
};

/* Acquires a fresh license/context under the shared FairPlay mutex.  The
 * caller must finish any use synchronously before release; release resets the
 * session controller's context map, so it invalidates all cached kd pointers. */
bool native_key_context_acquire_fresh(const char* adam_id, const char* key_uri,
                                      NativeFreshKeyContext* out);
void native_key_context_release_fresh(NativeFreshKeyContext* context);

/* Acquires a fresh license/context, runs `fn(kd_context, user)` while STILL
 * holding the shared FairPlay mutex, then releases and resets the context map.
 * When `out_content_key` is non-null, receives the base64-encoded KD-converted
 * short contentKey (or raw CKC fallback when no conversion was captured).
 * Use this for arm64 template capture so concurrent /key requests cannot race
 * on the capture breakpoint, global hit buffer, or session context map. */
bool native_key_context_with_fresh(const char* adam_id, const char* key_uri,
                                   void (*fn)(void* kd_context, void* user),
                                   void* user,
                                   std::string* out_content_key = nullptr);
