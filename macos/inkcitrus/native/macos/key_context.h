#pragma once
#include <cstddef>
#include <cstdint>

bool native_key_contexts_init(void* library, uintptr_t wrapper_main_base);
int native_key_context_decrypt(const char* adam_id, const char* key_uri,
                               unsigned char* data, size_t size);
void native_key_contexts_reset();
void native_key_contexts_refresh();
unsigned long long native_key_contexts_epoch();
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
