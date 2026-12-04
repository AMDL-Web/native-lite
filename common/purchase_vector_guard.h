#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct drm_shared_ptr_layout {
    void *obj;
    void *ctrl_blk;
} drm_shared_ptr_layout_t;

static inline size_t drm_shared_vector_count(const void *begin, const void *end) {
    if (!begin || !end) return 0;
    uintptr_t b = (uintptr_t)begin;
    uintptr_t e = (uintptr_t)end;
    if (e <= b) return 0;
    return (size_t)((e - b) / sizeof(drm_shared_ptr_layout_t));
}

static inline const drm_shared_ptr_layout_t *drm_shared_vector_first(const void *begin,
                                                                     const void *end) {
    if (drm_shared_vector_count(begin, end) == 0) return NULL;
    return (const drm_shared_ptr_layout_t *)begin;
}

static inline const drm_shared_ptr_layout_t *drm_shared_vector_last(const void *begin,
                                                                    const void *end) {
    size_t n = drm_shared_vector_count(begin, end);
    if (n == 0) return NULL;
    const drm_shared_ptr_layout_t *arr = (const drm_shared_ptr_layout_t *)begin;
    return &arr[n - 1];
}

static inline void drm_release_shared_vector(void **begin,
                                             void **end,
                                             void **end_capacity,
                                             void (*release_ctrl_blk)(void *),
                                             void (*delete_buffer)(void *)) {
    if (!begin || !*begin) {
        if (begin) *begin = NULL;
        if (end) *end = NULL;
        if (end_capacity) *end_capacity = NULL;
        return;
    }
    void *b = *begin;
    void *e = end ? *end : NULL;
    size_t n = drm_shared_vector_count(b, e);
    drm_shared_ptr_layout_t *arr = (drm_shared_ptr_layout_t *)b;
    for (size_t i = 0; i < n; ++i) {
        if (arr[i].ctrl_blk && release_ctrl_blk) {
            release_ctrl_blk(arr[i].ctrl_blk);
        }
        arr[i].obj = NULL;
        arr[i].ctrl_blk = NULL;
    }
    if (delete_buffer) {
        delete_buffer(b);
    }
    *begin = NULL;
    if (end) *end = NULL;
    if (end_capacity) *end_capacity = NULL;
}

#ifdef __cplusplus
}
#endif
