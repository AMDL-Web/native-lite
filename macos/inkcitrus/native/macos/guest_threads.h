#pragma once
// Guest thread audit shared by the macOS host: every thread Apple's libraries
// start through pthread_create maps 1:1 onto a host thread, so an unbounded
// create turns a stuck guest request into resource exhaustion (the Linux worker
// saw >100 short-lived guest threads in seconds while a request retried).
// Count them, cap them, and expose the counters for the [stats] log.

#ifdef __cplusplus
extern "C" {
#endif

// Installed into the guest libc symbol map in place of android-libc-shim's
// pthread_create.  Returns a bionic errno value (EAGAIN when the cap is hit).
int native_guest_pthread_create(void* thread, const void* attr,
                                void* (*fn)(void*), void* arg);

void native_guest_thread_stats(unsigned* live, unsigned* peak, unsigned* total,
                               unsigned* refused);

#ifdef __cplusplus
}
#endif
