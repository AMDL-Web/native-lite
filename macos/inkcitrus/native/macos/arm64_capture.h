#pragma once
#include <sys/ucontext.h>
#include <cstdint>
#include <cstddef>

bool arm64_capture_install(uintptr_t address);
bool arm64_capture_handle(ucontext_t* context);
bool arm64_capture_done();
size_t arm64_capture_write(const char* path);

// Marching tracer: from the capture site on, the thread runs one instruction at
// a time by moving a brk breakpoint ahead of it, so the executed path of the
// obfuscated round chain can be recorded without ptrace or debug entitlements.
bool arm64_capture_trace_open();
bool arm64_capture_trace_step(ucontext_t* context); // returns true when it handled the trap
bool arm64_capture_trace_resume(ucontext_t* context); // re-arm after another handler advanced pc
bool arm64_capture_trace_close();

// Raw access to the first capture hit, for serving it as an arm64 /key template
// rather than writing the private A64CAP02 file.
struct arm64_capture_snapshot {
    const unsigned char* ctx;
    size_t ctx_bytes;
    const unsigned char* frame;
    size_t frame_bytes;
    uint64_t registers[31];
    uint64_t sp;
};
bool arm64_capture_snapshot_read(arm64_capture_snapshot* out);
void arm64_capture_uninstall();
