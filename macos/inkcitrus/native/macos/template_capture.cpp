#include "template_capture.h"

#include "arm64_capture.h"
#include "key_context.h"

#include <dlfcn.h>
#include <cstdlib>
#include <cstdio>
#include <cstring>

extern "C" void* __loader_dlopen(const char*, int, const void*);
extern "C" void* __loader_dlsym(void*, const char*, const void*);
namespace linker { size_t get_library_base(void*); }

namespace {
// wrapper-lite hooks this instruction with Dobby: the second table byte load of
// round one, `ldrb w9, [x13, x9]`, which is where a block's rounds begin.
constexpr uintptr_t captureOffset = 0x1e9a94;
}

bool native_capture_arm64_template(void* library, uintptr_t wrapper_main_base,
                                   const char* runtime_dir, const char* adam_id,
                                   const char* key_uri, NativeArm64Template* out,
                                   std::string* error) {
    (void)wrapper_main_base;
    if (!library || !runtime_dir || !adam_id || !key_uri || !out) {
        if (error) *error = "invalid argument";
        return false;
    }
    void* lskd = __loader_dlopen((std::string(runtime_dir) + "/libCoreLSKD.so").c_str(), RTLD_NOW, nullptr);
    uintptr_t lskdBase = lskd ? linker::get_library_base(lskd) : 0;
    if (!lskdBase || !arm64_capture_install(lskdBase + captureOffset)) {
        if (error) *error = "capture hook unavailable";
        return false;
    }
    NativeFreshKeyContext fresh;
    if (!native_key_context_acquire_fresh(adam_id, key_uri, &fresh) || !fresh.kd_context) {
        arm64_capture_uninstall();
        if (error) *error = "key context creation failed";
        return false;
    }
    auto nfc = reinterpret_cast<void (*)(void*, uint32_t, void*, void*, size_t)>(
        __loader_dlsym(library, "NfcRKVnxuKZy04KWbdFu71Ou", nullptr));
    if (!nfc || !*reinterpret_cast<void**>(fresh.kd_context)) {
        native_key_context_release_fresh(&fresh);
        arm64_capture_uninstall();
        if (error) *error = "decrypt symbol unavailable";
        return false;
    }
    // Four blocks of random bytes: an all-zero sample is degenerate (the runtime
    // takes a different, SIMD path for tiny and trivial inputs), while a random
    // one exercises exactly the path a real stream does. The hook fires at the
    // start of the first block, and what it captures carries no sample bytes.
    constexpr size_t dummyBlocks = 4;
    unsigned char sample_block[dummyBlocks * 16];
    std::memcpy(out->verify_sample, sample_block, sizeof(sample_block));
    arc4random_buf(sample_block, sizeof(sample_block));
    std::memcpy(out->verify_sample, sample_block, sizeof(sample_block));
    unsigned char block[dummyBlocks * 16];
    std::memcpy(block, sample_block, sizeof(block));
    nfc(*reinterpret_cast<void**>(fresh.kd_context), 5, block, block, sizeof(block));
    // `block` now holds the runtime's plaintext for the same context; keep both
    // sides so a served template can be verified end to end.
    std::memcpy(out->verify_plain, block, sizeof(block));

    arm64_capture_snapshot snap{};
    bool captured = arm64_capture_snapshot_read(&snap) && snap.ctx_bytes && snap.frame_bytes;
    if (captured) {
        out->ctx.assign(snap.ctx, snap.ctx + snap.ctx_bytes);
        out->frame.assign(snap.frame, snap.frame + snap.frame_bytes);
        for (int i = 0; i < 31; i++) out->registers[i] = snap.registers[i];
        out->sp_base = snap.sp;
        out->ctx_base = snap.registers[13] >= 0x2ee0 ? snap.registers[13] - 0x2ee0 : 0;
        out->blk_base = reinterpret_cast<uint64_t>(block);
        // The hook captures the registers at the load; the lifted chain starts
        // after it, with the loaded byte in x9.
        uint64_t index = snap.registers[9];
        uint64_t address = out->ctx_base + 0x2ee0 + (index & 0xff);
        unsigned char byte = 0;
        if (address >= out->ctx_base && address - out->ctx_base < out->ctx.size()) {
            byte = out->ctx[size_t(address - out->ctx_base)];
        }
        out->registers[9] = byte;
    }
    native_key_context_release_fresh(&fresh);
    arm64_capture_uninstall();
    if (!captured) {
        if (error) *error = "capture produced no hit";
        return false;
    }
    return true;
}
