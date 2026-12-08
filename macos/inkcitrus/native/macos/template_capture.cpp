#include "template_capture.h"

#include "arm64_capture.h"
#include "crash_probe.h"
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
    if (!lskdBase) {
        if (error) *error = "capture hook unavailable";
        return false;
    }
    auto nfc = reinterpret_cast<void (*)(void*, uint32_t, void*, void*, size_t)>(
        __loader_dlsym(library, "NfcRKVnxuKZy04KWbdFu71Ou", nullptr));
    if (!nfc) {
        if (error) *error = "decrypt symbol unavailable";
        return false;
    }

    struct CaptureState {
        uintptr_t hookAddr;
        void (*nfc)(void*, uint32_t, void*, void*, size_t);
        NativeArm64Template* out;
        std::string failure;
        bool ok = false;
    } st{lskdBase + captureOffset, nfc, out, {}, false};

    bool acquired = native_key_context_with_fresh(
        adam_id, key_uri,
        [](void* kd_context, void* user) {
            auto* s = static_cast<CaptureState*>(user);
            void* nfcCtx = kd_context ? *reinterpret_cast<void**>(kd_context) : nullptr;
            if (!nfcCtx) {
                s->failure = "decrypt symbol unavailable";
                return;
            }
            if (!arm64_capture_install(s->hookAddr)) {
                s->failure = "capture hook unavailable";
                return;
            }
            // Four blocks of random bytes: an all-zero sample is degenerate (the
            // runtime takes a different, SIMD path for tiny and trivial inputs),
            // while a random one exercises exactly the path a real stream does.
            // The hook fires at the start of the first block, and what it
            // captures carries no sample bytes.
            constexpr size_t dummyBlocks = 4;
            unsigned char sample_block[dummyBlocks * 16];
            arc4random_buf(sample_block, sizeof(sample_block));
            std::memcpy(s->out->verify_sample, sample_block, sizeof(sample_block));
            unsigned char block[dummyBlocks * 16];
            std::memcpy(block, sample_block, sizeof(sample_block));
            struct CaptureNfcCall {
                void (*nfc)(void*, uint32_t, void*, void*, size_t);
                void* nfcCtx;
                unsigned char* block;
                size_t size;
            } nfcCall{s->nfc, nfcCtx, block, sizeof(block)};
            bool nfcOk = crash_probe_call_guarded(
                [](void* raw) {
                    auto* c = static_cast<CaptureNfcCall*>(raw);
                    c->nfc(c->nfcCtx, 5, c->block, c->block, c->size);
                },
                &nfcCall);
            if (!nfcOk) {
                arm64_capture_uninstall();
                s->failure = "decrypt raised guest exception";
                return;
            }
            // `block` now holds the runtime's plaintext for the same context;
            // keep both sides so a served template can be verified end to end.
            std::memcpy(s->out->verify_plain, block, sizeof(block));

            arm64_capture_snapshot snap{};
            bool captured = arm64_capture_snapshot_read(&snap) && snap.ctx_bytes && snap.frame_bytes;
            if (captured) {
                s->out->ctx.assign(snap.ctx, snap.ctx + snap.ctx_bytes);
                s->out->frame.assign(snap.frame, snap.frame + snap.frame_bytes);
                for (int i = 0; i < 31; i++) s->out->registers[i] = snap.registers[i];
                s->out->sp_base = snap.sp;
                s->out->ctx_base = snap.registers[13] >= 0x2ee0 ? snap.registers[13] - 0x2ee0 : 0;
                s->out->blk_base = reinterpret_cast<uint64_t>(block);
                // The hook captures the registers at the load; the lifted chain
                // starts after it, with the loaded byte in x9.
                uint64_t index = snap.registers[9];
                uint64_t address = s->out->ctx_base + 0x2ee0 + (index & 0xff);
                unsigned char byte = 0;
                if (address >= s->out->ctx_base && address - s->out->ctx_base < s->out->ctx.size()) {
                    byte = s->out->ctx[size_t(address - s->out->ctx_base)];
                }
                s->out->registers[9] = byte;
                s->ok = true;
            } else {
                s->failure = "capture produced no hit";
            }
            arm64_capture_uninstall();
        },
        &st,
        &out->content_key);

    if (!acquired) {
        if (error) *error = "key context creation failed";
        return false;
    }
    if (!st.ok) {
        if (error) *error = st.failure.empty() ? "capture produced no hit" : st.failure;
        return false;
    }
    return true;
}
