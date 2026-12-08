#pragma once
#include <cstdint>
#include <string>
#include <vector>

// The arm64 white-box state for one license, in the shape /key serves: the table,
// the runtime's frame image at the capture site, the registers there, and the
// addresses those registers were observed against.
struct NativeArm64Template {
    std::string content_key;
    std::vector<unsigned char> ctx;
    std::vector<unsigned char> frame;
    uint64_t registers[31]{};
    uint64_t sp_base = 0;
    uint64_t ctx_base = 0;
    uint64_t blk_base = 0;
    // The block the capture ran on (zeros) and the plaintext the runtime produced
    // for it with the same context, so a client can check a served template
    // end to end when NATIVE_KEY_VERIFY is set.
    unsigned char verify_sample[64]{};
    unsigned char verify_plain[64]{};
};

// Captures a template for (adam_id, key_uri) by acquiring a fresh license and
// running one 16-byte block through the arm64 white box with the capture hook
// installed. Returns false and fills `error` on failure.
bool native_capture_arm64_template(void* library, uintptr_t wrapper_main_base,
                                   const char* runtime_dir, const char* adam_id,
                                   const char* key_uri, NativeArm64Template* out,
                                   std::string* error);
