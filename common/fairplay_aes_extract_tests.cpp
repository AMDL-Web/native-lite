// Host unit tests for common/fairplay_aes_extract.hpp.
// Requires no Apple credentials, session files, or guest libraries.
// When FAIRPLAY_X86_GOLDEN_DIR points to a directory containing
// track_1720704575_s1.{json,ct,pt}, also verifies extraction against the real
// captured x86_64 FairPlay template and 9344-byte ALAC sample.

#include "fairplay_aes_extract.hpp"
#include "../macos/inkcitrus/native/macos/arm64_r1_extract.hpp"

#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

namespace {

using namespace native_lite::fairplay;

void aes128_encrypt_block_ref(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]) {
    uint8_t rk[11][16];
    detail::expand_aes128_round_keys(key, rk);
    uint8_t s[16];
    for (int i = 0; i < 16; ++i) s[i] = static_cast<uint8_t>(in[i] ^ rk[0][i]);
    for (int r = 1; r <= 10; ++r) {
        // SubBytes + ShiftRows
        uint8_t t[16];
        t[0] = detail::kAesSbox[s[0]];   t[4] = detail::kAesSbox[s[4]];
        t[8] = detail::kAesSbox[s[8]];   t[12] = detail::kAesSbox[s[12]];
        t[1] = detail::kAesSbox[s[5]];   t[5] = detail::kAesSbox[s[9]];
        t[9] = detail::kAesSbox[s[13]];  t[13] = detail::kAesSbox[s[1]];
        t[2] = detail::kAesSbox[s[10]];  t[6] = detail::kAesSbox[s[14]];
        t[10] = detail::kAesSbox[s[2]];  t[14] = detail::kAesSbox[s[6]];
        t[3] = detail::kAesSbox[s[15]];  t[7] = detail::kAesSbox[s[3]];
        t[11] = detail::kAesSbox[s[7]];  t[15] = detail::kAesSbox[s[11]];
        if (r < 10) {
            for (int col = 0; col < 16; col += 4) {
                const uint8_t a0 = t[col], a1 = t[col + 1], a2 = t[col + 2], a3 = t[col + 3];
                const uint8_t xr = static_cast<uint8_t>(a0 ^ a1 ^ a2 ^ a3);
                s[col + 0] = static_cast<uint8_t>(a0 ^ xr ^ detail::gf_xtime(a0 ^ a1));
                s[col + 1] = static_cast<uint8_t>(a1 ^ xr ^ detail::gf_xtime(a1 ^ a2));
                s[col + 2] = static_cast<uint8_t>(a2 ^ xr ^ detail::gf_xtime(a2 ^ a3));
                s[col + 3] = static_cast<uint8_t>(a3 ^ xr ^ detail::gf_xtime(a3 ^ a0));
            }
        } else {
            std::memcpy(s, t, 16);
        }
        for (int i = 0; i < 16; ++i) s[i] = static_cast<uint8_t>(s[i] ^ rk[r][i]);
    }
    std::memcpy(out, s, 16);
}

void test_nist_fips197_and_cbc_vectors() {
    // NIST SP 800-38A F.2.1 CBC-AES128.Encrypt / F.2.2 CBC-AES128.Decrypt
    const uint8_t key[16] = {
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
        0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
    };
    const uint8_t iv[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    };
    const uint8_t want_pt[64] = {
        0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
        0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
        0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c,
        0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51,
        0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11,
        0xe5, 0xfb, 0xc1, 0x19, 0x1a, 0x0a, 0x52, 0xef,
        0xf6, 0x9f, 0x24, 0x45, 0xdf, 0x4f, 0x9b, 0x17,
        0xad, 0x2b, 0x41, 0x7b, 0xe6, 0x6c, 0x37, 0x10,
    };
    const uint8_t ct[64] = {
        0x76, 0x49, 0xab, 0xac, 0x81, 0x19, 0xb2, 0x46,
        0xce, 0xe9, 0x8e, 0x9b, 0x12, 0xe9, 0x19, 0x7d,
        0x50, 0x86, 0xcb, 0x9b, 0x50, 0x72, 0x19, 0xee,
        0x95, 0xdb, 0x11, 0x3a, 0x91, 0x76, 0x78, 0xb2,
        0x73, 0xbe, 0xd6, 0xb8, 0xe3, 0xc1, 0x74, 0x3b,
        0x71, 0x16, 0xe6, 0x9e, 0x22, 0x22, 0x95, 0x16,
        0x3f, 0xf1, 0xca, 0xa1, 0x68, 0x1f, 0xac, 0x09,
        0x12, 0x0e, 0xca, 0x30, 0x75, 0x86, 0xe1, 0xa7,
    };

    uint8_t got[64];
    assert(aes128_cbc_decrypt(key, iv, ct, got, sizeof(ct)));
    assert(std::memcmp(got, want_pt, sizeof(want_pt)) == 0);

    // Verify in-place decryption too.
    std::memcpy(got, ct, sizeof(ct));
    assert(aes128_cbc_decrypt(key, iv, got, got, sizeof(ct)));
    assert(std::memcmp(got, want_pt, sizeof(want_pt)) == 0);

    // Reject unaligned length.
    assert(!aes128_cbc_decrypt(key, iv, ct, got, 15));
}

void test_key_schedule_roundtrip() {
    uint64_t rng = 0x9e3779b97f4a7c15ULL;
    auto next_byte = [&]() -> uint8_t {
        rng ^= rng >> 12;
        rng ^= rng << 25;
        rng ^= rng >> 27;
        return static_cast<uint8_t>((rng * 2685821657736338717ULL) >> 56);
    };
    for (int iter = 0; iter < 200; ++iter) {
        uint8_t key[16];
        for (int i = 0; i < 16; ++i) key[i] = next_byte();
        uint8_t rk[11][16];
        detail::expand_aes128_round_keys(key, rk);
        uint8_t recovered[16];
        detail::invert_aes128_key_schedule(rk[10], recovered);
        assert(std::memcmp(key, recovered, 16) == 0);

        // Quick encrypt/decrypt block consistency check.
        uint8_t pt[16], ct[16], dec[16], zero_iv[16]{};
        for (int i = 0; i < 16; ++i) pt[i] = next_byte();
        aes128_encrypt_block_ref(key, pt, ct);
        assert(aes128_cbc_decrypt(key, zero_iv, ct, dec, 16));
        assert(std::memcmp(pt, dec, 16) == 0);
    }
}

void test_synthetic_x86_extraction_and_rejection(uint8_t cin_value) {
    // Non-trivial GF(2)-linear bijection L(x) = x ^ rotl(x,1) ^ rotl(x,2)
    // (invertible over GF(2)^8 since 1 + t + t^2 is coprime to t^8 - 1).
    uint8_t L[256], Linv[256];
    for (int x = 0; x < 256; ++x) {
        const uint8_t b = static_cast<uint8_t>(x);
        const uint8_t rot1 = static_cast<uint8_t>((b << 1) | (b >> 7));
        const uint8_t rot2 = static_cast<uint8_t>((b << 2) | (b >> 6));
        L[x] = static_cast<uint8_t>(b ^ rot1 ^ rot2);
    }
    for (int x = 0; x < 256; ++x) Linv[L[x]] = static_cast<uint8_t>(x);

    const uint8_t want_key[16] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    };
    const uint8_t want_iv[16] = {
        0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87,
        0x78, 0x69, 0x5a, 0x4b, 0x3c, 0x2d, 0x1e, 0x0f,
    };
    uint8_t rk[11][16];
    detail::expand_aes128_round_keys(want_key, rk);
    const uint8_t* k10 = rk[10];

    std::vector<uint8_t> ctx(kCtxSize, 0);
    std::vector<uint8_t> state(0x2100, 0);

    const uint8_t c_in = 0x5a;
    const uint8_t c_out = 0xa7;
    for (int i = 0; i < 256; ++i) {
        ctx[0x4180 + i] = static_cast<uint8_t>(L[i] ^ c_in);
        ctx[0x5300 + i] = static_cast<uint8_t>(Linv[i] ^ c_out);
    }
    // Populate Td table at offset 19136 with L(0x0e * InvSbox(Linv(idx ^ cin))) ^ mask.
    for (int x = 0; x < 256; ++x) {
        const uint8_t tbl_idx = static_cast<uint8_t>(L[x] ^ cin_value);
        const uint8_t b0 = static_cast<uint8_t>(L[detail::gf_mul(detail::kAesInvSbox[x], 0x0e)] ^ 0x33);
        const uint32_t word = static_cast<uint32_t>(b0) << 16;
        const size_t pos = 19136 + static_cast<size_t>(tbl_idx) * 4;
        ctx[pos + 0] = static_cast<uint8_t>(word);
        ctx[pos + 1] = static_cast<uint8_t>(word >> 8);
        ctx[pos + 2] = static_cast<uint8_t>(word >> 16);
        ctx[pos + 3] = static_cast<uint8_t>(word >> 24);
    }
    // Use identity for T(b) = ctx[0x2ee0 + b].
    for (int i = 0; i < 256; ++i) ctx[0x2ee0 + i] = static_cast<uint8_t>(i);
    ctx[14573] = 0x19;
    const uint8_t s0 = static_cast<uint8_t>(ctx[0x4180] ^ ctx[14573]);

    uint8_t idx[16];
    for (int i = 0; i < 16; ++i) idx[i] = static_cast<uint8_t>(L[k10[i]] ^ cin_value);

    auto set_sb = [&](uint16_t off, uint8_t val) { state[kStateSize - off] = val; };
    set_sb(888,  static_cast<uint8_t>(idx[0] ^ s0 ^ 0x4d));
    set_sb(1736, static_cast<uint8_t>(idx[1] ^ s0 ^ 0x4d));
    set_sb(1304, static_cast<uint8_t>(idx[2] ^ s0 ^ 0x4d));
    set_sb(1680, static_cast<uint8_t>(idx[3] ^ s0 ^ 0x4d));
    set_sb(760,  static_cast<uint8_t>(idx[4] ^ s0 ^ 0x4d));
    set_sb(1712, static_cast<uint8_t>(idx[5] ^ s0 ^ 0x4d));
    set_sb(1128, static_cast<uint8_t>(idx[6] ^ s0 ^ 0x4d));
    set_sb(1288, static_cast<uint8_t>(idx[7] ^ s0 ^ 0x4d));
    set_sb(1320, static_cast<uint8_t>(idx[11] ^ s0 ^ 0x4d));
    set_sb(776,  static_cast<uint8_t>(idx[12] ^ s0 ^ 0x4d));
    set_sb(1672, static_cast<uint8_t>(idx[13] ^ s0 ^ 0x4d));
    set_sb(1312, static_cast<uint8_t>(idx[14] ^ s0 ^ 0x4d));
    set_sb(1096, static_cast<uint8_t>(idx[15] ^ s0 ^ 0x4d));

    // Construct rcx, rax, sb(1280) so rdx_51 matches idx[8], idx[9], idx[10].
    // Target bytes of rcx_40 = (rax_7 | rcx_8 | rcx_32) << 8:
    //   byte3 (bits 24..31): (idx[8] ^ 115) ^ s0 ^ 0x73 == idx[8] ^ s0
    //   byte2 (bits 16..23): (idx[9] ^ 209) ^ s0 ^ 0xD1 == idx[9] ^ s0
    //   byte1 (bits  8..15): (idx[10] ^ 37) ^ s0 ^ 0x25 == idx[10] ^ s0
    const uint8_t want_b3 = static_cast<uint8_t>(idx[8] ^ s0);
    const uint8_t want_b2 = static_cast<uint8_t>(idx[9] ^ s0);
    const uint8_t want_b1 = static_cast<uint8_t>(idx[10] ^ s0);
    // Keep rax_7 bits 16..23 == 0 and bits 0..7 == 0; set bits 8..15 == want_b2.
    // rax_7 = (((rax ^ 14) << 8) - 0x51010000) ^ 0xAEFF4300.
    // Choose rax in [0..255]: then ((rax ^ 14) << 8) - 0x51010000 = 0xAEFF0000 | ((rax ^ 14) << 8),
    // so rax_7 = ((rax ^ 14 ^ 0x43) << 8).
    const uint64_t rcx = static_cast<uint8_t>(want_b3 ^ 0x4d);
    const uint64_t rax = static_cast<uint8_t>(want_b2 ^ 0x43 ^ 14);
    set_sb(1280, static_cast<uint8_t>(want_b1 ^ 77));

    for (int i = 0; i < 16; ++i) {
        set_sb(detail::kX86IvSlots[i], L[want_iv[i]]);
    }

    uint8_t verify_pt[kVerifyBytes];
    assert(aes128_cbc_decrypt(want_key, want_iv, kVerifyInput, verify_pt, kVerifyBytes));

    Aes128CbcKey got{};
    assert(extract_and_verify_x86_aes128_cbc(ctx.data(), ctx.size(), state.data(), state.size(),
                                             rcx, rax, kVerifyInput, verify_pt, kVerifyBytes, &got));
    assert(std::memcmp(got.key, want_key, 16) == 0);
    assert(std::memcmp(got.iv, want_iv, 16) == 0);

    // Compact JSON format contract check (must hit amcore-go zero-reflection parser).
    const std::string env = format_compact_key_envelope(got);
    assert(env.rfind("{\"code\":0,\"msg\":\"SUCCESS\",\"data\":{\"arch\":\"aes128cbc\",\"key\":\"", 0) == 0);
    assert(env.find("\",\"iv\":\"") != std::string::npos);
    assert(env.substr(env.size() - 3) == "\"}}");
    const size_t data_pos = env.find("\"data\":") + 7;
    const size_t data_len = env.size() - 1 - data_pos;
    assert(data_len == 85);  // {"arch":"aes128cbc","key":"<24>","iv":"<24>"}

    // Tamper verify_pt in each block: must reject and zero out.
    for (size_t bad_pos : {size_t(0), size_t(16), size_t(32), size_t(48)}) {
        uint8_t bad_pt[kVerifyBytes];
        std::memcpy(bad_pt, verify_pt, kVerifyBytes);
        bad_pt[bad_pos] ^= 0x01;
        Aes128CbcKey out_bad{};
        std::memset(out_bad.key, 0xaa, sizeof(out_bad.key));
        std::memset(out_bad.iv, 0xaa, sizeof(out_bad.iv));
        assert(!extract_and_verify_x86_aes128_cbc(ctx.data(), ctx.size(), state.data(), state.size(),
                                                  rcx, rax, kVerifyInput, bad_pt, kVerifyBytes, &out_bad));
        uint8_t zeros[16]{};
        assert(std::memcmp(out_bad.key, zeros, 16) == 0);
        assert(std::memcmp(out_bad.iv, zeros, 16) == 0);
    }

    // Reject too-short verification input (< 3 blocks / 48 bytes).
    Aes128CbcKey out_short{};
    assert(!extract_and_verify_x86_aes128_cbc(ctx.data(), ctx.size(), state.data(), state.size(),
                                              rcx, rax, kVerifyInput, verify_pt, 32, &out_short));

    // Break GF(2) linearity of t_in: must reject cleanly.
    std::vector<uint8_t> bad_ctx = ctx;
    bad_ctx[0x4180 + 1] ^= 0x01;
    Aes128CbcKey out_nl{};
    assert(!extract_and_verify_x86_aes128_cbc(bad_ctx.data(), bad_ctx.size(), state.data(), state.size(),
                                              rcx, rax, kVerifyInput, verify_pt, kVerifyBytes, &out_nl));
}

void write_le64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>(v >> (i * 8));
}

void test_synthetic_arm64_extraction_and_rejection() {
    // Non-trivial GF(2)-linear bijection L(x) = x ^ rotl(x,1) ^ rotl(x,2).
    uint8_t L[256], Linv[256];
    for (int x = 0; x < 256; ++x) {
        const uint8_t b = static_cast<uint8_t>(x);
        const uint8_t rot1 = static_cast<uint8_t>((b << 1) | (b >> 7));
        const uint8_t rot2 = static_cast<uint8_t>((b << 2) | (b >> 6));
        L[x] = static_cast<uint8_t>(b ^ rot1 ^ rot2);
    }
    for (int x = 0; x < 256; ++x) Linv[L[x]] = static_cast<uint8_t>(x);

    const uint8_t want_key[16] = {
        0x13, 0x37, 0x42, 0x99, 0xa5, 0xb6, 0xc7, 0xd8,
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    };
    const uint8_t want_iv[16] = {
        0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
        0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78,
    };
    uint8_t rk[11][16];
    detail::expand_aes128_round_keys(want_key, rk);
    const uint8_t* k10 = rk[10];

    constexpr uint64_t sp_base = 0x16f000000ULL;
    std::vector<uint8_t> frame(0x20000, 0);

    const size_t t_in_off = 0x4000;
    const size_t t_out_off = 0x4200;
    const uint8_t c_in = 0x6b;
    const uint8_t c_out = 0x94;
    for (int i = 0; i < 256; ++i) {
        frame[t_in_off + i] = static_cast<uint8_t>(L[i] ^ c_in);
        frame[t_out_off + i] = static_cast<uint8_t>(Linv[i] ^ c_out);
    }
    write_le64(frame.data() + 0x2418, sp_base + t_in_off);
    write_le64(frame.data() + 0x2410, sp_base + t_out_off);

    static constexpr uint32_t kTdSlots[4] = {0x26f0, 0x2730, 0x26f8, 0x2710};
    static constexpr uint8_t kCins[4] = {0xe5, 0x2a, 0x7f, 0xc1};
    for (int t = 0; t < 4; ++t) {
        const size_t td_off = 0x5000 + static_cast<size_t>(t) * 0x400;
        write_le64(frame.data() + kTdSlots[t], sp_base + td_off);
        for (int x = 0; x < 256; ++x) {
            const uint8_t tbl_idx = static_cast<uint8_t>(L[x] ^ kCins[t]);
            const uint8_t b0 = static_cast<uint8_t>(
                L[detail::gf_mul(detail::kAesInvSbox[x], 0x0e)] ^ (0x11 + t * 0x22));
            const uint32_t word = static_cast<uint32_t>(b0) << ((t * 8) & 24);
            const size_t pos = td_off + static_cast<size_t>(tbl_idx) * 4;
            frame[pos + 0] = static_cast<uint8_t>(word);
            frame[pos + 1] = static_cast<uint8_t>(word >> 8);
            frame[pos + 2] = static_cast<uint8_t>(word >> 16);
            frame[pos + 3] = static_cast<uint8_t>(word >> 24);
        }
    }

    uint8_t r1_idx[16];
    for (int i = 0; i < 16; ++i) {
        r1_idx[i] = static_cast<uint8_t>(L[k10[i]] ^ kCins[i & 3]);
    }

    // Use non-zero random-looking 4-block verify_sample (matching macOS arc4random_buf).
    const uint8_t verify_ct[kVerifyBytes] = {
        0x91, 0x82, 0x73, 0x64, 0x55, 0x46, 0x37, 0x28,
        0x19, 0x0a, 0xfb, 0xec, 0xdd, 0xce, 0xbf, 0xa0,
        0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87,
        0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f,
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02,
        0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
        0x5c, 0x6d, 0x7e, 0x8f, 0x90, 0xa1, 0xb2, 0xc3,
        0xd4, 0xe5, 0xf6, 0x07, 0x18, 0x29, 0x3a, 0x4b,
    };
    uint8_t verify_pt[kVerifyBytes];
    assert(aes128_cbc_decrypt(want_key, want_iv, verify_ct, verify_pt, kVerifyBytes));

    Aes128CbcKey got{};
    assert(extract_and_verify_arm64_aes128_cbc(frame.data(), frame.size(), sp_base,
                                               r1_idx, verify_ct, verify_pt, kVerifyBytes, &got));
    assert(std::memcmp(got.key, want_key, 16) == 0);
    assert(std::memcmp(got.iv, want_iv, 16) == 0);

    // Tamper verify_pt in blocks 1..3 (block 0 alone defines IV, so blocks 1..3
    // independently catch any key or chaining mismatch).
    for (size_t bad_pos : {size_t(16), size_t(32), size_t(48), size_t(63)}) {
        uint8_t bad_pt[kVerifyBytes];
        std::memcpy(bad_pt, verify_pt, kVerifyBytes);
        bad_pt[bad_pos] ^= 0x01;
        Aes128CbcKey out_bad{};
        std::memset(out_bad.key, 0xaa, sizeof(out_bad.key));
        std::memset(out_bad.iv, 0xaa, sizeof(out_bad.iv));
        assert(!extract_and_verify_arm64_aes128_cbc(frame.data(), frame.size(), sp_base,
                                                    r1_idx, verify_ct, bad_pt, kVerifyBytes, &out_bad));
        uint8_t zeros[16]{};
        assert(std::memcmp(out_bad.key, zeros, 16) == 0);
        assert(std::memcmp(out_bad.iv, zeros, 16) == 0);
    }

    // Pointer underflow (ptr < sp_base) and out-of-bounds overflow must reject cleanly.
    {
        std::vector<uint8_t> f_under = frame;
        write_le64(f_under.data() + 0x2418, sp_base - 16);
        Aes128CbcKey out_u{};
        assert(!extract_and_verify_arm64_aes128_cbc(f_under.data(), f_under.size(), sp_base,
                                                    r1_idx, verify_ct, verify_pt, kVerifyBytes, &out_u));
    }
    {
        std::vector<uint8_t> f_over = frame;
        write_le64(f_over.data() + 0x26f0, sp_base + frame.size() - 512);
        Aes128CbcKey out_o{};
        assert(!extract_and_verify_arm64_aes128_cbc(f_over.data(), f_over.size(), sp_base,
                                                    r1_idx, verify_ct, verify_pt, kVerifyBytes, &out_o));
    }
    // Misaligned Td pointer (off % 4 != 0) must reject cleanly.
    {
        std::vector<uint8_t> f_mis = frame;
        write_le64(f_mis.data() + 0x26f0, sp_base + 0x5002);
        Aes128CbcKey out_m{};
        assert(!extract_and_verify_arm64_aes128_cbc(f_mis.data(), f_mis.size(), sp_base,
                                                    r1_idx, verify_ct, verify_pt, kVerifyBytes, &out_m));
    }
    // Broken GF(2) linearity must reject cleanly.
    {
        std::vector<uint8_t> f_nl = frame;
        f_nl[t_in_off + 1] ^= 0x01;
        Aes128CbcKey out_nl{};
        assert(!extract_and_verify_arm64_aes128_cbc(f_nl.data(), f_nl.size(), sp_base,
                                                    r1_idx, verify_ct, verify_pt, kVerifyBytes, &out_nl));
    }
    // Too-short verify_len (< 48 B) must reject cleanly.
    {
        Aes128CbcKey out_short{};
        assert(!extract_and_verify_arm64_aes128_cbc(frame.data(), frame.size(), sp_base,
                                                    r1_idx, verify_ct, verify_pt, 32, &out_short));
    }
    // Verify capture_arm64_r1_indices bounds safety and non-mutation on arbitrary frame.
    {
        std::vector<uint8_t> copy_before = frame;
        uint64_t wild_regs[31]{};
        for (int i = 0; i < 31; ++i) wild_regs[i] = 0xdeadbeef00000000ULL + static_cast<uint64_t>(i);
        uint8_t out_r1[16]{};
        assert(capture_arm64_r1_indices(frame.data(), frame.size(), wild_regs, sp_base, 0x16f900000ULL, out_r1));
        assert(frame == copy_before);
        assert(!capture_arm64_r1_indices(nullptr, 0, wild_regs, sp_base, 0, out_r1));
    }
}

std::vector<uint8_t> b64_decode(const std::string& s) {
    auto val = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    };
    std::vector<uint8_t> out;
    int acc = 0, bits = 0;
    for (char c : s) {
        if (c == '=') break;
        int v = val(c);
        if (v < 0) continue;
        acc = (acc << 6) | v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<uint8_t>((acc >> bits) & 0xff));
        }
    }
    return out;
}

std::string json_field(const std::string& json, const std::string& key) {
    const std::string needle = "\"" + key + "\"";
    size_t pos = json.find(needle);
    assert(pos != std::string::npos);
    pos = json.find(':', pos + needle.size());
    assert(pos != std::string::npos);
    pos = json.find('"', pos + 1);
    assert(pos != std::string::npos);
    ++pos;
    size_t end = json.find('"', pos);
    assert(end != std::string::npos);
    return json.substr(pos, end - pos);
}

std::vector<uint8_t> read_bin(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    assert(f.good());
    return std::vector<uint8_t>(std::istreambuf_iterator<char>(f), {});
}

void test_optional_real_golden() {
    const char* dir_env = std::getenv("FAIRPLAY_X86_GOLDEN_DIR");
    if (!dir_env || !*dir_env) return;
    const std::string dir(dir_env);
    std::ifstream jf(dir + "/track_1720704575_s1.json");
    assert(jf.good());
    std::string raw((std::istreambuf_iterator<char>(jf)), {});

    std::vector<uint8_t> ctx = b64_decode(json_field(raw, "ctx"));
    std::vector<uint8_t> state = b64_decode(json_field(raw, "state"));
    const uint64_t rcx = std::stoull(json_field(raw, "rcx"), nullptr, 16);
    const uint64_t rax = std::stoull(json_field(raw, "rax"), nullptr, 16);

    std::vector<uint8_t> ct = read_bin(dir + "/track_1720704575_s1.ct");
    std::vector<uint8_t> pt = read_bin(dir + "/track_1720704575_s1.pt");
    assert(ct.size() == pt.size() && ct.size() >= kVerifyBytes);

    Aes128CbcKey k{};
    assert(extract_and_verify_x86_aes128_cbc(ctx.data(), ctx.size(), state.data(), state.size(),
                                             rcx, rax, ct.data(), pt.data(), kVerifyBytes, &k));

    const size_t aligned = ct.size() & ~size_t(15);
    std::vector<uint8_t> dec(aligned);
    assert(aes128_cbc_decrypt(k.key, k.iv, ct.data(), dec.data(), aligned));
    assert(std::memcmp(dec.data(), pt.data(), aligned) == 0);
    std::printf("[PASS] real golden x86 template verified bit-for-bit across %zu bytes\n", aligned);
}

}  // namespace

int main() {
    test_nist_fips197_and_cbc_vectors();
    test_key_schedule_roundtrip();
    test_synthetic_x86_extraction_and_rejection(0xe5);
    test_synthetic_x86_extraction_and_rejection(0x3c);
    test_synthetic_arm64_extraction_and_rejection();
    assert(is_compact_aes128cbc_format("aes128cbc"));
    assert(!is_compact_aes128cbc_format(""));
    assert(!is_compact_aes128cbc_format("x86"));
    test_optional_real_golden();
    std::printf("fairplay_aes_extract_tests: ALL PASSED\n");
    return 0;
}
