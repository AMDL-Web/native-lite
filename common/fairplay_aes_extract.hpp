#pragma once
// Shared FairPlay x86_64 -> AES-128-CBC extractor and cryptographic self-verifier.
//
// Recovers the equivalent 16-byte AES-128-CBC (key, iv) from an x86_64 FairPlay
// white-box capture (ctx, state, rcx, rax) using the closed-form Round-1 table
// index equations at ct == 0, then cryptographically verifies the candidate key
// and IV bit-for-bit against Apple's live white-box plaintext across at least
// 3 cipher blocks (48 bytes; 4 blocks / 64 bytes by default) before allowing
// the server to emit compact "aes128cbc" or additive "aesKey"/"aesIv" responses.
//
// Header-only with zero third-party dependencies so Linux, Windows, macOS, and
// host unit tests share one implementation.

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>

namespace native_lite::fairplay {

inline constexpr size_t kCtxSize = 0x8000;
inline constexpr size_t kStateSize = 0x2000;
inline constexpr size_t kVerifyBlockCount = 4;
inline constexpr size_t kVerifyBytes = kVerifyBlockCount * 16;

// Deterministic 4-block (64-byte) probe ciphertext. Block 0 is all zeros so
// the R1 entry hook observes the exact same initial block as the legacy probe;
// blocks 1..3 carry non-trivial distinct bytes so CBC chaining and key schedule
// correctness are independently verified across 384+ bits.
inline constexpr uint8_t kVerifyInput[kVerifyBytes] = {
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    0x20, 0x31, 0x42, 0x53, 0x64, 0x75, 0x86, 0x97,
    0xa8, 0xb9, 0xca, 0xdb, 0xec, 0xfd, 0x0e, 0x1f,
    0x3a, 0x4b, 0x5c, 0x6d, 0x7e, 0x8f, 0x90, 0xa1,
    0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18, 0x29,
};

struct Aes128CbcKey {
    uint8_t key[16]{};
    uint8_t iv[16]{};
};

namespace detail {

inline constexpr uint8_t kAesSbox[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
};

inline constexpr uint8_t kAesInvSbox[256] = {
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
};

inline constexpr uint8_t kAesRcon[10] = {
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36,
};

inline constexpr uint16_t kX86IvSlots[16] = {
    376, 400, 280, 992,
    352, 392, 224, 288,
    256, 208, 248, 264,
    240, 232, 1040, 192,
};

inline uint8_t gf_xtime(uint8_t a) {
    return (a & 0x80u) ? static_cast<uint8_t>((a << 1) ^ 0x1bu) : static_cast<uint8_t>(a << 1);
}

inline uint8_t gf_mul(uint8_t a, uint8_t b) {
    uint8_t r = 0;
    for (int i = 0; i < 8; ++i) {
        if (b & 1u) r ^= a;
        a = gf_xtime(a);
        b >>= 1;
    }
    return r;
}

inline uint32_t read_le32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

inline uint64_t read_le64(const uint8_t* p) {
    return static_cast<uint64_t>(read_le32(p)) |
           (static_cast<uint64_t>(read_le32(p + 4)) << 32);
}

inline bool is_gf2_linear(const uint8_t tbl[256]) {
    if (tbl[0] != 0) return false;
    for (int i = 1; i < 256; ++i) {
        const int lb = i & -i;
        if (tbl[i] != static_cast<uint8_t>(tbl[i ^ lb] ^ tbl[lb])) {
            return false;
        }
    }
    return true;
}

inline bool build_linear_maps(const uint8_t t_in[256], const uint8_t t_out[256],
                              uint8_t L[256], uint8_t Linv[256]) {
    const uint8_t c_in = t_in[0];
    const uint8_t c_out = t_out[0];
    for (int i = 0; i < 256; ++i) {
        L[i] = static_cast<uint8_t>(t_in[i] ^ c_in);
        Linv[i] = static_cast<uint8_t>(t_out[i] ^ c_out);
    }
    if (!is_gf2_linear(L)) return false;
    for (int i = 0; i < 256; ++i) {
        if (Linv[L[i]] != static_cast<uint8_t>(i)) return false;
    }
    return true;
}

inline bool find_td_cin(const uint8_t* td_bytes, const uint8_t L[256],
                        const uint8_t Linv[256], uint8_t* out_cin) {
    uint32_t words[256];
    for (int i = 0; i < 256; ++i) {
        words[i] = read_le32(td_bytes + static_cast<size_t>(i) * 4);
    }
    uint8_t target[256];
    for (int x = 0; x < 256; ++x) {
        target[x] = gf_mul(kAesInvSbox[x], 0x0e);
    }
    auto check = [&](uint8_t cin) -> bool {
        for (unsigned shift = 0; shift < 32; shift += 8) {
            const uint8_t c0 = static_cast<uint8_t>(
                Linv[static_cast<uint8_t>(words[L[0] ^ cin] >> shift)] ^ target[0]);
            bool match = true;
            for (int x = 1; x < 256; ++x) {
                const uint8_t got = static_cast<uint8_t>(
                    Linv[static_cast<uint8_t>(words[L[x] ^ cin] >> shift)] ^ target[x]);
                if (got != c0) {
                    match = false;
                    break;
                }
            }
            if (match) return true;
        }
        return false;
    };
    if (check(0xe5)) {
        *out_cin = 0xe5;
        return true;
    }
    for (int c = 0; c < 256; ++c) {
        if (c == 0xe5) continue;
        if (check(static_cast<uint8_t>(c))) {
            *out_cin = static_cast<uint8_t>(c);
            return true;
        }
    }
    return false;
}

inline void expand_aes128_round_keys(const uint8_t key[16], uint8_t rk[11][16]) {
    std::memcpy(rk[0], key, 16);
    for (int r = 1; r <= 10; ++r) {
        const uint8_t* prev = rk[r - 1];
        uint8_t* cur = rk[r];
        cur[0] = static_cast<uint8_t>(prev[0] ^ kAesSbox[prev[13]] ^ kAesRcon[r - 1]);
        cur[1] = static_cast<uint8_t>(prev[1] ^ kAesSbox[prev[14]]);
        cur[2] = static_cast<uint8_t>(prev[2] ^ kAesSbox[prev[15]]);
        cur[3] = static_cast<uint8_t>(prev[3] ^ kAesSbox[prev[12]]);
        for (int i = 4; i < 16; ++i) {
            cur[i] = static_cast<uint8_t>(prev[i] ^ cur[i - 4]);
        }
    }
}

inline void invert_aes128_key_schedule(const uint8_t k10[16], uint8_t k0[16]) {
    uint8_t rk[16];
    std::memcpy(rk, k10, 16);
    for (int r = 9; r >= 0; --r) {
        uint8_t prev[16];
        for (int i = 0; i < 4; ++i) {
            prev[12 + i] = static_cast<uint8_t>(rk[12 + i] ^ rk[8 + i]);
            prev[8 + i] = static_cast<uint8_t>(rk[8 + i] ^ rk[4 + i]);
            prev[4 + i] = static_cast<uint8_t>(rk[4 + i] ^ rk[i]);
        }
        prev[0] = static_cast<uint8_t>(rk[0] ^ kAesSbox[prev[13]] ^ kAesRcon[r]);
        prev[1] = static_cast<uint8_t>(rk[1] ^ kAesSbox[prev[14]]);
        prev[2] = static_cast<uint8_t>(rk[2] ^ kAesSbox[prev[15]]);
        prev[3] = static_cast<uint8_t>(rk[3] ^ kAesSbox[prev[12]]);
        std::memcpy(rk, prev, 16);
    }
    std::memcpy(k0, rk, 16);
}

inline void inv_shift_rows_and_sub_bytes(uint8_t s[16]) {
    uint8_t t[16];
    // Row 0: shift 0
    t[0] = kAesInvSbox[s[0]];
    t[4] = kAesInvSbox[s[4]];
    t[8] = kAesInvSbox[s[8]];
    t[12] = kAesInvSbox[s[12]];
    // Row 1: shift right by 1
    t[1] = kAesInvSbox[s[13]];
    t[5] = kAesInvSbox[s[1]];
    t[9] = kAesInvSbox[s[5]];
    t[13] = kAesInvSbox[s[9]];
    // Row 2: shift right by 2
    t[2] = kAesInvSbox[s[10]];
    t[6] = kAesInvSbox[s[14]];
    t[10] = kAesInvSbox[s[2]];
    t[14] = kAesInvSbox[s[6]];
    // Row 3: shift right by 3
    t[3] = kAesInvSbox[s[7]];
    t[7] = kAesInvSbox[s[11]];
    t[11] = kAesInvSbox[s[15]];
    t[15] = kAesInvSbox[s[3]];
    std::memcpy(s, t, 16);
}

inline void inv_mix_columns(uint8_t s[16]) {
    for (int col = 0; col < 16; col += 4) {
        const uint8_t c0 = s[col + 0];
        const uint8_t c1 = s[col + 1];
        const uint8_t c2 = s[col + 2];
        const uint8_t c3 = s[col + 3];
        const uint8_t a2 = gf_xtime(c0), a4 = gf_xtime(a2), a8 = gf_xtime(a4);
        const uint8_t b2 = gf_xtime(c1), b4 = gf_xtime(b2), b8 = gf_xtime(b4);
        const uint8_t d2 = gf_xtime(c2), d4 = gf_xtime(d2), d8 = gf_xtime(d4);
        const uint8_t e2 = gf_xtime(c3), e4 = gf_xtime(e2), e8 = gf_xtime(e4);
        s[col + 0] = static_cast<uint8_t>((a8 ^ a4 ^ a2) ^ (b8 ^ b2 ^ c1) ^ (d8 ^ d4 ^ c2) ^ (e8 ^ c3));
        s[col + 1] = static_cast<uint8_t>((a8 ^ c0) ^ (b8 ^ b4 ^ b2) ^ (d8 ^ d2 ^ c2) ^ (e8 ^ e4 ^ c3));
        s[col + 2] = static_cast<uint8_t>((a8 ^ a4 ^ c0) ^ (b8 ^ c1) ^ (d8 ^ d4 ^ d2) ^ (e8 ^ e2 ^ c3));
        s[col + 3] = static_cast<uint8_t>((a8 ^ a2 ^ c0) ^ (b8 ^ b4 ^ c1) ^ (d8 ^ c2) ^ (e8 ^ e4 ^ e2));
    }
}

inline void aes128_decrypt_block(const uint8_t rk[11][16], const uint8_t in[16], uint8_t out[16]) {
    uint8_t s[16];
    for (int i = 0; i < 16; ++i) s[i] = static_cast<uint8_t>(in[i] ^ rk[10][i]);
    for (int r = 9; r >= 1; --r) {
        inv_shift_rows_and_sub_bytes(s);
        for (int i = 0; i < 16; ++i) s[i] = static_cast<uint8_t>(s[i] ^ rk[r][i]);
        inv_mix_columns(s);
    }
    inv_shift_rows_and_sub_bytes(s);
    for (int i = 0; i < 16; ++i) out[i] = static_cast<uint8_t>(s[i] ^ rk[0][i]);
}

inline std::string base64_encode_16(const uint8_t data[16]) {
    static constexpr char kTbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(24);
    for (size_t i = 0; i < 16; i += 3) {
        uint32_t n = static_cast<uint32_t>(data[i]) << 16;
        if (i + 1 < 16) n |= static_cast<uint32_t>(data[i + 1]) << 8;
        if (i + 2 < 16) n |= static_cast<uint32_t>(data[i + 2]);
        out.push_back(kTbl[(n >> 18) & 63u]);
        out.push_back(kTbl[(n >> 12) & 63u]);
        out.push_back((i + 1 < 16) ? kTbl[(n >> 6) & 63u] : '=');
        out.push_back((i + 2 < 16) ? kTbl[n & 63u] : '=');
    }
    return out;
}

}  // namespace detail

// Standard FIPS 197 AES-128-CBC decryption over len bytes (len must be a
// multiple of 16). Supports in-place decryption (pt == ct).
inline bool aes128_cbc_decrypt(const uint8_t key[16], const uint8_t iv[16],
                               const uint8_t* ct, uint8_t* pt, size_t len) {
    if (!key || !iv || !ct || !pt || (len % 16) != 0) return false;
    uint8_t rk[11][16];
    detail::expand_aes128_round_keys(key, rk);
    uint8_t chain[16];
    std::memcpy(chain, iv, 16);
    for (size_t off = 0; off < len; off += 16) {
        uint8_t ct_block[16];
        uint8_t dec_block[16];
        std::memcpy(ct_block, ct + off, 16);
        detail::aes128_decrypt_block(rk, ct_block, dec_block);
        for (int i = 0; i < 16; ++i) {
            pt[off + i] = static_cast<uint8_t>(dec_block[i] ^ chain[i]);
        }
        std::memcpy(chain, ct_block, 16);
    }
    return true;
}

// Extracts the candidate AES-128-CBC (key, iv) from an x86_64 FairPlay white-box
// template without running cryptographic verification. Callers serving /key must
// use extract_and_verify_x86_aes128_cbc() instead.
inline bool extract_x86_aes128_cbc_unverified(const uint8_t* ctx, size_t ctx_len,
                                              const uint8_t* state, size_t state_len,
                                              uint64_t rcx, uint64_t rax,
                                              Aes128CbcKey* out) {
    if (!ctx || !state || !out || ctx_len < kCtxSize || state_len < kStateSize) {
        return false;
    }
    uint8_t L[256];
    uint8_t Linv[256];
    if (!detail::build_linear_maps(ctx + 0x4180, ctx + 0x5300, L, Linv)) {
        return false;
    }
    uint8_t cin = 0;
    if (!detail::find_td_cin(ctx + 19136, L, Linv, &cin)) {
        return false;
    }

    auto T = [ctx](uint32_t b) -> uint32_t { return ctx[0x2ee0 + (b & 0xffu)]; };
    auto sb = [state](uint16_t off) -> uint32_t { return state[kStateSize - off]; };

    // Closed-form Round-1 Td lookup indices at ct == 0 (bit-exact reduction of
    // round1_mid + round1_tail + round2_sub6400).
    const uint32_t s0 = static_cast<uint32_t>(ctx[0x4180] ^ ctx[14573]);
    const uint32_t rcx32 = static_cast<uint32_t>(rcx);
    const uint32_t rax32 = static_cast<uint32_t>(rax);

    const uint32_t rcx_8 = (T(rcx32) << 16) ^ 0x4D0000u;
    const uint32_t rax_6 = ((rax32 ^ 14u) << 8) - 0x51010000u;
    const uint32_t rax_7 = rax_6 ^ 0xAEFF4300u;
    const uint32_t rcx_32 = T(sb(1280)) ^ 77u;
    const uint32_t rcx_40 = (rax_7 | rcx_8 | rcx_32) << 8;
    const uint32_t rax_36 = (s0 << 24) | (s0 << 16) | (s0 << 8);
    const uint32_t rdx_43 = T(sb(1320));
    const uint32_t rdx_51 = rax_36 ^ rcx_40 ^ s0 ^ rdx_43 ^ 0x73D12507u;

    const uint8_t idx[16] = {
        static_cast<uint8_t>(T(sb(888)) ^ s0 ^ 0x4du),
        static_cast<uint8_t>(T(sb(1736)) ^ s0 ^ 0x4du),
        static_cast<uint8_t>(T(sb(1304)) ^ s0 ^ 0x4du),
        static_cast<uint8_t>(T(sb(1680)) ^ s0 ^ 0x4du),
        static_cast<uint8_t>(T(sb(760)) ^ s0 ^ 0x4du),
        static_cast<uint8_t>(T(sb(1712)) ^ s0 ^ 0x4du),
        static_cast<uint8_t>(T(sb(1128)) ^ s0 ^ 0x4du),
        static_cast<uint8_t>(T(sb(1288)) ^ s0 ^ 0x4du),
        static_cast<uint8_t>((rdx_51 >> 24) ^ 115u),
        static_cast<uint8_t>((rdx_51 >> 16) ^ 209u),
        static_cast<uint8_t>((rdx_51 >> 8) ^ 37u),
        static_cast<uint8_t>(rdx_43 ^ s0 ^ 0x4du),
        static_cast<uint8_t>(T(sb(776)) ^ s0 ^ 0x4du),
        static_cast<uint8_t>(T(sb(1672)) ^ s0 ^ 0x4du),
        static_cast<uint8_t>(T(sb(1312)) ^ s0 ^ 0x4du),
        static_cast<uint8_t>(T(sb(1096)) ^ s0 ^ 0x4du),
    };

    uint8_t k10[16];
    for (int i = 0; i < 16; ++i) {
        k10[i] = Linv[static_cast<uint8_t>(idx[i] ^ cin)];
    }
    detail::invert_aes128_key_schedule(k10, out->key);
    for (int i = 0; i < 16; ++i) {
        out->iv[i] = Linv[state[kStateSize - detail::kX86IvSlots[i]]];
    }
    return true;
}

// Extracts and cryptographically self-verifies the AES-128-CBC (key, iv) against
// at least 3 blocks (48 bytes) of (verify_ct, verify_pt) produced by Apple's live
// white-box decryptor. Zeroes *out and returns false if any check fails.
inline bool extract_and_verify_x86_aes128_cbc(const uint8_t* ctx, size_t ctx_len,
                                              const uint8_t* state, size_t state_len,
                                              uint64_t rcx, uint64_t rax,
                                              const uint8_t* verify_ct,
                                              const uint8_t* verify_pt,
                                              size_t verify_len,
                                              Aes128CbcKey* out) {
    if (!out) return false;
    *out = Aes128CbcKey{};
    if (!verify_ct || !verify_pt || verify_len < 48 || verify_len > 1024 || (verify_len % 16) != 0) {
        return false;
    }
    Aes128CbcKey cand{};
    if (!extract_x86_aes128_cbc_unverified(ctx, ctx_len, state, state_len, rcx, rax, &cand)) {
        return false;
    }
    uint8_t decrypted[1024];
    if (!aes128_cbc_decrypt(cand.key, cand.iv, verify_ct, decrypted, verify_len)) {
        return false;
    }
    if (std::memcmp(decrypted, verify_pt, verify_len) != 0) {
        return false;
    }
    *out = cand;
    return true;
}

// Extracts and cryptographically self-verifies the AES-128-CBC (key, iv) from
// an arm64 FairPlay white-box frame image, given the 16 Round-1 Td lookup
// indices captured at ct == 0 (see macos/inkcitrus/native/macos/arm64_r1_extract.hpp)
// and at least 3 blocks (48 bytes; 4 blocks / 64 bytes by default) of live
// white-box (verify_ct, verify_pt). Zeroes *out and returns false on any check
// failure so callers can fall back transparently to the full arm64 template.
inline bool extract_and_verify_arm64_aes128_cbc(const uint8_t* frame, size_t frame_len,
                                                uint64_t sp_base,
                                                const uint8_t r1_idx[16],
                                                const uint8_t* verify_ct,
                                                const uint8_t* verify_pt,
                                                size_t verify_len,
                                                Aes128CbcKey* out) {
    if (!out) return false;
    *out = Aes128CbcKey{};
    if (!frame || !r1_idx || !verify_ct || !verify_pt ||
        verify_len < 48 || verify_len > 1024 || (verify_len % 16) != 0) {
        return false;
    }

    auto ptr_off = [frame, frame_len, sp_base](uint32_t slot, uint64_t need, size_t* off_out) -> bool {
        if (static_cast<uint64_t>(slot) + 8 > frame_len) return false;
        const uint64_t ptr = detail::read_le64(frame + slot);
        if (ptr < sp_base) return false;
        const uint64_t off = ptr - sp_base;
        if (off > frame_len || frame_len - off < need) return false;
        *off_out = static_cast<size_t>(off);
        return true;
    };

    size_t t_in_off = 0, t_out_off = 0;
    if (!ptr_off(0x2418, 256, &t_in_off) || !ptr_off(0x2410, 256, &t_out_off)) {
        return false;
    }
    uint8_t L[256];
    uint8_t Linv[256];
    if (!detail::build_linear_maps(frame + t_in_off, frame + t_out_off, L, Linv)) {
        return false;
    }

    static constexpr uint32_t kTdSlots[4] = {0x26f0, 0x2730, 0x26f8, 0x2710};
    uint8_t cins[4]{};
    for (int t = 0; t < 4; ++t) {
        size_t td_off = 0;
        if (!ptr_off(kTdSlots[t], 1024, &td_off) || (td_off % 4) != 0) {
            return false;
        }
        if (!detail::find_td_cin(frame + td_off, L, Linv, &cins[t])) {
            return false;
        }
    }

    uint8_t k10[16];
    for (int i = 0; i < 16; ++i) {
        k10[i] = Linv[static_cast<uint8_t>(r1_idx[i] ^ cins[i & 3])];
    }
    Aes128CbcKey cand{};
    detail::invert_aes128_key_schedule(k10, cand.key);

    // Recover IV from block 0: IV = AES_Dec(key, ct0) ^ pt0.
    uint8_t rk[11][16];
    detail::expand_aes128_round_keys(cand.key, rk);
    uint8_t dec0[16];
    detail::aes128_decrypt_block(rk, verify_ct, dec0);
    for (int i = 0; i < 16; ++i) {
        cand.iv[i] = static_cast<uint8_t>(dec0[i] ^ verify_pt[i]);
    }

    // Self-verify all blocks (blocks 1..N-1 independently validate key + CBC
    // chaining without reusing block 0's IV derivation).
    uint8_t decrypted[1024];
    if (!aes128_cbc_decrypt(cand.key, cand.iv, verify_ct, decrypted, verify_len)) {
        return false;
    }
    if (std::memcmp(decrypted, verify_pt, verify_len) != 0) {
        return false;
    }
    *out = cand;
    return true;
}

inline std::string base64_encode_key_or_iv(const uint8_t bytes[16]) {
    return detail::base64_encode_16(bytes);
}

// Formats the canonical zero-whitespace /key envelope for ?format=aes128cbc so
// amcore-go/fairplay hits its zero-reflection tryParseCanonicalCompactAESCBC
// fast path directly (~94-byte data object).
inline std::string format_compact_key_envelope(const Aes128CbcKey& k) {
    const std::string key_b64 = base64_encode_key_or_iv(k.key);
    const std::string iv_b64 = base64_encode_key_or_iv(k.iv);
    std::string out;
    out.reserve(140);
    out += "{\"code\":0,\"msg\":\"SUCCESS\",\"data\":{\"arch\":\"aes128cbc\",\"key\":\"";
    out += key_b64;
    out += "\",\"iv\":\"";
    out += iv_b64;
    out += "\"}}";
    return out;
}

inline bool is_compact_aes128cbc_format(const std::string& format_param) {
    return format_param == "aes128cbc";
}

}  // namespace native_lite::fairplay
