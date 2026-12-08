#pragma once
// Shared wrapper-lite / Rinha protocol compatibility helpers across Linux,
// Windows, and macOS backends.
//
// Keeps the exact contract introduced in SyngUp/wrapper (lite branch):
//   - GET /key:
//       * "device_id": the Android device ID used for FairPlay key wrapping.
//       * "contentKey": base64-encoded KD-converted short contentKey (452 B /
//         468 B) captured from MYiCHr2n1RFBPK6tHo when available, falling back
//         to the raw CKC string from SVFootHillPKey otherwise.
//   - GET /m3u8:
//       * "assets": array of {"url": ..., "sinfs": [{"id": ..., "sinf2Len": ..., "sinf2": "<b64>"}]}
//         collected from the PurchaseRequest response (skipping empty URLs and
//         HLS .m3u8 playlist assets whose PurchaseAsset::sinfs() crashes).

#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

namespace native_lite::wrapper_compat {

constexpr const char* kDefaultAndroidId = "e82320052964d21a";

// Deterministic per-account Android ID matching wrapper-lite's FNV-1a 64-bit
// hash formatted as 16 lowercase hex digits (note: leading '0' is valid).
inline std::string hash_android_id(const std::string& username) {
    uint64_t h = 1469598103934665603ULL;
    for (unsigned char c : username) {
        h ^= c;
        h *= 1099511628211ULL;
    }
    char buf[17];
    std::snprintf(buf, sizeof(buf), "%016llx", static_cast<unsigned long long>(h));
    return std::string(buf);
}

// Validate and normalize a 16-hex-character Android device ID. Leading '0'
// nibbles are explicitly valid because FNV-1a 64-bit hashes start with '0' for
// 1/16 of accounts. Returns an empty string if invalid.
inline std::string normalize_android_id(const std::string& raw) {
    size_t start = 0;
    while (start < raw.size() && std::isspace(static_cast<unsigned char>(raw[start]))) {
        ++start;
    }
    size_t end = raw.size();
    while (end > start && std::isspace(static_cast<unsigned char>(raw[end - 1]))) {
        --end;
    }
    if (end - start != 16) return "";
    std::string out;
    out.reserve(16);
    for (size_t i = start; i < end; ++i) {
        const unsigned char c = static_cast<unsigned char>(raw[i]);
        if (!std::isxdigit(c)) return "";
        out.push_back(static_cast<char>(std::tolower(c)));
    }
    return out;
}

// When retrying a template capture with a lease refresh, refresh_decrypt_ctx()
// rebuilds the shared prefetch ("0") context before opening the requested track.
// For track requests (adamId != "0"), snapshot the KD conversion sequence AFTER
// the refresh so a prefetch-only conversion can never contaminate the track's
// contentKey; for prefetch ("0") itself, snapshot BEFORE the refresh because
// the refresh itself performs the prefetch acquisition.
inline uint64_t select_retry_kd_capture_seq(const char* adam_id,
                                            uint64_t seq_before_refresh,
                                            uint64_t seq_after_refresh) {
    const bool is_prefetch = (adam_id && std::strcmp(adam_id, "0") == 0);
    return is_prefetch ? seq_before_refresh : seq_after_refresh;
}

struct SinfEntry {
    int64_t id = 0;
    std::vector<uint8_t> sinf2;
};

struct AssetSinfGroup {
    std::string url;
    std::vector<SinfEntry> sinfs;
};

// HLS playlists carry no FairPlay sinfs; calling PurchaseAsset::sinfs() on one
// dereferences a missing "sinfs" dictionary key inside Apple's library and
// crashes, so always skip empty URLs and any URL containing ".m3u8".
inline bool should_skip_sinf_asset_url(std::string_view url) {
    return url.empty() || url.find(".m3u8") != std::string_view::npos;
}

inline bool should_skip_sinf_asset_url(const char* url) {
    if (!url || !*url) return true;
    return should_skip_sinf_asset_url(std::string_view(url));
}

inline std::string base64_encode(const uint8_t* data, size_t len) {
    static constexpr char kTbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    if (!data || len == 0) return out;
    out.reserve(((len + 2) / 3) * 4);
    for (size_t i = 0; i < len; i += 3) {
        uint32_t n = static_cast<uint32_t>(data[i]) << 16;
        if (i + 1 < len) n |= static_cast<uint32_t>(data[i + 1]) << 8;
        if (i + 2 < len) n |= static_cast<uint32_t>(data[i + 2]);
        out.push_back(kTbl[(n >> 18) & 63u]);
        out.push_back(kTbl[(n >> 12) & 63u]);
        out.push_back((i + 1 < len) ? kTbl[(n >> 6) & 63u] : '=');
        out.push_back((i + 2 < len) ? kTbl[n & 63u] : '=');
    }
    return out;
}

// Prefer the KD-converted short binary contentKey (base64-encoded) when
// MYiCHr2n1RFBPK6tHo produced one during getPersistentKey(); otherwise fall
// back to the raw CKC string from SVFootHillPKey.
inline std::string select_content_key_b64(const uint8_t* kd_bin, size_t kd_len,
                                          const std::string& raw_ckc) {
    if (kd_bin && kd_len > 0) {
        return base64_encode(kd_bin, kd_len);
    }
    return raw_ckc;
}

inline std::string select_content_key_b64(const std::vector<uint8_t>& kd_bin,
                                          const std::string& raw_ckc) {
    return select_content_key_b64(kd_bin.empty() ? nullptr : kd_bin.data(),
                                  kd_bin.size(), raw_ckc);
}

// Extract the trailing Android ID field from a 9-field slash-separated device
// info string (e.g. "Music/5.0.2/Android/10/Pixel 8/7663314/en-US/en-US/<id>").
inline std::string extract_device_id_from_device_info(const std::string& device_info,
                                                      const std::string& fallback = "") {
    if (device_info.empty()) return fallback;
    const size_t pos = device_info.rfind('/');
    if (pos == std::string::npos) return fallback;
    const std::string tail = device_info.substr(pos + 1);
    return tail.empty() ? fallback : tail;
}

}  // namespace native_lite::wrapper_compat
