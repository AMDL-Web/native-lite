#pragma once

#include <cstdint>
#include <limits>
#include <string>

namespace native_lite {

// Parses a positive base-10 Apple Music adamId into an explicit 64-bit integer.
// Using uint64_t instead of unsigned long prevents silent 32-bit truncation on
// Windows x64 (LLP64, sizeof(unsigned long) == 4) for catalog IDs > UINT32_MAX
// (e.g. 6817668876).
inline bool parse_adam_id(const char* raw, uint64_t* out) {
    if (!raw || !*raw || !out) return false;
    uint64_t value = 0;
    const uint64_t kMax = std::numeric_limits<uint64_t>::max();
    for (const unsigned char* p = reinterpret_cast<const unsigned char*>(raw); *p; ++p) {
        if (*p < '0' || *p > '9') return false;
        const uint64_t digit = static_cast<uint64_t>(*p - '0');
        if (value > (kMax - digit) / 10) return false;
        value = value * 10 + digit;
    }
    if (value == 0) return false;
    *out = value;
    return true;
}

inline bool parse_adam_id(const std::string& raw, uint64_t* out) {
    if (raw.empty()) return false;
    // Reject embedded NUL bytes as well as non-digits.
    if (raw.find('\0') != std::string::npos) return false;
    return parse_adam_id(raw.c_str(), out);
}

} // namespace native_lite
