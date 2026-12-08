#include "elf_got_hook.hpp"
#include "wrapper_compat.hpp"

#include <cassert>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

static void test_sinf_asset_url_filter() {
    using native_lite::wrapper_compat::should_skip_sinf_asset_url;

    assert(should_skip_sinf_asset_url(static_cast<const char*>(nullptr)));
    assert(should_skip_sinf_asset_url(""));
    assert(should_skip_sinf_asset_url(std::string_view("")));
    assert(should_skip_sinf_asset_url("https://aod.itunes.apple.com/a/playlist.m3u8"));
    assert(should_skip_sinf_asset_url("https://aod.itunes.apple.com/a/playlist.m3u8?accessKey=123"));
    assert(!should_skip_sinf_asset_url("https://aod.itunes.apple.com/a/track.m4a"));
    assert(!should_skip_sinf_asset_url("https://mvod.itunes.apple.com/a/video.m4v?accessKey=123"));
    assert(!should_skip_sinf_asset_url("https://aod.itunes.apple.com/a/track.mp4"));
}

static void test_base64_and_content_key_selection() {
    using native_lite::wrapper_compat::base64_encode;
    using native_lite::wrapper_compat::select_content_key_b64;

    assert(base64_encode(nullptr, 0).empty());
    const uint8_t b1[1] = {'f'};
    const uint8_t b2[2] = {'f', 'o'};
    const uint8_t b3[3] = {'f', 'o', 'o'};
    const uint8_t b6[6] = {'f', 'o', 'o', 'b', 'a', 'r'};
    assert(base64_encode(b1, 1) == "Zg==");
    assert(base64_encode(b2, 2) == "Zm8=");
    assert(base64_encode(b3, 3) == "Zm9v");
    assert(base64_encode(b6, 6) == "Zm9vYmFy");

    // 452-byte compact and 468-byte extended KD-converted short contentKey sizes.
    std::vector<uint8_t> compact(452, 0xAB);
    compact[0] = 0x00; compact[1] = 0x05; compact[2] = 0x01; compact[3] = 0xC0;
    const std::string compact_b64 = select_content_key_b64(compact, "RAW_CKC_FALLBACK");
    assert(compact_b64.size() == ((452 + 2) / 3) * 4);
    assert(compact_b64.substr(0, 6) == "AAUBwK");

    std::vector<uint8_t> extended(468, 0xCD);
    extended[0] = 0x00; extended[1] = 0x05; extended[2] = 0x01; extended[3] = 0xD0;
    const std::string extended_b64 = select_content_key_b64(extended, "RAW_CKC_FALLBACK");
    assert(extended_b64.size() == ((468 + 2) / 3) * 4);
    assert(extended_b64.substr(0, 6) == "AAUB0M");

    // Empty KD capture falls back to raw CKC string.
    std::vector<uint8_t> empty_bin;
    assert(select_content_key_b64(empty_bin, "RAW_CKC_FALLBACK") == "RAW_CKC_FALLBACK");
    assert(select_content_key_b64(nullptr, 0, "RAW_CKC_FALLBACK") == "RAW_CKC_FALLBACK");
}

static void test_device_id_extraction() {
    using native_lite::wrapper_compat::extract_device_id_from_device_info;
    using native_lite::wrapper_compat::hash_android_id;
    using native_lite::wrapper_compat::kDefaultAndroidId;
    using native_lite::wrapper_compat::normalize_android_id;

    const std::string full =
        "Music/5.0.2/Android/10/Pixel 8/7663314/en-US/en-US/e82320052964d21a";
    assert(extract_device_id_from_device_info(full, "fallback") == "e82320052964d21a");
    assert(extract_device_id_from_device_info("no-slashes", "fallback") == "fallback");
    assert(extract_device_id_from_device_info("trailing/slash/", "fallback") == "fallback");
    assert(extract_device_id_from_device_info("", "fallback") == "fallback");

    // Default ID and leading-zero IDs must be preserved cleanly (important for
    // macOS parity where legacy code wrongly rejected leading '0').
    assert(normalize_android_id(kDefaultAndroidId) == "e82320052964d21a");
    assert(normalize_android_id("0011223344556677") == "0011223344556677");
    assert(normalize_android_id("  0ABCDEF123456789\r\n") == "0abcdef123456789");
    assert(normalize_android_id("short").empty());
    assert(normalize_android_id("001122334455667g").empty());
    assert(normalize_android_id("").empty());

    // Deterministic FNV-1a 64-bit hash matches wrapper-lite's hash_android_id.
    assert(hash_android_id("") == "14650fb0739d0383");
    assert(normalize_android_id(hash_android_id("alice@example.com")) ==
           hash_android_id("alice@example.com"));
    // Verify a username whose FNV-1a hash starts with '0' round-trips through normalize_android_id.
    std::string zero_prefixed;
    for (int i = 0; i < 256; ++i) {
        const std::string h = hash_android_id("user" + std::to_string(i) + "@example.com");
        if (!h.empty() && h[0] == '0') {
            zero_prefixed = h;
            break;
        }
    }
    assert(!zero_prefixed.empty());
    assert(normalize_android_id(zero_prefixed) == zero_prefixed);
}

static void test_retry_kd_capture_seq_isolation() {
    using native_lite::wrapper_compat::select_retry_kd_capture_seq;

    // Track retry where refresh_decrypt_ctx() converted the shared prefetch key
    // (seq 10 -> 11) and the track retry itself emitted no conversion (seq stays 11):
    // must NOT treat seq 11 as a new track conversion!
    const uint64_t track_after_seq = select_retry_kd_capture_seq("12345", 10, 11);
    assert(track_after_seq == 11);
    assert(!(11 > track_after_seq));  // no track conversion -> keep raw CKC

    // Track retry where track itself emitted a conversion after refresh (seq 11 -> 12):
    // MUST pick up the track's conversion!
    assert(12 > track_after_seq);

    // Prefetch ("0") retry where refresh_decrypt_ctx() itself acquired and converted
    // the prefetch key (seq 10 -> 11): MUST pick up seq 11!
    const uint64_t prefetch_after_seq = select_retry_kd_capture_seq("0", 10, 11);
    assert(prefetch_after_seq == 10);
    assert(11 > prefetch_after_seq);
}

static std::vector<uint8_t> build_synthetic_elf(bool relocated_dyn_ptrs,
                                                uint32_t reloc_type,
                                                uint64_t* out_expected_slot_off) {
    namespace d = native_lite::elf_got::detail;
    std::vector<uint8_t> img(4096, 0);

    const uint64_t phoff = 64;
    const uint64_t dyn_off = 256;
    const uint64_t strtab_off = 512;
    const uint64_t symtab_off = 768;
    const uint64_t jmprel_off = 1024;
    const uint64_t got_slot_off = 2048;
    *out_expected_slot_off = got_slot_off;

    d::Elf64Ehdr eh{};
    eh.e_ident[0] = 0x7f;
    eh.e_ident[1] = 'E';
    eh.e_ident[2] = 'L';
    eh.e_ident[3] = 'F';
    eh.e_ident[4] = 2;
    eh.e_ident[5] = 1;
    eh.e_ehsize = sizeof(d::Elf64Ehdr);
    eh.e_phoff = phoff;
    eh.e_phentsize = sizeof(d::Elf64Phdr);
    eh.e_phnum = 2;
    std::memcpy(img.data(), &eh, sizeof(eh));

    d::Elf64Phdr ph[2]{};
    ph[0].p_type = d::kPtLoad;
    ph[0].p_vaddr = 0;
    ph[0].p_filesz = img.size();
    ph[0].p_memsz = img.size();
    ph[1].p_type = d::kPtDynamic;
    ph[1].p_vaddr = dyn_off;
    ph[1].p_filesz = 8 * sizeof(d::Elf64Dyn);
    ph[1].p_memsz = 8 * sizeof(d::Elf64Dyn);
    std::memcpy(img.data() + phoff, ph, sizeof(ph));

    // String table: "\0other_sym\0MYiCHr2n1RFBPK6tHo\0"
    const char strs[] = "\0other_sym\0MYiCHr2n1RFBPK6tHo";
    std::memcpy(img.data() + strtab_off, strs, sizeof(strs));

    // Symbol table: [0] STN_UNDEF, [1] other_sym, [2] MYiCHr2n1RFBPK6tHo
    d::Elf64Sym syms[3]{};
    syms[1].st_name = 1;
    syms[2].st_name = 11;
    std::memcpy(img.data() + symtab_off, syms, sizeof(syms));

    // RELA table: [0] other_sym, [1] MYiCHr2n1RFBPK6tHo
    d::Elf64Rela relas[2]{};
    relas[0].r_offset = got_slot_off - 8;
    relas[0].r_info = (uint64_t(1) << 32) | reloc_type;
    relas[1].r_offset = got_slot_off;
    relas[1].r_info = (uint64_t(2) << 32) | reloc_type;
    std::memcpy(img.data() + jmprel_off, relas, sizeof(relas));

    const uintptr_t bias = relocated_dyn_ptrs ? reinterpret_cast<uintptr_t>(img.data()) : 0;
    d::Elf64Dyn dyns[8]{};
    dyns[0] = {d::kDtStrTab, bias + strtab_off};
    dyns[1] = {d::kDtStrSz, sizeof(strs)};
    dyns[2] = {d::kDtSymTab, bias + symtab_off};
    dyns[3] = {d::kDtSymEnt, sizeof(d::Elf64Sym)};
    dyns[4] = {d::kDtPltRel, d::kDtRelaTag};
    dyns[5] = {d::kDtJmpRel, bias + jmprel_off};
    dyns[6] = {d::kDtPltRelSz, sizeof(relas)};
    dyns[7] = {d::kDtNull, 0};
    std::memcpy(img.data() + dyn_off, dyns, sizeof(dyns));

    return img;
}

static void test_elf_got_locator() {
    using namespace native_lite::elf_got;

    // 1) Android-style unadjusted d_ptr (arm64 JUMP_SLOT)
    uint64_t expected_off = 0;
    std::vector<uint8_t> img = build_synthetic_elf(false, kRelocAArch64JumpSlot, &expected_off);
    uintptr_t slot = 0;
    assert(find_loaded_jump_slot(img.data(), "MYiCHr2n1RFBPK6tHo", kRelocAArch64JumpSlot, &slot));
    assert(slot == reinterpret_cast<uintptr_t>(img.data()) + expected_off);

    // Wrong relocation type or missing symbol must fail cleanly.
    assert(!find_loaded_jump_slot(img.data(), "MYiCHr2n1RFBPK6tHo", kRelocX86_64JumpSlot, &slot));
    assert(!find_loaded_jump_slot(img.data(), "nonexistent", kRelocAArch64JumpSlot, &slot));

    // 2) Linker-relocated d_ptr (x86_64 JUMP_SLOT)
    std::vector<uint8_t> img2 = build_synthetic_elf(true, kRelocX86_64JumpSlot, &expected_off);
    assert(find_loaded_jump_slot(img2.data(), "MYiCHr2n1RFBPK6tHo", kRelocX86_64JumpSlot, &slot));
    assert(slot == reinterpret_cast<uintptr_t>(img2.data()) + expected_off);

    // 3) Invalid magic must fail cleanly.
    img[0] = 0;
    assert(!find_loaded_jump_slot(img.data(), "MYiCHr2n1RFBPK6tHo", kRelocAArch64JumpSlot, &slot));
    assert(!find_loaded_jump_slot(nullptr, "MYiCHr2n1RFBPK6tHo", kRelocAArch64JumpSlot, &slot));
}

int main() {
    test_sinf_asset_url_filter();
    test_base64_and_content_key_selection();
    test_device_id_extraction();
    test_retry_kd_capture_seq_isolation();
    test_elf_got_locator();
    std::printf("[PASS] wrapper_compat_tests\n");
    return 0;
}
