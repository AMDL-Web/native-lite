#pragma once
// Minimal, header-only ELF64 PT_DYNAMIC / DT_JMPREL GOT slot locator.
//
// Avoids depending on <elf.h> (absent on macOS/Windows) so the exact same
// parser builds and is unit-tested on Linux, Windows, and macOS. Used on
// macOS arm64 to interpose libandroidappmusic.so's R_AARCH64_JUMP_SLOT entry
// for MYiCHr2n1RFBPK6tHo without inline code patching or JIT writes.

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace native_lite::elf_got {

inline constexpr uint32_t kRelocX86_64JumpSlot = 7u;
inline constexpr uint32_t kRelocAArch64JumpSlot = 1026u;

namespace detail {

inline constexpr uint32_t kPtLoad = 1u;
inline constexpr uint32_t kPtDynamic = 2u;

inline constexpr int64_t kDtNull = 0;
inline constexpr int64_t kDtPltRelSz = 2;
inline constexpr int64_t kDtStrTab = 5;
inline constexpr int64_t kDtSymTab = 6;
inline constexpr int64_t kDtStrSz = 10;
inline constexpr int64_t kDtSymEnt = 11;
inline constexpr int64_t kDtPltRel = 20;
inline constexpr int64_t kDtJmpRel = 23;
inline constexpr uint64_t kDtRelaTag = 7;

struct Elf64Ehdr {
    uint8_t e_ident[16];
    uint16_t e_type;
    uint16_t e_machine;
    uint32_t e_version;
    uint64_t e_entry;
    uint64_t e_phoff;
    uint64_t e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize;
    uint16_t e_phentsize;
    uint16_t e_phnum;
    uint16_t e_shentsize;
    uint16_t e_shnum;
    uint16_t e_shstrndx;
};

struct Elf64Phdr {
    uint32_t p_type;
    uint32_t p_flags;
    uint64_t p_offset;
    uint64_t p_vaddr;
    uint64_t p_paddr;
    uint64_t p_filesz;
    uint64_t p_memsz;
    uint64_t p_align;
};

struct Elf64Dyn {
    int64_t d_tag;
    uint64_t d_val;
};

struct Elf64Rela {
    uint64_t r_offset;
    uint64_t r_info;
    int64_t r_addend;
};

struct Elf64Sym {
    uint32_t st_name;
    uint8_t st_info;
    uint8_t st_other;
    uint16_t st_shndx;
    uint64_t st_value;
    uint64_t st_size;
};

static_assert(sizeof(Elf64Ehdr) == 64, "Elf64Ehdr size");
static_assert(sizeof(Elf64Phdr) == 56, "Elf64Phdr size");
static_assert(sizeof(Elf64Dyn) == 16, "Elf64Dyn size");
static_assert(sizeof(Elf64Rela) == 24, "Elf64Rela size");
static_assert(sizeof(Elf64Sym) == 24, "Elf64Sym size");

inline bool check_elf64_le(const Elf64Ehdr& eh) {
    return eh.e_ident[0] == 0x7f && eh.e_ident[1] == 'E' &&
           eh.e_ident[2] == 'L' && eh.e_ident[3] == 'F' &&
           eh.e_ident[4] == 2 /* ELFCLASS64 */ &&
           eh.e_ident[5] == 1 /* ELFDATA2LSB */;
}

inline uintptr_t resolve_dyn_addr(uint64_t d_val, uintptr_t load_bias,
                                  uintptr_t mapped_low, uintptr_t mapped_high) {
    const uintptr_t raw = static_cast<uintptr_t>(d_val);
    // Some linkers relocate DT_SYMTAB/DT_STRTAB/DT_JMPREL in-place while
    // Android's linker leaves them as unadjusted vaddrs. Accept both forms.
    if (raw >= mapped_low && raw < mapped_high) {
        return raw;
    }
    return load_bias + raw;
}

}  // namespace detail

// Locate the runtime address of the GOT jump-slot (DT_JMPREL RELA) entry for
// `symbol_name` in a loaded ELF64 image whose ELF header is mapped at `image`.
//
// On success, writes the slot's runtime address to `*out_slot_addr` and returns
// true. Returns false if the header is invalid, any required dynamic entry is
// absent, or the symbol has no matching jump slot.
inline bool find_loaded_jump_slot(const void* image,
                                  const char* symbol_name,
                                  uint32_t expected_reloc_type,
                                  uintptr_t* out_slot_addr) {
    if (!image || !symbol_name || !*symbol_name || !out_slot_addr) return false;
    *out_slot_addr = 0;

    const auto* base = static_cast<const uint8_t*>(image);
    const uintptr_t base_addr = reinterpret_cast<uintptr_t>(base);

    detail::Elf64Ehdr eh{};
    std::memcpy(&eh, base, sizeof(eh));
    if (!detail::check_elf64_le(eh)) return false;
    if (eh.e_phentsize < sizeof(detail::Elf64Phdr) || eh.e_phnum == 0 || eh.e_phnum > 512) {
        return false;
    }

    bool have_load = false;
    uint64_t min_vaddr = ~uint64_t(0);
    uint64_t max_vaddr = 0;
    bool have_dynamic = false;
    detail::Elf64Phdr dyn_phdr{};

    for (uint16_t i = 0; i < eh.e_phnum; ++i) {
        detail::Elf64Phdr ph{};
        std::memcpy(&ph, base + eh.e_phoff + static_cast<size_t>(i) * eh.e_phentsize, sizeof(ph));
        if (ph.p_type == detail::kPtLoad) {
            if (ph.p_vaddr < min_vaddr) min_vaddr = ph.p_vaddr;
            if (ph.p_vaddr + ph.p_memsz > max_vaddr) max_vaddr = ph.p_vaddr + ph.p_memsz;
            have_load = true;
        } else if (ph.p_type == detail::kPtDynamic) {
            dyn_phdr = ph;
            have_dynamic = true;
        }
    }
    if (!have_load || !have_dynamic || max_vaddr <= min_vaddr) return false;

    const uintptr_t load_bias = base_addr - static_cast<uintptr_t>(min_vaddr);
    const uintptr_t mapped_low = load_bias + static_cast<uintptr_t>(min_vaddr);
    const uintptr_t mapped_high = load_bias + static_cast<uintptr_t>(max_vaddr);

    const uintptr_t dyn_addr = load_bias + static_cast<uintptr_t>(dyn_phdr.p_vaddr);
    if (dyn_addr < mapped_low || dyn_addr >= mapped_high) return false;

    const size_t max_dyn = dyn_phdr.p_memsz / sizeof(detail::Elf64Dyn);
    if (max_dyn == 0 || max_dyn > 4096) return false;

    uint64_t jmprel = 0;
    uint64_t pltrelsz = 0;
    uint64_t pltrel = 0;
    uint64_t symtab = 0;
    uint64_t strtab = 0;
    uint64_t strsz = 0;
    uint64_t syment = sizeof(detail::Elf64Sym);

    const auto* dyn = reinterpret_cast<const detail::Elf64Dyn*>(dyn_addr);
    for (size_t i = 0; i < max_dyn; ++i) {
        if (dyn[i].d_tag == detail::kDtNull) break;
        switch (dyn[i].d_tag) {
            case detail::kDtJmpRel: jmprel = dyn[i].d_val; break;
            case detail::kDtPltRelSz: pltrelsz = dyn[i].d_val; break;
            case detail::kDtPltRel: pltrel = dyn[i].d_val; break;
            case detail::kDtSymTab: symtab = dyn[i].d_val; break;
            case detail::kDtStrTab: strtab = dyn[i].d_val; break;
            case detail::kDtStrSz: strsz = dyn[i].d_val; break;
            case detail::kDtSymEnt: syment = dyn[i].d_val; break;
            default: break;
        }
    }

    if (!jmprel || !pltrelsz || !symtab || !strtab || syment < sizeof(detail::Elf64Sym)) {
        return false;
    }
    if (pltrel != 0 && pltrel != detail::kDtRelaTag) return false;

    const uintptr_t jmprel_addr = detail::resolve_dyn_addr(jmprel, load_bias, mapped_low, mapped_high);
    const uintptr_t symtab_addr = detail::resolve_dyn_addr(symtab, load_bias, mapped_low, mapped_high);
    const uintptr_t strtab_addr = detail::resolve_dyn_addr(strtab, load_bias, mapped_low, mapped_high);
    if (jmprel_addr < mapped_low || jmprel_addr >= mapped_high) return false;
    if (symtab_addr < mapped_low || symtab_addr >= mapped_high) return false;
    if (strtab_addr < mapped_low || strtab_addr >= mapped_high) return false;
    if (pltrelsz > mapped_high - jmprel_addr) return false;

    const size_t count = static_cast<size_t>(pltrelsz / sizeof(detail::Elf64Rela));
    const auto* relas = reinterpret_cast<const detail::Elf64Rela*>(jmprel_addr);
    const auto* sym_bytes = reinterpret_cast<const uint8_t*>(symtab_addr);
    const auto* str_bytes = reinterpret_cast<const char*>(strtab_addr);
    const size_t str_limit = strsz > 0 ? static_cast<size_t>(strsz)
                                       : static_cast<size_t>(mapped_high - strtab_addr);

    for (size_t i = 0; i < count; ++i) {
        const uint32_t r_type = static_cast<uint32_t>(relas[i].r_info & 0xffffffffULL);
        if (r_type != expected_reloc_type) continue;
        const uint64_t sym_idx = relas[i].r_info >> 32;
        if (sym_idx > (mapped_high - symtab_addr) / syment) continue;
        detail::Elf64Sym sym{};
        std::memcpy(&sym, sym_bytes + sym_idx * syment, sizeof(sym));
        if (sym.st_name >= str_limit) continue;
        const char* name = str_bytes + sym.st_name;
        const size_t max_name = str_limit - sym.st_name;
        const size_t want_len = std::strlen(symbol_name);
        if (want_len < max_name && std::memcmp(name, symbol_name, want_len + 1) == 0) {
            const uintptr_t slot_addr = load_bias + static_cast<uintptr_t>(relas[i].r_offset);
            if (slot_addr < mapped_low || slot_addr + sizeof(void*) > mapped_high) {
                return false;
            }
            *out_slot_addr = slot_addr;
            return true;
        }
    }
    return false;
}

}  // namespace native_lite::elf_got
