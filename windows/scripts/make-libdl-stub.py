#!/usr/bin/env python3
"""Generate a minimal ELF64 x86_64 libdl.so stub for Windows hybris.

Apple's Android x86_64 libraries list libdl.so in DT_NEEDED with the LIBC
version node, and hybris_stubs.c preloads libdl.so before libc.so. The real
dl* functions are supplied by hybris-linker/q.so, so this stub needs only a
valid ELF64 DYN image exporting DT_SONAME=libdl.so and the LIBC version node
(equivalent to compiling third_party/adam-drm/stubs/empty_stub.c with
stubs/libdl.map on Linux). Emitting it directly in Python lets Windows CI and
packaging builds produce libdl.so without requiring WSL or a Linux cross-gcc.
"""
import os
import struct
import sys


def elf_hash(name: bytes) -> int:
    h = 0
    for b in name:
        h = ((h << 4) + b) & 0xFFFFFFFF
        g = h & 0xF0000000
        if g:
            h ^= g >> 24
        h &= ~g & 0xFFFFFFFF
    return h


def align(n: int, a: int) -> int:
    return (n + a - 1) & ~(a - 1)


def build_libdl_so() -> bytes:
    # Dynamic string table (.dynstr)
    strtab = b"\x00libdl.so\x00LIBC\x00aml_empty_stub\x00"
    off_soname = 1
    off_libc = 10
    off_sym = 15

    # Section name string table (.shstrtab)
    shnames = [
        b"",
        b".hash",
        b".dynsym",
        b".dynstr",
        b".gnu.version",
        b".gnu.version_d",
        b".dynamic",
        b".bss",
        b".shstrtab",
    ]
    shstrtab = bytearray()
    sh_name_off = {}
    for s in shnames:
        sh_name_off[s] = len(shstrtab)
        shstrtab.extend(s + b"\x00")

    ehdr_size = 64
    phnum = 3
    phdr_size = 56
    ro_off = ehdr_size + phnum * phdr_size  # 0x0e8

    # .hash (nbucket=1, nchain=3, bucket[0]=1, chain=[0, 2, 0]) -> 24 bytes
    hash_off = align(ro_off, 8)
    hash_data = struct.pack("<6I", 1, 3, 1, 0, 2, 0)

    # .dynsym: 3 x Elf64_Sym (24 bytes each = 72 bytes)
    # Section indices: 0=NULL, 1=.hash, 2=.dynsym, 3=.dynstr, 4=.gnu.version,
    # 5=.gnu.version_d, 6=.dynamic, 7=.bss, 8=.shstrtab
    dynsym_off = align(hash_off + len(hash_data), 8)
    rw_vaddr = 0x1000
    rw_off = 0x1000
    sym0 = struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0)
    sym1 = struct.pack("<IBBHQQ", off_sym, 0x11, 0, 7, rw_vaddr + 0x100, 1)
    sym2 = struct.pack("<IBBHQQ", off_libc, 0x11, 0, 0xFFF1, 0, 0)
    dynsym_data = sym0 + sym1 + sym2

    # .dynstr
    dynstr_off = dynsym_off + len(dynsym_data)

    # .gnu.version (3 x uint16): [0 (local), 1 (global), 2 (LIBC)]
    versym_off = align(dynstr_off + len(strtab), 2)
    versym_data = struct.pack("<3H", 0, 1, 2)

    # .gnu.version_d (2 Elf64_Verdef + 2 Elf64_Verdaux = 56 bytes)
    verdef_off = align(versym_off + len(versym_data), 8)
    vd1 = struct.pack("<HHHHIII", 1, 1, 1, 1, elf_hash(b"libdl.so"), 20, 28)
    vda1 = struct.pack("<II", off_soname, 0)
    vd2 = struct.pack("<HHHHIII", 1, 2, 2, 1, elf_hash(b"LIBC"), 20, 0)
    vda2 = struct.pack("<II", off_libc, 0)
    verdef_data = vd1 + vda1 + vd2 + vda2

    ro_filesz = verdef_off + len(verdef_data)

    # Segment 1 (RW at file offset 0x1000, vaddr 0x1000): .dynamic (10 entries * 16 = 160 bytes)
    dyn_entries = [
        (14, off_soname),          # DT_SONAME
        (4, hash_off),             # DT_HASH
        (5, dynstr_off),           # DT_STRTAB
        (6, dynsym_off),           # DT_SYMTAB
        (10, len(strtab)),         # DT_STRSZ
        (11, 24),                  # DT_SYMENT
        (0x6FFFFFFC, verdef_off),  # DT_VERDEF
        (0x6FFFFFFD, 2),           # DT_VERDEFNUM
        (0x6FFFFFF0, versym_off),  # DT_VERSYM
        (0, 0),                    # DT_NULL
    ]
    dyn_data = b"".join(struct.pack("<qQ", t, v) for t, v in dyn_entries)
    rw_filesz = len(dyn_data)
    rw_memsz = 0x108

    shstrtab_off = rw_off + rw_filesz
    shoff = align(shstrtab_off + len(shstrtab), 8)

    # Section headers (Elf64_Shdr: <IIQQQQIIQQ, 64 bytes each)
    # sh_type: SHT_NULL=0, SHT_PROGBITS=1, SHT_STRTAB=3, SHT_HASH=5, SHT_DYNAMIC=6,
    #          SHT_NOBITS=8, SHT_DYNSYM=11, SHT_GNU_verdef=0x6ffffffd, SHT_GNU_versym=0x6fffffff
    # sh_flags: SHF_WRITE=1, SHF_ALLOC=2
    shdrs = [
        (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        (sh_name_off[b".hash"], 5, 2, hash_off, hash_off, len(hash_data), 2, 0, 8, 4),
        (sh_name_off[b".dynsym"], 11, 2, dynsym_off, dynsym_off, len(dynsym_data), 3, 1, 8, 24),
        (sh_name_off[b".dynstr"], 3, 2, dynstr_off, dynstr_off, len(strtab), 0, 0, 1, 0),
        (sh_name_off[b".gnu.version"], 0x6FFFFFFF, 2, versym_off, versym_off, len(versym_data), 2, 0, 2, 2),
        (sh_name_off[b".gnu.version_d"], 0x6FFFFFFD, 2, verdef_off, verdef_off, len(verdef_data), 3, 2, 8, 0),
        (sh_name_off[b".dynamic"], 6, 3, rw_vaddr, rw_off, len(dyn_data), 3, 0, 8, 16),
        (sh_name_off[b".bss"], 8, 3, rw_vaddr + 0x100, rw_off + rw_filesz, 8, 0, 0, 1, 0),
        (sh_name_off[b".shstrtab"], 3, 0, 0, shstrtab_off, len(shstrtab), 0, 0, 1, 0),
    ]
    shdr_bytes = b"".join(struct.pack("<IIQQQQIIQQ", *s) for s in shdrs)

    # Elf64_Ehdr
    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        e_ident,
        3,           # ET_DYN
        62,          # EM_X86_64
        1,           # EV_CURRENT
        0,           # e_entry
        64,          # e_phoff
        shoff,       # e_shoff
        0,           # e_flags
        64,          # e_ehsize
        56,          # e_phentsize
        phnum,       # e_phnum
        64,          # e_shentsize
        len(shdrs),  # e_shnum
        8,           # e_shstrndx (.shstrtab)
    )

    # Program headers: PT_LOAD (R), PT_LOAD (RW), PT_DYNAMIC
    ph1 = struct.pack("<IIQQQQQQ", 1, 4, 0, 0, 0, ro_filesz, ro_filesz, 0x1000)
    ph2 = struct.pack("<IIQQQQQQ", 1, 6, rw_off, rw_vaddr, rw_vaddr, rw_filesz, rw_memsz, 0x1000)
    ph3 = struct.pack("<IIQQQQQQ", 2, 6, rw_off, rw_vaddr, rw_vaddr, rw_filesz, rw_filesz, 8)

    buf = bytearray(shoff + len(shdr_bytes))
    buf[0:len(ehdr)] = ehdr
    buf[64:64 + phnum * 56] = ph1 + ph2 + ph3
    buf[hash_off:hash_off + len(hash_data)] = hash_data
    buf[dynsym_off:dynsym_off + len(dynsym_data)] = dynsym_data
    buf[dynstr_off:dynstr_off + len(strtab)] = strtab
    buf[versym_off:versym_off + len(versym_data)] = versym_data
    buf[verdef_off:verdef_off + len(verdef_data)] = verdef_data
    buf[rw_off:rw_off + len(dyn_data)] = dyn_data
    buf[shstrtab_off:shstrtab_off + len(shstrtab)] = shstrtab
    buf[shoff:shoff + len(shdr_bytes)] = shdr_bytes
    return bytes(buf)


def main() -> int:
    if len(sys.argv) != 2:
        sys.stderr.write("usage: make-libdl-stub.py OUTPUT_PATH\n")
        return 2
    out = sys.argv[1]
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    data = build_libdl_so()
    with open(out, "wb") as f:
        f.write(data)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
