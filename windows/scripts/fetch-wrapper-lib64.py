#!/usr/bin/env python3
"""Fetch and slim the required Android x86_64 .so runtime from AMDL-Web/wrapper.

Copies or downloads the 22 required x86_64 libraries pinned to AMDL-Web/wrapper
(matching wrapper/tools/slim-rootfs.py and fairplay-libs.lock), verifies their
SHA-256 digests, rewrites DT_NEEDED entries pointing to omitted libraries so
none remain referenced, and generates the open-source libdl.so ELF stub.

Apple's proprietary .so files are fetched only into a build/staging output
directory at package/release time and must never be committed to app repos.
"""
import argparse
import hashlib
import os
import shutil
import struct
import sys
import urllib.request

DEFAULT_WRAPPER_REF = "5722928ba86fdc6ef66a3458f031cf3574308a97"
DEFAULT_RAW_BASE = (
    f"https://raw.githubusercontent.com/AMDL-Web/wrapper/{DEFAULT_WRAPPER_REF}/rootfs/system/lib64"
)

PINNED_LIBS = {
    "libandroidappmusic.so": "0a575431868e40ddb29e9e0bac7a4993d6e05971b45403cabe358c081b54a36e",
    "libBlocksRuntime.so": "9814b756ae173a546eb12bf1019746f14b17a6546806445ff67f75b0aba8856a",
    "libc++_shared.so": "82ffc20ba230bbdd031b27853d6cfaaa27079aabe6dd478cafd9b6fa866a35c2",
    "libc.so": "421be2eaae5cd2c730048b4b8ea176d4287e21b126ead4075a52a9b9cc41e51e",
    "libCoreADI.so": "b5b971cea0bbe828bdcfaf219fd91fc1e37cf8daee84001ef917d0b1c2b985ed",
    "libCoreFoundation.so": "c5727cecfa18833a6828caf2072aa6a4edf39b73752597e4de35854ea9a71ce0",
    "libCoreFP.so": "cc75fb416f3f03b283d16a22d2ffb130a03c830a6a66f291389472bae524b175",
    "libCoreLSKD.so": "1c8e1b64f7e966c2f78ba2582a1ec30a0aff8ad7ef8221117853f34d9b7faa3b",
    "libcurl.so": "922d6c70ab8a86a761046c70902d3d6c56b136fb2a3b21dbc5a4e3fe5f6130ae",
    "libdaapkit.so": "74b0ffb8964c33017daf4b9a8f22fbcc398a4a49f1e81ee9541d4e909cf7278a",
    "libdispatch.so": "7d360c1e81c6982b70b32bdc4e343fd586d727722fd6562df211aaf1955b0e2c",
    "libicudata_sv_apple.so": "afe9021fd9fee67f1f2909f3bb603f0362e93be5ef761d4dee9812249b2aa0f0",
    "libicui18n_sv_apple.so": "7ae2e3c0e78e54e94a2ce2d7f3efbb4375e2505769f4ebeb43f05ac7d344ff76",
    "libicuuc_sv_apple.so": "cac055936358d0ea35021240a7a36a2110994f3c8883a47bb28fd2c634e6f069",
    "liblog.so": "f312d563748c1e15cdc3ec3469b16331f7fdaa6ad9b922c7ccbbf1ad38840d02",
    "libm.so": "0aa4a18dcc9ae8091de4e6636e143ff62e04c800bffafe2f1315427a33a62e84",
    "libmedialibrarycore.so": "04888c3ee00b90b8af88c836c9b5e531bb1b52f56696ae7a0d6b6285f958f204",
    "libmediaplatform.so": "96ec8f0a9bdd597534fb876d1945f153077d688826dcc7673807e113280d5203",
    "libstdc++.so": "4d65dd2fe51ac841cb734ce198c6709d5dd2e76393964ac7a6ebc99306ff38d3",
    "libstoreservicescore.so": "6238261363d7943f1a0a27116b52544831f3e295e8533a634641fe5b09d92c7e",
    "libxml2.so": "41422a7384114f4a98fa7a09e019c9f2aec07c429d6d2ae4b63022b111325109",
    "libz.so": "e953e12985e0d756445e49ace84bd7c0e25c48616d3a572b0037a4c920b38e22",
}

KEEP = frozenset(PINNED_LIBS.keys())
ALLOWED_NEEDED = KEEP | {"libdl.so"}

DT_NULL, DT_NEEDED, DT_STRTAB = 0, 1, 5
PT_LOAD, PT_DYNAMIC = 1, 2


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1 << 16)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


class Elf64:
    def __init__(self, path: str):
        self.path = path
        self.data = bytearray(open(path, "rb").read())
        d = self.data
        if d[:4] != b"\x7fELF" or d[4] != 2 or d[5] != 1:
            raise SystemExit(f"{path}: not a little-endian ELF64")
        phoff = struct.unpack_from("<Q", d, 32)[0]
        phentsize, phnum = struct.unpack_from("<HH", d, 54)
        loads, dyn = [], None
        for i in range(phnum):
            o = phoff + i * phentsize
            ptype = struct.unpack_from("<I", d, o)[0]
            off, vaddr, _, filesz = struct.unpack_from("<QQQQ", d, o + 8)
            if ptype == PT_LOAD:
                loads.append((vaddr, off, filesz))
            elif ptype == PT_DYNAMIC:
                dyn = off
        if dyn is None:
            raise SystemExit(f"{path}: no PT_DYNAMIC")
        self.entries = []
        strtab = None
        o = dyn
        while True:
            tag, val = struct.unpack_from("<qQ", d, o)
            self.entries.append((o, tag, val))
            if tag == DT_STRTAB:
                strtab = val
            if tag == DT_NULL:
                break
            o += 16
        if strtab is None:
            raise SystemExit(f"{path}: no DT_STRTAB")
        for vaddr, off, filesz in loads:
            if vaddr <= strtab < vaddr + filesz:
                self.strtab = off + strtab - vaddr
                break
        else:
            raise SystemExit(f"{path}: DT_STRTAB is outside PT_LOAD")

    def _name(self, val: int) -> str:
        s = self.strtab + val
        return self.data[s : self.data.index(b"\0", s)].decode()

    def needed(self):
        return [(o, self._name(v)) for o, t, v in self.entries if t == DT_NEEDED]

    def point_needed_at(self, entry: int, other: int) -> None:
        val = next(v for o, _, v in self.entries if o == other)
        struct.pack_into("<Q", self.data, entry + 8, val)

    def save(self) -> None:
        tmp = self.path + ".slim"
        with open(tmp, "wb") as f:
            f.write(self.data)
        os.replace(tmp, self.path)


def fetch_file(url: str, dst: str) -> None:
    req = urllib.request.Request(url, headers={"User-Agent": "native-lite-fetch/1.0"})
    with urllib.request.urlopen(req, timeout=60) as resp, open(dst + ".tmp", "wb") as out:
        shutil.copyfileobj(resp, out)
    os.replace(dst + ".tmp", dst)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("out_lib64", help="Destination rootfs/system/lib64 directory")
    ap.add_argument("--from-dir", default=os.environ.get("WRAPPER_ROOTFS_DIR", ""),
                    help="Local wrapper/rootfs/system/lib64 (or wrapper/rootfs) directory")
    ap.add_argument("--base-url", default=os.environ.get("WRAPPER_LIB64_URL", DEFAULT_RAW_BASE),
                    help="Raw base URL for AMDL-Web/wrapper rootfs/system/lib64")
    ap.add_argument("--skip-libdl", action="store_true", help="Do not generate libdl.so stub")
    args = ap.parse_args()

    out_dir = os.path.abspath(args.out_lib64)
    os.makedirs(out_dir, exist_ok=True)

    local_dir = args.from_dir.strip()
    if local_dir:
        cand = os.path.join(local_dir, "system", "lib64")
        if os.path.isdir(cand):
            local_dir = cand
        if not os.path.isdir(local_dir):
            raise SystemExit(f"--from-dir does not exist: {local_dir}")

    for name, want_sha in sorted(PINNED_LIBS.items()):
        dst = os.path.join(out_dir, name)
        if os.path.isfile(dst) and sha256_file(dst) == want_sha:
            continue
        if local_dir:
            src = os.path.join(local_dir, name)
            if not os.path.isfile(src):
                raise SystemExit(f"missing {name} in {local_dir}")
            shutil.copyfile(src, dst)
        else:
            url = f"{args.base_url.rstrip('/')}/{name}"
            sys.stderr.write(f"[fetch] {name}\n")
            fetch_file(url, dst)
        got_sha = sha256_file(dst)
        if got_sha != want_sha:
            # An already-slimmed copy differs in DT_NEEDED only if copied from a
            # previously slimmed tree; refuse unexpected unverified remote inputs.
            if not local_dir:
                os.unlink(dst)
                raise SystemExit(f"sha256 mismatch for {name}: got {got_sha}, want {want_sha}")
            sys.stderr.write(f"[warn] {name} sha256 differs from unpatched pin (already slimmed?): {got_sha}\n")

    # Patch DT_NEEDED entries pointing at omitted Android libraries to libc.so.
    cut = 0
    for name in sorted(KEEP):
        elf = Elf64(os.path.join(out_dir, name))
        needed = elf.needed()
        keepers = [(o, n) for o, n in needed if n in ALLOWED_NEEDED]
        if not keepers:
            raise SystemExit(f"{name}: no kept DT_NEEDED library to stand in for removed entries")
        stand_in = next((o for o, n in keepers if n == "libc.so"), keepers[0][0])
        changed = False
        for o, n in needed:
            if n not in ALLOWED_NEEDED:
                elf.point_needed_at(o, stand_in)
                changed = True
                cut += 1
        if changed:
            elf.save()

    # Verify reachability closure contains only ALLOWED_NEEDED.
    roots = [
        os.path.join(out_dir, "libandroidappmusic.so"),
        os.path.join(out_dir, "libCoreFP.so"),
        os.path.join(out_dir, "libCoreADI.so"),
    ]
    reached, todo = set(), list(roots)
    while todo:
        for _, n in Elf64(todo.pop()).needed():
            if n not in ALLOWED_NEEDED:
                raise SystemExit(f"{n} still referenced after slimming")
            if n in KEEP and n not in reached:
                reached.add(n)
                todo.append(os.path.join(out_dir, n))

    if not args.skip_libdl:
        script_dir = os.path.dirname(os.path.abspath(__file__))
        libdl_script = os.path.join(script_dir, "make-libdl-stub.py")
        if not os.path.isfile(libdl_script):
            raise SystemExit(f"missing {libdl_script}")
        import importlib.util
        spec = importlib.util.spec_from_file_location("make_libdl_stub", libdl_script)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        with open(os.path.join(out_dir, "libdl.so"), "wb") as f:
            f.write(mod.build_libdl_so())

    sys.stderr.write(f"[lib64] ready in {out_dir}: {len(KEEP)} Apple libs + libdl.so (cut {cut} DT_NEEDED entries)\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
