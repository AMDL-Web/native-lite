#!/usr/bin/env python3
"""Symbolize raw guest stack words captured from a hybris process.

libhybris maps the Android libraries itself, so they never appear in the host
dynamic linker's link map: gdb has no load bias and no unwind tables for them,
and `thread apply all bt` stops at the first guest frame.  This tool takes

  * a /proc/<pid>/maps capture (standard `start-end perms offset dev inode path`
    format),
  * a word dump in the form produced by `dump_guest_stacks.py`
    (`THREAD <id> rsp=0x...` followed by one `0x...` stack word per line, top of
    stack first),

and rewrites every word that points into an executable mapping as
`library+offset <nearest exported symbol+delta>`.

A resolved name is the nearest exported dynamic symbol at or below the address,
like an `objdump -d` label; stripped local functions show up as a nearby
exported symbol plus a larger delta.

Usage: symbolize_native_stack.py MAPS DUMP [--root DIR] [--all]
  --root DIR  only report addresses inside DIR (the Android runtime)
  --all       also report data-mapping and non-library words
"""
import argparse
import bisect
import os
import re
import subprocess
import sys

HEXWORD = re.compile(r"^0x([0-9a-fA-F]{4,16})$")


def parse_maps(path):
    entries = []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            parts = line.split()
            if len(parts) < 5 or "-" not in parts[0]:
                continue
            try:
                start_s, end_s = parts[0].split("-")
                start, end = int(start_s, 16), int(end_s, 16)
                off = int(parts[2], 16)
            except ValueError:
                continue
            name = parts[5] if len(parts) >= 6 else ""
            entries.append({
                "start": start,
                "end": end,
                "exec": "x" in parts[1],
                "name": name,
                # Every ELF segment mapping of one library has the same
                # start-offset value, which is its load bias: ELF vaddr =
                # runtime address - bias.
                "bias": start - off,
            })
    return entries


_symbols = {}


def load_symbols(path):
    if path in _symbols:
        return _symbols[path]
    values, names, sizes = [], [], []
    try:
        out = subprocess.run(["readelf", "-sW", "--dyn-syms", path],
                             capture_output=True, text=True, timeout=180).stdout
    except (OSError, subprocess.SubprocessError):
        _symbols[path] = ([], [], [])
        return _symbols[path]
    for line in out.splitlines():
        fields = line.split()
        if len(fields) < 8 or not fields[0].endswith(":"):
            continue
        try:
            value = int(fields[1], 16)
        except ValueError:
            continue
        if value == 0 or fields[3] not in ("FUNC", "IFUNC", "OBJECT", "NOTYPE"):
            continue
        try:
            size = int(fields[2])
        except ValueError:
            size = 0
        values.append(value)
        names.append(fields[7])
        sizes.append(size)
    order = sorted(range(len(values)), key=lambda i: values[i])
    _symbols[path] = ([values[i] for i in order],
                      [names[i] for i in order],
                      [sizes[i] for i in order])
    return _symbols[path]


def describe(addr, maps, root):
    for entry in maps:
        if not (entry["start"] <= addr < entry["end"]):
            continue
        name = entry["name"]
        if not name.startswith("/"):
            return None
        if root and not os.path.realpath(name).startswith(root):
            return None
        if not entry["exec"]:
            return None
        vaddr = addr - entry["bias"]
        base = os.path.basename(name)
        values, names, sizes = load_symbols(name)
        if not values:
            return "%s+0x%x" % (base, vaddr)
        idx = bisect.bisect_right(values, vaddr) - 1
        if idx < 0:
            return "%s+0x%x" % (base, vaddr)
        delta = vaddr - values[idx]
        return "%s+0x%x <%s+0x%x>%s" % (
            base, vaddr, names[idx], delta,
            "" if (not sizes[idx] or delta < sizes[idx]) else " (past symbol)")
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("maps")
    ap.add_argument("dump")
    ap.add_argument("--root", default="")
    ap.add_argument("--all", action="store_true")
    args = ap.parse_args()

    maps = parse_maps(args.maps)
    if args.root:
        args.root = os.path.realpath(args.root)

    header = None
    index = 0
    for line in open(args.dump, "r", encoding="utf-8", errors="replace"):
        line = line.strip()
        if line.startswith("THREAD "):
            header = line
            index = 0
            print("\n== %s" % header)
            continue
        m = HEXWORD.match(line)
        if not m:
            continue
        word = int(m.group(1), 16)
        index += 1
        if word < 0x10000:
            continue
        text = describe(word, maps, args.root)
        if text:
            print("  [%3d] 0x%016x  %s" % (index - 1, word, text))
        elif args.all:
            print("  [%3d] 0x%016x  -" % (index - 1, word))


if __name__ == "__main__":
    sys.exit(main())
