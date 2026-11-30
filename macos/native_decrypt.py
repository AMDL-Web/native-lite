#!/usr/bin/env python3
import argparse
import hashlib
import json
import os
import select
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
CORE_LOADER = ROOT / "inkcitrus" / "build" / "core-loader"
RUNTIME = ROOT / "inkcitrus" / "native" / "macos" / "android-arm64"


def readline_timeout(pipe, timeout=40):
    fd = pipe.fileno()
    end = time.monotonic() + timeout
    data = bytearray()
    while time.monotonic() < end:
        ready, _, _ = select.select([fd], [], [], max(0, end - time.monotonic()))
        if not ready:
            break
        b = os.read(fd, 1)
        if not b:
            break
        data += b
        if b == b"\n":
            break
    return bytes(data)


def read_exact(sock, n, timeout=40):
    sock.settimeout(timeout)
    out = bytearray()
    while len(out) < n:
        part = sock.recv(n - len(out))
        if not part:
            raise EOFError(f"native decrypt socket closed after {len(out)}/{n} bytes")
        out += part
    return bytes(out)


class NativeDecryptor:
    def __init__(self, session, core_loader=CORE_LOADER, runtime=RUNTIME, timeout=40):
        self.timeout = timeout
        self.parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        self.child_fd = os.dup(child.fileno())
        child.close()
        args = [str(core_loader), str(runtime), "wrapper-main", "--decrypt-fd", str(session), str(self.child_fd)]
        self.proc = subprocess.Popen(
            args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            pass_fds=(self.child_fd,),
            close_fds=True,
        )
        os.close(self.child_fd)
        self.events = []
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            line = readline_timeout(self.proc.stdout, max(0.1, deadline - time.monotonic()))
            if not line:
                break
            try:
                event = json.loads(line)
                self.events.append(event)
            except json.JSONDecodeError:
                pass
            if b'"decryptPipeReady"' in line:
                self.ready = True
                break
        else:
            self.ready = False
        if not getattr(self, "ready", False):
            self.close()
            raise RuntimeError("native decryptor did not become ready")

    def open_key(self, adam_id, uri):
        adam = adam_id.encode()
        key = uri.encode()
        if not adam or len(adam) > 255 or not key or len(key) > 255:
            raise ValueError("bad adam id or key uri length")
        self.parent.sendall(bytes([len(adam)]) + adam + bytes([len(key)]) + key)

    def decrypt_blocks(self, data):
        n = len(data) & ~15
        if n == 0:
            return b""
        self.parent.sendall(struct.pack("<I", n) + data[:n])
        return read_exact(self.parent, n, self.timeout)

    def decrypt_sample(self, data):
        n = len(data) & ~15
        if n == len(data):
            return self.decrypt_blocks(data)
        return self.decrypt_blocks(data[:n]) + data[n:]

    def close_key(self):
        try:
            self.parent.sendall(struct.pack("<I", 0))
        except (BrokenPipeError, OSError):
            pass

    def close(self):
        try:
            self.parent.sendall(b"\0")
        except (BrokenPipeError, OSError):
            pass
        try:
            self.parent.close()
        except OSError:
            pass
        if self.proc.poll() is None:
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    self.proc.terminate()
                    self.proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait(timeout=3)

    def finish_output(self):
        self.close()
        err = b""
        try:
            err = self.proc.stderr.read() if self.proc.stderr else b""
        except Exception:
            pass
        return self.proc.poll(), err.decode("utf-8", "replace")


def load_pairs(directory, limit=0):
    meta = json.loads((Path(directory) / "samples.json").read_text())
    rows = []
    for sample in meta["samples"]:
        if limit and len(rows) >= limit:
            break
        raw = (Path(directory) / sample["file"]).read_bytes()
        n = sample["size"]
        rows.append((sample, raw[:n], raw[n:]))
    return meta, rows


def sha(b):
    return hashlib.sha256(b).hexdigest()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--session", required=True)
    p.add_argument("--pairs", required=True)
    p.add_argument("--adam", required=True)
    p.add_argument("--uri", required=True)
    p.add_argument("--limit", type=int, default=4)
    p.add_argument("--mode", choices=["aligned-tail", "full-length"], default="aligned-tail")
    p.add_argument("--repeat", type=int, default=1)
    args = p.parse_args()
    meta, rows = load_pairs(args.pairs, args.limit)
    dec = NativeDecryptor(args.session)
    results = []
    try:
        dec.open_key(args.adam, args.uri)
        for rep in range(args.repeat):
            for sample, ct, want in rows:
                if args.mode == "aligned-tail":
                    got = dec.decrypt_sample(ct)
                else:
                    n = len(ct)
                    dec.parent.sendall(struct.pack("<I", n) + ct)
                    got = read_exact(dec.parent, n, dec.timeout)
                results.append({
                    "repeat": rep,
                    "index": sample["index"],
                    "size": len(ct),
                    "aligned": len(ct) & ~15,
                    "match": got == want,
                    "diffBytes": sum(a != b for a, b in zip(got, want)) + abs(len(got) - len(want)),
                    "gotSha256": sha(got),
                    "wantSha256": sha(want),
                    "gotHead4": got[:4].hex(),
                    "wantHead4": want[:4].hex(),
                })
        dec.close_key()
    finally:
        rc, stderr = dec.finish_output()
        dec.close()
    print(json.dumps({
        "codec": meta.get("codec"),
        "mode": args.mode,
        "results": results,
        "processRc": rc,
        "stderrBytes": len(stderr),
        "events": [{"event": e.get("event"), "translatedSyscalls": e.get("translatedSyscalls")} for e in dec.events],
    }, indent=2))
    return 0 if all(r["match"] for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
