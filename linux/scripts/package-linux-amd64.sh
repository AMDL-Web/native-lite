#!/usr/bin/env bash
# Assemble a self-contained Linux x86_64 native-lite package.
#
#   linux/scripts/package-linux-amd64.sh <build-runtime-dir> <android-lib64-dir|download> <output-dir>
#
# <build-runtime-dir>  directory produced by linux/scripts/build-linux-amd64.sh
#                      (containing native-lite-server, libdrm_client.so,
#                      libhybris-core.so, hybris-linker/q.so, and stubs in
#                      rootfs/system/lib64/{libandroid,libOpenSLES,libdl}.so)
# <android-lib64-dir>  directory containing the 22 locked Android x86_64 .so
#                      libraries, or `download` to fetch them directly from
#                      AMDL-Web/wrapper (pinned in linux/runtime-lock.json)
# <output-dir>         where `native-lite-linux-amd64/` is written
#
# The package is standalone (RPATH=$ORIGIN, no LD_LIBRARY_PATH required):
#   native-lite-server
#   libdrm_client.so
#   libhybris-core.so
#   hybris-linker/q.so
#   rootfs/system/lib64/   (22 locked Android x86_64 libraries + 3 host stubs)
#   notices/               (third-party licenses, runtime-lock.json, PINS.txt)
#   README.md
#   VERSION.txt
#   SHA256SUMS
set -euo pipefail

if [ "$#" -ne 3 ]; then
  echo "usage: $0 <build-runtime-dir> <android-lib64-dir|download> <output-dir>" >&2
  exit 2
fi

SRC_ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
REPO_ROOT="$(cd "$SRC_ROOT/.." && pwd)"
LOCK="$SRC_ROOT/runtime-lock.json"
BUILD_RUNTIME="$(cd "$1" && pwd)"
ANDROID_ARG="$2"
OUT_ROOT="$3"

case "$OUT_ROOT" in
  *..*) echo "output path must not contain .." >&2; exit 2;;
esac

PKG_NAME="native-lite-linux-amd64"
DEST="$OUT_ROOT/$PKG_NAME"

for required in \
  "$LOCK" \
  "$BUILD_RUNTIME/native-lite-server" \
  "$BUILD_RUNTIME/libdrm_client.so" \
  "$BUILD_RUNTIME/libhybris-core.so" \
  "$BUILD_RUNTIME/hybris-linker/q.so" \
  "$BUILD_RUNTIME/rootfs/system/lib64/libandroid.so" \
  "$BUILD_RUNTIME/rootfs/system/lib64/libOpenSLES.so" \
  "$BUILD_RUNTIME/rootfs/system/lib64/libdl.so"; do
  [ -f "$required" ] || { echo "missing build output: $required" >&2; exit 2; }
done

for tool in python3 readelf ldd sha256sum; do
  command -v "$tool" >/dev/null 2>&1 || { echo "missing required tool: $tool" >&2; exit 2; }
done

mkdir -p "$OUT_ROOT"
if [ "$ANDROID_ARG" = "download" ]; then
  ANDROID_LIB64="$OUT_ROOT/.android-lib64-download"
  mkdir -p "$ANDROID_LIB64"
  echo "[package] fetching locked Android x86_64 runtime from AMDL-Web/wrapper into $ANDROID_LIB64"
  python3 - "$LOCK" "$ANDROID_LIB64" <<'PY'
import concurrent.futures, hashlib, json, sys, urllib.request
from pathlib import Path

lock = json.loads(Path(sys.argv[1]).read_text())
dst = Path(sys.argv[2])
dst.mkdir(parents=True, exist_ok=True)
repo = lock.get("sourceRepo", "AMDL-Web/wrapper")
commit = lock["sourceCommit"]
base = f"https://raw.githubusercontent.com/{repo}/{commit}/rootfs/system/lib64/"

def fetch_one(item):
    out = dst / item["name"]
    if out.exists() and hashlib.sha256(out.read_bytes()).hexdigest() == item["sha256"]:
        return
    url = base + item["name"]
    with urllib.request.urlopen(url, timeout=120) as resp:
        data = resp.read(70 * 1024 * 1024 + 1)
    if len(data) > 70 * 1024 * 1024:
        raise SystemExit("oversized download: " + url)
    digest = hashlib.sha256(data).hexdigest()
    if digest != item["sha256"]:
        raise SystemExit(f"checksum mismatch for {item['name']}: got {digest}, want {item['sha256']}")
    out.write_bytes(data)

with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
    list(pool.map(fetch_one, lock["libraries"]))
print(f"[package] downloaded and verified {len(lock['libraries'])} Android libraries")
PY
else
  ANDROID_LIB64="$(cd "$ANDROID_ARG" && pwd)"
fi

echo "[package] verifying Android x86_64 libraries against runtime-lock.json"
python3 - "$LOCK" "$ANDROID_LIB64" <<'PY'
import hashlib, json, sys
from pathlib import Path

lock = json.loads(Path(sys.argv[1]).read_text())
lib_dir = Path(sys.argv[2])
missing, bad = [], []
for item in lock["libraries"]:
    p = lib_dir / item["name"]
    if not p.is_file():
        missing.append(item["name"])
        continue
    if hashlib.sha256(p.read_bytes()).hexdigest() != item["sha256"]:
        bad.append(item["name"])
if missing or bad:
    raise SystemExit(f"runtime mismatch; missing={missing} bad={bad}")
print(f"[package] {len(lock['libraries'])} locked Android libraries verified")
PY

echo "[package] checking ELF RPATH/RUNPATH and host dynamic dependencies"
for bin in \
  "$BUILD_RUNTIME/native-lite-server" \
  "$BUILD_RUNTIME/libdrm_client.so" \
  "$BUILD_RUNTIME/libhybris-core.so" \
  "$BUILD_RUNTIME/hybris-linker/q.so"; do
  rpath=$(readelf -d "$bin" | awk '/\((RPATH|RUNPATH)\)/ {print}')
  if [ -n "$rpath" ] && ! printf '%s\n' "$rpath" | grep -q '\$ORIGIN'; then
    echo "unexpected RPATH/RUNPATH in $bin: $rpath" >&2
    exit 1
  fi
  if printf '%s\n' "$rpath" | grep -qE '/(home|Users|tmp|var|opt)/'; then
    echo "build-tree RPATH/RUNPATH leaked into $bin: $rpath" >&2
    exit 1
  fi
  if ldd "$bin" | grep -q 'not found'; then
    echo "unresolved host shared library in $bin:" >&2
    ldd "$bin" >&2
    exit 1
  fi
done

rm -rf "$DEST"
mkdir -p "$DEST/hybris-linker" "$DEST/rootfs/system/lib64" "$DEST/notices"

install -m 755 "$BUILD_RUNTIME/native-lite-server" "$DEST/native-lite-server"
install -m 755 "$BUILD_RUNTIME/libdrm_client.so" "$DEST/libdrm_client.so"
install -m 755 "$BUILD_RUNTIME/libhybris-core.so" "$DEST/libhybris-core.so"
install -m 755 "$BUILD_RUNTIME/hybris-linker/q.so" "$DEST/hybris-linker/q.so"

# Copy the 22 verified Android x86_64 libraries from ANDROID_LIB64 and the 3
# empty host stubs built by build-linux-amd64.sh.
python3 - "$LOCK" "$ANDROID_LIB64" "$DEST/rootfs/system/lib64" <<'PY'
import json, shutil, sys
from pathlib import Path
lock = json.loads(Path(sys.argv[1]).read_text())
src = Path(sys.argv[2])
dst = Path(sys.argv[3])
for item in lock["libraries"]:
    shutil.copy2(src / item["name"], dst / item["name"])
PY
for stub in libandroid.so libOpenSLES.so libdl.so; do
  install -m 755 "$BUILD_RUNTIME/rootfs/system/lib64/$stub" "$DEST/rootfs/system/lib64/$stub"
done

notices=0
for f in \
  "$SRC_ROOT/third_party/LICENSE.Adam" \
  "$SRC_ROOT/third_party/THIRD_PARTY.md" \
  "$SRC_ROOT/third_party/dobby/LICENSE" \
  "$SRC_ROOT/third_party/libhybris-win/LICENSE.Apache2" \
  "$SRC_ROOT/third_party/libhybris-win/LICENSE.BSD-2" \
  "$SRC_ROOT/third_party/libhybris-win/LICENSE.BSD-3" \
  "$SRC_ROOT/third_party/libhybris-win/LICENSE.BSD-4" \
  "$SRC_ROOT/third_party/libhybris-win/LICENSE.GPL3" \
  "$SRC_ROOT/third_party/libhybris-win/LICENSE.ISC" \
  "$SRC_ROOT/third_party/libhybris-win/LICENSE.LGPLv21" \
  "$SRC_ROOT/third_party/libhybris-win/LICENSE.MIT"; do
  if [ -f "$f" ]; then
    cp -f "$f" "$DEST/notices/$(basename "$f")"
    notices=$((notices + 1))
  fi
done
[ "$notices" -ge 3 ] || { echo "expected third-party notices, copied $notices" >&2; exit 2; }
cp -f "$SRC_ROOT/third_party/dobby/VERSION.native-lite" "$DEST/notices/Dobby.VERSION.native-lite" 2>/dev/null || true
cp -f "$LOCK" "$DEST/notices/runtime-lock.json"

python3 - "$LOCK" "$DEST/notices/PINS.txt" <<'PY'
import json, sys
from pathlib import Path
lock = json.loads(Path(sys.argv[1]).read_text())
repo = lock.get("sourceRepo", "AMDL-Web/wrapper")
commit = lock["sourceCommit"]
Path(sys.argv[2]).write_text(
    f"Android x86_64 runtime pins: https://github.com/{repo} @ {commit}\n"
    f"Locked libraries ({len(lock['libraries'])}): see runtime-lock.json\n"
    "Host stubs (libandroid.so, libOpenSLES.so, libdl.so): built from third_party/adam-drm/stubs/\n"
    "The Android Apple libraries are proprietary runtime dependencies and are not\n"
    "covered by the open-source MIT/Apache-2.0/LGPL-2.1 notices.\n"
)
PY

COMMIT=$(git -C "$REPO_ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown)
LIB_COUNT=$(python3 -c 'import json,sys;print(len(json.load(open(sys.argv[1]))["libraries"]))' "$LOCK")
{
  echo "native-lite Linux x86_64"
  echo "commit:  $COMMIT"
  echo "built:   $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "arch:    $(uname -m) (package targets x86_64)"
  echo "runtime: $LIB_COUNT locked Android libraries + 3 host stubs"
} > "$DEST/VERSION.txt"

cat > "$DEST/README.md" <<'README'
# native-lite Linux x86_64

One process per signed-in Apple Music account. It loads Apple's Android x86_64
libraries in-process via libhybris (no VM, chroot, proot, or QEMU), resumes a
copied `0700` session directory, and serves wrapper-lite's HTTP API on loopback.

## Supervisor contract (CLI protocol v2)

```sh
native-lite-server [--runtime-dir DIR] [--base-dir SESSION_DIR] [--host 127.0.0.1] [--port 12340]
native-lite-server [--runtime-dir DIR] --base-dir SESSION_DIR --authenticate
```

- `--runtime-dir` defaults to the directory containing `native-lite-server`.
- `--base-dir` defaults to `data` and must be writable (the guest stores `<base-dir>/mpl_db/`).
- Readiness is `GET /status` returning `{"code":0,"data":{"regions":[...],...}}`.
- In `--authenticate` mode, write `{"username":"...","password":"..."}` to stdin,
  read single-line JSON events (`twoFactorRequired`, `authResult`) from stdout,
  and deliver any 6-digit 2FA code by atomically writing `<base-dir>/2fa.txt`.
- Exit codes: `0` success, `1` auth/runtime failure, `2` CLI/stdin input error,
  `124` auth/2FA (180s) or guest watchdog timeout.

## Endpoints

`GET /status` (`capabilities: {"key":true}`, `keyEpoch`) ·
`GET /token` · `GET /m3u8?adamId=` · `GET /key?adamId=&uri=` ·
`GET /lyrics` · `GET /webplayback` · `POST /license`.

## Verification

Verify all packaged files:

```sh
sha256sum -c SHA256SUMS
```
README

find "$DEST" -type d -exec chmod 755 {} +
find "$DEST" -type f -exec chmod 644 {} +
chmod 755 "$DEST/native-lite-server" "$DEST/libdrm_client.so" "$DEST/libhybris-core.so" "$DEST/hybris-linker/q.so" "$DEST/rootfs/system/lib64/"*.so

( cd "$DEST" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS )
chmod 644 "$DEST/SHA256SUMS"
( cd "$DEST" && sha256sum -c SHA256SUMS >/dev/null )

FILES=$(find "$DEST" -type f | wc -l | tr -d ' ')
SIZE=$(du -sh "$DEST" | cut -f1 | tr -d ' ')
echo "[package] $DEST ($FILES files, $SIZE, notices=$notices)"
echo "[package] verify: ( cd \"$DEST\" && sha256sum -c SHA256SUMS )"
