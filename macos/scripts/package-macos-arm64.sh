#!/bin/bash
# Assemble a self-contained macOS arm64 native-lite package.
#
#   macos/scripts/package-macos-arm64.sh <build-dir> <runtime-dir> <output-dir>
#
# <build-dir>    directory that contains the built `core-loader`
# <runtime-dir>  Android arm64 runtime directory (wrapper-main + the 22 locked
#                .so files); pass `download` to fetch the pinned artifacts into
#                <output-dir>/.runtime-download first
# <output-dir>   where `native-lite-macos-arm64/` is written (may contain spaces)
#
# The package is:
#
#   native-lite-server            the supervised process (ad-hoc signed)
#   runtime/                      Android arm64 libraries (Apple's, pinned)
#   notices/                      licences, pins, provenance
#   README.md                     supervisor contract
#   VERSION.txt  SHA256SUMS
#
# It never includes an account session, tokens, ADI state or key material.
set -euo pipefail

if [ "$#" -ne 3 ]; then
  echo "usage: $0 <build-dir> <runtime-dir|download> <output-dir>" >&2
  exit 2
fi

BUILD_DIR=$(cd "$1" && pwd)
RUNTIME_ARG=$2
OUT_ROOT=$3
REPO_ROOT=$(cd "$(dirname "$0")/../.." && pwd)
SHARED_TP="$REPO_ROOT/third_party"
INKCITRUS="$REPO_ROOT/macos/inkcitrus"
LOCK="$INKCITRUS/native/macos/runtime-lock.json"
PKG_NAME=native-lite-macos-arm64
DEST="$OUT_ROOT/$PKG_NAME"

[ -f "$BUILD_DIR/core-loader" ] || { echo "missing $BUILD_DIR/core-loader" >&2; exit 1; }
[ -f "$LOCK" ] || { echo "missing $LOCK" >&2; exit 1; }

mkdir -p "$OUT_ROOT"
if [ "$RUNTIME_ARG" = "download" ]; then
  RUNTIME_DIR="$OUT_ROOT/.runtime-download"
  mkdir -p "$RUNTIME_DIR"
  echo "[package] fetching pinned Android arm64 runtime into $RUNTIME_DIR"
  python3 - "$LOCK" "$RUNTIME_DIR" <<'PY'
import concurrent.futures, hashlib, io, json, sys, urllib.request, zipfile
from pathlib import Path
lock = json.loads(Path(sys.argv[1]).read_text())
runtime = Path(sys.argv[2]); runtime.mkdir(parents=True, exist_ok=True)
BASE = 'https://raw.githubusercontent.com/WorldObservationLog/wrapper/'
def fetch(url):
    with urllib.request.urlopen(url, timeout=120) as r:
        data = r.read(70 * 1024 * 1024 + 1)
    if len(data) > 70 * 1024 * 1024:
        raise SystemExit('oversized download: ' + url)
    return data
def library(item):
    path = runtime / item['name']
    if path.exists() and hashlib.sha256(path.read_bytes()).hexdigest() == item['sha256']:
        return
    data = fetch(BASE + lock['sourceCommit'] + '/rootfs/system/lib64/' + item['name'])
    if hashlib.sha256(data).hexdigest() != item['sha256']:
        raise SystemExit('checksum mismatch: ' + item['name'])
    path.write_bytes(data)
with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
    list(pool.map(library, lock['libraries']))
wrapper = runtime / 'wrapper-main'
if not wrapper.exists() or hashlib.sha256(wrapper.read_bytes()).hexdigest() != lock['wrapper']['sha256']:
    with zipfile.ZipFile(io.BytesIO(fetch(lock['wrapper']['source']))) as archive:
        names = [n for n in archive.namelist() if n == 'main' or n.endswith('/main')]
        if len(names) != 1:
            raise SystemExit('wrapper archive layout changed')
        data = archive.read(names[0])
    if hashlib.sha256(data).hexdigest() != lock['wrapper']['sha256']:
        raise SystemExit('wrapper-main checksum mismatch')
    wrapper.write_bytes(data)
print('[package] runtime downloads verified')
PY
else
  RUNTIME_DIR=$(cd "$RUNTIME_ARG" && pwd)
fi

echo "[package] verifying runtime against runtime-lock.json"
python3 - "$LOCK" "$RUNTIME_DIR" <<'PY'
import hashlib, json, sys
from pathlib import Path
lock = json.loads(Path(sys.argv[1]).read_text())
runtime = Path(sys.argv[2])
missing, bad = [], []
for item in lock['libraries']:
    path = runtime / item['name']
    if not path.exists():
        missing.append(item['name']); continue
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if digest != item['sha256']:
        bad.append(item['name'])
wrapper = runtime / 'wrapper-main'
if not wrapper.exists() or hashlib.sha256(wrapper.read_bytes()).hexdigest() != lock['wrapper']['sha256']:
    bad.append('wrapper-main')
if missing or bad:
    raise SystemExit('runtime mismatch; missing=%s bad=%s' % (missing, bad))
print('[package] %d locked libraries + wrapper-main verified' % len(lock['libraries']))
PY

# The package must not depend on Homebrew or a developer toolchain at runtime.
echo "[package] checking host library dependencies"
if otool -L "$BUILD_DIR/core-loader" | grep -Eq '/(opt/homebrew|usr/local)/'; then
  echo "core-loader references a Homebrew/developer path:" >&2
  otool -L "$BUILD_DIR/core-loader" >&2
  exit 1
fi

rm -rf "$DEST"
mkdir -p "$DEST/runtime" "$DEST/certs" "$DEST/notices"

cp "$SHARED_TP/certs/cacert.pem" "$DEST/certs/cacert.pem"

cp "$BUILD_DIR/core-loader" "$DEST/native-lite-server"
chmod 755 "$DEST/native-lite-server"
codesign --force --sign - --timestamp=none "$DEST/native-lite-server" >/dev/null
codesign --verify --strict "$DEST/native-lite-server"

for file in "$RUNTIME_DIR"/*; do
  [ -f "$file" ] || continue
  cp "$file" "$DEST/runtime/"
done

# Notices: project licence, third-party provenance, upstream pins and the
# runtime checksum lock.  Apple's runtime libraries are proprietary and are
# only placed here for a local, unredistributed test package.
COMMIT=$(git -C "$REPO_ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown)
FULL_COMMIT=$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo unknown)

cp "$REPO_ROOT/LICENSE" "$DEST/notices/LICENSE"
cp "$INKCITRUS/LICENSE" "$DEST/notices/LICENSE.InkCitrus"
cp "$SHARED_TP/THIRD_PARTY.md" "$DEST/notices/THIRD_PARTY.md"
cp "$SHARED_TP/LICENSE.cJSON" "$DEST/notices/LICENSE.cJSON"
cp "$SHARED_TP/LICENSE.cpp-httplib" "$DEST/notices/LICENSE.cpp-httplib"
cp "$SHARED_TP/LICENSE.MPL-2.0" "$DEST/notices/LICENSE.MPL-2.0"
for dep in android-linker android-libc-shim mc-logger mc-epoll-shim mc-elf-header; do
  for cand in LICENSE LICENSE.txt LICENSE.md COPYING; do
    if [ -f "$INKCITRUS/native/$dep/$cand" ]; then
      cp "$INKCITRUS/native/$dep/$cand" "$DEST/notices/LICENSE.$dep"
      break
    fi
  done
done
cp "$INKCITRUS/native/macos/dependencies-lock.json" "$DEST/notices/dependencies-lock.json"
cp "$LOCK" "$DEST/notices/runtime-lock.json"
{
  echo "Source repository: https://github.com/AMDL-Web/native-lite @ $FULL_COMMIT"
  echo
  echo "Source pins (build-time checkouts, not shipped as sources):"
  python3 - "$INKCITRUS/native/macos/dependencies-lock.json" <<'PY'
import json, sys
for name, item in json.load(open(sys.argv[1])).items():
    print("  %-20s https://github.com/%s @ %s" % (name, item['repository'], item['revision']))
PY
  echo
  echo "Runtime pins: see runtime-lock.json (world-observation-log wrapper rootfs)."
  echo "The Android arm64 Apple libraries are proprietary and are NOT licensed for"
  echo "redistribution by this project; this package is for local testing only."
} > "$DEST/notices/PINS.txt"

{
  echo "native-lite macOS arm64"
  echo "commit:  $COMMIT"
  echo "built:   $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "arch:    $(uname -m) (package targets arm64)"
  echo "runtime: $(python3 -c 'import json,sys;print(len(json.load(open(sys.argv[1]))["libraries"]))' "$LOCK") locked Android libraries + wrapper-main"
} > "$DEST/VERSION.txt"

cat > "$DEST/README.md" <<'README'
# native-lite macOS arm64

One process per signed-in Apple Music account. It loads Apple's Android arm64
libraries into this host process (no VM, chroot or QEMU), resumes a copied
session directory, and serves wrapper-lite's HTTP API on loopback.

## Supervisor contract (CLI protocol v2)

```
native-lite-server [--runtime-dir ROOT] [--base-dir SESSION] [--host 127.0.0.1] [--port 12340] [--cors]
native-lite-server [--runtime-dir ROOT] [--base-dir SESSION] --login
native-lite-server [--runtime-dir ROOT] --base-dir SESSION --authenticate
```

- `--runtime-dir` defaults to the directory containing `native-lite-server`.
  macOS automatically loads the pinned Android arm64 libraries from `<runtime-dir>/runtime`.
- `--base-dir` defaults to `data` and must be writable.
- **Readiness is `GET /status` on the port returning `{"code":0}`, not process
  start.** Startup loads ~22 guest images and resumes the session.
- **Interactive sign-in (`--login`)** prompts for Apple ID, hidden password (never
  accepted in `argv`), and 6-digit 2FA code directly in the same terminal window.
- **Machine sign-in (`--authenticate`)** reads one JSON line `{"username":"...","password":"..."}`
  from stdin, emits single-line JSON events (`twoFactorRequired`, `authResult`) on stdout,
  and reads any 6-digit 2FA code from `<base-dir>/2fa.txt` (deleting it immediately after read).
- **Exit codes**: `0` success, `1` auth/runtime failure, `2` invalid CLI args or login/stdin input,
  `124` auth/2FA (180s) or startup/guest watchdog timeout. In service mode, treat `124` as
  "restart the account process", not a crash to page on.
- Only one live process per account. A second process on the same session makes
  Apple answer with a credential re-prompt (seen as `/m3u8` 404s).
- Bind is loopback-only; wrapper-manager stays responsible for any externally
  visible port and API-key enforcement.

## Endpoints

`GET /status` (`capabilities: {"key":true}`, `keyEpoch`) · `GET /token` ·
`GET /m3u8?adamId=` · `GET /key?adamId=&uri=` ·
`GET /lyrics?adamId=&language=&syllable=&script=` ·
`GET /webplayback?adamId=` · `POST /license`.

`/key` serves the arm64 lifted white-box template consumed by
`amcore-go/fairplay`. See `docs/native-backend.md` in the repository.

## Environment

| variable | default | meaning |
| --- | --- | --- |
| `NATIVE_STARTUP_TIMEOUT_MS` | 120000 | startup deadline before exit 124 |
| `NATIVE_AUTH_TIMEOUT_MS` | 240000 | overall `--authenticate` deadline before exit 124 |
| `NATIVE_GUEST_M3U8_TIMEOUT_MS` | 30000 | playlist guest-call deadline |
| `NATIVE_GUEST_KEY_TIMEOUT_MS` | 30000 | `/key` guest-call deadline |
| `NATIVE_GUEST_MAX_THREADS` | 256 | live guest thread cap (EAGAIN above) |
| `NATIVE_STATS_INTERVAL_MS` | 60000 | `[stats]`/`[threads]` log interval |
| `NATIVE_KD_LRU` | 16 | cached key-lane bound (prefetch lane is not cached) |

Deadlines are clamped to 1 s..300 s. `[stats]` lines report `rss_kb`,
`threads`, `key_ctx`, `kd_epoch`, `prefetch`; `[threads]` lines report guest
thread `total/live/peak/refused`. Nothing account-specific is logged.

## Session directory

A private `0700` copy of a signed-in wrapper-lite instance: the instance root
files, `mpl_db/*.sqlitedb*` copied both in place and flattened into the root,
and `ANDROID_ID` also copied to `device-id`. Device identity must be
`Music/5.0.2/Android/10/Pixel 8/7663314` plus that Android ID. The live app's
session is never used directly.

## Contents

`native-lite-server`, `runtime/` (22 locked Android libraries + `wrapper-main`),
`notices/` (licences, source/runtime pins, provenance), `VERSION.txt`,
`SHA256SUMS`. Verify with `shasum -a 256 -c SHA256SUMS`.
README

( cd "$DEST" && find . -type f ! -name SHA256SUMS -print0 | sort -z | \
    xargs -0 shasum -a 256 > SHA256SUMS )

FILES=$(find "$DEST" -type f | wc -l | tr -d ' ')
SIZE=$(du -sh "$DEST" | cut -f1 | tr -d ' ')
echo "[package] $DEST ($FILES files, $SIZE)"
echo "[package] verify: ( cd \"$DEST\" && shasum -a 256 -c SHA256SUMS )"
