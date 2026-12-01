#!/usr/bin/env bash
# Assemble a self-contained native-lite Windows package.
#
# Run inside MSYS2 UCRT64 bash after scripts/build-windows-amd64.sh, like this:
#
#   bash scripts/package-windows-amd64.sh \
#     /c/Users/LYJW/native-lite-test/build \
#     /c/Users/LYJW/native-lite-test/runtime \
#     /c/Users/LYJW/native-lite-test/dist
#
# The output directory is standalone: no MSYS2 on PATH, no Visual Studio
# runtime beyond the UCRT that ships with Windows 10/11, runnable from any path
# (including a different drive or a user profile without build tools).
set -euo pipefail

SRC_ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
WORK_ROOT="${1:-$SRC_ROOT/build/windows-amd64}"
RUNTIME_ROOT="${2:-$SRC_ROOT/runtime/windows-amd64}"
OUT_DIR="${3:-$SRC_ROOT/dist/windows-amd64}"
UCRT_BIN="${UCRT_BIN:-/ucrt64/bin}"

case "$OUT_DIR" in
  *..*) echo "output path must not contain .." >&2; exit 2;;
esac
for required in \
  "$RUNTIME_ROOT/native-lite-server.exe" \
  "$RUNTIME_ROOT/libdrm_client.dll" \
  "$RUNTIME_ROOT/libhybris-core.dll" \
  "$RUNTIME_ROOT/hybris-linker/q.so"; do
  [ -f "$required" ] || { echo "missing build output: $required" >&2; exit 2; }
done
if [ ! -d "$RUNTIME_ROOT/rootfs/system/lib64" ]; then
  echo "missing Android library set: $RUNTIME_ROOT/rootfs/system/lib64" >&2
  echo "these are runtime inputs copied from wrapper/rootfs, not build outputs" >&2
  exit 2
fi

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR/hybris-linker" "$OUT_DIR/rootfs/system/lib64" "$OUT_DIR/notices"

# Host executables and the two host DLLs. With NATIVE_PACKAGE_RUNTIME_ONLY=1,
# ship only native-lite-server.exe so consumer downloads stay slim.
if [ "${NATIVE_PACKAGE_RUNTIME_ONLY:-0}" = "1" ]; then
  cp -f "$RUNTIME_ROOT/native-lite-server.exe" "$OUT_DIR/native-lite-server.exe"
else
  mkdir -p "$OUT_DIR/tools"
  for exe in native-lite-server.exe native-helper.exe key-capture-harness.exe \
             m3u8-url-harness.exe decrypt-sample-harness.exe auth-fake-sdk-tests.exe \
             abort-recovery-tests.exe; do
    [ -f "$RUNTIME_ROOT/$exe" ] && cp -f "$RUNTIME_ROOT/$exe" "$OUT_DIR/$exe" || true
  done
fi
cp -f "$RUNTIME_ROOT/libdrm_client.dll" "$RUNTIME_ROOT/libhybris-core.dll" "$OUT_DIR/"
cp -f "$RUNTIME_ROOT/hybris-linker/q.so" "$OUT_DIR/hybris-linker/q.so"

# MinGW runtime DLLs.  libdrm_client.dll and the server are linked against
# libstdc++/libgcc/winpthread; copying them next to the executables is what makes
# the package independent of MSYS2's PATH.
for dll in libstdc++-6.dll libgcc_s_seh-1.dll libwinpthread-1.dll; do
  src="$UCRT_BIN/$dll"
  [ -f "$src" ] || { echo "missing runtime DLL: $src" >&2; exit 2; }
  cp -f "$src" "$OUT_DIR/$dll"
done

# Android libraries: inputs, copied verbatim (generating libdl.so stub if missing).
shopt -s nullglob
android_libs=("$RUNTIME_ROOT/rootfs/system/lib64"/*.so)
[ ${#android_libs[@]} -gt 0 ] || { echo "no Android .so files to package" >&2; exit 2; }
cp -f "${android_libs[@]}" "$OUT_DIR/rootfs/system/lib64/"
if [ ! -f "$OUT_DIR/rootfs/system/lib64/libdl.so" ] && command -v python3 >/dev/null 2>&1; then
  python3 "$SRC_ROOT/scripts/make-libdl-stub.py" "$OUT_DIR/rootfs/system/lib64/libdl.so"
fi
if [ -d "$RUNTIME_ROOT/rootfs/data" ]; then
  mkdir -p "$OUT_DIR/rootfs/data"
  cp -a "$RUNTIME_ROOT/rootfs/data/." "$OUT_DIR/rootfs/data/" 2>/dev/null || true
fi

# Notices.  Shipping third-party binaries without them is not acceptable, so a
# package without the license files fails rather than silently dropping them.
notices=0
for f in "$SRC_ROOT/third_party/LICENSE.Adam" \
         "$SRC_ROOT/third_party/THIRD_PARTY.md" \
         "$SRC_ROOT/third_party/dobby/LICENSE" \
         "$SRC_ROOT/third_party/libhybris-win/LICENSE.Apache2" \
         "$SRC_ROOT/third_party/libhybris-win/LICENSE.BSD-2" \
         "$SRC_ROOT/third_party/libhybris-win/LICENSE.BSD-3" \
         "$SRC_ROOT/third_party/libhybris-win/LICENSE.BSD-4" \
         "$SRC_ROOT/third_party/libhybris-win/LICENSE.ISC" \
         "$SRC_ROOT/third_party/libhybris-win/LICENSE.LGPLv21" \
         "$SRC_ROOT/third_party/libhybris-win/LICENSE.MIT"; do
  if [ -f "$f" ]; then
    cp -f "$f" "$OUT_DIR/notices/$(basename "$f")"
    notices=$((notices + 1))
  fi
done
[ "$notices" -ge 3 ] || { echo "expected at least three third-party notices, copied $notices" >&2; exit 2; }
cp -f "$SRC_ROOT/third_party/dobby/VERSION.native-lite" "$OUT_DIR/notices/Dobby.VERSION.native-lite" 2>/dev/null || true

# The server's own usage text and a supervisor-facing readme.
cp -f "$SRC_ROOT/scripts/PACKAGE-README.md" "$OUT_DIR/README.md"
printf '%s\n' \
  "native-lite Windows x64 package" \
  "built: $(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  "source: windows/ (this repository)" > "$OUT_DIR/VERSION.txt"

# Checksums make a transfer verifiable; a truncated Android .so otherwise only
# shows up as a confusing SIGSEGV three minutes into startup.
(
  cd "$OUT_DIR"
  find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS
)

bytes=$(du -sb "$OUT_DIR" | awk '{print $1}')
files=$(find "$OUT_DIR" -type f | wc -l)
echo "[package] $OUT_DIR: $files files, $bytes bytes"
echo "[package] executables: $(ls "$OUT_DIR"/*.exe | wc -l), android libs: ${#android_libs[@]}, notices: $notices"
