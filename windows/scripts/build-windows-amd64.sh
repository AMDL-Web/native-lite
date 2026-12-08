#!/usr/bin/env bash
# Build the native Windows x86_64 Android-library loader, harnesses and server.
# Intended to run inside MSYS2 bash with /ucrt64/bin ahead of /usr/bin in PATH.
# All source, object and runtime output paths are caller-selected.  Android ELF
# stub libraries are not built here: MSYS2 GCC emits PE, while these must be ELF;
# build them once under WSL/Linux gcc into runtime/rootfs/system/lib64.
set -euo pipefail

SRC_ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
REPO_ROOT="$(cd "$SRC_ROOT/.." && pwd)"
SHARED_TP="$REPO_ROOT/third_party"
WORK_ROOT="${1:-$SRC_ROOT/build/windows-amd64}"
RUNTIME_ROOT="${2:-$SRC_ROOT/runtime/windows-amd64}"

case "$WORK_ROOT/$RUNTIME_ROOT" in
  *..*) echo "work/runtime paths must not contain .." >&2; exit 2;;
esac

mkdir -p "$WORK_ROOT" "$RUNTIME_ROOT/hybris-linker" "$RUNTIME_ROOT/rootfs/system/lib64" "$RUNTIME_ROOT/certs"
cp -f "$SHARED_TP/certs/cacert.pem" "$RUNTIME_ROOT/certs/cacert.pem"
WORK_ROOT="$(cd "$WORK_ROOT" && pwd)"
RUNTIME_ROOT="$(cd "$RUNTIME_ROOT" && pwd)"
HYBRIS_BUILD="$WORK_ROOT/hybris"
LINKER_BUILD="$WORK_ROOT/hybris-linker"
mkdir -p "$LINKER_BUILD"

export PATH="/ucrt64/bin:/usr/bin:$PATH"
for tool in gcc g++ make cmake sed awk; do
  command -v "$tool" >/dev/null 2>&1 || { echo "missing required tool: $tool" >&2; exit 2; }
done

printf '[build] source:  %s\n' "$SRC_ROOT"
printf '[build] work:    %s\n' "$WORK_ROOT"
printf '[build] runtime: %s\n' "$RUNTIME_ROOT"

# Instantiate the upstream validation script inside WORK_ROOT so the vendored
# source tree stays clean.  Redirect hard-coded /tmp outputs into the
# caller-owned work directory and remove the optional Android-NDK fixture test
# block: it is not needed for the real Apple-library runtime and the NDK is not
# part of this user-level toolchain.
HYBRIS_SRC="$SHARED_TP/libhybris-win"
INSTANTIATED="$WORK_ROOT/build-native-lite-instantiated.sh"
cp "$HYBRIS_SRC/build-and-test-x86_64.sh" "$INSTANTIATED"
sed -i \
  -e "s|^ROOT=.*|ROOT=\"$HYBRIS_SRC\"|" \
  -e "s|BUILD=\"/tmp/hybris-x86_64-build\"|BUILD=\"$HYBRIS_BUILD\"|" \
  -e "s|/tmp/hybris-linker|$LINKER_BUILD|g" \
  "$INSTANTIATED"
# Disable only the optional Android-NDK fixture block.  The same TARGET_TRIPLE
# condition is also used earlier to add the Windows ELF-host objects to Q_SRCS;
# replacing the second occurrence keeps those required objects in the build.
awk '
  /^if \[\[ "\$TARGET_TRIPLE" == \*mingw\* \|\| "\$TARGET_TRIPLE" == \*msys\* \]\]; then$/ {
    occurrence++
    if (occurrence == 2) { print "if false; then"; next }
  }
  { print }
' "$INSTANTIATED" > "$INSTANTIATED.tmp"
mv "$INSTANTIATED.tmp" "$INSTANTIATED"
chmod +x "$INSTANTIATED"

# Build q.so and libhybris-core (the output is a PE DLL despite the upstream
# .so filename).  Do not set HYBRIS_ROOTFS here; runtime validation is done by
# native-helper against the real pinned Android libraries.
HYBRIS_LINKER_DIR="$LINKER_BUILD" bash "$INSTANTIATED"
cp -f "$HYBRIS_BUILD/libhybris-core.so" "$RUNTIME_ROOT/libhybris-core.dll"
cp -f "$LINKER_BUILD/q.so" "$RUNTIME_ROOT/hybris-linker/q.so"

# Build host Dobby for the R1 instruction-level key-template capture.  CMake
# reads system/processor before project(), so pass both explicitly.  Newer
# CMake accepts this old project only with the compatibility floor below.
DOBBY_BUILD="$WORK_ROOT/dobby"
cmake -S "$SHARED_TP/dobby" -B "$DOBBY_BUILD" \
  -G "Unix Makefiles" \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_SYSTEM_NAME=Windows -DCMAKE_SYSTEM_PROCESSOR=x86_64 \
  -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
  -DCMAKE_C_COMPILER=gcc -DCMAKE_CXX_COMPILER=g++ \
  -DDOBBY_GENERATE_SHARED=OFF -DDOBBY_DEBUG=OFF
cmake --build "$DOBBY_BUILD" -j 8

find_dobby_lib() {
  local name="$1"
  find "$DOBBY_BUILD" -type f \( -name "$name.a" -o -name "lib$name.a" \) | head -1
}
DOBBY_LIBS=(
  "$(find_dobby_lib dobby)"
  "$(find_dobby_lib symbol_resolver)"
  "$(find_dobby_lib xnucxx)"
  "$(find_dobby_lib logging)"
  "$(find_dobby_lib misc_helper)"
)
for lib in "${DOBBY_LIBS[@]}"; do
  [ -n "$lib" ] && [ -f "$lib" ] || { echo "missing Dobby static library" >&2; exit 1; }
done

# Build libdrm_client.dll against the external core module.  This mirrors the
# Linux client shape while using MinGW/Windows system libraries.  Keep
# --export-all-symbols: harnesses resolve the flat drm_lib API with
# GetProcAddress.
CLIENT_BUILD="$WORK_ROOT/client"
mkdir -p "$CLIENT_BUILD"
COMMON_FLAGS=(
  -O2 -fPIC -D_WIN32 -DMyRelease -D_GNU_SOURCE -DDRM_LIB_BUILD -DMYGO_EXTERNAL_HYBRIS
  -include sys/time.h
  -I"$SRC_ROOT/third_party/adam-drm"
  -I"$SRC_ROOT/third_party/adam-drm/native"
  -I"$SHARED_TP/dobby/include"
  -I"$SRC_ROOT/native/x64"
)
objects=()
for name in \
  drm_linux.c drm_hybris.c embedded_loader.c \
  native/main.c native/cmdline.c native/hybris_stubs.c native/drm_lib.c \
  native/cJSON.c native/android_shim.c native/main.cpp native/guard.cpp; do
  obj="$CLIENT_BUILD/${name//\//_}.o"
  if [[ "$name" == *.cpp ]]; then
    compiler=g++; std=(-std=c++17)
  else
    compiler=gcc; std=(-std=gnu11)
  fi
  extra=()
  if [[ "$name" == native/hybris_stubs.c ]]; then
    extra=(
      -Dandroid_dlopen=aml_android_dlopen
      -Dandroid_dlsym=aml_android_dlsym
      -Dandroid_dlerror=aml_android_dlerror
      -Dandroid_update_LD_LIBRARY_PATH=aml_android_update_LD_LIBRARY_PATH
    )
  fi
  "$compiler" "${COMMON_FLAGS[@]}" "${std[@]}" "${extra[@]}" \
    -c "$SRC_ROOT/third_party/adam-drm/$name" -o "$obj"
  objects+=("$obj")
done
# Resolve the adam-drm objects' pthread references with winpthread before the
# Dobby support archives are scanned.  Dobby's misc-helper archive contains a
# minimal pthread implementation for non-MinGW Windows builds; pulling it here
# both duplicates winpthread and would use the wrong mutex/thread ABI.
g++ -shared -o "$RUNTIME_ROOT/libdrm_client.dll" "${objects[@]}" \
  -lwinpthread \
  "${DOBBY_LIBS[@]}" \
  -Wl,--allow-shlib-undefined -Wl,--export-all-symbols \
  -static -lws2_32 -lwinpthread

# Build the JSON-lines helper, credentialless harnesses and wrapper-compatible
# HTTP server.  The large fully-committed stack is load-bearing: SysV guest
# frames do not emit Windows __chkstk guard probes.
STACK_FLAGS=(-Xlinker --stack -Xlinker 16777216,8388608)
mkdir -p "$WORK_ROOT/helper"
gcc -O2 -c "$SHARED_TP/cJSON.c" -o "$WORK_ROOT/helper/cjson.o"
g++ -O2 -std=c++17 -static -pthread \
  "$SRC_ROOT/native/x64/native_helper.cpp" "$WORK_ROOT/helper/cjson.o" \
  -lws2_32 -lwinpthread "${STACK_FLAGS[@]}" \
  -o "$RUNTIME_ROOT/native-helper.exe"
g++ -O2 -std=c++17 -static -pthread -I"$SRC_ROOT" \
  "$SRC_ROOT/key_capture_harness.cpp" \
  -lws2_32 -lwinpthread "${STACK_FLAGS[@]}" \
  -o "$RUNTIME_ROOT/key-capture-harness.exe"
g++ -O2 -std=c++17 -static -pthread -I"$SRC_ROOT" -I"$SRC_ROOT/native/x64" \
  "$SRC_ROOT/native/x64/auth_fake_sdk_tests.cpp" \
  -o "$RUNTIME_ROOT/auth-fake-sdk-tests.exe"
g++ -O2 -std=c++17 -static -pthread -I"$SRC_ROOT" -I"$SRC_ROOT/native/x64" \
  "$SRC_ROOT/native/x64/abort_recovery_tests.cpp" \
  -lwinpthread \
  -o "$RUNTIME_ROOT/abort-recovery-tests.exe"
g++ -O2 -std=c++17 -Wall -Wextra -Werror -static -pthread \
  "$SRC_ROOT/../common/token_refresh_scheduler_tests.cpp" \
  -lwinpthread \
  -o "$RUNTIME_ROOT/token-refresh-scheduler-tests.exe"
g++ -O2 -std=c++17 -Wall -Wextra -Werror -static -pthread \
  "$SRC_ROOT/../common/cli_v2_tests.cpp" \
  -lwinpthread \
  -o "$RUNTIME_ROOT/cli-v2-tests.exe"
g++ -O2 -std=c++17 -Wall -Wextra -Werror -static \
  "$SRC_ROOT/../common/fairplay_aes_extract_tests.cpp" \
  -o "$RUNTIME_ROOT/fairplay-aes-extract-tests.exe"
g++ -O2 -std=c++17 -Wall -Wextra -Werror -static \
  "$SRC_ROOT/../common/tls_and_vector_tests.cpp" \
  -o "$RUNTIME_ROOT/tls-and-vector-tests.exe"
g++ -O2 -std=c++17 -Wall -Wextra -Werror -static \
  "$SRC_ROOT/../common/wrapper_compat_tests.cpp" \
  -o "$RUNTIME_ROOT/wrapper-compat-tests.exe"
# Guest pthread lifecycle regression test: resolves the shim hooks from
# libhybris-core.dll and asserts detached/joined/unreaped-thread churn does
# not grow the process handle count (docs/windows.md section 7 leak).
gcc -O1 -static \
  "$SHARED_TP/libhybris-win/recovery/tests/thread_lifecycle_smoke.c" \
  -o "$RUNTIME_ROOT/thread-lifecycle-smoke.exe"
# Credentialless real-Android-.so smoke test: loads the full pinned Android
# runtime stack via libdrm_client.dll and exercises real libdispatch + bionic
# libc.so TLS destructor sweeps on exiting guest threads.
gcc -O1 -static \
  "$SHARED_TP/libhybris-win/recovery/tests/guest_runtime_smoke.c" \
  "${STACK_FLAGS[@]}" \
  -o "$RUNTIME_ROOT/guest-runtime-smoke.exe"
g++ -O2 -std=c++17 -static -pthread -I"$SRC_ROOT" \
  "$SRC_ROOT/decrypt_sample_harness.cpp" \
  -lws2_32 -lwinpthread "${STACK_FLAGS[@]}" \
  -o "$RUNTIME_ROOT/decrypt-sample-harness.exe"
g++ -O2 -std=c++17 -static -pthread \
  "$SRC_ROOT/m3u8_url_harness.cpp" \
  -lws2_32 -lwinpthread "${STACK_FLAGS[@]}" \
  -o "$RUNTIME_ROOT/m3u8-url-harness.exe"
g++ -O2 -std=c++17 -static -pthread -I"$SRC_ROOT" -I"$SHARED_TP" \
  "$SRC_ROOT/native_lite_server.cpp" "$SRC_ROOT/native_apple_api.cpp" \
  "$WORK_ROOT/helper/cjson.o" \
  -lwinhttp -lws2_32 -lwinpthread "${STACK_FLAGS[@]}" \
  -o "$RUNTIME_ROOT/native-lite-server.exe"

echo "[build] complete"
ls -l "$RUNTIME_ROOT/auth-fake-sdk-tests.exe" \
      "$RUNTIME_ROOT/abort-recovery-tests.exe" \
      "$RUNTIME_ROOT/libhybris-core.dll" \
      "$RUNTIME_ROOT/hybris-linker/q.so" \
      "$RUNTIME_ROOT/libdrm_client.dll" \
      "$RUNTIME_ROOT/native-helper.exe" \
      "$RUNTIME_ROOT/native-lite-server.exe"
