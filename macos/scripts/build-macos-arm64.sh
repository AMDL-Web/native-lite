#!/usr/bin/env bash
# Build the macOS arm64 native-lite core-loader binary.
#
#   macos/scripts/build-macos-arm64.sh [build-dir]
#
# Fetches pinned open-source build dependencies via bootstrap.py --sources-only
# (never downloads proprietary Apple libraries), configures CMake in Release
# mode for arm64, builds `core-loader`, and verifies it links only against
# macOS system libraries.
set -euo pipefail

REPO_ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)"
INKCITRUS="$REPO_ROOT/macos/inkcitrus"
BUILD_DIR="${1:-$INKCITRUS/build}"

if [ "$(uname -s)" != "Darwin" ] || [ "$(uname -m)" != "arm64" ]; then
  echo "build-macos-arm64.sh requires macOS arm64 (got $(uname -s)/$(uname -m))" >&2
  exit 2
fi

for tool in cmake python3 git otool codesign; do
  command -v "$tool" >/dev/null 2>&1 || { echo "missing required tool: $tool" >&2; exit 2; }
done

mkdir -p "$BUILD_DIR"
BUILD_DIR="$(cd "$BUILD_DIR" && pwd)"

echo "[build-macos] fetching pinned build sources..."
python3 "$INKCITRUS/native/macos/bootstrap.py" --sources-only

echo "[build-macos] configuring & building core-loader in $BUILD_DIR..."
cmake -S "$INKCITRUS/native/macos" -B "$BUILD_DIR" \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_OSX_ARCHITECTURES=arm64 \
  -DCMAKE_OSX_DEPLOYMENT_TARGET=14.0 \
  -DCMAKE_POLICY_VERSION_MINIMUM=3.5
cmake --build "$BUILD_DIR" --target core-loader token-refresh-scheduler-tests cli-v2-tests fairplay-aes-extract-tests tls-and-vector-tests wrapper-compat-tests native-auth-fake-sdk-tests guest-threads-tests crash-probe-guard-tests -j "$(sysctl -n hw.ncpu 2>/dev/null || echo 4)"
"$BUILD_DIR/token-refresh-scheduler-tests"
"$BUILD_DIR/cli-v2-tests"
"$BUILD_DIR/fairplay-aes-extract-tests"
"$BUILD_DIR/tls-and-vector-tests"
"$BUILD_DIR/wrapper-compat-tests"
"$BUILD_DIR/native-auth-fake-sdk-tests"
"$BUILD_DIR/guest-threads-tests"
"$BUILD_DIR/crash-probe-guard-tests"

if [ ! -x "$BUILD_DIR/core-loader" ]; then
  echo "missing built binary: $BUILD_DIR/core-loader" >&2
  exit 1
fi

if otool -L "$BUILD_DIR/core-loader" | grep -Eq '/(opt/homebrew|usr/local)/'; then
  echo "core-loader references a Homebrew/developer path:" >&2
  otool -L "$BUILD_DIR/core-loader" >&2
  exit 1
fi

echo "[build-macos] built $BUILD_DIR/core-loader"
