# native-lite Linux x86_64 research log

Scope: load the x86_64 Android libraries from `wrapper/rootfs/system/lib64` in a normal glibc process on `rog-ts` (Arch/Omarchy, x86_64, glibc 2.44), without chroot, user namespaces or proot. Remote work stays under `~/native-lite-test/` (0700). No system packages are installed.

## Starting point

- Vendored InkCitrus/apple-music-native-core x64 components into `linux/third_party/`:
  - `adam-drm` (MIT per `third_party/LICENSE.Adam`): libhybris client, embedded loader, vendored Android-wrapper logic. Notably its `native/main.c` still contains the original 40020 key-server / R1 template capture implementation, but the included `native/dobby.h` is a stub that always fails.
  - `libhybris-win` (mixed licenses; notices retained): Android Q linker/core used for Linux x86_64 validation and Windows portability work.
  - `native/x64/native_helper.cpp`: JSON-lines helper that can self-check, load the Android runtime, resume a session, open kd contexts and decrypt samples.
- Android libraries are runtime inputs copied from `wrapper/rootfs/system/lib64`; they are not committed here.

## Log

### 2026-11-30 — environment reconnaissance

- `ssh rog-ts bash -s` verified: `Linux 7.2.15-1-omarchy x86_64`, user `lyjw`, glibc 2.44, 24 cores, bash.
- The InkCitrus Linux path already has the shape needed for M1/M2: `libhybris-core.so` + `hybris-linker/q.so` load Android ELF libraries; `libdrm_client.so` initializes FairPlay; `native-helper` exposes probe/session/decrypt operations. The missing wrapper-lite piece is the real Dobby-backed `/key` template capture and the cpp-httplib API surface.
