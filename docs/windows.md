# native-lite Windows x64 research log

Scope: load the x86_64 Android libraries from `wrapper/rootfs/system/lib64` in a native Windows x64 process on `z16` (Windows 11/NT 10.0.26200, i7-11800H), without WSL/VM/QEMU. WSL is used only for SSH scripting and file transfer. Remote work stays under `C:\Users\LYJW\native-lite-test\` (private test area); no admin-only tooling, firewall, service, or system setting is touched.

## Starting point

- The prior aborted attempt had already prepared `windows/` on the Mac and transferred exact copies to z16, but had not extracted or built the source. I verified rather than re-copying:
  - all 1346 files under `windows/` matched byte-for-byte by SHA-256 between Mac and z16;
  - all 98 Android `.so` files under `runtime/rootfs/system/lib64` matched byte-for-byte by SHA-256 with `~/Developer/wrapper/rootfs/system/lib64`.
- z16 WSL identification: `ssh z16 bash -s` lands in Ubuntu as root on `/mnt/c`; native Windows executables are launched through MSYS2/UCRT64 PE processes, never as WSL ELF processes.
- User-level MSYS2 already existed under `C:\Users\LYJW\native-lite-test\toolchain\msys64`. I added only user-level UCRT64 packages with pacman: `mingw-w64-ucrt-x86_64-cmake` and `mingw-w64-ucrt-x86_64-make` (plus their package dependencies). No admin/UAC/reboot was needed.

## Log

### 2026-11-30 — build-system bring-up

Initial build command shape (run as a native MSYS2 process; WSL only starts it):

```sh
export PATH=/ucrt64/bin:/usr/bin:$PATH
cd /c/Users/LYJW/native-lite-test/src/windows
bash scripts/build-windows-amd64.sh \
  /c/Users/LYJW/native-lite-test/build \
  /c/Users/LYJW/native-lite-test/runtime
```

Findings/fixes:

1. The instantiated libhybris build script accidentally removed the entire Q-linker compilation block. Cause: the awk filter matched the first `TARGET_TRIPLE` condition that adds required Windows ELF-host objects, not only the second optional Android-NDK fixture block. Fixed `windows/scripts/build-windows-amd64.sh` to replace only the second occurrence with `if false; then`.
2. After that fix, `q.so` (PE DLL despite the `.so` name) and `libhybris-core.dll` compiled successfully.
3. MSYS CMake generated `/c/...` include paths. UCRT64 GCC is a native Windows compiler and does not resolve those paths inside response files, causing missing Dobby headers. Installing UCRT64 CMake and putting `/ucrt64/bin` first made it generate native `C:/...` paths; Dobby then compiled.
4. Linking `libdrm_client.dll` initially failed with duplicate pthread symbols. Cause: adam-drm objects have undefined pthread references, and Dobby's `misc-helper` archive contains a minimal Windows pthread implementation. Because `-lwinpthread` appeared after the Dobby archives, the linker pulled Dobby's incompatible pthread implementation first. Fixed the link order so winpthread resolves pthread references before the Dobby support archives are scanned.

Build status at this point: still iterating; no runtime milestone has been claimed yet.

## Linux/macOS constraints carried into the Windows work

- Follow `docs/native-backend.md`: wrapper-lite-compatible endpoints plus `/decrypt-sample`; `/key` may only be exposed if the captured x86 template decrypts real samples byte-for-byte through Go Temari.
- Device identity must be exactly `Music/5.0.2/Android/10/Pixel 8/7663314` plus the copied session's Android ID.
- The copied session is secret, lives only under `C:\Users\LYJW\native-lite-test\session`, is never printed/logged/committed, and will be moved to the Recycle Bin at the end.
- Linux shows that basic loading is not enough: object-layout mistakes become hangs in Android `URLRequest::run`/lease. Every FairPlay/network call needs serialization and eventually a watchdog.
