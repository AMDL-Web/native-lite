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

### 2026-11-30 — runtime M1/M2 achieved

After adding the missing ELF `libdl.so` stub (built once with Linux/WSL GCC from adam-drm's `stubs/libdl.map`; the Android lib64 set does not ship `libdl.so`), the low-level upstream smoke test succeeded in a native Windows PE process:

```text
[init] preload libdl.so: ok
[init] preload libc.so: ok
[init] preload libm.so: ok
[OK] android_dlopen succeeded
[OK] android_dlsym resolved: cos
[OK] cos(0) returned 1
[OK] android_dlclose done
```

`native-helper.exe probe` initially still reported `android_runtime_unavailable` when invoked directly from WSL. This was a host DLL search-path artifact, not an Android-loader failure: `libhybris-core.dll` depends on the UCRT64 C++ runtime DLLs. When launched through MSYS2 with `/ucrt64/bin` in PATH, probe succeeded:

```json
{"event":"runtimeLoaded","androidRuntimeLoaded":true}
```

Running the server binary with verbose stderr showed the full Apple library chain loading without crashing: `libCoreFP.so`, `libstoreservicescore.so`, and `libandroidappmusic.so` all obtained nonzero guest handles. Thus M1 (load + initialization of the Apple libraries in a native Windows process) is reached.

A copy of the signed-in wrapper-lite x86_64 session (23 files, 4,460,201 bytes; contents never printed) was placed under the private test directory. `native-helper.exe --mode resume` then reached RUNNING and verified account tokens:

```json
{"event":"state","state":"RUNNING"}
{"event":"authResult","nativeSignInVerified":true,"accountAccepted":true,"credentialsLogged":false,"stage":"account_tokens"}
{"event":"helperCompleted","nativeOperationCompleted":true,"sessionPersisted":true,"operationStatus":0}
```

Thus M2 is reached with the copied signed-in session. No credentials or tokens were printed.

### 2026-11-30 — /m3u8 and /key M3

The credentialless m3u8 harness initialized the same native session and wrote a signed master HLS URL only to a private file. It printed:

```text
ok url_bytes=129
```

Parsing that master playlist without printing signed URLs showed four variants (`mp4a.40.2`, `alac`, `mp4a.40.2`, `mp4a.40.5`); the ALAC media playlist had 14 segments and two non-secret key URIs. The content key URI used for verification was `skd://itunes.apple.com/p1494587610/c6`.

The first Dobby capture attempt crashed in host `libdrm_client.dll` while trying to read through a small invalid pointer. Disassembly showed the crash in statically linked C++ support code, and the generated Dobby x64 closure bridge explained the root cause: the bridge always passes arguments in SysV registers `rdi`/`rsi`, while MinGW x64 C++ functions expect Windows x64 arguments in `rcx`/`rdx. Linux happens to use the same ABI as the generated bridge; Windows does not.

Fix: added a tiny `sysv_abi` adapter (`closure_bridge_sysv_dispatch`) to Dobby's x64 common bridge. The assembly trampoline still uses `rdi`/`rsi`; the adapter receives those correctly and re-calls the normal Windows-ABI C++ handler. After rebuilding, `/key` capture succeeded:

```text
key capture call ok has_template=1 content_key_len=604
ok has_template=1 json_bytes=55742
```

The captured template was verified with the pure-Go Temari implementation from `amcore-go/fairplay`, using a Linux/amd64 verification binary cross-compiled on the Mac and run only as a verifier in WSL. It fetched the encrypted ALAC init/segment data, decrypted 161 samples from segment 1, and checked sample plausibility:

```text
codec=alac scheme=cbcs key=skd://itunes.apple.com/p1494587610/c6 segment=1 samples=161 plausible=161/161 ivSize=0 cryptSkip=0/0
```

This is the decisive M3 result: the Windows-native Dobby capture is a valid x86 Temari template for real media samples.

### 2026-11-30 — HTTP parity smoke

`native-lite-server.exe` initialized and listened only on loopback. One server process used about 269,772 KiB RSS after initialization. Through the Windows/MSYS curl client on loopback:

```text
/status code=200 bytes=80
/m3u8  code=200 bytes=196
/key   code=200 bytes=55777
```

Response bodies were intentionally not printed because `/m3u8` contains a signed URL and `/key` contains key material. This is partial M4 evidence for those endpoints. `/token`, `/lyrics`, `/webplayback`, `/license`, `/decrypt-sample`, multi-request stability, and wrapperhost integration still need systematic validation.

## Current conclusion

Windows x64 native-lite is viable: the Apple Android x86_64 libraries load in a native Windows process, a copied signed-in session reaches RUNNING, `/m3u8` works, and `/key` capture is cryptographically verified against real samples. The main Windows-specific fixes required so far were the q-linker build selection, Dobby/winpthread link order, `libdl.so` ELF stub, UCRT64 DLL search path, large committed stack, and the Dobby SysV→Windows x64 closure-bridge ABI adapter.

Remaining risks: Android libc initial-exec TLS is still handled by instruction rewriting rather than a complete bionic TLS implementation; guest threads/cancellation need auditing; `/key` performance and long-run stability are unmeasured; HTTP endpoints beyond the smoke tests are unverified; production use should run one account per helper process with serialized guest calls and watchdogs, per `docs/native-backend.md`.

## Phase 2 — 2026-11-30 (goal 1: M4 parity)

Resumed the previous worker's uncommitted tree instead of restarting it. `git diff`
review kept: the `/decrypt-sample` handler and payload, the bounded guest-call
watchdog wrapper, the `--serve` / `--log-level` argument shapes and the FairPlay key
LRU. Two parts were changed during review (below): the LRU now stores the
persistent key next to each context, and an epoch check drops contexts that the
lease-recovery worker reset behind the cache's back.

### Verification harness

`windows/groundtruth/` is a Go harness in the shape of `macos/groundtruth`. It
drives a running server over loopback and checks, in one pass:

- `/status`, `/token` (`musicTokenLen=244`, region `cn`), `/lyrics` (5250 B),
  `/m3u8` (129-byte signed URL), `/webplayback` (138-byte signed URL);
- `/key` for the prefetch lane (`adamId=0`, `skd://itunes.apple.com/P000000000/s1/e1`,
  segment 0) and the content lane (`adamId=1720704575`,
  `skd://itunes.apple.com/p1494587610/c6`, segment 1) — 624/604-byte content key,
  ~54 956 bytes of template;
- `/decrypt-sample` byte-exactness: each ciphertext sample is decrypted twice —
  once by the native runtime through the endpoint, once by pure-Go Temari using
  the template `/key` returned for that same lane — and the aligned prefixes are
  compared. Both lanes: 4/4 and 6/6 samples byte-exact, 0 mismatches, repeat
  requests byte-stable, and the unaligned tail is left untouched by both;
- `/license`: a Widevine L3 challenge from `amcore-go/widevine` is generated from
  the KID in the `/webplayback` playlist, posted to the endpoint, and the returned
  license is verified and parsed with the same session: 717 license bytes,
  `renew=780`, 2 key containers, 1 content key, KID matches the playlist.

Command shape (private work dir, values not printed):

```sh
verifygo-win-nlverify.exe -base http://127.0.0.1:12345 \
  -work 'C:\Users\LYJW\native-lite-test\probes\gt-ok2' -samples 4
# {"check":"decrypt-sample","lane":"prefetch",...,"verified":4,"mismatches":0,...}
# {"check":"decrypt-sample","lane":"track",...,"verified":4,"mismatches":0,...}
# {"check":"license","ok":true,"licenseBytes":717,"renew":780,"keyCount":2,
#  "contentKeys":1,"kidMatches":true}
# {"result":"pass"}
```

The harness needs `amcore-go`; it is not vendored. Build it in the host's Go
environment with `go mod edit -replace github.com/AMDL-Web/amcore-go=<checkout>`
first (the committed `go.mod` carries that placeholder), and pin `mp4ff` to a
version present in the local module cache when the host is offline.

### A first-run false failure worth recording

The first harness run reported `verified=0, mismatches=N` for `/decrypt-sample`
with plausible plaintext on both sides. It was a harness bug: it compared the
decryptor's 9344-byte aligned prefix against a 9354-byte Temari buffer that still
carried the 10-byte unaligned tail. Comparing aligned prefixes (and asserting
Temari leaves the tail alone) makes both lanes byte-exact. A dedicated
`decrypt-sample-harness.exe` (main-thread, one-shot) reproduced the endpoint's
output hash exactly, which is what ruled out a worker-thread or cache problem
before the comparison was fixed.

### FairPlay context ownership

- `drm_lib.c` keeps a bounded LRU keyed by `(adamId, uri)` (`NATIVE_KD_LRU`,
  default 16). Each entry owns the PContext shared_ptr **and** the persistent key
  the context was derived from, matching the macOS `Entry {key, owner, kd}` and
  wrapper-lite holding the key for the duration of a capture.
- Eviction is whole-cache: release the entry owners, call
  `SVFootHillSessionCtrl::resetAllContexts()` (it owns the second reference), then
  release the keys.
- The lease-recovery worker calls `refresh_decrypt_ctx()` without knowing about
  this cache. It bumps `g_decrypt_epoch`; the next request sees the mismatch,
  drops its (now stale) kd pointers without resetting again, and re-opens.
- While `is_recovery_active()` the cache refuses to open a new context, so a
  request does not fight the recovery worker for a license.
- All context open and `NfcRKVnxuKZy04KWbdFu71Ou` decrypt calls stay under the one
  `g_fp_call_mutex`.
