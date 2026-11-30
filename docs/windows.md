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

## Phase 2 — goal 2: robustness (watchdogs, guest threads, TLS coverage)

### Watchdogs around every guest call

Every guest entry point that can block on Apple's runtime (session init,
`/m3u8`, `/key`, `/decrypt-sample`) runs on a bounded worker and the HTTP thread
waits with a deadline. Defaults are 90 s (init), 30 s (m3u8), 45 s (key,
decrypt) and can be overridden per operation with
`NATIVE_GUEST_INIT_TIMEOUT_MS`, `NATIVE_GUEST_M3U8_TIMEOUT_MS`,
`NATIVE_GUEST_KEY_TIMEOUT_MS`, `NATIVE_GUEST_DECRYPT_TIMEOUT_MS`.

A timeout answers `503 {"code":503,"msg":"<operation> timed out"}` and schedules
process recovery: 2 s later the process exits with status 124 so the supervisor
restarts it. Exiting is deliberate — a stuck guest call holds Apple's
non-reentrant runtime state and a live guest thread, and dropping the process is
the only safe way to abandon it.

Verified with a deliberately tiny budget (`NATIVE_GUEST_KEY_TIMEOUT_MS=1000`):

```text
ready=True exited=False
key_http=503
exited_after_timeout=True
[ERROR] guest call timed out: key (1000 ms)
[ERROR] guest call timeout in key; exiting for supervisor restart
```

The abandoned worker keeps running and its exception surfaces as
`SVError: Invalid CKC` in the log; that is expected, and the exit 2 s later
reclaims it.

### Guest thread creation is bounded

`_bionic_pthread_create` in the hook table is the single place a guest thread
turns into a Win32 thread (`winpthread`). It now counts live/peak/total and
refuses new threads past `NATIVE_GUEST_MAX_THREADS` (default 256, clamped
8..4096) with `EAGAIN`, logging the refusal, instead of letting a retry loop
exhaust the process. Every 128th creation logs the steady state, and the server
logs `[stats] rss_kb=… threads=… handles=… key_ctx=… kd_epoch=…` every 60 s
(`NATIVE_STATS_INTERVAL_MS`).

Observed at idle after startup: `threads=18` (17 guest + httplib/stats),
handles ≈ 4.7 k, RSS ≈ 237 MB.

### Guest-TLS rewriter coverage on the M4 path

The startup log previously carried ~283 unqualified `skipping opaque FS-prefix`
lines. The rewriter now:

- tags every decision with the module basename and counts it;
- classifies a skipped `0x64` by whether the bytes after it encode an
  *absolute* `seg:[disp32]` memory operand (`ModRM mod=00 r/m=100`, SIB
  `base=101`). That encoding is the only one Android static/initial-exec TLS
  uses, so an unhandled opcode form in that shape is reported as
  `UNHANDLED absolute fs: access` instead of being silently left alone;
- prints one summary per module instead of hundreds of lines.

Full startup result while loading all 21 guest images (the M4 path):

```text
rewritten total 51575
benign total      283
data-resync total   0
unhandled-absolute  0   (in every module)
```

Sample of the benign sites, checked by hand against the ELF on disk
(`libCoreFP.so` vaddr = 0x2a2000 + offset):

```text
libCoreFP.so        0x19f7f  64 0e b9 e2 71   after "jmp *%rdx": obfuscated junk, 0x0e is not a valid 64-bit opcode
libCoreFP.so        0x2472a  64 5e 6e 8b 85   decorative 0x64 in front of "pop rsi" in a jump-table blob
libmediaplatform.so 0x2e4f9  64 0f 85 7d 03   decorative prefix on a near jcc (no memory operand)
libCoreLSKD.so      ...      51 sites         same classes: decorative prefix on register/branch forms and embedded data
```

`data-resync = 0` means the linear sweep never lost instruction sync inside an
executable section, so a genuine `seg:[disp32]` access in a handled opcode form
(`mov/movsxd/and/add/x87` with `fs:`) could not have been missed; and
`unhandled-absolute = 0` means no such access exists in a form the rewriter does
not patch. Conclusion: TLS coverage is complete for everything M4 executes, and
the 283 leftovers are obfuscation artefacts and embedded data, not missed TLS.

The separate Linux hypothesis (the FS-rewriter as the cause of the
`URLRequest::run` hang) is untouched by this: the Windows sweep is at
`resync=0` here, which the mechanical Linux port never achieved, so the Linux
stall is *not* explained by the sweep losing sync on the Windows library set.

## Phase 2 — goal 3: in-process login + 2FA with a fake-SDK test hook (M5)

The native login path already lived in the credential callback in
`third_party/adam-drm/native/main.c` (HSA2 code → password + code →
`CredentialsResponse::setResponseType(2)`, cancel on no code). What was missing
was a way to prove the dangerous part — the answer construction — without
credentials, and a single implementation shared by production and test.

`native/x64/auth_flow.h` now holds it:

- `native_auth_flow_code_ok`: exactly six ASCII digits;
- `native_auth_flow_build`: given the password, whether a sign-in is in progress
  and whether the request advertised HSA2, it produces the exact password to
  submit, the response type (2 = submit, 0 = cancel) and the flags;
- `native_auth_flow_wait_code_file`: the manager-driven path — poll
  `<session>/2fa.txt`, accept the first six digits even with a trailing newline,
  consume the file, reject a malformed paste instead of spinning.

`credentialHandler` now calls `native_auth_flow_build` with a code provider that
keeps the three wrapper modes in order: library callback (Go engine) →
`--code-from-file` (`2fa.txt`, 90 s) → stdin. Nothing about the guest ABI calls
changed; only the decision and the code plumbing moved into the shared header.

`windows/native/x64/auth_fake_sdk_tests.cpp` fakes the storeservices surface the
callback uses (fake `CredentialsRequest::requiresHSA2VerificationCode`, fake
`CredentialsResponse` setters on a bionic-layout string, fake
`handleCredentialsResponse`) and pushes each answer through it, so the asserted
values are the ones the SDK would receive:

```text
{"scenario":"hsa2-code","codeAsked":true,"cancelled":false,"submitted":true,"responseType":2,"passwordShape":true}
{"scenario":"hsa2-timeout","codeAsked":true,"cancelled":true,"submitted":false,"responseType":0,"passwordShape":true}
{"scenario":"hsa2-bad-code","codeAsked":true,"cancelled":true,"submitted":false,"responseType":0,"passwordShape":true}
{"scenario":"hsa2-short-code","codeAsked":true,"cancelled":true,"submitted":false,"responseType":0,"passwordShape":true}
{"scenario":"no-hsa2","codeAsked":false,"cancelled":false,"submitted":false,"responseType":2,"passwordShape":true}
{"scenario":"no-sign-in","codeAsked":false,"cancelled":true,"submitted":false,"responseType":0,"passwordShape":true}
{"fakeSdkAccepted":true,"twoFactorRequested":true,"twoFactorSubmitted":true,"challengeCount":4,"passwordShape":true,"userNameShape":true,"codeFilePath":true,"responseType":2,"scenarios":6,"failures":0}
```

Run it with `runtime/auth-fake-sdk-tests.exe` (exit 0 = pass). No real account is
touched: the manager-facing `native-lite-server.exe --login user:pass
[--code-from-file]` path is unchanged and still the only way to do a real
sign-in, which this phase did not exercise.

## Phase 2 — goal 4: 30-minute soak (M6)

`windows/groundtruth -soak` is the driver: it prepares nine warm key lanes —
two songs (`1720704575`, `535824738`) × ALAC and AAC variants × two media
segments each (segment 1 and a mid-playlist segment, i.e. seeks) — plus the
shared prefetch lane, and then cycles at a light rate: one `/m3u8`, one `/key`
and three `/decrypt-sample` per round. Every decrypted sample is compared
byte-for-byte against pure-Go Temari with the template `/key` returned *in that
round*, so a rotated license cannot make the soak vacuous.

Run (1900 s target, 1500 ms between rounds):

```sh
powershell -File nl-soak.ps1 -Port 12345 -Seconds 1900 \
  -Songs '1720704575,535824738' -Tag m6 -SleepMs 1500
```

Result:

```json
{"soak":"prepared","lanes":9,"laneNames":"1720-alac-s1,1720-alac-s7,1720-aac-s1,
 1720-aac-s7,prefetch,5358-alac-s1,5358-alac-s9,5358-aac-s1,5358-aac-s9"}
{"soak":"summary","iterations":553,"lanes":9,"samples":1659,"mismatches":0,
 "errors":0,"keyCalls":553,"m3u8Calls":553,"lyricsCalls":97,"webCalls":97,
 "catalogMisses":26,"wallSeconds":1910,"maxRequestMs":1717}
SOAK rc=0 wallSeconds=1910.7 alive=True
RSS startKb=252532 endKb=269728 peakKb=348040 threads=17
CPU seconds=139.67 percentOfWall=7.31
[threads] guest total=7680 live=6 peak=9
```

So: **31 min 50 s, 553 rounds, 1659 verified samples, 0 plaintext mismatches, 0
request errors, 0 crashes** (the process was still serving at the end and was
stopped deliberately). Slowest request 1.72 s. Guest thread creation stayed
bounded for the whole run: 6 live / 9 peak while 7680 were created in total.

`catalogMisses=26` are Apple-side 404s for the second song's syllable lyrics and
for its web playback ("item no longer available"): the track is licensed for
playback but not offered for those web endpoints. They are counted separately
from errors on purpose.

### Compared with the macOS numbers (docs/macos.md phase 3)

| | macOS arm64 (45 min) | Windows x64 (32 min) |
| --- | --- | --- |
| startup | 2.69 s | 7.16 s |
| RSS | 85 MB (peak 85.5 MB) | 252 → 270 MB, peak 348 MB |
| CPU | 20.6 s, 0.76 % of wall | 139.7 s, 7.31 % of wall |
| work | 2651 iterations, 21208 samples | 553 iterations, 1659 samples |
| mismatches / crashes | 0 / 0 | 0 / 0 |

Windows is heavier on every axis, for reasons visible in the design rather than
in a leak: a startup that loads ~20 PE-hosted Android images and installs 51 575
TLS stubs, a bionic heap plus libcurl/libicu/libLLVM images resident (~237 MB
before any request), and a per-round cost that includes a `/key` license capture
and an `/m3u8` lease call (`maxRequestMs=1717`). RSS did creep 17 MB over 32 min
while handles grew to ~15 k; worth watching on a multi-day run, but it is not
unbounded over this window (the earlier 200-second runs ended at 260 MB, this one
at 270 MB).

## Phase 2 — goal 5: self-contained package

`windows/scripts/package-windows-amd64.sh` assembles a folder from the build and
runtime trees:

```
native-lite-server.exe          the supervised process
native-helper.exe               diagnostics/resume helper
key-capture-harness.exe m3u8-url-harness.exe decrypt-sample-harness.exe
auth-fake-sdk-tests.exe         research/test executables
libdrm_client.dll libhybris-core.dll
hybris-linker/q.so
libstdc++-6.dll libgcc_s_seh-1.dll libwinpthread-1.dll
rootfs/system/lib64/*.so        99 Android libraries (runtime inputs)
notices/                        10 third-party licence/notice files + Dobby pin
SHA256SUMS VERSION.txt README.md
```

It fails instead of producing a partial package when a build output, a MinGW
runtime DLL, the Android library set, or the notices are missing. 125 files,
142.5 MB.

Verified on a "clean profile" path with spaces and no toolchain on `PATH`:

```powershell
$env:PATH = 'C:\Windows\system32;C:\Windows;C:\Windows\system32\Wbem'   # no MSYS2
# working directory C:\Windows, session outside the package
C:\Users\LYJW\nl-clean-test\payload v1\native-lite-server.exe --serve <session-dir> 12355
```

```text
ready=True exited=False
status code=0 regions=cn
token code=0 tokenLen=244
m3u8 code=0 urlLen=129
rssKb=236392 threads=20
```

The supervisor contract is `native-lite-server.exe --serve <session-dir>
<loopback-port>`: the runtime directory defaults to the executable's own folder,
so no `--runtime-dir` is needed from a package checkout. `README.md` in the
package documents the environment knobs, the endpoint list, the exit-code 124
watchdog convention and the readiness rule (`GET /status`, not process start).

An earlier package test reported `m3u8 code=404`; that run happened while the
soak was also serving the same account, and Apple answered the second session
with a credential re-prompt. Re-running against an idle account gives the clean
numbers above — a reminder that account contention, not the package, is the
first thing to suspect.

## Phase 2 — milestone status and remaining risks

| milestone | state | evidence |
| --- | --- | --- |
| M1 load + init Android libs in a native PE | done | 21 guest images load, `/status` answers |
| M2 resume copied session to RUNNING | done | `[INFO] wrapper state: RUNNING`, region `cn` |
| M3 real x86 `/key` template | done | 161/161 ALAC samples verified with Go Temari (`f5def69`) |
| M4 wrapper-lite HTTP parity | done | `/status` `/token` `/m3u8` `/lyrics` `/webplayback` `/key` `/license` `/decrypt-sample`; decrypt byte-exact on both lanes, license verified end to end |
| M5 login + 2FA | design/test hook done | `auth-fake-sdk-tests.exe` (6 scenarios + code-file path); a real sign-in was not attempted, by design |
| M6 soak | done | 32 min, 553 rounds, 1659 samples, 0 mismatches, 0 crashes |
| packaging | done | self-contained folder verified from a clean profile path |

Risks worth carrying forward:

- **RSS creep.** ~17 MB over 32 minutes with handles at ~15 k. Not a crash and not
  obviously unbounded, but a multi-day run needs a supervisor RSS ceiling and a
  restart policy. The biggest single contributor is the resident guest image set
  (~237 MB before the first request), not the key cache (2–3 contexts live).
- **Prefetch lane ownership.** adamId 0 is intentionally not cached by the LRU;
  it lives in Apple's global prefetch owner, which every `/key` capture resets.
  Any future caching of that lane must respect that reset or it will decrypt
  through a context nobody owns.
- **`/key` performs a license round trip per call.** `maxRequestMs=1717` in the
  soak. A client that re-captures templates for every track pays that cost;
  cache templates on the client side (as amcore-go does) rather than tightening
  the watchdog.
- **Account contention.** One live session per account. A second process on the
  same session makes Apple answer with a credential re-prompt and `/m3u8` 404s
  (seen once here, on a package test that overlapped the soak).
- **Guest runtime teardown.** There is still no clean shutdown: the process
  either exits 124 after a timeout or is killed by the supervisor. That is the
  documented contract, not an oversight.
- `mp4ff` for `windows/groundtruth` must be pinned to a version in the host's
  module cache when the host is offline (`go mod edit -replace
  github.com/Eyevinn/mp4ff=github.com/Eyevinn/mp4ff@v0.61.0` worked on z16 with
  Go 1.26.5 from the module cache).

Test-area hygiene after this phase: the copied session directory, the probe
directory (key templates, status/token bodies, ciphertext/plaintext samples) and
the package test copy were moved to the Windows Recycle Bin; no server process is
left running on z16; WSL-side build scratch was removed.
