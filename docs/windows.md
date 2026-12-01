# native-lite Windows x64 research log

The entries below describe historical builds. For current HTTP routes see the
[native backend contract](native-backend.md). The sample-decryption HTTP route
was retired in PR #4.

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

- The initial milestone included the former sample endpoint; `/key` may only be exposed if the captured x86 template decrypts real samples byte-for-byte through Go Temari.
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

## Phase 3 — 2026-11-30 (lease rotation: the failure Windows never hit)

Phase 2 ended with a clean 32-minute soak and one open question: the run never
crossed a playback-lease rotation, and the phase-5 Linux work
(`docs/linux.md`, `a3366e2`..`274dc2b`) had just shown what a rotation does to a
native backend — every content-key context goes stale, the guest reports it by
throwing `SVError: Invalid CKC error`, and without a recovery point the process
dies about eleven minutes into a stream.  This phase reproduced that on Windows
and ported the fix.

### 1. The session directory: same argument, a worse accident

Linux's root cause was one argument: a *relative* `base_dir`.  The Linux worker
found `AccountStore::init()` refusing `/session` and the lease then blocking
forever.  Windows passes the directory through `drm_posix_path()`
(`third_party/adam-drm/native/main.c`), which turns `C:\a\b` into `/C:/a/b` and
relies on the libhybris path shim to strip that one slash again
(`_winpath()` in `windows_hook_table.c`).  A relative path survives that
function unchanged — `session` becomes `/session` — and the shim only strips the
slash when a drive letter follows it, so the guest's own file calls then hit a
*drive-rooted* path.

Measured, rather than assumed (`probe6.c`, a two-line MSVCRT probe on z16):

```text
_mkdir("/session-rel2-Probe")                               -> 0     (created C:\session-rel2-Probe)
_mkdir("/C:/Users/LYJW/native-lite-test/session-rel2-Probe") -> -1 EINVAL (needs _winpath to strip the slash)
```

So where Linux failed loudly with `Permission denied` and then blocked, Windows
would have **silently created the account store outside the account directory**,
in `C:\<name>\mpl_db`: wrong place, shared between accounts that use the same
relative name, and outside the 0700-equivalent per-account directory the wrapper
promises.  It never happened in practice only because every launcher so far
passed an absolute path (the package test and `nl-*.ps1` scripts all do).

Fix (`addfc90`):

- `drm_lib_init()` resolves `cfg->base_dir` to an absolute Windows path
  (`base_dir_absolute()` → `_fullpath`), so every entry point — server,
  harnesses, future consumers — hands the guest a path the shim can translate;
- the server resolves `--base-dir` the same way and refuses a directory it
  cannot write, instead of starting into a session with no account store;
- `/status`-adjacent log lines now print the resolved `base_dir`, so a
  misconfigured launcher is visible in the first ten lines of the log.

Verified with a deliberately relative `--base-dir session-rel2` (working
directory = the test root, session copied without `mpl_db`):

```text
[INFO] native-lite ready region=cn (base_dir=C:\Users\LYJW\native-lite-test\session-rel2)
```

and the guest then created the whole account store inside it — `accounts`,
`cookies`, `httpcache`, `kvs` sqlite databases plus their WAL files; the 865 KB
`httpcache.sqlitedb-wal` is the URL bag cache whose absence caused the Linux
self-deadlock.  `/m3u8` and `/key` answered 200 afterwards.

### 2. A stale key context must not kill the process

Phase 2's Windows half of `guard.cpp` was a plain try/catch: it caught host C++
exceptions, which is not what the guest throws.  A guest `SVError` reaches
bionic's libc++ terminate handler, which prints its message and calls
`abort()`; there was no recovery point, so that abort ended the process.

Which mechanism can catch it is not obvious on this port, because the guest
frames have **no Windows unwind information** (libhybris maps the Android ELF
images itself, so there is no PE pdata for them).  `native/x64/abort_recovery_tests.cpp`
decides it with an RWX page standing in for a guest frame — a frame with no
unwind info of its own:

| mechanism | first abort | second abort | why |
| --- | --- | --- | --- |
| MSVCRT `setjmp`/`longjmp` from a `SIGABRT` handler | dies (0xC00000FF) | — | x64 `longjmp` unwinds with `RtlUnwindEx`; it cannot cross a frame without pdata |
| CRT signal handler + `__builtin_longjmp` | recovers | dies (0xC0000409) | the CRT marks a signal "being handled" until its handler *returns*; a second `abort()` skips the handler and takes the fastfail path |
| **hook-table abort hook + `__builtin_longjmp`** (chosen) | recovers | recovers (measured 3×, main + worker thread) | `__builtin_setjmp` saves rbp/rsp/rip and jumps; the hook is stateless |

The chosen mechanism (`b244e88`):

- `windows_hook_table.c` maps the guest's `abort()` to the host and now exposes
  `hybris_set_guest_abort_hook()`; guard.cpp installs one handler per process.
  GCC treats `__builtin_setjmp` as returns-twice, so live values are spilled
  around the jump; it does **not** save XMM6-15 (callee-saved in the Windows
  ABI, caller-saved in the SysV ABI the guest follows) — but guest calls can
  clobber those on the normal return path too, so this is a pre-existing
  property of the port, not something the recovery point introduces;
- a thread with no armed recovery point still dies (the hook falls through to
  `abort()`), and the supervisor restart stays the documented fallback;
- the jump skips `drm_lib`'s FairPlay call unlock, so the mutex records its
  owner (`InterlockedExchange` of the thread id) and
  `fp_call_release_after_abort()` releases it only when this thread really
  holds it — winpthread's `pthread_mutex_unlock` does not check ownership, so
  unlocking blind could release another thread's lock;
- the mutex is now taken with a deadline (`NATIVE_FP_LOCK_TIMEOUT_MS`, default
  15 s): an abandoned guest call costs one failed request instead of parking all
  eight HTTP workers — the Linux symptom that reached clients as
  `ECONNREFUSED`;
- the recovery worker's own `refresh_decrypt_ctx()` is guarded too (its lease
  request calls Apple code), and recovery requests are throttled to one per
  30 s so a client repeating a bad key URI cannot become a stream of lease
  reacquisitions.

Triggered on demand with a deliberately unlicensed key URI
(`skd://itunes.apple.com/p9999999999/c0`) against the real runtime:

```text
[guest-libc] abort message: terminating with uncaught exception of type SVError: Invalid CKC error.
[guard] guest abort() intercepted; recovering via __builtin_longjmp
[guard] released the FairPlay call lock on the recovery path
[guard] key capture: SVError escaped (stale key context), scheduling lease recovery
[recovery] STATE=Scheduled — 1 event(s) coalesced: PLAYBACK_ERROR
[recovery] RECOVERY_SCHEDULED attempt=1 backoff=1s
[recovery] STATE=Refreshing — calling refresh_decrypt_ctx()
[recovery] STATE=Running — REFRESH_SUCCESS, decrypt context ready, HTTP servers resuming normal operation
[INFO] guest call key retried after lease recovery
[guard] lease recovery already requested 2 s ago; not repeating      (second bad URI: throttled)
```

A valid `/key` answered 55 778 bytes immediately afterwards, and a second
bad-URI request did **not** start a second recovery (throttle).

### 3. Making the rotation invisible to clients

The abort recovery point turns a throw into a failure return, but the client
still saw that failure.  The Linux client-invisible fix (`a10aeb1`, `7b229d9`)
is ported in `0c6e389`:

- guest calls are deferred while a refresh runs, with a bounded wait
  (`NATIVE_RECOVERY_WAIT_MS`, default 20 s) and `503 {"code":503,"msg":"lease
  recovery in progress"}` if it does not finish;
- a call that completed but whose context the refresh invalidated is retried
  once after the refresh (the worker signals before it flips its state, so a
  500 ms poll avoids losing that race and answering 500);
- `NATIVE_ROTATE_LEASE_MS` forces a rotation on demand (research knob; a real
  rotation and this knob run the same `refresh_decrypt_ctx()` cycle), so a soak
  does not have to wait ~11 minutes for the event.

### 4. Rotation correctness is not silent corruption (a false alarm, settled)

With rotations every 20 s, a short soak reported **3 plaintext mismatches**.  For
a backend whose whole point is byte-exact decryption that had to be settled, not
excused.  `-rotationcheck` was added for it: decrypt the same ciphertext twice
with a rotation window in between, then compare against a template captured
*after* the window.  Three runs, five rotations:

```text
{"lane":"alac-track","waitSeconds":20,"samples":4,"sameAcrossRotation":true,
 "matchesTemariAfterRotation":true,"beforeSha":"cbcf30b3a67edae4",
 "afterSha":"cbcf30b3a67edae4","temariSha":"cbcf30b3a67edae4",
 "plausibleNative":4,"plausibleTemari":4}
```

The same ciphertext decrypts to the same plaintext before and after rotations,
and matches a template captured afterwards: the endpoint is correct across
rotations.  What broke the soak's pairing was the *template*: it captures state
tied to a key context the rotation released, so Temari decrypting with a
pre-rotation template produces garbage while the runtime (which rebuilt its
context) stays correct.  The harness now re-captures `/key` once on a mismatch
and counts a `rotation-race` separately from a real mismatch (`2e6e52c`); a
plaintext defect still fails the run.

### 5. The harness now shares `common/groundtruth`

`macos/groundtruth` extracted the platform-neutral harness code into
`common/groundtruth` (envelope/HTTP, HLS lane discovery, sample extraction,
`/license`), and `windows/groundtruth` now imports it as
`gt "native-lite/common/groundtruth"` instead of carrying its own copy:

```text
main.go      status/token/lyrics/m3u8 checks, /key template + Temari comparison,
             lane result record (the Windows proof: byte-exactness)
rotation.go  -rotationcheck
soak.go      M6 soak, now with rotation-race accounting
go.mod       require + replace native-lite/common/groundtruth => ../../common/groundtruth
```

`go 1.26.0` is required by the shared module, and z16's WSL has Go 1.22.2, so the
harness is cross-compiled on the Mac and copied over (the z16 module cache has
no `mp4ff` version new enough for `amcore-go`'s `AddFullSamples`):

```sh
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o verifygo-win-nlverify.exe .
```

Lane names change with the shared implementation (`alac-track`,
`aac-prefetch`, … instead of `track`/`prefetch`).

### 6. M6 soak, third attempt: 8 lanes, a rotation every 5 minutes

Driver: `p3-soak.ps1` (starts the server with `NATIVE_ROTATE_LEASE_MS=300000`
and `NATIVE_STATS_INTERVAL_MS=20000`, then runs the harness soak).  Rate is the
same as phase 2 — one `/m3u8`, one `/key` and three `/decrypt-sample` per round,
1.5 s between rounds, 1.5 s of Temari verification per sample.

```text
SOAK rc=<rc> wallSeconds=<wall> alive=<alive>
RSS startKb=<rss0> endKb=<rss1> peakKb=<rsspeak> handlesStart=<h0> handlesEnd=<h1> threads=<threads>
CPU seconds=<cpu> percentOfWall=<pct>
LOG forcedRotations=<rot> refreshOk=<ok> refreshFail=<fail> guardAborts=<aborts> deferrals=<def> retries=<retries>
```

```json
{"soak":"summary","iterations":278,"lanes":8,"samples":800,"mismatches":0,
 "rotationRaces":1,"errors":0,"keyCalls":278,"m3u8Calls":278,"lyricsCalls":55,
 "webCalls":55,"catalogMisses":0,"wallSeconds":1911,"maxRequestMs":5281}
SOAK rc=0 wallSeconds=1911.5 alive=True
RSS startKb=236096 endKb=326664 peakKb=405308 handlesStart=4654 handlesEnd=10776 threads=18
CPU seconds=106.19 percentOfWall=5.56
LOG forcedRotations=6 refreshOk=6 refreshFail=0 guardAborts=0 deferrals=0 retries=5
```

**31 min 51 s, 278 rounds, 800 verified samples, 0 mismatches, 0 request errors,
0 crashes**, process still serving at the end.  Six forced rotations, all six
refreshes succeeded, and five guest calls were retried after a recovery — the
rotation cost the client nothing.  The single `rotationRaces=1` is the settle
path from section 4 doing its job (a rotation landed inside a round; the fresh
template matched).  `guardAborts=0` is the expected shape of *this* rotation path: the refresh bumps
the epoch, so the cache drops its stale contexts instead of decrypting through
them, and nothing throws.  The abort recovery point exists for the case that
does not go through our refresh — a lease the guest rotates on its own after
Apple-side expiry, with no epoch change to invalidate the cache.  The bogus-URI
test in section 2 exercises exactly that throw, and the mechanism is what makes
it survivable; this soak did not happen to observe a guest-side rotation (no
`LEASE_END` events in the log).

The run used the pre-`b658c0c` binary, which paid a 500 ms poll per guest call
(see below); the same workload afterwards runs at **4.0 s per round instead of
6.9 s**, `maxRequestMs` 2966 instead of 5281, with the same 0-mismatch result
(306 s / 77 rounds / 222 samples, 2 rotations, 2 calls deferred to a refresh and
still answered 200).

### 7. What creeps: RSS and handles

`drm_lib_is_recovery_active()` and the guest-call watchdog make the process
report `[stats] rss_kb=… threads=… handles=… key_ctx=… kd_epoch=…` every 20 s,
so the soak leaves a trace instead of a single start/end number.  Phase 2 saw
+17 MB and ~15 k handles in 32 minutes and could not say whether that was a leak.
This phase separates the three phases of the process's life (`p3-handles.ps1`,
same server, no rotations):

| phase | requests | handles | RSS |
| --- | --- | --- | --- |
| idle 90 s | — | 4654 → 4654 (**0**) | 236.1 → 236.1 MB (0) |
| `/status` × 200 (host only) | 200 | 4654 → 4657 (**+3**, 0.015/req) | 236.1 → 236.1 MB |
| `/key` × 30 (licence + capture) | 30 | 4657 → 4879 (**+222**, 7.4/req) | 236.1 → 239.2 MB |
| settle 60 s after that | — | 4877 → 4876 (**releases nothing**) | 239.1 MB |
| `/m3u8` × 60 (guest lease call) | 60 | 4651 → 5132 (**+481**, 8.0/req) | 236.1 → 243.3 MB |

So the growth is not a background leak and not the HTTP layer: every *guest
network call* leaves about 7–8 OS handles and ~100 KB behind, and they are never
released (the idle phase afterwards is flat).  Over the 32-minute soak that is
the whole +6043 handles, linear at 191/min with no plateau (`[stats]`, 95
samples):

```text
t= 0.0 min rss=237708 handles= 4734 threads=21
t= 9.0 min rss=279604 handles= 6394 threads=18
t=18.0 min rss=297948 handles= 8108 threads=18
t=27.0 min rss=317028 handles= 9895 threads=18
t=30.0 min rss=323972 handles=10527 threads=19   (handles slope 191/min)
```

Phase 2 saw the same shape (+15 k handles in 553 rounds, 27/round — same
per-round cost) and could only call it "worth watching"; it is a leak in the
guest's licence/URLRequest path, not in the host wrapper (`/status` costs 0.015
handles, an idle process is flat).  At 22 handles per round a busy server needs
about a million rounds to reach the 16 M handle limit, so it is a
supervision/scaling problem rather than a crash risk: cap RSS and handle count in
wrapper-manager and restart the process on the ceiling, which is already the
documented restart contract for a wedged guest.

Interpretation:

Both numbers are per unit of *guest* work, not per unit of time, and neither is
released when the process goes idle.

### 7a. Root cause and fix (2026-12-01): joinable-thread zombies in winpthread

The leak is fully explained by the guest pthread lifecycle emulation, not by
networking.  mingw-w64 winpthreads creates every thread joinable by default,
and a joinable thread that exits without ever being consumed by
`pthread_join`/`pthread_detach` keeps its `HANDLE` **and its `_pthread_v`
struct** allocated forever (`thread.c`: the detached-at-create path calls
`CloseHandle(t->h)` itself; the joinable path only releases the handle inside
`pthread_join`/`pthread_detach`).  The handle keeps the kernel thread object
alive, and the thread's user-mode stack memory is owned by that object — which
is why a single unreaped thread costs roughly one OS handle *and* tens of KB
of RSS here, matching the measured 7-8 handles and ~100 KB per guest network
request (~27 threads per soak round).  On Linux/glibc a POSIX zombie only
pins memory, so the same guest behaviour is harmless there and the bug was
Windows-specific.

The shim had two cooperating defects:

1. `_bionic_pthread_create` dropped the guest `pthread_attr_t` entirely, so
   even a correctly detached-in-guest thread became host-joinable.
2. `_bionic_attr_setdetachstate` passed the *bionic* constant `1`
   (`PTHREAD_CREATE_DETACHED`) into the winpthread setter, which uses `0x04`;
   the setter failed validation and silently kept the attr joinable.

Fix, all in `hybris/common/windows_hook_table.c`:

- The detachstate constants are translated in both directions
  (bionic JOINABLE=0/DETACHED=1 <-> winpthread 0/0x04).
- Join/detach/zombie semantics no longer rely on winpthread at all.  Every
  host thread is created **detached** (winpthread then reliably closes its own
  handle and event at exit), and the shim keeps a small registry implementing
  POSIX rules: `pthread_join` waits on a condition variable and reaps the
  zombie, `pthread_detach` frees an already-exited zombie at once, and a
  detached-at-create thread frees its record as it exits.  An unreaped
  joinable thread now costs only the malloc'd registry record — the POSIX
  zombie — and no OS handle, no stack, no winpthread struct.
- `pthread_key_create` historically dropped the guest's TLS destructor because
  winpthread would have invoked it with the wrong (Windows) ABI.  The shim now
  keeps a key table and runs SysV destructors at thread exit (up to bionic's
  4 iteration passes), closing the per-thread heap leak that was the other
  half of the RSS creep.

Regression test: `recovery/tests/thread_lifecycle_smoke.c` (built as
`thread-lifecycle-smoke.exe` by `scripts/build-windows-amd64.sh`) drives 400
detached/joined churn threads plus 64 deliberately unreaped joinable threads
through the hook table and asserts `GetProcessHandleCount` does not grow; it
also checks the attr round-trip, join return values, join-of-detached EINVAL
and the TLS destructor firing once.

### 7b. The second half: winpthread's detached path leaks one handle per thread (2026-12-01)

Real-Windows verification of the first fix showed the handle leak persisted
1:1 per thread — but *so did a bare winpthread control experiment*, no shim
involved.  On MSYS2 UCRT64 (winpthreads 14, gcc 16.2), 100 detached
`pthread_create`+exit cycles raise `GetProcessHandleCount` by exactly 100
while the thread count returns to baseline; the same test with raw
`_beginthreadex` whose handle is closed at creation is flat (68 → 68), as is
the joinable+join path.  Since the guest's short-lived threads are
overwhelmingly detached-in-intent, winpthread's detached path alone is enough
to explain the per-request cost even with perfect shim attr translation.

The shim therefore owns the whole pthread backend now:

- guest threads are raw `_beginthreadex` threads whose HANDLE is closed the
  moment creation succeeds (the measured handle-clean pattern);
- join/detach/zombie POSIX semantics stay in the shim registry (a zombie is
  only a malloc'd record, as on Linux);
- pthread keys are shim-owned slots — a global key table plus a per-thread
  TLS value array — so `getspecific`/`setspecific` and the SysV destructor
  sweep no longer touch winpthread internals at all;
- `pthread_attr` hooks implement a shim mini-layout (detachstate + stacksize)
  instead of writing winpthread fields into the guest's 56-byte bionic blob.

The host side had the same shape of bug: `run_guest_bounded` detached one
`std::thread` per *served guest call* even on success — one handle per
request by itself.  It now joins the finished worker; only the dying-process
timeout path still detaches, and that process is exiting anyway.

### 7c. Real-Windows verification (2026-12-01, z16 / Windows 11 26200)

`thread-lifecycle-smoke.exe` on the rebuilt runtime:

```text
info  churn handles 92 -> 92        (was 92 -> 492 before the fix)
info  zombie handles 92 -> 92       (was 492 -> 556)
PASS (0 failures in 214 checks)
```

`auth-fake-sdk-tests.exe`: all 6 login/2FA scenarios pass unchanged — the new
pthread backend does not perturb the Apple guest runtime.

`handle-budget.ps1` against a live session, before → after:

| phase | before (§7) | after this fix |
| --- | --- | --- |
| idle 90 s | +0 handles | +0 handles |
| `/status` × 200 | +3 (0.015/req) | +3 (0.015/req) |
| `/key` × 30 | **+222 (7.4/req)**, RSS never settles | **+17 (0.57/req, and ~14 of them are the one-time first-call FairPlay context)**, RSS 236 → 254 → **238 (settles)** |
| `/m3u8` × 60 | **+481 (8.0/req)**, RSS +120 KB/req | **+0 (0.00/req)**, 60/60 success, settle flat |

Per-request handle growth is gone (≤0.1/req amortized vs 7.4–8.0 before),
and RSS now falls back when the process goes idle instead of ratcheting.
The residual one-time first-`/key` cost (~14 handles) is the FairPlay licence
setup, not per-request churn; whether it can be released with the key context
is a separate question.

What is deliberately **not** changed: CRT fd/pipe bookkeeping (already closed
through `_sysv_close`), the synthetic socket table (already `closesocket`ed in
`_net_close`).  The supervisor restart contract remains the correct answer
for a wedged guest, independent of this fix.

### 8. Status after this phase

| capability | state | evidence |
| --- | --- | --- |
| M1 load + init in a native PE | unchanged | 21 guest images, `/status` 200 |
| M2 resume copied session | unchanged | `wrapper state: RUNNING`, region `cn` |
| M3 real x86 `/key` template | unchanged | Temari 4/4 per lane, 604/624-byte key |
| M4 HTTP parity | unchanged | one pass after the refactor: 4 lanes 4/4 byte-exact, `/license` 717 B `kidMatches=true`, `{"result":"pass"}` |
| M5 login + 2FA | unchanged | `auth-fake-sdk-tests.exe` |
| M6 soak across rotations | **reached** | 31 min 51 s, 278 rounds, 800 samples, 0 mismatches, 6 rotations, 0 crashes |
| rotation robustness | **reached** | abort recovery point + bounded lock + deferral/retry; `abort-recovery-tests.exe` proves the mechanism and why the two obvious alternatives fail |

Environment knobs added in this phase (all optional, all documented in the
package README):

```text
NATIVE_FP_LOCK_TIMEOUT_MS    15000  bounded wait for the FairPlay call lock
NATIVE_RECOVERY_WAIT_MS      20000  how long a request waits for a refresh to finish
NATIVE_ROTATE_LEASE_MS       off    research knob: force a rotation every N ms (>= 5000)
```

Risks worth carrying forward:

- **Handles and RSS grow per guest network call** (section 7).  Not a crash,
  but a supervisor must bound both and restart on the ceiling; a multi-day run
  without one will keep growing.
- **A `/key` template is only valid until the lease rotates.**  The template
  captures state tied to a key context the rotation releases: decrypting with an
  old template yields garbage even though the runtime is correct (section 4).
  The soak handles this by re-capturing; a client that caches templates across
  rotations does not, and `docs/native-backend.md`'s advice to "cache templates
  client-side" needs that caveat.  The server already tracks the epoch
  (`drm_lib_key_context_epoch()`), so exposing it in `/status` (and/or in the
  `/key` payload) is the cheap way to let clients invalidate their caches — a
  contract change, so it is a recommendation here, not a unilateral edit.
- **A guest abort on a thread without a recovery point still kills the process**
  (exit 3 / 0xC0000409).  That is deliberate: the process is the only unit the
  guest's non-reentrant state can be abandoned at.
- **The recovery point does not restore XMM6-15** across the jump; guest calls can
  clobber them on the normal return path as well.  A future port that does
  floating-point work in host frames around guest calls needs an assembly
  trampoline rather than `__builtin_setjmp`.
- **`/key` performs a licence round trip per call** (`maxRequestMs` ~1.2 s for a
  warm lane) and leaks ~7 handles with it.
- **Account contention** is unchanged: one live session per account; a second
  process makes Apple answer with a credential re-prompt.
- **No clean guest teardown**; the watchdog still exits 124 after a wedged call.
- **The harness must be cross-compiled** (go 1.26 + `mp4ff` new enough for
  `amcore-go`), so z16 alone cannot rebuild `windows/groundtruth`.

### Reusable artifacts added in this phase

- `native/x64/abort_recovery_tests.cpp` (+ `abort-recovery-tests.exe`) — the three
  abort-recovery mechanisms on this port, with an RWX page standing in for a guest
  frame; the msvcrt/crtsignal modes are run as child processes because they are
  expected to die.
- `windows/groundtruth/rotation.go` — `-rotationcheck <seconds>`.
- `windows/scripts/soak-windows.ps1` — the soak driver (rotation + stats knobs).
- `windows/scripts/handle-budget.ps1` — the idle / host-only / guest-work handle
  attribution above.
- `hybris/common/windows_hook_table.c` — `hybris_set_guest_abort_hook()`.

### Commands used (shape only; the session directory is never printed)

```sh
# build (MSYS2 UCRT64, see phase 1)
bash scripts/build-windows-amd64.sh <work> <runtime>

# verification and research runs
verifygo-win-nlverify.exe -base http://127.0.0.1:12345 -work <private> -samples 4
verifygo-win-nlverify.exe -base http://127.0.0.1:12349 -work <private> -rotationcheck 20 -samples 4
powershell -File soak-windows.ps1 -Port 12354 -Seconds 1900 -RotateMs 300000 -Tag m6b
powershell -File handle-budget.ps1 -Port 12356 -Tag h
abort-recovery-tests.exe            # exit 0 = the three mechanisms behave as documented

# forced stale-context abort (an unlicensed key URI), then a good one
Invoke-WebRequest "http://127.0.0.1:12345/key?adamId=1720704575&uri=skd%3A%2F%2Fitunes.apple.com%2Fp9999999999%2Fc0"
Invoke-WebRequest "http://127.0.0.1:12345/key?adamId=1720704575&uri=skd%3A%2F%2Fitunes.apple.com%2Fp1494587610%2Fc6"
```

Test-area hygiene: the copied session directories (`session`, `session-rel2`), the
probe directory (key templates, ciphertext/plaintext, licence bodies), all harness
logs and the forced-rotation scripts' output were moved to the Windows Recycle Bin;
no server process is left running on z16 and the WSL scratch under `/tmp` was
removed.
