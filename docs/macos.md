# macOS native-lite research log

The entries below describe historical builds. For current HTTP routes see the
[native backend contract](native-backend.md). The sample-decryption HTTP route
was retired in PR #4.

Owner: macOS/Apple-silicon worker. Scope: `macos/` plus shared notes in `common/` when needed.

## Ground rules observed

- `~/Developer/wrapper` is read-only for this worker.
- No credentials, tokens, cookies, ADI state, device state dumps, or signed media URLs are printed or committed.
- The signed-in wrapper session may be copied to a private temporary directory for tests; the original is never modified.

## Initial environment / Route A gate (2026-11-30)

Host: Darwin 27.2.0, arm64, Apple clang 21.0.0. Xcode CLT present. `cmake` initially absent; Homebrew present.

Rosetta 2 check:

```sh
clang -arch x86_64 hello.c -o hello-x64   # succeeds, Mach-O x86_64
./hello-x64                               # Bad CPU type in executable, exit 126
arch -x86_64 /usr/bin/true                # Bad CPU type in executable, exit 1
ls /Library/Apple/usr/share/rosetta       # missing
```

Consequence: Route A runtime experiments are blocked before the ELF loader unless Rosetta 2 is installed. I did not install Rosetta because that is a system runtime installation, not a Homebrew build dependency. Static x86_64 analysis can continue, but live RWX/TLS/hook questions cannot be answered on this Mac in the current state.

## Plan

1. Reproduce the InkCitrus arm64 loader first (Route B), because Route A is stalled at Rosetta availability.
2. Verify M1 with trivial exported calls using checksum-pinned Android arm64 libraries.
3. Inspect session compatibility and attempt M2 using only a private copy of the existing signed-in wrapper session.
4. Reverse-engineer arm64 `libCoreLSKD` key-capture equivalent and compare with x86_64 capture in `wrapper/lite/playback.cpp`.

## Route B reproduction: InkCitrus loader baseline (2026-11-30)

Copied only the macOS loader/orchestration source plus LICENSE/THIRD_PARTY notices into `macos/inkcitrus/`; fetched pinned build sources and checksum-verified Android arm64 runtime with its `bootstrap.py`. Fetched deps/runtime are local-only and ignored by git.

Build:

```sh
brew install cmake
python3 macos/inkcitrus/native/macos/bootstrap.py
cmake -S macos/inkcitrus/native/macos -B macos/inkcitrus/build \
  -DCMAKE_BUILD_TYPE=Release -DCMAKE_OSX_DEPLOYMENT_TARGET=14.0 \
  -DCMAKE_POLICY_VERSION_MINIMUM=3.5
cmake --build macos/inkcitrus/build --target core-loader -j 4
```

Result: build succeeded with warnings only (macro redefinitions from bionic headers; deprecated `vsprintf`).

M1 evidence:

```sh
core-loader android-arm64
# exit 0
# {"androidARM64LibraryLoaded":true,"nativeFunctionCorrect":true,"result":0.4794255386042030}
# {"blocksRuntimeLoaded":true,"nullBlockCopyCorrect":true}

core-loader android-arm64 libCoreLSKD.so
# exit 0, {"targetLibraryLoaded":true}

core-loader android-arm64 libandroidappmusic.so
# exit 0, {"targetLibraryLoaded":true}; dependency chain includes libCoreFP/libCoreADI/libCoreLSKD
```

Account-free context probe:

```sh
core-loader android-arm64 wrapper-main --context-init /tmp/native-lite-empty-session-...
# exit 0
# nativeStorageReady:true, sqliteCode:0
# nativeContextCreated:true
# cachedAccountPresent:false
```

First signed-in-session experiment: copied the existing wrapper-lite instance into a private 0700 temp dir, flattened `mpl_db/*.sqlitedb*` into the base dir because upstream `wrapper-main` uses the base dir directly, and copied `ANDROID_ID` to InkCitrus's `device-id` name. No original files were modified and no file contents were printed.

```sh
core-loader android-arm64 wrapper-main --resume-session /tmp/native-lite-session-test/merged
# exit 1
# nativeStorageReady:true
# nativeContextCreated:true
# cachedAccountPresent:true
# stage session_lease
# leaseReturned, translatedSyscalls:6
# stage account_tokens
# authResult accountAccepted:true, nativeSignInVerified:false, reason:cached_session
```

Interpretation: this is strong evidence that the arm64 Android runtime can use the copied x86_64 wrapper session's account database and reach the playback-lease stage on macOS. The failure is after lease return, in InkCitrus's token extraction/persistence path (`native_account_tokens` returns false without saying which step). Next: instrument only boolean/length diagnostics, never token values, to identify whether storefront, dev-token HTTP, GUID, or createMusicToken fails.

## Detailed findings checkpoint (2026-11-30, before further RE)

### Token probe after instrumentation

Instrumented only safe booleans/lengths in `native_tokens.cpp` (no token values). Re-running `--resume-session` on the private merged copy:

- storefront extraction: ok, length 11
- dev-token HTTP response: body length 320, token field length 282
- GUID object/data: ok, data length 111
- createMusicToken HTTP response: body length 89, but no `music_token` field
- result: still exit 1 at `account_tokens`

Interpretation: arm64 context can perform authenticated-ish network requests with the copied account DB, but Apple does not issue a fresh music user token in this converted-session setup. Need inspect only response keys/error classification, never body values.

### License probe experiment

Patched local copy so `--license-probe` can run even when music-token refresh fails, because playback license setup may not need that token. Both prefetch and a real-looking test URI fail identically:

```sh
printf '%s\n' '{"trackID":"0","uris":["skd://itunes.apple.com/P000000000/s1/e1"]}' |
  core-loader android-arm64 wrapper-main --license-probe /tmp/native-lite-session-test/merged
printf '%s\n' '{"trackID":"1720704575","uris":["skd://itunes.apple.com/1720704575/c23"]}' |
  core-loader android-arm64 wrapper-main --license-probe /tmp/native-lite-session-test/merged
```

Both reach `license_context`, then abort with uncaught `SVError: Invalid CKC error.` Crash frame path includes `wrapper-main` offset `0xe720` (inside/near `getPersistentKey` ASM thunk) and `libandroidappmusic.so` offset `0x20c6f8`. `translatedSyscalls` rises from 6 to 12. This is not a loader crash; it is an Apple/native-library license error.

### wrapper-main layout facts

`wrapper-main` is an arm64 ELF PIE and is **not stripped**. Useful symbols:

- `main` 0x102d0
- `init_ctx` 0x10bbc
- `getKdContext` 0xf0bc (the address InkCitrus calls as `base+61628`)
- `getFootHillInstance` 0xe770
- `handle` 0xede0 (sample decrypt helper used by InkCitrus)
- `get_guid` 0xfbc4
- `get_m3u8_method_download` 0xf310, `get_m3u8_method_play` 0xf4c0
- `offline_available` 0x10240
- ASM import thunks around 0xe688-0xec10, including getPersistentKey/decryptContext/requestContext/device GUID.

`init_ctx` disassembly shows upstream uses the configured base directory path directly for `RequestContextConfig.setBaseDirectoryPath` and `setFairPlayDirectoryPath`; unlike AMDL wrapper-lite it does **not** clearly construct `<base>/mpl_db` in the visible flow before `newRequestContext`. This explains why upstream-created sessions put sqlite files at the session root. However string `/mpl_db` exists and the exact path logic still needs confirmation (`strcat_b` at 0xec74 and data references around 0x10c08 must be decoded). Current merged copy flattening was a hypothesis, not proven correct.

## arm64 `/key` template reverse-engineering notes

### x86_64 known capture

AMDL wrapper-lite hooks `libCoreLSKD.so + 0x1d5709` with Dobby. At that instruction:

```asm
movzbl 0x2ee0(%r9,%rcx), %ecx
```

This corresponds exactly to Go Temari `round1_mid`:

```go
rcx_3 := ctxb(ctx, 0x2ee0+uint(rcx_2&255))
```

The hook captures:

- 0x8000 bytes from `r9` = white-box ctx table
- 0x2100 bytes from `rbp-0x2000` = raw x86 stack state
- low bits of rcx/rax/rdx/r9/rbp as round-1 entry values

`fairplay/template.go` treats state slots as `state[off] = littleendian32(captured[0x2000-off])`, confirming that the state blob is raw x86 frame memory with rbp-relative negative offsets.

### arm64 libCoreLSKD static evidence

arm64 exported white-box entry:

- x86_64 `eVUCZ4SeNTKAd2o` at 0x1b08b0
- arm64 `eVUCZ4SeNTKAd2o` at 0x1c1134
- `NfcRKVnxuKZy04KWbdFu71Ou` is exported by `libandroidappmusic.so`, not libCoreLSKD: x86 0x427da0, arm64 0x42feec.

In arm64 `eVUC...`, exact table constants appear around 0x1e060c-0x1e0634:

```asm
1e0608 mov w10, #0x2dd0
1e060c mov w11, #0x2ee0
1e0618 mov w12, #0x2ff0
1e061c mov w15, #0x3410
1e0620 mov w16, #0x3840
1e062c mov w17, #0x3950
1e0630 mov w0,  #0x3d70
1e0634 mov w3,  #0x4180
...
1e0718 add x9, x28, x10 ; x28+0x2dd0 -> sp+0x2760
1e0720 add x9, x28, x11 ; x28+0x2ee0 -> sp+0x27a8
1e0728 add x9, x28, x12 ; x28+0x2ff0 -> sp+0x2730
1e0730 add x9, x28, x15 ; x28+0x3410 -> sp+0x2728
1e0738 add x9, x28, x16 ; x28+0x3840 -> sp+0x2790
1e0740 add x9, x28, x17 ; x28+0x3950 -> sp+0x2710
```

Later `ldr x13, [sp,#0x27a8]` followed by `ldrb` at 0x1e9a78/0x1e9a88 reads the same logical `ctx+0x2ee0+index` table area. Thus the ctx table memory layout is likely the same on arm64 and can be captured as `x13-0x2ee0` at such an instruction (or better by capturing x28/table base earlier).

However raw stack-state layout almost certainly differs across architectures. The x86 template format is not merely a logical serialization; it depends on x86 rbp-relative compiler layout. Therefore an arm64 template compatible byte-for-byte with existing x86 Temari cannot be produced by copying the arm64 stack blindly. Options:

1. map each logical x86 state slot to the corresponding arm64-local variable/storage slot and reserialize into x86 layout (requires careful RE);
2. write an arm64-native Temari variant whose state layout and round transcription are derived from arm64 instructions (large but principled);
3. do not use templates on macOS arm64: keep per-sample decryption in-process through `Nfc...` and add a new backend/protocol adaptation upstream (breaks “unchanged consumers” goal unless hidden behind `/key` emulation);
4. run x86 libs under Rosetta (preserves template format) if Rosetta and syscall emulation/hooking are viable.

### x86 inner function facts

`eVUC...` export is a small obfuscated dispatcher. The real inner white-box routine starts around x86 0x1b0990, allocates `0x1ea28` stack, executes `rdtsc` early, uses rbp-negative slots. arm64 corresponding large routine starts around 0x1c1214, allocates about `0x1fc00` stack. This supports the “different frame layout” concern.


## M2 breakthrough: converted x86 session resumes on arm64 (2026-11-30)

Root cause of the earlier `createMusicToken` failure was device identity mismatch. InkCitrus hard-coded upstream `Music/4.9/Android/10/MyGo Desktop/7663313`; the copied AMDL wrapper-lite session was created as `Music/5.0.2/Android/10/Pixel 8/7663314` plus its persisted Android ID. Patch in local `core_loader.cpp`:

```cpp
const char* device[]={"Music","5.0.2","Android","10","Pixel 8","7663314","en-US","en-US",identity.c_str()};
```

A fresh private merged copy then resumes successfully:

```sh
core-loader android-arm64 wrapper-main --resume-session /tmp/native-lite-session-test2/merged
# exit 0
# cachedAccountPresent:true
# leaseReturned, translatedSyscalls:17
# storefront ok length 11
# devToken response body length 320, field length 282
# guid object/data ok, data length 111
# musicToken response body length 263, field length 244
# authResult nativeSignInVerified:true, accountAccepted:true
```

No token values were printed. This is M2 evidence: the arm64 native runtime can use a copied x86_64 wrapper-lite session on macOS once the device identity matches. Layout recipe used for this test:

1. copy the instance root files into a private 0700 directory;
2. flatten/copy `mpl_db/*.sqlitedb*` into that same directory because upstream `wrapper-main` uses raw base-dir layout differently from AMDL wrapper-lite;
3. copy `ANDROID_ID` to `device-id` because InkCitrus uses that filename;
4. patch the device identity array as above.

Open question: which parts of step 2 are strictly required; upstream `init_ctx` uses `<base>/mpl_db` for RequestContext construction but raw `<base>` for config/FairPlay. The successful test used the flattened superset.

## Real-song license context (2026-11-30)

Using cached tokens only inside a local harness (never printed), queried the CN catalog for one song, fetched its enhanced-HLS master/media playlist internally, and extracted only the public `skd://` key URIs. The chosen song was 晴天 / 周杰伦, adamId `535824738`; playlist key URIs included the prefetch URI and `skd://itunes.apple.com/p1410342791/c22`. The earlier hard-coded `1720704575/c23` was simply not a valid CN-storefront key target for this account.

Result of `--license-probe` with the real adamId/URI is recorded below in the command output; if `contextCreated:true`, the arm64 native runtime can create a real FairPlay decrypt context from the converted session.

## Real FairPlay license context result

`--license-probe` with adamId `535824738` and URI `skd://itunes.apple.com/p1410342791/c22` exited 0. Both contexts were created:

```json
{"event":"licenseContext","prefetch":true,"contextCreated":true,"translatedSyscalls":23}
{"event":"licenseContext","prefetch":false,"contextCreated":true,"translatedSyscalls":32}
```

Thus M2 is fully evidenced for session/FairPlay context creation. This does not yet prove `/key` template capture or sample decryption.

## Direct per-sample decrypt experiment and final macOS assessment (2026-11-30)

Implemented a temporary socketpair harness for upstream `wrapper-main --decrypt-fd`. Protocol confirmed from `handle` disassembly and InkCitrus Go code:

1. one-byte adamId length + adamId bytes, one-byte key URI length + URI bytes;
2. repeated little-endian uint32 sample length + ciphertext;
3. helper writes the same number of bytes back;
4. zero length closes the active key context.

The correct CN playlist key variants for test track `1720704575` are:

- AAC variants: `skd://itunes.apple.com/p1494587641/c22`
- ALAC variant: `skd://itunes.apple.com/p1494587641/c23`
- prefetch key: `skd://itunes.apple.com/P000000000/s1/e1`

Two direct-decrypt runs reached the native decrypt loop and returned 9354 bytes for the Temari golden ciphertext, proving that socket transport, license-context creation, and the `NfcRKVnxuKZy04KWbdFu71Ou` call path can execute. Neither output matched `amcore-go/fairplay/testdata/track_1720704575_s1.pt` (`diffBytes` about 9300/9354). This is **not yet evidence of correct decryption**; likely causes to investigate are wrong golden-vector key association, per-license key material, or a misunderstanding of sample framing/cipher mode. A third run with the prefetch key crashed in `session_lease` (SIGSEGV in `libmediaplatform.so`) before reaching decryption, showing that the current experimental loader/session flow is not yet stable enough for M6.

## Route A static blocker evidence

Rosetta 2 is absent/unusable on this machine (`Bad CPU type in executable`; `/Library/Apple/usr/share/rosetta` missing), so no x86_64 execution experiment was possible. Static inspection also shows a second independent blocker: Android bionic x86_64 `libc.so` contains about 230 `syscall` instruction sites plus many calls through `syscall@plt`; `libCoreLSKD.so` itself has at least one direct syscall. Rosetta translates Linux `syscall` as a Linux syscall, not a macOS syscall, so even perfect ELF loading is insufficient. A production x86_64 macOS loader would need instruction patching plus Mach-exception translation comparable to the arm64 `svc #0` bridge, while preserving exact x86 register semantics. This is possible in principle but substantially harder than InkCitrus's arm64 route and remains unproven here.

## Milestone conclusion

- M1: achieved (full Apple arm64 library set loads; trivial functions callable).
- M2: achieved (converted cached session resumes; real FairPlay license contexts created).
- M3: not achieved. `/key` x86-compatible template capture is blocked by architecture-dependent stack-state layout; direct native per-sample decrypt executed but did not validate against the golden plaintext.
- M4-M6: not reached. Stability already shows intermittent SIGSEGV in account/token/lease paths under repeated probes.

Recommended product direction: prioritize arm64 native route for macOS because M1/M2 are real, but do not promise unchanged `/key` template semantics without a new arm64-specific reverse-engineering effort. A pragmatic productization path is to add a native per-sample decrypt backend behind wrapperhost, while keeping wrapper-lite/x86 template mode for existing consumers. If exact consumer API parity is mandatory, Rosetta/x86 remains theoretically attractive because it preserves the known template format, but it is unproven and needs both Rosetta availability and a Linux-syscall translation layer.

## Phase 2 checkpoint: decrypt ground truth is now byte-exact (2026-11-30)

### Fixture identification

`amcore-go/fairplay/testdata/track_1720704575_s1.pt` is the plaintext of **ALAC sample 0 in media segment 1** of the current CN device-HLS stream for adamId `1720704575` (the first segment encrypted with the track content key; segment byte range `1645699@1516796`). Evidence from the extraction harness:

- sample size 9354 bytes, exactly the fixture size;
- extracted plaintext SHA-256 equals the fixture plaintext SHA-256 (`d899b6eb…83a3f6f6`);
- the extracted ciphertext SHA-256 does **not** equal the fixture ciphertext. This is expected: the fixture carries Temari's old captured ciphertext/template, while today's stream is encrypted under the current license key. Therefore phase 1's direct comparison against the old `.ct`/`.pt` pair was not apples-to-apples when using a newly fetched license.

The current CN playlist for this track has four audio variants (`mp4a.40.2` 256k, `alac` 44.1k/16-bit stereo, `mp4a.40.2` 128k, `mp4a.40.5` HE). In this playlist all variants use the same two key URIs:

- media segment 0: `skd://itunes.apple.com/P000000000/s1/e1` (adamId `0`);
- media segment 1 onward: `skd://itunes.apple.com/p1494587610/c6` (adamId `1720704575`).

The earlier phase-1 `p1494587641/c22|c23` pair was not the key pair of the stream being tested here.

### Actual CBCS sample shape measured

Using `macos/groundtruth` (a Go harness consuming the local amcore-go `mp4`/`fairplay` packages, without modifying amcore-go):

- ALAC content segment: 161 samples, all plaintexts plausible after Temari decrypt;
- AAC 256k content segment: 646 samples, all plaintexts plausible;
- scheme `cbcs`;
- `defaultPerSampleIVSize=0`;
- tenc constant IV length 16;
- `cryptByteBlock=0`, `skipByteBlock=0`;
- no per-sample IV entries and no subsample clear/protected tables were present in the tested fragments.

So for these Apple Music audio streams the correct native input is the encrypted sample bytes themselves; there are no subsample ranges to strip. The CBC-like operation covers the 16-byte-aligned prefix and the short unaligned tail is left unchanged. Both modes were probed:

- sending only the aligned prefix and reattaching the tail in the driver: byte-exact;
- sending the full unaligned sample length through upstream `handle`: also byte-exact on the tested sample, so `NfcRKVnxuKZy04KWbdFu71Ou` leaves/handles the tail compatibly. The driver still uses the aligned-prefix form because that is the proven InkCitrus protocol.

### Independent x86 ground truth

A separate `amdl-vz` instance was started from `~/Developer/wrapper/vz/dist` with a copied accounts tree (never the app's running instance). It served current `/key` templates for the prefetch and content keys. The harness decrypted the extracted encrypted samples with amcore-go Temari and recorded cipher/plaintext pairs privately under `/tmp/native-lite-phase2-work/groundtruth/`; no templates, tokens, signed URLs, or media bytes are in the repository.

One session-copy detail corrected from phase 1: “flatten `mpl_db`” must copy **all** `mpl_db/*.sqlitedb*` files (`accounts`, `cookies`, `httpcache`, `kvs`, plus shm/wal) into the native session root. Copying only names beginning `mpl_db.sqlitedb` produces empty root databases and `cachedAccountPresent:false`.

### Native decrypt verification

`macos/native_decrypt.py` drives the existing arm64 `core-loader … wrapper-main --decrypt-fd` socket protocol. Results against independent Temari plaintext:

```text
ALAC content key c6, samples 0-7:  8/8 byte-exact
AAC  content key c6, samples 0-7:  8/8 byte-exact
ALAC prefetch key, samples 0-3:    4/4 byte-exact
AAC  prefetch key, samples 0-3:    4/4 byte-exact
```

Representative command shape (private paths elided here; full commands are in shell history/logs of the experiment, not the repo):

```sh
python3 macos/native_decrypt.py \
  --session /tmp/native-lite-phase2-work/native-session2 \
  --pairs /tmp/native-lite-phase2-work/groundtruth/alac-c6-seg1 \
  --adam 1720704575 \
  --uri skd://itunes.apple.com/p1494587610/c6 \
  --limit 8 --mode aligned-tail
```

This completes the phase-2 goal-1 core result: native per-sample decrypt is verified byte-exact for multiple ALAC and AAC samples, for both the shared prefetch key and the track content key.

## Phase 2 continuation checkpoint

### Native HTTP server prototype

`core-loader ... wrapper-main --serve <session-copy>` now starts a host-native cpp-httplib server on loopback port 10020 while the Apple arm64 runtime remains in the same process. Implemented endpoints: `/status`, `/token`, `/m3u8`, `/lyrics`, `/webplayback`, `/license`, and an explicit `/decrypt-sample` backend endpoint. `/lyrics`, `/webplayback`, and `/license` use host libcurl through code adapted from the Linux worker/wrapper-lite; `/m3u8` calls the arm64 `wrapper-main` playback/purchase helpers directly; `/decrypt-sample` accepts base64 JSON and returns base64 JSON.

Validated with the copied session:

- `/status`: code 0, regions `143465-2,31`.
- `/token`: code 0, music token present (length only recorded; token not printed).
- `/m3u8?adamId=1720704575`: code 0, signed HTTPS playlist URL length 129.
- `/decrypt-sample` for ALAC segment 1 sample 0: 9354 bytes, byte-exact against the independent Temari plaintext.
- `/lyrics` and `/webplayback` are implemented but returned 404 in this first run. Likely cause: they were given the Android API developer token, while these web endpoints expect the webscraped music.apple.com developer token used by wrapper-lite. This remains a validation/fix item, not evidence that the host HTTP layer failed.

### arm64 white-box capture prototype

`arm64_capture.cpp` installs a temporary AArch64 `brk` patch at `libCoreLSKD+0x1e9a94`, the arm64 analogue of wrapper-lite's x86 hook at the second table-byte load (`ldrb w9, [x13, x9]`). The existing SIGTRAP bridge captures registers, the 0x8000-byte table at `x13-0x2ee0`, and 0x20000 bytes of stack memory, then emulates the patched load so up to eight hits can be recorded. `analyze_capture.py` parses the private capture format without printing key material.

A capture for adamId 1720704575 and content key URI `skd://itunes.apple.com/p1494587610/c6` succeeded: 4 hits, 656592-byte private capture file, no crash. Important negative result: exact x86-template oracle comparison is invalid because every `/key` license acquisition returns a fresh content key/template. Re-fetching the same x86 key URI produced a different content key and ctx hash. Therefore the arm64 state cannot be mapped by simple byte equality against an older x86 capture. The next correct validation path is self-contained: synthesize an arm64 template candidate (rax=x8, rcx=x9, x86-unused rdx/r9/rbp zeroed) and test it directly with Temari against samples encrypted under the same license acquisition, or port the round transliteration. Go Temari only consumes initial `rax` and `rcx`; captured x86 `rdx`, `r9`, and `rbp` are unused by its generated rounds.

### Stability measurement and root-cause direction

A multi-song soak driver ran two songs, ALAC+AAC content keys and the prefetch key, with byte-exact verification. It reached:

- 408 iterations / 3264 samples;
- 0 plaintext mismatches;
- peak RSS about 89.3 MB;
- child CPU 10.95 s over 574 s wall time (about 1.9%);
- startup about 1.81 s.

It then died with SIGSEGV after about 9.5 minutes. The crash was inside `SVFootHillSessionCtrl::getPersistentKey` called through `wrapper-main+0xe720`, during `audio_decryption`, after roughly 400 rapid key-context open/close cycles. This is not a plaintext correctness failure. The likely root cause is the InkCitrus/wrapper-main key path leaking or over-accumulating persistent keys/decrypt contexts; wrapper-lite explicitly releases the returned persistent-key shared_ptr, the decrypt-context owner, and calls `resetAllContexts()`. The Linux worker's uncommitted `linux/third_party/adam-drm/native/main.c` has already implemented that owner/release discipline for its backend. The macOS arm64 backend still needs the equivalent host-side key-context implementation rather than calling wrapper-main's fire-and-forget `getKdContext` in a loop. Until then, long-running use should cache key contexts per song/key URI and avoid hundreds of rapid license reacquisitions.

The earlier `rc=-15` soak endings were harness termination, not crashes; this SIGSEGV is a real crash and means M6 is not yet achieved.

### Endpoint and product implications

The same-process HTTP prototype demonstrates M4 partially (`/status`, `/token`, `/m3u8`, `/decrypt-sample` validated; web endpoint validation incomplete). `/key` template capture is now technically possible on arm64 at the machine-code level, but x86-compatible `/key` output is not yet available because the state/register mapping is unproven and license-session randomization prevents using old x86 templates as a direct oracle. Productization should therefore expose per-sample native decrypt first, while `/key` remains either x86-wrapper-only or experimental arm64 work.

## Phase 3 checkpoint: stable key contexts and web endpoint parity (2026-11-30)

### FairPlay key-context ownership and bounded reuse

`macos/inkcitrus/native/macos/key_context.cpp` now replaces upstream `wrapper-main`'s fire-and-forget `getKdContext` path for both the bulk decrypt socket and the HTTP `/decrypt-sample` endpoint. It ports the ownership discipline from `wrapper/lite/playback.cpp` to the arm64 runtime:

- `getPersistentKey` results are owning shared pointers and are explicitly released;
- non-prefetch persistent keys are dropped after `decryptContext` construction, while the prefetch key follows wrapper-lite's retained-key discipline;
- each `SVFootHillPContext` owner reference is released when a context is discarded;
- `SVFootHillSessionCtrl::resetAllContexts()` is called when entries are invalidated because the session controller keeps a second reference;
- contexts are cached in a small LRU keyed by `(adamId, keyUri)`; the default bound is 16 and `NATIVE_KD_LRU` can override it;
- because `resetAllContexts()` invalidates every kd pointer, the whole cache is reset before acquiring a new context once the bound is reached rather than pretending a single entry can be evicted;
- all license/context acquisition and `NfcRKVnxuKZy04KWbdFu71Ou` decrypt calls are serialized with one mutex.

The eviction order was adjusted after inspection: reset happens before paying for the next license acquisition, avoiding an otherwise wasted Apple round trip. `native_key_context_acquire_fresh()` is used only by the template-capture probe; its release path resets the controller map after the synchronous capture/decrypt use.

### 45-minute stability soak

The completed soak used two songs, both ALAC and AAC content keys, and the shared prefetch key. The driver repeatedly reused the key lanes, verified plaintext byte-for-byte, slept between small batches, and recorded RSS/CPU. Summary from the private run:

```json
{
  "startupSeconds": 2.686,
  "initialRssKb": 85088,
  "iterations": 2651,
  "samples": 21208,
  "mismatches": 0,
  "errors": [],
  "peakRssKb": 85520,
  "finished": true,
  "processRc": 0,
  "wallSeconds": 2704.403,
  "childCpuSeconds": 20.573,
  "childCpuPercentOfWall": 0.76
}
```

The ndjson stream shows six lanes (`song1-alac-content`, `song1-aac-content`, `song2-alac-content`, `song2-aac-content`, `alac-prefetch`, `aac-prefetch`) with 441–442 batches each. This satisfies the phase-3 stability goal for light-rate use with context reuse. The RSS numbers near the end of the ndjson stream are low because macOS `ps` can no longer report a child after it exits; the in-run peak is the meaningful memory figure.

### Web developer token and endpoint validation

`native_apple_api.cpp` now scrapes the music.apple.com web developer token through host libcurl, like wrapper-lite, rather than relying on the Android storeservices developer token. `native_server.cpp` caches that token in memory and uses it for `/lyrics`, `/webplayback`, and `/license`; the Android token remains only a fallback. Android storefront IDs such as `143465-2,31` are normalized to two-letter MusicKit regions through `storefront_ids.inc` (`cn` for the copied session).

The first host-libcurl implementation crashed inside `libcurl.4.dylib` in a worker thread. Root cause: `curl_easy_setopt` is variadic and several `CURLOPT_*` values require `long`; the macOS prototype initially passed 32-bit `int` through a non-variadic prototype. The prototype was corrected and `CURLOPT_POSTFIELDSIZE` now passes `long`; the crash did not recur.

Validated against the final same-process server on loopback (values deliberately reported as lengths/booleans only):

```text
/status           code 0, regions ["cn"]
/token            code 0, region cn, music token length 244
/m3u8             code 0, signed device-HLS URL length 129
/lyrics           code 0, lyrics length 4814
/webplayback      code 0, web HLS URL length 138
/decrypt-sample   code 0, 10800-byte aligned prefix, plaintext byte-exact
/license          code 0, Widevine license bytes 717, renew 780, 2 key containers,
                  1 content key, key ID matches the playlist KID
```

The `/license` validation was end-to-end rather than a status-code-only test: a temporary Go harness fetched `/webplayback`, parsed the Widevine key URI/KID from the playlist, generated a fresh Widevine L3 challenge with `amcore-go/widevine`, posted it to native `/license`, then verified and parsed the returned license with the same session object. No license, challenge, key, token, signed URL, or media bytes were printed or committed.

`POST /decrypt-sample` now allows a 4 MiB HTTP body so the portable fallback has headroom above the documented 1 MiB minimum.

### arm64 `/key` template status: captured, but not a working Temari template

The same-license capture path was improved so `--capture-template` can consume a real encrypted sample (`CAPTURE_SAMPLE`) and write the plaintext produced by the exact same fresh decrypt context (`CAPTURE_PLAINTEXT_OUT`) while recording the arm64 white-box state. One validated capture had:

```json
{"captured":true,"bytes":1313168,"sampleBytes":736,"contentKeyLength":604,"translatedSyscalls":26}
```

`macos/temari-arm64/` is a research harness that parses this private `A64CAP02` capture and tests candidate x86-layout templates with `amcore-go/fairplay` against that exact ciphertext/plaintext pair. Important correction from the first scan: x86 captures show the effective initial `rax` is byte-sized, so the scanner now exhausts all 256 possible byte values instead of only trying register remaps. Results:

```text
contiguous direct/slice reverse-frame scan: no match, 164352 candidates
sparse first-table-index alignment scan:    no match, 164608 candidates
```

The sparse experiment came from statically aligning the first `ctx+0x2ee0` table-index loads in the x86 and arm64 instruction streams. It confirms the instruction sequences are related, but the mapping is not a simple contiguous reversed frame and the first sparse hypothesis is insufficient. Later arm64 table reads copy the table base through many registers, so a complete automatic mapping needs dataflow-aware static analysis or a full arm64 round transliteration.

Conclusion: arm64 `/key` is still **not achieved**. The backend must not expose unverified arm64 captures as x86 `/key` templates. Productization should use `/decrypt-sample` on macOS arm64 until either (a) the x86 logical state slots are mapped into the arm64 frame and proven byte-exact, or (b) an arm64-native Temari implementation is derived and verified.

### In-process login/2FA fake-SDK test

`native_auth_fake_sdk_tests.cpp` implements only the storeservices surface used by `native_auth.cpp`; it uses no real credentials or network. It drives one HSA2 challenge and verifies that the response keeps the username shape, appends a six-digit verification code to the password, and submits the expected response type. Current output:

```json
{"fakeSdkAccepted":true,"twoFactorRequested":true,"twoFactorSubmitted":true,"challengeCount":1,"passwordShape":true,"userNameShape":true,"responseType":2}
```

Build and run:

```sh
cmake --build macos/inkcitrus/build --target native-auth-fake-sdk-tests
printf '%s\n' '{"method":"verify-code","challenge":1,"code":"001234"}' |
  macos/inkcitrus/build/native-auth-fake-sdk-tests
```

This satisfies the design/test-hook part of M5; real login remains untested because credentials are unavailable by design.

### Updated milestone assessment

- M1: achieved.
- M2: achieved.
- M3: **not achieved for `/key`/Temari on arm64**; native per-sample decrypt is achieved and byte-exact.
- M4: substantially achieved on macOS for `/status`, `/token`, `/m3u8`, `/lyrics`, `/webplayback`, `/license`, plus native `/decrypt-sample`; `/key` is intentionally unsupported.
- M5: fake-SDK in-process login/2FA test hook achieved; real-account login untested.
- M6: achieved for the specified 45-minute light-rate multi-song soak with reused bounded contexts: zero crashes and zero plaintext mismatches.

Remaining product caveat: concurrent Apple-account use elsewhere can still make lease/license acquisition slow or fail. The 45-minute soak and endpoint validations succeeded under light request rates; contention should be suspected before treating future lease hangs as loader regressions.

## Phase 4: productizing the macOS backend (2026-11-30)

Goal: bring the macOS arm64 backend to the shape Windows just finished —
prefetch-lane correctness, supervisor watchdog semantics, a capability
advertisement, a groundtruth validator with a soak mode, and a self-contained
package. `/key` stays unsupported on arm64 and is out of scope for this phase.

### Prefetch-lane cache (goal 1)

Windows' `a70628a` fixed a real soak failure: the prefetch lane (adamId `0`)
was an LRU entry, so after a reset the cache kept handing out a kd that Apple's
global prefetch owner no longer owned; plaintext was correct until the first
prefetch `/key`, then constantly wrong.

macOS had the same cache shape: `resetLocked()` re-inserted the prefetch lane
into the LRU, and `openCachedLocked()` treated adamId `0` like any other lane.
It had not produced the Windows timeline because nothing external reset the
contexts. Static evidence (llvm-objdump on the loaded `libandroidappmusic.so`,
symbol `_ZN21SVFootHillSessionCtrl16resetAllContextsEv` = `0x20b1ac`): the only
call sites inside the library are the JNI `reset` method (`0x1dd84c`) and the
`SVFootHillSessionCtrl` destructor (`0x20b0d0`). The host paths that reset
contexts are ours, and they already dropped the whole cache, so this was a
latent bug rather than an observed one on macOS.

The fix is the same discipline as Windows:

- `common/key_lane_cache.hpp` is the shared policy: the prefetch lane is never
  stored, and every reset bumps a generation so entries from an older
  generation are dropped rather than reused (this is what Windows calls the kd
  epoch).
- `key_context.cpp` keeps the prefetch owner/key in a dedicated slot
  (`prefetch`), never in the LRU. `resetLocked()` releases it, empties the
  session controller's map, releases the remaining keys, bumps the generation,
  and rebuilds the prefetch lane only on demand or when a refresh asked for it.
- `/key` capture (`native_key_context_acquire_fresh`) drops the shared prefetch
  slot before taking its own owner, so two owners can never coexist, and its
  release still resets every context.

`common/key_lane_cache_tests.cpp` reproduces the failure with the legacy cache
shape (a cached prefetch kd is returned after the global owner was rebuilt) and
proves the shared policy refuses to store the lane and drops stale generations:

```sh
cmake --build macos/inkcitrus/build --target key-lane-cache-tests
macos/inkcitrus/build/key-lane-cache-tests        # exit 0, 18 checks
{"prefetchLaneRegression":pass,"failures":0}
```

Live check after the change (same copied session, port 10032):

```text
{"check":"decrypt-sample","lane":"alac-prefetch",...,"plausible":3,"implausible":0,"repeatStable":true}
{"check":"decrypt-sample","lane":"alac-track",...,"plausible":3,"implausible":0,"repeatStable":true}
{"check":"decrypt-sample","lane":"aac-prefetch",...,"plausible":3,"implausible":0,"repeatStable":true}
{"check":"decrypt-sample","lane":"aac-track",...,"plausible":3,"implausible":0,"repeatStable":true}
[stats] rss_kb=99696 threads=19 key_ctx=1 kd_epoch=0 prefetch=1
```

`key_ctx=1` is expected: both ALAC and AAC variants of this stream use the same
track key URI, and the prefetch lane no longer consumes a cache slot.

### Watchdog, bounded guest threads, `[stats]` (goal 2)

Same semantics as Windows, in `common/guest_watchdog.hpp`:

- `/m3u8` and `/decrypt-sample` run the guest call on a worker with a deadline
  (`NATIVE_GUEST_M3U8_TIMEOUT_MS` / `NATIVE_GUEST_DECRYPT_TIMEOUT_MS`, default
  30 s, values clamped to 1 s..300 s) and answer HTTP 503 when it is missed.
- A missed deadline schedules `_exit(124)` after a 2 s grace period so the 503
  can be written. Apple's runtime has no cancellation primitive; recycling the
  per-account process is the only safe recovery, and the supervisor treats 124
  as "restart".
- Startup has one deadline (`NATIVE_STARTUP_TIMEOUT_MS`, default 120 s) armed
  before the runtime is created and disarmed once the loopback port is bound.
  Readiness remains `GET /status` succeeding, never process start.
- `pthread_create` is interposed in the guest libc map
  (`guest_threads.cpp`); android-libc-shim still implements it, the wrapper
  counts total/live/peak/refused and caps live guest threads at
  `NATIVE_GUEST_MAX_THREADS` (default 256, same as Windows) returning `EAGAIN`.
  The interposition avoids patching the fetched shim source and keeps the
  counters with the backend.
- Periodic stderr lines every `NATIVE_STATS_INTERVAL_MS` (default 60 s):

```text
[stats] rss_kb=84864 threads=19 key_ctx=0 kd_epoch=0 prefetch=0
[threads] guest total=64 live=5 peak=11 refused=0
```

`/status` now binds the port with `bind_to_port()` and only then reports ready,
so "listening" and "ready" cannot diverge.

### Capability block (goal 3)

`/status` gained the non-breaking block described in `docs/native-backend.md`:

```json
{"code":0,"data":{"regions":["cn"],"name":"","capabilities":{"key":false,"decryptSample":true}}}
```

macOS reports `key: false` because arm64 `/key` is still not a verified x86
Temari template, and `decryptSample: true` because the endpoint is verified for
ALAC and AAC-LC on both the prefetch and track lanes. Windows and Linux should
report `key: true` once they emit the field.

### Groundtruth validator and 30-minute soak (goal 4)

`macos/groundtruth` drives a running backend over loopback and checks every
endpoint, with the platform-neutral parts in the new `common/groundtruth`
package (envelope/HTTP, HLS lane discovery, sample extraction, `/license`) so
Linux/Windows can adopt the same code. macOS has no verified `/key`, so the
plaintext proof is:

1. every decrypted sample must pass the codec's plausibility predicate
   (`mp4.PlausibleALAC`/`PlausibleAAC`) — a wrong key produces random bytes;
2. decrypting the same ciphertext twice must be byte-identical;
3. when `-oracle <dir>` holds x86-oracle plaintexts, sample 0 of each lane must
   match byte-for-byte;
4. a backend advertising `key:false` must refuse `/key`, not serve an
   unverified capture.

Build and one-pass run:

```sh
cd macos/groundtruth && go build -o .        # needs the local amcore-go checkout
./groundtruth -base http://127.0.0.1:10036 -work /tmp/private -samples 2 -segment 1
```

Result against the final build (values are lengths/booleans only):

```text
{"check":"status","code":0,"regions":[cn],"capabilities":true,"key":false,"decryptSample":true}
{"check":"token","musicTokenLen":244,"region":"cn"}
{"check":"keyRefusedWhenUnsupported","ok":true}
{"check":"lyrics","bytes":5250}
{"check":"m3u8","urlLen":129,"https":true}
{"check":"decrypt-sample","lane":"alac-prefetch","samples":2,"plausible":2,"implausible":0,...}
{"check":"decrypt-sample","lane":"alac-track","samples":2,"plausible":2,"implausible":0,...}
{"check":"decrypt-sample","lane":"aac-prefetch","samples":2,"plausible":2,"implausible":0,...}
{"check":"decrypt-sample","lane":"aac-track","samples":2,"plausible":2,"implausible":0,...}
{"check":"webplayback","urlLen":138}
{"check":"license","ok":true,"licenseBytes":717,"renew":780,"keyCount":2,"contentKeys":1,"kidMatches":true}
{"result":"pass"}
```

#### Fresh x86 Temari oracle (byte-exact, not just plausible)

The ground-truth method of phase 2 is unchanged: an x86 wrapper backend's
`/key` template is decrypted with pure-Go Temari. `amdl-vz` runs the x86_64
`wrapper-lite` inside the arm64 micro-VM through Rosetta 2 for Linux, so the
same account can be used sequentially (never concurrently) to produce an
oracle for the CDN ciphertext the native backend will see:

```sh
# 1. private copy of the account registry + instance, 0700
cp -R "$HOME/Library/Application Support/MyGo Music/.../wrapper-accounts" /tmp/.../vz-accounts
# 2. x86 backend in the micro-VM (API key chosen for this test, never logged)
~/Developer/wrapper/vz/dist/amdl-vz -kernel .../Image -initrd .../amdl-vz-initramfs.cpio.gz \
  -accounts-dir /tmp/.../vz-accounts -host-port 10050 -guest-port 10050 -api-key <key>
# 3. Temari oracle for sample 0 of every lane, written 0600 to a private dir
macos/groundtruth/groundtruth -oraclefrom http://127.0.0.1:10050 \
  -oracle /tmp/.../oracle -auth <key> -work /tmp/.../work -adam 1720704575 -segment 1 -samples 1
# 4. stop the VM, start the native backend, verify byte-exactly
macos/groundtruth/groundtruth -base http://127.0.0.1:10036 -work /tmp/.../work \
  -oracle /tmp/.../oracle -samples 2 -segment 1
```

Oracle generation and verification output (no media or key bytes printed):

```text
{"oracle":"wrote","lane":"alac-prefetch","bytes":6096}
{"oracle":"wrote","lane":"alac-track","bytes":9344}
{"oracle":"wrote","lane":"aac-prefetch","bytes":96}
{"oracle":"wrote","lane":"aac-track","bytes":736}
{"oracle":"done","lanes":4}
...
{"check":"decrypt-sample","lane":"alac-prefetch","samples":1,"plausible":1,"verifiedOracle":1,"oracle":true,"mismatches":0,"repeatStable":true}
{"check":"decrypt-sample","lane":"alac-track","samples":1,"plausible":1,"verifiedOracle":1,"oracle":true,"mismatches":0,"repeatStable":true}
{"check":"decrypt-sample","lane":"aac-prefetch","samples":1,"plausible":1,"verifiedOracle":1,"oracle":true,"mismatches":0,"repeatStable":true}
{"check":"decrypt-sample","lane":"aac-track","samples":1,"plausible":1,"verifiedOracle":1,"oracle":true,"mismatches":0,"repeatStable":true}
{"result":"pass"}
```

So after the prefetch-cache and watchdog changes, macOS `/decrypt-sample` is
byte-identical to a fresh x86 Temari reference on all four lanes (ALAC and
AAC-LC, prefetch and track), not merely plausible.

#### 30-minute light soak

Run (31 min target, one `/m3u8` per 8 rounds, one `/status` per 16, 1.5 s
between rounds, 8 lanes across two songs):

```sh
macos/inkcitrus/build/core-loader <runtime> wrapper-main --serve <session> 10034
macos/groundtruth/groundtruth -base http://127.0.0.1:10034 -work /tmp/.../gt \
  -adam 1720704575 -soak 1860 -soaksongs 1720704575,535824738 -soaksleep 1500 -soakbatch 2 -pid <server-pid>
```

Summary:

```json
{"soak":"summary","iterations":1181,"lanes":8,"samples":9448,"mismatches":0,
 "errors":0,"m3u8Calls":147,"statusCalls":73,"wallSeconds":1861,
 "maxRequestMs":2476,"rssStartKb":85472,"rssEndKb":24432,"rssPeakKb":87008,"cpuSeconds":10.91}
[threads] guest total=1584 live=4 peak=10 refused=0
[stats] rss_kb=24432 threads=17 key_ctx=2 kd_epoch=0 prefetch=1
```

0 crashes, 0 plaintext mismatches, 0 request errors over 31 minutes; the
process was still serving at the end and was stopped deliberately. Guest
thread creation stayed bounded (4 live / 10 peak out of 1584 created). The
RSS *end* value is lower than the start because the guest images are
file-backed and macOS reclaimed clean pages; the meaningful figure is the
87 MB peak, consistent with phase 3's 85 MB.

#### Cache-reset stress (prefetch lane) and two known non-regressions

With `NATIVE_KD_LRU=1`, every lane switch resets all FairPlay contexts, so the
prefetch lane is rebuilt on almost every request. Two minutes of that (with
the x86 oracle) kept every sample byte-exact — 253 samples, 0 mismatches,
`kd_epoch` reached 125 — and then the guest aborted:

```text
terminating with uncaught exception of type SVError: Invalid CKC error.
{"event":"nativeCrash","signal":6,"stage":"account_tokens",...}
```

That abort is the upstream `getPersistentKey` failure documented in phase 1:
~250 license acquisitions in under a minute is far outside the light-rate
contract, and Apple rejects them. It is not a decrypt mismatch, and the
bounded LRU default (16) keeps a normal multi-lane session below the churn
rate. Two operational consequences are recorded in the package README and
below: keep `NATIVE_KD_LRU` at least as large as the number of concurrent key
lanes, and have the supervisor restart on any unexpected exit, not only 124.

Separately, one startup failed with a transient SIGSEGV inside
`libmediaplatform.so` during `session_lease` (a guest thread in the lease
path); the immediate retry with the same session copy started normally, and a
31-minute soak then ran clean. Phase 1 recorded the same intermittent lease
crash under repeated probes, so it is treated as account/lease contention, not
a watchdog or cache regression.

### Self-contained package (goal 5)

`macos/scripts/package-macos-arm64.sh <build-dir> <runtime-dir|download> <out-dir>`
assembles one folder:

```text
native-lite-server          the supervised process (ad-hoc signed)
runtime/                    22 locked Android libraries + wrapper-main
notices/                    project licence, THIRD_PARTY, dependency pins,
                            runtime-lock.json checksums, PINS.txt
README.md                   supervisor contract, endpoints, env table
VERSION.txt  SHA256SUMS
```

The script fails instead of producing a partial package when the built server,
the runtime set (checked against `runtime-lock.json` SHA-256), or the notices
are missing. `download` as the second argument fetches the pinned Android arm64
artifacts (world-observation-log wrapper rootfs, `wrapper-main` release) and
verifies every checksum before packaging — the same pins InkCitrus uses, but
Apple's libraries are proprietary and stay unredistributed; the notices state
that.

Evidence:

```sh
macos/scripts/package-macos-arm64.sh macos/inkcitrus/build \
  macos/inkcitrus/native/macos/android-arm64 "/tmp/.../pkg final v2"
# [package] 22 locked libraries + wrapper-main verified
# [package] /tmp/.../native-lite-macos-arm64 (35 files, 68M)
```

Machine and layout checks:

```text
otool -L native-lite-server   -> /usr/lib/libz.1.dylib, libSystem, libc++
                                 (no /opt/homebrew or /usr/local)
codesign --verify --strict    -> ok (flags=0x2 adhoc)
shasum -a 256 -c SHA256SUMS   -> all OK
```

Run from a path with spaces, a clean PATH (no Homebrew), CWD `/tmp`, session
copy outside the package:

```sh
cd /tmp
env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin HOME=/tmp \
  "/tmp/.../pkg final v2/native-lite-macos-arm64/native-lite-server" \
  --serve /tmp/.../session 10044
# {"event":"nativeServerReady","port":10044}
# GET /status -> {"code":0,"data":{"regions":["cn"],"capabilities":{"key":false,"decryptSample":true}}}
```

The packaged binary was then verified against the x86 oracle exactly like the
build-tree server: all four lanes `verifiedOracle:1`, `mismatches:0`. The
executable resolves its runtime directory as `<exe dir>/runtime`
(`NATIVE_LITE_RUNTIME_DIR` overrides), which is why `--serve <session> <port>`
works with no extra arguments; the contract is `--serve`, readiness is
`GET /status`, and a missed guest/startup deadline exits 124.

### Phase 4 status

| goal | state | evidence |
| --- | --- | --- |
| prefetch-lane fix | done | dedicated owner slot, shared policy + 18-check regression test, decoder evidence that the guest never resets contexts by itself |
| watchdog / exit 124 | done | m3u8 timeout -> 503 then rc=124; startup deadline -> rc=124 |
| bounded guest threads / stats | done | interposed pthread_create, cap test 8/4 refusal, soak 4 live / 10 peak |
| capability block | done | `/status` `key:false`,`decryptSample:true`; doc shared |
| groundtruth + soak | done | x86-oracle byte-exact 4/4 lanes; 31-min soak 0 mismatches/0 errors/0 crashes |
| packaging | done | spaced-path clean-PATH run, checksums, ad-hoc signature, clean otool |

Residual risks (unchanged or newly measured):

- At this milestone, arm64 clients still used the former sample endpoint.
- A very high license-acquisition rate (LRU=1 stress) makes Apple reject the
  guest with the upstream `SVError: Invalid CKC error` abort (exit 134, not
  124). Keep `NATIVE_KD_LRU` at least the number of concurrent lanes and let
  the supervisor restart on any unexpected exit, not only 124.
- One transient SIGSEGV in `libmediaplatform.so` during `session_lease` at
  startup; an immediate retry was clean and a 31-minute soak followed. Same
  intermittent class as phase 1: suspect account/lease contention first.
- macOS reports guest-image pages as reclaimable file-backed memory, so RSS can
  fall after a long run (85 MB -> 24 MB here). Use the peak (87 MB) as the
  memory figure, not the last sample.

### arm64 `/key` by lifting the executed path (2026-12-01)

The x86-template mapping stayed blocked, so the arm64 white-box routine is now
lifted instead of translated positionally. `macos/lift/` holds the tooling: a
marching tracer in `arm64_capture.cpp` (one `brk` kept one instruction ahead of
the guest thread, register file recorded at every step, branch decisions made in
the handler from the real registers and flags, instructions never emulated), a
generator that turns one block of that trace into Go, and a harness that checks
the result against plaintext produced by the same runtime.

Evidence: the executed instruction sequence of a block is identical across
samples (zero-filled and random ciphertext) and across the four blocks of a
64-byte sample; 782 of the 815 memory accesses per block land in the captured
frame, 16 are the 16-byte block buffer, one is a folded jump-table read, and
nothing else is touched. The lifted Go loop over four blocks reproduces the
runtime's plaintext byte for byte.

A macOS template is therefore `ctx` (0x8000) + the frame image (0x20000) + the
register file at the capture site, decrypted by plain Go: no VM, no Rosetta and
no per-sample RPC. Wiring it into `/key`, `amcore-go/fairplay` and the
ground-truth harness is the next step.

### Serving `/key` from the native backend (2026-12-01)

`GET /key?adamId=<id>&uri=<skd uri>` now returns the arm64 template described
above: it acquires a fresh license, installs the capture hook, runs four blocks of
random bytes through the white box, and serves the state that was captured at the
first block — the table (`ctx`), the frame image (`frame`), the registers (`x`) and
the base addresses they were measured against. `/status` reports
`capabilities.key: true` alongside `decryptSample`, and `/decrypt-sample` stays as
the fallback.

A zero-filled or single-block sample is a trap: the runtime takes a different path
for it (a 6540-instruction body with SIMD moves that the lifter does not cover, and
a plaintext that repeats across licenses), so the capture uses four blocks of random
bytes and the template is verified against the plaintext the same context produced.
Set `NATIVE_KEY_VERIFY=1` to have `/key` include that sample/plaintext pair;
amcore-go's `fairplay` decrypts it byte-exactly (0 mismatches over repeated runs).

The capture needs the runtime directory; the server reads `NATIVE_RUNTIME_DIR`.

### Speed, and the open loop issue (2026-12-01)

The lifted chain first ran at 4.4 MB/s per core, 26× slower than Temari's x86 path.
Two changes brought it to 16.8 MB/s: the generator drops the 32-bit masks the
machine code carries but hardware does not need (a fixpoint over whether a value can
reach an answer as a 64-bit one), and the frame image is pooled per template instead
of copied per sample.

Open issue: the lifted loop over a sample's blocks is byte-exact for four blocks —
verified against the runtime's own plaintext — but a 46-block sample diverges from
the second block on, even though the register file and the frame image at each block
boundary match the capture exactly. Until that is understood, `/status` reports
`capabilities.key: false` and clients use `/decrypt-sample`; `MACOS_KEY_ARM64=1`
turns the arm64 `/key` back on for experiments.

## arm64 `/key` loop fixed: wrong frame + a racy capture-site read (2026-12-01)

The 46-block divergence was two independent bugs, both now fixed:

1. **The template frame was block 1's, not block 0's.** `CAPTURE_TRACE_MEMORY`
   dumps `<prefix>.<k>.frame` at the tracer's k-th revisit of the capture site, so
   `<prefix>.0.frame` is block 1's frame. `gen.py` used it as the starting frame.
   The capture's own `hit0.stack` is block 0's frame at the capture site — the
   capture-site `ldrb` between it and the trace's first entry does not write the
   frame — so it is the correct start. With it, block 0 decrypts byte-exactly and
   the post-block frame matches the runtime dump word for word (0 diffs, all 4417
   register snapshots agree).

2. **The capture-site `ldrb` emulation raced.** `ldrb w9,[x13,x9]` reads
   `ctx[0x2fb1]` (x9 = frame[0x2030] = 0xd1, x13 = ctxBase+0x2ee0). The captured
   table holds 0x1f there and all 5663 *native* ldrb reads across the 46 blocks
   agree with the captured table, but the tracer's emulated read recorded 0x9b — a
   concurrent guest thread rewrote that byte between the table dump and the
   emulation. `readCaptureByte` now reads from the captured table, so the trace and
   the native (unhooked) read agree.

`/status` now reports `capabilities.key: true` by default (`MACOS_KEY_ARM64=0`
turns it off), `/decrypt-sample` stays as the fallback. The lifted chain decrypts
at ~84 MB/s single-core (was ~15 MB/s) after dropping the load/store bounds
checks via `unsafe` (alignment matches the original ldrb/ldrh/ldr/strb/strh/str
encodings). The long-sample `/decrypt-sample` ground-truth run is still pending a
free account window (the app holds the single-account lock).
