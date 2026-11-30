# macOS native-lite research log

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
