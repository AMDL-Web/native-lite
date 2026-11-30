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

### 2026-11-30 — real Dobby integration and `/key` template validation (M3)

**Dobby blocker removed.** The vendored adam-drm tree carried a `native/dobby.h` stub whose `DobbyHook`/`DobbyInstrument` always failed, so the R1 capture path could never fire. I vendored a real x86_64-capable Dobby source tree at `linux/third_party/dobby` (`BepInEx/Dobby.git`, commit `9d271803881f467aabfc24593c7dcaeb710fe861`, Apache-2.0; see `VERSION.native-lite` and `LICENSE`) and replaced the stub header with the real ABI. `linux/scripts/build-linux-amd64.sh` now configures it with:

```sh
cmake -S linux/third_party/dobby -B build/dobby \
  -DCMAKE_BUILD_TYPE=Release -DCMAKE_SYSTEM_NAME=Linux -DCMAKE_SYSTEM_PROCESSOR=x86_64 \
  -DDOBBY_GENERATE_SHARED=OFF -DDOBBY_DEBUG=OFF
cmake --build build/dobby -j$(getconf _NPROCESSORS_ONLN)
```

and links `libdobby.a` plus its `symbol_resolver`, `xnucxx`, `logging`, and `misc-helper` static archives into `libdrm_client.so`. A plain `libdobby.a` link is not sufficient: those support archives contain referenced objects.

**Library-mode capture API.** Added `drm_lib_get_key_capture()` / `drm_lib_key_capture_free()` to `native/drm_lib.h` and `native/drm_lib.c`, with small non-static bridges in `native/main.c` to the existing key-server internals. The returned struct carries `content_key`, `ctx[0x8000]`, `state[0x2100]`, and `rcx/rax/rdx/r9/rbp`; secret material is never printed by the harnesses. The current bridge intentionally preserves adam-drm behavior and assumes the caller serializes FairPlay use; wrapper-lite's persistent-key reuse and context-release fixes still need to be ported before production.

**Research harnesses.** Added:

- `linux/key_capture_harness.cpp` — initializes the hybris backend and cached session, captures one `(adamId, keyUri)` template, writes the wrapper-lite-style data object to a caller-selected `0600` JSON file, and prints only status/sizes.
- `linux/m3u8_url_harness.cpp` — same initialization, writes the signed HLS URL to a `0600` file, and prints only its byte count.

Both call `_exit(0)` after a successful one-shot operation because the guest runtime has no clean shutdown API and otherwise leaves service threads alive (before this fix the operation succeeded but `timeout` reported 124). After the fix a prefetch-key smoke capture exits with status 0 in under 30 seconds.

**Real HLS key URI discovery.** On `rog-ts`:

```sh
timeout 90s runtime/m3u8-url-harness \
  "$HOME/native-lite-test/runtime" "$HOME/native-lite-test/session" \
  1720704575 "$HOME/native-lite-test/build/track-1720704575.url"
```

succeeded (`ok url_bytes=129`, then one-shot exit fixed separately). Fetching that URL produced a 4-variant master playlist. Selecting the ALAC variant and fetching its media playlist produced 14 segments and two non-secret key URIs:

```text
skd://itunes.apple.com/P000000000/s1/e1
skd://itunes.apple.com/p1494587610/c6
```

The whole encrypted ALAC fragmented MP4 was fetched through the signed media URL into a private `0600` file (`24154706` bytes). Signed URLs were not printed or committed.

**Template capture.** Captures succeeded for both keys, for example:

```sh
runtime/key-capture-harness runtime session 0 \
  'skd://itunes.apple.com/P000000000/s1/e1' build/key-prefetch.json
# ok has_template=1 json_bytes≈55764

runtime/key-capture-harness runtime session 1720704575 \
  'skd://itunes.apple.com/p1494587610/c6' build/key-1720704575.json
# ok has_template=1 json_bytes≈55752
```

One false lead: the historical Temari golden vector `track_1720704575_s1` does not match either currently captured key. Also, the old test URI `skd://itunes.apple.com/1720704575/c23` now makes Apple's library throw `SVError: Invalid CKC` and abort; that URI is no longer accepted for this account/track. Do not treat that crash as a loader regression.

**Independent Go/Temari verification.** The first single-key stream validation failed because the enhanced-HLS fmp4 uses two sample-description/key lanes: the first lane is the universal prefetch key and the second is the track key. Supplying the track template for both lanes fails the ALAC plausibility check immediately. A local Go harness using `amcore-go/fairplay.ParseTemplate` and `amcore-go/mp4.DecryptStream` tried both mappings over the real 24 MiB encrypted stream. Result:

```text
pre-track verified output_bytes=24135674 flushes=15
track-pre error: fresh requested
```

`pre-track` means sample description 1 used the captured prefetch template and all other descriptions used the captured track template. The ALAC plausibility checker (`PlausibilityChecker("alac")`) accepted the decrypted batches; the output size differs from input because encryption metadata boxes are stripped and fragment headers are adjusted. This is end-to-end evidence that the native loader, real Dobby R1 hook, captured ctx/state/registers, and pure-Go Temari decryptor agree on real Apple Music samples.

**Milestone status.** M1/M2 had already been reached (Android runtime loads and cached-session initialization reaches `RUNNING` / `nativeSignInVerified`). With the above real-stream decrypt validation, **M3 is reached** on Linux x86_64 without chroot, user namespaces, proot, VM, or QEMU.

**Remaining caveats before M4/productization.**

- No wrapper-lite HTTP envelope yet (`{code,msg,data}`, `/key` query behavior, `/m3u8`, `/token`, `/lyrics`, `/webplayback`, `/license`, `/status`).
- adam-drm still refetches the persistent key inside capture instead of reusing the one whose `contentKey` is returned, and it does not port wrapper-lite's context-release/reset-all-contexts fixes. This is acceptable for a few research captures but will leak FairPlay contexts under sustained `/key` load.
- FairPlay capture/decrypt serialization needs a careful design: `refresh_decrypt_ctx()` already takes `g_fp_call_mutex`, so naively locking around the retry path would deadlock.
- The runtime leaves guest service threads running; one-shot harnesses use `_exit`, while a long-lived server does not need a clean shutdown for M4 but eventually needs a bounded teardown story.

## Phase 2 continuation — 2026-11-30 (M4 blocked)

### Work completed

- Resumed the previous worker's uncommitted tree rather than restarting. The HTTP server (`linux/native_lite_server.cpp`, `linux/native_apple_api.cpp`) already implemented wrapper-lite-like `/m3u8`, `/key`, `/lyrics`, `/webplayback`, `/token`, `/license`, `/status` plus a manager-compatible `--login user:pass --code-from-file` mode.
- Ported additional wrapper-lite runtime hardening into `linux/third_party/adam-drm/native/main.c`:
  - persistent `shared_ptr` keys are explicitly released;
  - owning `SVFootHillPContext` references are retained/released correctly;
  - `/key` reuses the persistent key already fetched for the content key instead of doing a second license round trip;
  - FairPlay capture/decrypt/recovery operations are serialized with `g_fp_call_mutex`, with a locked refresh variant to avoid self-deadlock;
  - cached prefetch context ownership is tracked.
- Ported wrapper-lite's refcounted `shared_ptr<HTTPMessage>` control-block layout. The original adam-drm code left libc++ refcounts zero, which explains the earlier `createMusicToken` core dumps when `URLRequest` copied/released the message.
- Corrected host-side libc++ string encoding in `import.h`: short strings now use libc++ short-string mode and long strings encode a nonzero capacity. The old `cap=1` representation meant “long string with zero capacity”.
- Added wrapper-manager compatibility to the native server: `--log-level` is accepted and playback/key calls are serialized at the HTTP boundary.
- Added `linux/manager-native/`, a prototype copy of wrapper-manager with a new `-launcher native -native-runtime DIR` backend. It starts `DIR/native-lite-server` directly, keeps accounts in `data/instances`, passes host paths rather than `/data/instances/...` chroot paths, and skips payload/rootfs installation. `go test ./...` passes (`ok ... 11.985s`).

### Current blocking result

M4 is still **not reached**. Web/token endpoints can work when initialization reaches the HTTP listener, but native `/m3u8` and `/key` time out in the Android playback/lease path. A fresh copy of the signed-in x86_64 session did not change the result.

Reproduced on rog-ts:

- committed `61dafcd` baseline harness: reaches `PHASE_ACCOUNT_TOKENS`, then hangs before a live storefront response;
- current harness: live dev token succeeds, cached music token loads, then `createMusicToken` enters the Android `URLRequest::run` POST path and never returns;
- `requestAsset` never returns when createMusicToken is skipped, so playback lease acquisition is independently affected;
- direct host Python HTTPS POST to `createMusicToken` with the same endpoint shape returns HTTP 200 in ~0.43 s (error JSON because a dummy guid was used), proving the host network and Apple endpoint are reachable;
- running the harness under gdb showed continuous guest thread creation/exit churn (over 100 short-lived threads in seconds), suggesting the guest network/event machinery is retrying or failing to complete rather than a simple slow Apple response.

Therefore the root cause is not the copied session and not basic outbound networking. The most likely defect is still in the host emulation boundary for Android threading/synchronization, curl/mediaplatform POST state, or C++ object lifetime. It is *not* proven to be caused by the new capture/release fixes: the clean `61dafcd` baseline also hangs with the same session/runtime.


### Controlled URLRequest repro matrix (2025-11-30)

`linux/urlrequest_probe_harness.cpp` now isolates `mediaplatform::HTTPMessage` + `storeservicescore::URLRequest` from the token/lease init path. It prints only byte counts, hashes, and small non-secret error bodies. Important results on rog-ts:

| mode / preflight | result |
|---|---|
| no preflight, isolated GET/POST token endpoints | usually returns; small error bodies included 26/32/52/345/437 bytes |
| POST body lengths 100–4000 | all returned with identical response hash; body size is not the trigger |
| exact createMusicToken-shaped body, with and without lease/storefront | often returned in isolation |
| local capture server | exact 62-byte POST body arrived; query was `/g?clientId=musicAndroid&version=1`; UA was `Music/5.0.2 Android/10 model/Pixel 8 build/7663314 (dt:66)` |
| large local/gzip/cache/cookie responses, then POST | later POST returned |
| real `apiToken` without parameters or with dummy parameters | returned `{"status":"verificationFailure"}` (32 bytes), and a later POST also returned |
| real `apiToken` with `clientId`/`version` installed through `URLRequest::setRequestParameter` | returned a valid-shaped JSON object (306 bytes; token length 208, clientId length 14), and the next independent POST hung before `URLRequest::run` returned |
| real `apiToken` with the same query manually present in the URL | returned `verificationFailure`, and a later POST returned |
| plain preflight + later POST | returned |
| plain preflight explicitly destroyed with `URLRequestD2Ev` + later POST | later POST hung |

The local capture shows that manual-query and setter-parameter forms emit the same visible path and headers on a non-Apple host. Nevertheless Apple can distinguish them on the real domain: the setter form is the only one observed to produce a valid token response. That implies domain/account-specific personalization inside the guest request stack (not merely visible query serialization). The exact outbound bytes still need a real Android/wrapper-lite control capture; do not treat the Python/direct-host `verificationFailure` as proof of malformed guest serialization.

The most important negative result is that the poison is not explained by response size, gzip, cache/cookie state, request body bytes, object destruction alone, or merely starting the playback lease. The best current invariant is:

> a successful personalized `apiToken` response leaves global or per-thread state such that the next independent guest `URLRequest::run` never completes.

Fresh-token sequences remain sequence-dependent: `fresh-nolease` and `fresh-sf` timed out after `probe start`; `fresh-lease` once returned, but only after the dev-token response did not contain the expected token. This variance is consistent with a threading/TLS/emulation race rather than an application-level HTTP difference.

### Server-order experiment

`drm_lib.c` now prefers a copied `MUSIC_TOKEN` over a live `createMusicToken` refresh during session-reuse init and starts the playback lease only after token probes. This is a diagnostic/account-churn reduction, not a root fix. With those changes init reaches:

1. cached storefront fallback,
2. dev token available (length logged only),
3. cached music token accepted,
4. `PHASE_PLAYBACK_LEASE`,

then still hangs before the HTTP listener. So the lease path itself is independently blocked even when the extra refresh POST is skipped.

### TLS investigation and failed experimental port

The strongest remaining root-cause hypothesis is incorrect Android guest TLS/thread emulation on glibc. Evidence:

- successful personalized requests enter account/domain-specific mediaplatform code that simple error responses do not;
- failure is sequence/state dependent rather than payload dependent;
- gdb previously showed >100 short-lived guest threads within seconds;
- the x64 Windows branch already contains a synthetic guest-TLS backend plus an x86-64 instruction rewriter specifically because Android initial-exec `fs:` accesses cannot use the host thread pointer.

An experimental Linux port of that Windows TLS machinery was attempted in this session: enable the portable pthread-key TLS backend, rewrite `fs:` accesses in selected Apple libraries, allocate near executable stubs with `mmap`, and patch with `mprotect`. It compiled, but even initialization stopped before HTTPMessage/URLRequest construction; the linear instruction sweep emitted multiple `TLS-rewrite: skipping opaque FS-prefix` entries and the runtime hung with six threads. The experiment was reverted and is not active in the build. This does **not** disprove the TLS hypothesis; it shows that the Windows-oriented linear sweep/backend cannot be transplanted mechanically without a correct instruction-boundary decoder, module selection, and a synthetic TLS fixture.

Practical next debugging order:

1. build a tiny Android x86-64 TLS fixture and prove per-thread errno/thread-pointer behavior before loading Apple libraries;
2. replace the linear sweep with a reliable x86-64 decoder or static analysis grounded in section/symbol boundaries;
3. decide exactly which guest libraries need rewriting (`libc.so`, `libc++_shared.so`, `libcurl.so`, mediaplatform/storeservices) rather than rewriting everything or only top-level libraries;
4. use gdbserver as the process parent (not attach-after-the-fact; `ptrace_scope=1` blocks normal attach) and get reliable all-thread backtraces at the hang;
5. capture wrapper-lite/Android control traffic for the real `apiToken` request before changing query/header serialization again.

### API status observed before the stricter token refresh change

With cached-token fallback the server reached RUNNING and listened on `127.0.0.1:12340`:

- `/status`: HTTP 200, region present;
- `/token`: HTTP 200, cached music token present;
- `/lyrics`: HTTP 200 in ~0.49 s;
- `/webplayback`: HTTP 200 in ~0.59 s;
- `/m3u8`: timed out;
- `/key`: timed out;
- `/license`: not yet validated.

After making fresh `createMusicToken` mandatory-preferred, initialization can itself hang before the HTTP listener. Productionizing needs either a correct fix for guest POST/lease completion or a bounded worker timeout/detach fallback.

### Windows readiness note

The Linux experiment confirms that Windows needs more than basic libhybris loading:

1. correct SysV→MS ABI thunks for every guest callback/function object (already partly present in `third_party/libhybris-win`);
2. correct guest TLS decoding and 16 MiB stacks;
3. exact libc++ object layouts (`std::string`, `std::shared_ptr`, `std::function`) — the Linux POST/token failures show how subtle zero-capacity/refcount mistakes become hangs or crashes;
4. a host-side watchdog around every guest network/lease call, because a guest synchronous call currently has no cancellation primitive;
5. a thread-spawn audit: guest thread churn must be bounded before a Windows port can be stable.

Concrete next Linux debugging steps before Windows work: attach gdb from the harness's own parent or run under gdbserver; break in `URLRequest::run`, curl callbacks, `pthread_create`, condition-variable waits; determine whether POST threads fail in TLS setup, DNS, socket connect, or response notification. Then re-run the clean/current matrix.

### Recommendation

Do not productize native Linux yet. Keep vz/chroot wrapper-lite as production. The native manager backend is a useful prototype, but native lite cannot be supervised as a replacement until lease acquisition and `/key` return reliably. If resumed, prioritize the guest threading/network root cause over more HTTP polish.
