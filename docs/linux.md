# native-lite Linux x86_64 research log

The entries below describe historical builds. For current HTTP routes see the
[native backend contract](native-backend.md). The sample-decryption HTTP route
was retired in PR #4.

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
- Added `linux/manager-native/`, a prototype copy of wrapper-manager with a new `-launcher native -native-runtime DIR` backend. It starts `DIR/native-lite-server` directly, keeps accounts in `data/instances`, passes host paths rather than `/data/instances/...` chroot paths, and skips payload/rootfs installation. `go test ./...` passes (`ok ... 11.985s`). *(Historical prototype; later removed once superseded by `amcore-go/wrapperhost`.)*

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

## Phase 4 — 2026-11-30/12-01: URLRequest / lease hang root-caused to the guest scheduler, not TLS

Work ran on `rog-ts` under `~/native-lite-test/phase4-urlrequest` (0700, runtime +
private session copy; signed URLs, tokens and key material were never printed).
The blocking symptom is unchanged and now precisely located: **`native-lite-server`
never returns from `SVPlaybackLeaseManager::requestLease`**, so it never reaches
`listening on`. The guest TLS hypothesis of phase 3 is **disproved**; a real
libhybris synchronization bug was found and fixed, but it is not what stalls the
lease. Host-side watchdogs now make the process supervisable regardless.

### Disproved: guest TLS / `fs:` rewriting on Linux x86_64

Every `%fs:` access in the Apple x86_64 libraries is a stack-guard read at the
same offset glibc uses, so guest code that reads the *host* thread pointer gets
the value it expects:

```text
libstoreservicescore.so   7185x mov %fs:0x28,%rax|%rcx|%rsi|%rdx|%rbp   (+3 junk 0x64 bytes)
libmediaplatform.so       5629x mov %fs:0x28,...
libcurl.so / libcrypto.so / libssl.so / libc++_shared.so: the same, 381/320/71/151
libc.so, libCoreFP.so, libCoreADI.so: 6 / 35 / 9
```

On x86-64, bionic reserves TCB slots at positive offsets from the thread pointer
and `TLS_SLOT_STACK_GUARD` is slot 5 → `fs:0x28`, which is exactly
`offsetof(tcbhead_t, stack_guard)` in glibc. Both sides read *their own*
prologue-saved copy of that word, so stack-protector checks succeed even though
the TCBs differ. No library in the rootfs has a `PT_TLS` segment and none has a
single `R_X86_64_TPOFF*`/`DTPMOD`/`DTPOFF` relocation, i.e. no library has
`__thread` variables that a rewritten access would have to serve.

The handful of remaining `%fs:` forms (`fs:0x58(%rsi)`, `fs:0x67660b3(%rbp)`,
`fs:(%rcx,%rsi,1)`, ...) are one-off bytes inside the FairPlay obfuscation:
`libstoreservicescore.so` around `0x1ed857` has `jmp *%rsi` followed by a junk
`0x64` prefix and `mov %fs:...,%cs`, i.e. a decorative prefix planted in the
middle of the control flow, exactly the class the Windows rewriter reports as
`skipping opaque FS-prefix`. **Recommendation for the Windows port: most of its
~283 "opaque FS-prefix" skips per startup are probably these FairPlay junk bytes
and stack-guard reads, not TLS accesses that need a synthetic TCB.**

Consequence: a Linux guest-TLS/instruction-rewriting port is not needed and the
reverted phase-3 experiment should stay reverted.

### Evidence: where the hang actually is

Method (no `ptrace_scope` relaxation needed — the tracer must be the parent):

- `gdbserver --once 127.0.0.1:PORT ./runtime/native-lite-server …` plus a batch
  `gdb` client that connects, `continue`s, and interrupts after 75 s
  (`linux/scripts/dump_guest_stacks.py`).
- gdb cannot unwind into the guest libraries (libhybris maps them itself, so
  they never enter the host link map and `backtrace()` stops at the first guest
  frame). `linux/scripts/dump_guest_stacks.py` dumps 400 stack words per thread
  and `linux/scripts/symbolize_native_stack.py` resolves every word that lands in
  an executable mapping to `library+offset <nearest exported symbol+delta>`,
  using `/proc/<pid>/maps` plus each ELF's `.dynsym`.
- `linux/tools/thread_probe.c` (LD_PRELOAD) interposes host `pthread_create` to
  log every thread the guest spawns, the function each one runs (decoded from
  libc++'s thread-state/vtable layout) and its caller; `linux/tools/cond_trace.c`
  interposes the *glibc* mutex/condvar entry points that libhybris' hooks forward
  to, which is the only way to see the real glibc objects.

Observed at the hang (all 7-8 threads, natural timing, no breakpoints):

```text
Thread 1  requestLease      libandroidappmusic+0x21ae60 (SVPlaybackLeaseManager::requestLease)
          -> mediaplatform+0x1280ae  (Semaphore::wait(duration<double>) retry loop)
          -> libc++_shared+0x57f85    (condition_variable::__do_timed_wait)
Thread 5  WorkQueue worker running storeservicescore PingURLProtocolAction /
          URLBagRequest::runWithTimeout -> the same Semaphore::wait
Thread 7  another worker: PlaybackLeaseSession -> PingURLProtocolAction ->
          mediaplatform Operation::start / OperationQueue::_operationDidFinish
Threads 3/4/6/8  idle WorkQueue workers in condition_variable wait
```

`/proc/<pid>/task/*/wchan` is `__futex_wait` for every thread, and the glibc-level
trace shows what the main thread is doing:

```text
t86364 lock m=0x…18e0
t86364 tawait c=0x…94b0 m=0x…18e0   <- Semaphore condvar
t86364 tawoke rc=0x6e               <- ETIMEDOUT after ~540 ms
… repeated ~120 times, then signals stop arriving and only timeouts remain
```

During the first seconds the same condition variable *is* signalled, by ~20
different short-lived worker threads (`signal` from t86363/t86367/t86369/…); then
the work queue goes completely quiet although the lease operation is still
pending: **no socket/connect syscall is ever in flight** (every thread is parked
in a futex wait), so the lease HTTP request is never issued. The stall is inside
the guest's own `mediaplatform` work-queue/operation scheduler, not in DNS, TLS,
libcurl or the network.

### Root cause found and fixed: non-atomic bionic sync-object translation

`libhybris` stores bionic pthread objects inline and replaces bionic's
static-initializer sentinel with a malloc'd glibc object on first use.
`hybris/common/hooks.c` did that with a plain load → malloc → store, and it fed
whatever was in the slot back into `hybris_alloc_init_mutex()` as the "android
attribute" word. Two defects followed:

1. **Double install.** Two threads meeting a fresh object each install their own
   glibc object; the loser then locks/waits on a mutex or condition variable no
   other thread will ever touch → lost exclusion or a lost wakeup, with every
   thread idle in a futex wait.
2. **Pointer as attribute.** When the slot was already resolved, the value is a
   heap pointer whose low bits look like bionic's `PTHREAD_MUTEX_RECURSIVE` /
   `ERRORCHECK` initializer flags, so the translation could create an
   error-checking mutex from a normal one. glibc then aborts with
   `Fatal glibc error: pthread_mutex_lock.c:88 … mutex->__data.__owner == 0`,
   which is exactly the abort the fixture below reproduces.

Fix (`hybris/common/hooks.c`, shared by the Windows/macOS ports of this vendored
tree): resolve-or-install is now one atomic compare-exchange
(`hybris_sync_install_mutex/cond/rwlock`), the loser destroys and frees its
candidate and adopts the winner, an already-resolved slot short-circuits before
any allocation, and process-shared handles keep their old path. The number of
handled install races is exported as `hybris_sync_init_conflicts()` (and a
`_reset`), which is what the fixture asserts on.

### Fixture: reproduces the failure and passes after the fix

`linux/fixtures/guest_sync_fixture.c` is compiled as an ordinary x86-64 ELF DSO
with undefined `pthread_*` symbols and loaded through libhybris' Android linker
by `linux/guest_sync_fixture_harness.cpp`, so its calls go through the same hooks
the Apple libraries use. Both tests use **all-zero** objects, i.e. bionic's static
initializers, with no `*_init` call:

- `mutex`: N threads × M lock/increment/unlock on one zeroed bionic mutex; the
  counter must be exactly N×M (60 rounds, fresh object each round).
- `cond`: producer/consumer handoff through a zeroed bionic condvar with a
  bounded wait; any timeout means a wakeup was lost.

```sh
runtime/guest-sync-fixture-harness runtime 8 5000
```

| build | 8 threads × 5000 |
|---|---|
| pre-fix `libhybris-core.so` | hangs (timeout, exit 124) or aborts (`Fatal glibc error: pthread_mutex_lock.c:88`, exit 134) in repeated attempts |
| fixed | `mutex … worst_counter=40000 PASS`, `cond … done=2000 timeouts=0 PASS`, `sync_init_conflicts=346` |

Post-fix results: 2 threads → PASS (`conflicts=1`), 4 → PASS (`conflicts=110`),
8 → PASS (`conflicts=346`). The conflicts are expected and harmless: they are the
races the compare-exchange resolves.

### What that did *not* explain

With the fixed `libhybris-core.so` the lease call **still** hangs at
`PHASE_PLAYBACK_LEASE` (150 s, exit 124), and the fixture-visible defect is gone.
So the install race is a genuine defect worth fixing, but the stall that blocks
`/m3u8` and `/key` has a different trigger inside the `mediaplatform`
`WorkQueue`/`OperationQueue` scheduling. Narrowed facts for whoever continues:

- the lease operation is queued and the main thread polls a `Semaphore` forever;
- workers exist, run and exit (create/enter/exit observed ~1/s, then they stop);
- `WorkQueue`'s startup handshake is `mutex(q+0x78)` + `condition_variable(q+0x48)`;
  a worker notifies `q+0x48` as its first action, so if that handshake ever wedges
  the queue spawns a worker and waits forever for its "started" notification;
- nothing in the guest ever calls `connect()`, so the request dies before
  libcurl — compare with the working `apiToken` GET, which does reach the network.

Next candidates to instrument (in order): (a) `mediaplatform::Operation`'s
`std::function` callback lifetime across the queue handoff; (b) whether the
operation is ever *dequeued* (`OperationQueue::_operationDidFinish` appears on a
worker stack, which suggests it is); (c) `pthread_cleanup_push/pop` and thread-exit
destructors, which bionic and glibc run differently and which a pool's
"worker count" bookkeeping often hangs off.

### Host watchdogs: the process is supervisable even when the guest wedges

`linux/native_lite_server.cpp` no longer lets a guest call hang an HTTP request or
block startup:

- every guest call (`drm_lib_init`, `drm_lib_get_m3u8`, `drm_lib_get_key_capture`)
  runs on a detached helper thread the request waits for with a deadline
  (`NATIVE_INIT_TIMEOUT_MS`, default 120000; `NATIVE_GUEST_TIMEOUT_MS`, default
  30000);
- on timeout the playback mutex is deliberately **not** released and
  `g_guest_stuck` is set: a guest call cannot be cancelled, and running a second
  one on top of a wedged runtime would corrupt it. Later guest calls fail
  immediately instead of queueing behind the wedged one;
- startup that times out no longer aborts the process. The server still binds
  loopback, loads the on-disk token cache and reports `nativeInit`
  (`ok` / `guest_stuck`) from `/status`, so a supervisor can decide to restart it.

Measured with `NATIVE_INIT_TIMEOUT_MS=45000` (init hangs at the lease):

```text
[ERROR] native-lite init timed out after 45000 ms; serving degraded (guest endpoints return 504)
[INFO] native-lite listening on 127.0.0.1:12971
/status  200  {"code":0,…,"regions":["cn"],"nativeInit":"guest_stuck"}
/token   200  (cached token served, 347 bytes)
/m3u8    504  {"code":504,"msg":"guest backend unavailable (call timed out)"}   (0.1 ms)
/key     504  same
```

That is a deliberate behaviour change: a wedged lease now costs one bounded 504
per guest endpoint instead of a hung request, and `/status` + `/token` keep
working, which is what `docs/native-backend.md` needs from a supervised process.

### Reusable artifacts added in this phase

- `linux/tools/thread_probe.c` — LD_PRELOAD guest-thread lifecycle + thread-body
  identification (decodes libc++'s thread state/vtable, resolves module+offset
  against `/proc/self/maps`).
- `linux/tools/cond_trace.c` — LD_PRELOAD trace of the glibc mutex/condvar calls
  libhybris forwards to (the real objects and their owners).
- `linux/scripts/dump_guest_stacks.py` + `linux/scripts/symbolize_native_stack.py`
  — per-thread raw stack capture and offline symbolization for hybris guests.
- `linux/fixtures/guest_sync_fixture.c` + `linux/guest_sync_fixture_harness.cpp`
  — the bionic static-initializer sync fixture above.
- `hybris/common/hooks.c` — atomic sync-object translation, shared by the
  Windows/macOS ports of the vendored libhybris tree.

### Status after this phase

- M1/M2/M3 unchanged and still valid (real x86 template capture + Temari).
- M4: still **blocked** on `/m3u8` and `/key` (guest scheduler stall), but the
  backend no longer hangs; `/status`, `/token`, `/lyrics`, `/webplayback`,
  `/license` are independent of the stall and answer.
- M5 (login hook) and the ≥30-min soak were not attempted: a soak of a runtime
  that cannot acquire a lease measures nothing about the wrapper contract, and
  the account is shared with the user's live apps.
- Not productizable yet. Recommended next step is (a)-(c) above plus a comparison
  run of the same binaries under the *Android* `libc.so` (a real bionic runtime in
  a throwaway namespace) to see whether the queue stalls there too, which would
  move the investigation from emulation to the guest logic itself.

## Phase 5 — 2026-12-01: the lease hang was a relative `base_dir`, not the scheduler

Phase 4 ended with "the lease operation is queued and workers exist but nothing
opens a socket". That symptom is real, but its cause is one argument: the server
handed the guest a **relative** session directory. With an absolute one the same
binaries reach `RUNNING` in ~4 s and `/m3u8`, `/key`, `/lyrics`, `/webplayback`,
`/token` and `/status` all answer. Fixed in `linux/native_lite_server.cpp`
(`absolute_dir()` + a writability check).

### What the guest does with a relative path

`drm_lib_config_t.base_dir` is used by the Android runtime to create
`<base_dir>/mpl_db/`. The guest treats a path that does not start with `/` as
relative and prefixes it with its working directory — but the prefix it uses here
is just `"/"`, so `base_dir = "session"` becomes `/session`. On `rog-ts` that
fails, and the runtime says so (its own log, reached through the hook described
below):

```text
AccountStore.cpp:80        AccountStore::init() ERROR exception msg: Unable to create directory at '/session': Permission denied
RequestContext.cpp:246     RequestContext::init() ERROR exception: Unable to create directory at '/session': Permission denied
```

`drm_lib_init` does not treat that as fatal (it keeps going so a later sign-in can
repair the session), and the next step is the playback lease — which cannot work
without the account store, so it blocks forever. With an absolute `base_dir` the
same lines become:

```text
DatabaseConnection.cpp:142 Opening database at path <session>/mpl_db/accounts.sqlitedb with flags 0x6...
DatabaseConnection.cpp:147 Successfully opened accounts.sqlitedb
AccountsMigrator.cpp:91    migrate() IN userVersion: 4 schemaVersion: 4      (then OUT, unchanged)
```

### Why that produced "the Operation never runs"

Traced with gdb breakpoints (see `linux/scripts/trace_operation_queue.py`), the
lease path with a relative `base_dir` is:

```text
 4869  thread A  lease.begin / lease.addop   (PlaybackLeaseRequest)
 4869  thread B  queue.add   ComplexRequestOperation        <- the lease operation
 4869  thread C  queue.execute / op.start   ComplexRequestOperation
 4869  thread C  bag.run -> bag.runWithTimeout -> WorkQueue enqueue -> Semaphore::wait(DBL_MAX)
 5481  thread D  urlrequest.actions -> anisette.perform -> anisette.provision
 5481  thread D  bag.run -> bag.runWithTimeout -> same WorkQueue enqueue -> Semaphore::wait(DBL_MAX)
 then silence: 31 sem.signal / 34 sem.wait, no socket, all threads in futex waits
```

`URLBagRequest::_queue` is a **single-worker** `mediaplatform::WorkQueue`: its
`_scheduleWorkers` returns immediately while the `queue+0x38` flag is set, and it
only clears when the worker that owns the queue drains it. The bag fetch's own
worker is inside the fetch, the bag response asks for Anisette provisioning, and
that provisioning synchronously issues *another* bag fetch on the same queue — so
the nested work item is never picked up. Both the nested fetch and the lease
operation wait on a `Semaphore` with an infinite (`DBL_MAX`) timeout, every thread
parks, no `connect()` is ever made. It is a self-deadlock inside the guest's own
scheduler, and the run only gets there because the bag could not be cached.

`suspended=0`, `maxConcurrent=1`, `enqueued=0`, `executing=1` on the lease's
`OperationQueue` at the stop, and `ComplexRequestOperation` status `EXECUTING`:
the operation *was* enqueued, dispatched and started. Phase 4's "the operation is
never dispatched" was the wrong reading of a correct stack snapshot.

### Candidate table (phase 4's list, with the evidence that settled it)

| # | Candidate | Verdict | Evidence |
|---|---|---|---|
| 1 | `std::function` / Operation lifetime or libc++ layout mismatch | **disproved** | `OperationQueue::addOperation`, `_beginExecutingOperations`, `_executeOperation`, `Operation::start` all fire once for `storeservicescore::ComplexRequestOperation`; no exception, no torn vtable, object status is `EXECUTING` (1) at the stop |
| 2 | Thread exit / worker accounting | **real but secondary** | the queue gate at `queue+0x38` is 1 while its single worker is blocked *inside* a work item; `_scheduleWorkers` returns early, so the nested item is queued and never run. Only reachable because of the missing bag cache (see 3) |
| 3 | Missing Android environment the guest checks | **root cause** | relative `base_dir` → `/session: Permission denied` → no `accounts.sqlitedb`/bag cache → bag fetch is uncached and its response carries an Anisette provisioning action → nested bag fetch on the same single-worker queue → `Semaphore::wait(DBL_MAX)`. No `connect()` because no request is ever issued |
| 4 | Port Windows hook table / init sequence | **not needed** | Linux already routes every needed libc symbol; the difference between the platforms was the argument, not the shims. Windows/macOS have always handed the guest absolute paths |

The environment probes themselves were all healthy: device GUID/ADI strings are
produced (`DeviceGUID::configure() dataLen: 111`), `libCoreADI` provisions, the
earlier `get_dev_token` request reaches Apple over TLS, and `/token` serves a
cached 244-byte music token.

### Reusable artifacts added in this phase

- `linux/scripts/trace_operation_queue.py` — gdb script that installs
  breakpoints on `OperationQueue`/`Operation`/`Semaphore`, `URLBagRequest`,
  `URLRequest` and the Anisette protocol actions, prints a
  `<ms> <tid> <event> <args>` timeline with demangled operation types, discovers
  the live `WorkQueue` vtable from its call site, and dumps per-thread raw stack
  words in the format `scripts/symbolize_native_stack.py` consumes.
- `linux/queue_trace_harness.cpp` — runs a full `drm_lib_init` under the same
  trace and, optionally, replaces `mediaplatform::DebugLogEnabledForPriority` /
  `_DebugLogRenderedMessage` with `DobbyHook` so the Apple runtime prints its own
  log to stderr (file:line + message). This is how the `/session` error was found;
  keep guest-log output out of commits and reports (it contains device state).
- `linux/urlrequest_probe_harness.cpp` — `PROBE_LEASE_THREAD` runs the lease
  request on a spawned thread with a deadline (a probe artifact from this phase:
  main-thread and spawned-thread leases both return in 7–9 s when the request
  context is only prepared, which is why the phase-3/4 repros looked
  thread-sensitive).
- `linux/native_lite_server.cpp` — `NATIVE_INLINE_GUEST=1` runs a guest call on
  the calling thread instead of the watchdog helper thread (kept for comparison;
  it changes nothing about this bug).

### `/decrypt-sample` — missing on Linux, now implemented and verified

The Linux backend never had this endpoint (macOS and Windows did), although
the contract at the time required it on every platform. That build added:

- `drm_lib_decrypt_sample(adam_id, uri, sample, size)` in
  `third_party/adam-drm/native/drm_lib.c`: opens (or reuses) the key context for
  the lane, then decrypts in place, all under the existing `g_fp_call_mutex` so a
  context reset cannot race a decrypt.
- `POST /decrypt-sample` in `linux/native_lite_server.cpp`, with the same JSON
  shape as the other platforms (`adamId`, `uri`, `sample` base64 in; `adamId`,
  `keyUri`, `decryptedBytes`, `sample` base64 out), the same 16-byte alignment rule
  (the unaligned tail is left untouched) and the same watchdog treatment as every
  other guest call.

### M4 parity, measured

`linux/groundtruth/` is the Windows harness adapted to Linux (same checks, same
light rate; `soak.go` is shared source). Build it in the host's Go environment
after pointing the placeholder replace at a local `amcore-go` checkout:

```sh
go mod edit -replace github.com/AMDL-Web/amcore-go=$HOME/Developer/amcore-go
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o gt-linux .
```

It runs as a *verifier* on `rog-ts` against the running server, work dir private
0700 (it fetches real ciphertext from the signed playlist and a real Widevine
challenge, so it is also the only Linux test that exercises licence acquisition):

```text
{"check":"status","code":0,"regions":[cn],"nameLen":18}
{"check":"token","musicTokenLen":244,"region":"cn"}
{"check":"lyrics","bytes":5250}
{"check":"m3u8","urlLen":129,"https":true}
{"check":"webplayback","urlLen":138,"https":true}
{"check":"decrypt-sample","lane":"prefetch","codec":"alac","segment":0,"keyBytes":624,
 "templateBytes":54956,"samples":4,"verified":4,"mismatches":0,"repeatStable":true}
{"check":"decrypt-sample","lane":"track","codec":"alac","segment":1,"keyBytes":604,
 "templateBytes":54956,"samples":4,"verified":4,"mismatches":0,"repeatStable":true}
{"check":"license","ok":true,"licenseBytes":717,"renew":780,"keyCount":2,
 "contentKeys":1,"kidMatches":true}
{"result":"pass"}
```

That is the full M4 contract: the GET endpoints plus `/license` and
`/decrypt-sample`, with `/decrypt-sample` byte-exact against pure-Go Temari using
the `/key` template for the same lane, and a Widevine L3 license whose KID matches
the `/webplayback` playlist.

### Status after this phase

- M1/M2/M3 unchanged; M4 **reached** (results above).
- Watchdogs from phase 4 are unchanged and still bound every guest call; the
  initialisation timeout is now only a safety net, not the normal path.
### M6 soak: the lease rotation was killing the runtime

The first 32-minute soak (5 lanes, `/m3u8` + `/key` + 2 `/decrypt-sample` per
round) reproduced the failure that keeps this backend out of production:

```text
terminating with uncaught exception of type SVError: Invalid CKC error.
[guard] SIGABRT with no recovery point — letting it crash
```

After one playback-lease period every content key context is stale, and the guest
reports it by *throwing*. `/key`, `/decrypt-sample` and `/m3u8` had no recovery
point, so bionic's terminate handler aborted the whole process — the soak lost the
server at ~11 minutes. Two secondary defects made it worse: an abandoned guest
call keeps `g_playback_mutex` locked forever and the next requests blocked in an
*unbounded* `lock()`, so all 8 HTTP worker threads parked (the client saw
`connection refused` at round 62, long before the abort).

Fixes (all Linux-side, in `third_party/adam-drm/native/guard.cpp`, `main.cpp` and
`native_lite_server.cpp`):

- `aml_get_m3u8_guarded`, `aml_key_capture_guarded`,
  `aml_decrypt_sample_guarded` arm the same SIGABRT recovery point the init path
  already used; a stale-context SVError becomes a failure return instead of a
  crash. `siglongjmp` skips the `g_fp_call_mutex` unlock, so the guard releases it
  on the recovery path.
- `aml_recover_refresh_guarded` arms the recovery worker's own
  `refresh_decrypt_ctx()`, which also calls Apple code.
- On such a failure the guard calls the new `drm_lib_schedule_recovery()`, i.e. the
  same lease-refresh cycle a playback error starts (backoff 1 s, refresh, contexts
  rebuilt, `STATE=Running`).
- The server takes the playback mutex with a bounded `try_lock_for` (a wedged
  guest call now costs one 504 instead of parking the pool), skips guest calls
  while `drm_lib_is_recovery_active()`, and retries a guest call once after a
  recovery completes, so the rotation is invisible to the client.

Measured on the second soak (same rate, 32 min, 253 rounds, 506 samples): the
stale-context throw still happens once per lease period, and the log shows the
whole cycle:

```text
terminating with uncaught exception of type SVError: Invalid CKC error.
[guard] SIGABRT in Android library; recovering via siglongjmp
[guard] key capture: SVError escaped (stale key context), scheduling lease recovery
[recovery] STATE=Scheduled … PLAYBACK_ERROR … backoff=1s
[INFO] guest call decrypt-sample skipped: lease recovery in progress
[recovery] STATE=Refreshing — calling refresh_decrypt_ctx()
[recovery] STATE=Running — REFRESH_SUCCESS, decrypt context ready
```

The process survived the whole soak (RSS 63 → 80 MB), and every lane's samples
stayed byte-exact: **506/506 samples across 253 rounds, 0 mismatches**. The only
three errors in that run were the triggering `/key` (500) and the two concurrent
`/decrypt-sample` calls (503) before the retry existed; the harness reports
`result: fail` for those three, not for any plaintext.

Final verification run (same rate, 23.2 min, 188 rounds, retry in place):

```text
{"catalogMisses":74,"errors":0,"iterations":188,"keyCalls":188,"lanes":5,
 "lyricsCalls":0,"m3u8Calls":188,"maxRequestMs":1665,"mismatches":0,
 "samples":376,"soak":"summary","wallSeconds":1392,"webCalls":0}
```

376/376 samples byte-exact, 0 request errors, worst request 1.7 s, server RSS
63 → 75 MB. That run did not happen to cross a lease rotation, so the retry path
was exercised separately with a deliberately invalid key URI, which makes the
guest throw the same `SVError` on demand:

```text
[guard] SIGABRT in Android library; recovering via siglongjmp
[guard] key capture: SVError escaped (stale key context), scheduling lease recovery
[recovery] RECOVERY_SCHEDULED attempt=1 backoff=1s
[INFO] guest call key skipped: lease recovery in progress
[recovery] STATE=Refreshing — calling refresh_decrypt_ctx()
[recovery] STATE=Running — REFRESH_SUCCESS, decrypt context ready
[INFO] guest call key retried after lease recovery
```

Recovery requests are throttled to one per 30 s, so a client repeating a bad key
URI cannot turn into a stream of lease reacquisitions; `/key` for a real lane
answered normally right after that probe.

- The guest's own log is available through `queue_trace_harness`'s hooks; treat
  its output as secret (device GUIDs, ADI material, tokens).

### Phase 5 close-out

Commits: `a3366e2` (absolute session directory — the fix), `21d1f49`
(`/decrypt-sample` + groundtruth/soak harness), `df0d30f` (shared
`absolute_dir()` for every entry point), `1db7f23` (SIGABRT recovery points +
bounded playback mutex), `a10aeb1` (retry after recovery), `21f1547` (no unlock
in the m3u8 guard), `7b229d9` (retry on completed-but-failed calls, recovery
throttle).

Operational notes for whoever wires this into wrapper-manager:

- `--base-dir` must be writable: the guest creates `<base_dir>/mpl_db/` and keeps
  the account store and URL bag cache there. The server now resolves a relative
  path and refuses an unwritable directory instead of starting into a hang.
- one process per account, guest calls serialised (already enforced), and a
  supervisor that restarts on exit: a lease reacquisition takes a few seconds and
  the process serves 503/504 for the endpoints that need the guest while it runs.
- `linux/groundtruth` is duplicated from `windows/groundtruth`; a `common/`
  harness would remove the copy (the macOS worker has started one).
