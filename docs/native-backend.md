# Native backend API contract

This contract covers the per-account native service on Linux x86_64, Windows
x86_64, and macOS arm64.

## Process model

A native backend is one host process per signed-in Apple Music account. It
loads Apple's Android libraries in-process, resumes that account's copied
session directory, and listens on loopback only. wrapper-manager remains the
multi-account supervisor: it starts/stops native account processes, owns the
account registry and login flow, and exposes the existing manager API to
clients.

The per-account native process should not be exposed directly to host apps.
Host apps continue to talk to wrapper-manager/wrapperhost. This keeps account
selection, retry behavior, API-key handling, and panel/login semantics in one
place.

## Per-account native HTTP API

All successful responses use wrapper-lite's envelope:

```json
{"code":0,"msg":"SUCCESS","data":{}}
```

Failures use `{"code":<nonzero>,"msg":"..."}`. Secret values (tokens,
licenses, templates, signed URLs) are returned only over the loopback API and
must never be logged.

### Existing wrapper-lite-compatible routes

These routes must keep the same query/body/response shape as wrapper-lite:

- `GET /status`
- `GET /token`
- `GET /m3u8?adamId=<id>` — runs the purchase/download request first (falling back to the lease play path on failure) and returns `m3u8` plus `assets[]` (`url`, `sinfs[]` with `id`, `sinf2Len`, base64 `sinf2`) collected from the same purchase response (skipping empty and `.m3u8` HLS assets), matching `wrapper-lite` / `Rinha` Classic key derivation.
- `GET /lyrics?adamId=<id>&language=<lang>&syllable=<bool>&script=<script>`
- `GET /webplayback?adamId=<id>`
- `POST /license`
- `GET /key?adamId=<id>&uri=<skd uri>` — returns `device_id` (the session Android ID) and `contentKey` (base64-encoded KD-converted short contentKey captured from `MYiCHr2n1RFBPK6tHo` when available, or raw CKC fallback), matching `wrapper-lite` / `Rinha` Streaming key derivation across Linux, Windows, and macOS. Passing `&format=aes128cbc` continues to return the canonical compact AES-128-CBC envelope unchanged.

Storefront normalization is part of the contract. Android session state stores
values such as `143465-2,31`; web API calls need the two-letter storefront
(`cn` for that example). `/status` and `/token` should report the normalized
region, as wrapper-lite does.

### `/status` capability block

A native backend whose verified `/key` support differs from another platform
must say so in `/status` instead of letting a supervisor guess from the
platform. The field is additive and optional for old clients; `data` keeps its
existing `regions` and `name` members:

```json
{
  "code": 0,
  "msg": "SUCCESS",
  "data": {
    "regions": ["cn"],
    "name": "",
    "capabilities": {
      "key": true,
      "keyFormats": ["aes128cbc", "x86"]
    },
    "keyEpoch": 1
  }
}
```

- `key`: the backend serves `/key` templates decrypted byte-exactly by
  `amcore-go/fairplay` (x86_64 Temari on Linux/Windows; lifted arm64 template on
  macOS arm64).
- `keyFormats`: optional additive list advertising supported `/key?format=...`
  payload shapes:
  - Linux x86_64 & Windows x64: `["aes128cbc", "x86"]`
  - macOS arm64: `["aes128cbc", "arm64"]` (empty when `MACOS_KEY_ARM64=0`)
- `GET /key?adamId=<id>&uri=<skd uri>&format=aes128cbc`: when the server
  advertises `"aes128cbc"` in `capabilities.keyFormats` and cryptographically
  self-verifies the extracted AES-128-CBC `(key, iv)` against 4 blocks (64 B) of
  live white-box plaintext (`common/fairplay_aes_extract.hpp`, plus
  `macos/inkcitrus/native/macos/arm64_r1_extract.hpp` on macOS arm64), it
  returns a canonical compact payload:
  `{"arch":"aes128cbc","key":"<base64 16B>","iv":"<base64 16B>"}` (~85 B data /
  ~119 B envelope, vs ~55 KB legacy x86 JSON or ~220 KB legacy arm64 JSON). If
  extraction or self-verification ever fails, the server transparently falls
  back to the full legacy white-box template.
- Omitting `format` preserves 100% backward compatibility with older clients by
  returning the full legacy template, while additively including `"aesKey"` and
  `"aesIv"` when self-verification succeeded so newer `amcore-go` clients can
  skip base64-decoding the 40–160 KB white-box buffers.
- `POST /decrypt-sample` has been removed across all three platforms now that
  all platforms serve verified `/key` templates and align directly with
  `wrapper-lite`'s HTTP contract.

Current values by platform:

- macOS arm64: `key: true`, `keyFormats: ["aes128cbc", "arm64"]` (arm64 template capture + verified AES-128-CBC extraction).
- Windows x64: `key: true`, `keyFormats: ["aes128cbc", "x86"]` (x86_64 Dobby capture + verified AES-128-CBC extraction).
- Linux x86_64: `key: true`, `keyFormats: ["aes128cbc", "x86"]` (x86_64 Dobby capture + verified AES-128-CBC extraction).

All clients use the standard `wrapper-lite` `/key` + pure-Go `amcore-go/fairplay`
decryption path across all three platforms.

`/lyrics`, `/webplayback`, and `/license` require the music.apple.com web
developer token scraped from the site's JavaScript, not the Android
storeservices developer token. The web token may be cached in memory and
refreshed after failure or expiry.

### `/token` periodic refresh

All three platforms run a shared background refresh scheduler
(`common/token_refresh_scheduler.hpp`) while serving:

- On startup, the first refresh is scheduled from the cached `MUSIC_TOKEN` age
  (`interval - age`, clamped to `[5s, interval]`, default `interval = 1800s`).
- Each refresh fetches live storefront, developer, and music tokens from Apple,
  atomically updates `STOREFRONT_ID` / `MUSIC_TOKEN` / `token_cache.json`, and
  advances `refreshed_at` and `next_refresh_at` returned by `GET /token`.
- Failed refreshes keep the last valid token active and retry with exponential
  backoff (60s doubling up to the refresh interval), resetting on recovery.
- `SIGINT` / `SIGTERM` (POSIX) and console control events (Windows) wake the
  scheduler's condition variable immediately for clean process exit.

## `/key` availability matrix

- Linux x86_64: real x86_64 Dobby `/key` templates verified with Go Temari.
- Windows x64: real x86_64 Dobby `/key` templates verified with Go Temari.
- macOS arm64: lifted arm64 `/key` templates verified with `amcore-go/fairplay` (`arch: "arm64"`).

## wrapper-manager changes

wrapper-manager currently knows how to supervise wrapper-lite inside the
Android rootfs/chroot payload. It needs a new native launcher backend with the
same account-process abstraction:

1. Process start command uses CLI protocol v2 uniformly across Linux, Windows, and macOS:
   `native-lite-server [--runtime-dir ROOT] [--base-dir SESSION] [--host 127.0.0.1] [--port PORT] [--cors]`
   (or `native-lite-server.exe` on Windows).
2. The manager keeps its existing HTTP proxy/resource logic unchanged because
   the native process exposes wrapper-lite's per-account routes.
3. Readiness is the backend's loopback server plus a successful `/status`, not
   merely process spawn.
4. Account session preparation must copy/convert the native session format for
   the platform. The session copy remains private (`0700`) and is never the
   app's live original.
5. Login/2FA should use the native process's in-process auth flow. The manager
   still owns the user-facing code prompt and cancellation semantics.

## wrapperhost/amhelper changes

`wrapperhost` should not need to know whether the local wrapper is the vz/QEMU
backend or a native backend if wrapper-manager presents the same manager API.
The productization boundary should therefore be below wrapper-manager whenever
possible.

One integration change is needed for full native support:

1. **Backend selection/process assets.** `wrapperhost` currently prepares and
   starts the vz/QEMU-backed local wrapper. Add a `native` local backend mode
   that installs/selects the native runtime and starts wrapper-manager
   configured for native account processes. All three platforms serve verified
   `/key` templates consumed by `amcore-go/fairplay`.

## Security and privacy requirements

- Never print or log tokens, licenses, key templates, content keys, signed
  media URLs, cookies, or ADI/device state. Tests may record lengths, hashes,
  and byte-equality booleans.
- Session copies are private (`0700`) and are moved to Trash/deleted when the
  experiment ends; originals are read-only inputs.
- Native endpoints bind to loopback. wrapper-manager remains responsible for
  API-key enforcement on any externally visible port.
- **TLS verification & TLS 1.3 defaults**:
  - Host Apple API requests (`/lyrics`, `/webplayback`, `/license`, web dev-token fetch) verify TLS certificates by default (`CURLOPT_SSL_VERIFYPEER=1`, `CURLOPT_SSL_VERIFYHOST=2` on Linux/macOS host `libcurl`; WinHTTP OS root store on Windows) using the bundled Mozilla CA root bundle shipped at `<runtime-dir>/certs/cacert.pem` (MPL-2.0) with host CA fallback.
  - `NATIVE_LITE_CA_BUNDLE` overrides the CA bundle path (fail-closed if unreadable).
  - `NATIVE_LITE_INSECURE_TLS=1` is an explicit debug-only escape hatch to disable peer verification.
  - `NATIVE_LITE_TLS_MODE` selects TLS handshake preference (`auto` default: prefer TLS 1.3 and retry once with default TLS on `CURLE_SSL_CONNECT_ERROR` before any application bytes are written; `1.3` forces TLS 1.3; `default` leaves libcurl/OS choice untouched). On Linux (Dobby guest `libcurl.so` hook) and Windows (`libhybris-win` PLT/GOT hook for `libmediaplatform`), the same TLS 1.3 preference + handshake fallback also covers Apple's guest Android `libcurl.so` transfers; on macOS arm64, it applies to host `libcurl.dylib` API requests while guest `libcurl.so` uses its native handshake path (macOS does not link Dobby and Apple arm64 variadic ABI differs from Android AAPCS64).
- FairPlay/key-context calls must be serialized per process unless the Apple
  runtime is proven thread-safe for concurrent use.

## FairPlay context ownership requirements

The native backend must not call the upstream fire-and-forget context opener
once per sample/request. It must implement wrapper-lite's ownership discipline:

- reuse a persistent-key/decrypt context while it is valid;
- release non-prefetch persistent-key shared pointers after context creation;
- release the PContext owner reference when discarding a context;
- call `SVFootHillSessionCtrl::resetAllContexts()` when invalidating entries,
  because the controller map owns additional references;
- bound the cache (the macOS prototype uses a small LRU) and treat reset as
  invalidating every cached kd pointer;
- serialize license/context creation and decrypt calls with one mutex.

Without this discipline, the macOS prototype reproduced upstream's crash after
hundreds of rapid context acquisitions. With it, decrypt remains byte-exact and
the cache stays bounded.

## arm64 templates (`arch: "arm64"`)

macOS arm64 cannot produce wrapper-lite's x86 template: its white box keeps state
in an arm64 frame that no byte permutation turns into the x86 stack image. The macOS
backend therefore serves `/key` with an arm64 template and advertises
`capabilities.key: true`:

```json
{"arch":"arm64","adamId":"…","keyUri":"skd://…",
 "contentKey":"<base64 short contentKey or raw CKC>","device_id":"<16-hex android id>",
 "ctx":"<base64 0x8000 table>","frame":"<base64 0x20000 frame image>",
 "x":["0x…" ×31],"spBase":"0x…","ctxBase":"0x…","blkBase":"0x…"}
```

`/status` also reports `keyEpoch`. A lease refresh invalidates every key template,
arm64 ones included, so a client may cache a template only while the epoch it was
served under is unchanged.

`amcore-go/fairplay` parses both shapes through one entry point: `ParseTemplate`
dispatches on `arch`, and `DecryptSample` runs either the x86 rounds over the
template's state or the lifted arm64 rounds over the frame image — callers do not
branch on the platform. Capturing a template needs one dummy decrypt of four blocks
of random bytes (a zero or single-block sample takes a different runtime path), and
`NATIVE_KEY_VERIFY=1` makes the response carry that sample and the plaintext the same
context produced, so a client can check a served template end to end.

## Command line (CLI protocol v2)

All three platforms (Linux x86_64, Windows x86_64, macOS arm64) share the exact same CLI contract (implemented in `common/cli_v2.hpp` and tagged `"protocol_version": 2` in release `manifest.json`):

### Server mode (default)

```sh
native-lite-server [--runtime-dir ROOT] [--base-dir SESSION] [--host HOST] [--port PORT] [--proxy URL] [--cors]
```

- Starts the loopback HTTP service directly with no mode flag required.
- `--runtime-dir ROOT` points to the unpacked runtime root containing `native-lite-server` (or `.exe`). When omitted, all three platforms default to the executable's own directory. macOS automatically resolves `<ROOT>/runtime` for its Android libraries.
- Defaults: `--host 127.0.0.1`, `--port 12340`, `--base-dir data`.
- `-h` / `--help` prints concise usage to `stdout` and exits `0`. Unknown flags, missing values, or invalid ports print an error to `stderr` and exit `2`.
- Readiness is determined by `GET /status` returning `{"code":0,...}`. Diagnostic logs go strictly to `stderr` with secrets redacted.

### Interactive login + 2FA mode (`--login`)

```sh
native-lite-server [--runtime-dir ROOT] [--base-dir SESSION] --login [--proxy URL]
```

- Designed for standalone/manual terminal users (cannot be combined with `--authenticate`, and takes no value — inline `--login user:pass` is rejected with exit `2` so passwords never enter `argv`, process listings, or shell history).
- Prompts for `Apple ID:` on `stderr`, reads the password with terminal echo disabled (POSIX `termios` / Win32 `SetConsoleMode`), and prompts for any 6-digit 2FA code directly in the same terminal window (180s timeout, whitespace such as `123 456` stripped).
- Persists the exact same session files (`APPLE_ID`, `STOREFRONT_ID`, `MUSIC_TOKEN`, `token_cache.json`, and guest DB) to `SESSION` (default `data`), prints a human-readable summary to `stdout`, and exits with the same status codes (`0` / `1` / `2` / `124`).

### Machine-readable authentication + 2FA mode (`--authenticate`)

```sh
native-lite-server [--runtime-dir ROOT] --base-dir SESSION --authenticate [--proxy URL]
```

- **Credentials input**: reads a single JSON line from `stdin`: `{"username":"...","password":"..."}` (trailing `\r`/`\n` trimmed; passwords are never passed via `argv`). Invalid JSON or missing/empty fields emit one failure `authResult` event on `stdout` and exit `2`.
- **Fixed 2FA file (`SESSION/2fa.txt`)**: before waiting for a 2FA code, the process removes any stale `SESSION/2fa.txt`, emits one compact JSON line on `stdout` and flushes immediately:
  ```json
  {"event":"twoFactorRequired","challenge":"1","timeoutSeconds":180}
  ```
  It then polls `SESSION/2fa.txt` (host atomically writes the 6-digit code), deletes `SESSION/2fa.txt` immediately upon reading a non-empty code, and submits it. Waiting more than 180 seconds emits a failure `authResult` and exits `124`.
- **`stdout` / `stderr` separation**: `stdout` emits only compact single-line JSON events (each terminated by `\n` and flushed):
  - `{"event":"twoFactorRequired","challenge":"<string>","timeoutSeconds":180}`
  - Terminal event (emitted exactly once before exit):
    - Success: `{"event":"authResult","ok":true,"account":"<apple_id>","region":"<2-letter-storefront>"}`
    - Failure: `{"event":"authResult","ok":false,"reason":"<safe_error_message>"}`
  All diagnostics go to `stderr` with credentials, tokens, cookies, key templates, and signed URLs redacted.
- **Exit codes**:
  - `0`: authenticated and persisted session files, `APPLE_ID`, `STOREFRONT_ID`, `MUSIC_TOKEN`, and `token_cache.json` for restart recovery.
  - `1`: authentication failure or runtime error.
  - `2`: CLI argument error or invalid `stdin` JSON input.
  - `124`: authentication or 2FA wait timeout (180s), or guest watchdog timeout in server mode.

`--proxy` is forwarded as `all_proxy` on Linux/Windows and logged as unimplemented on macOS. On all three platforms, fresh logins derive `ANDROID_ID` deterministically from the username via FNV-1a 64-bit (matching `wrapper-lite`, including valid leading-`0` hex IDs) and service mode falls back to `wrapper-lite`'s default `e82320052964d21a` if an imported session lacks `ANDROID_ID`. On macOS, `--base-dir` automatically flattens `mpl_db/*.sqlitedb` and syncs `ANDROID_ID` ↔ `device-id` on startup so `wrapper-lite` sessions work without manual conversion.
