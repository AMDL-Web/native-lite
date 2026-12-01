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
- `GET /m3u8?adamId=<id>`
- `GET /lyrics?adamId=<id>&language=<lang>&syllable=<bool>&script=<script>`
- `GET /webplayback?adamId=<id>`
- `POST /license`
- `GET /key?adamId=<id>&uri=<skd uri>`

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
    "capabilities": { "key": true },
    "keyEpoch": 1
  }
}
```

- `key`: the backend serves `/key` templates decrypted byte-exactly by
  `amcore-go/fairplay` (x86_64 Temari on Linux/Windows; lifted arm64 template on
  macOS arm64).
- `POST /decrypt-sample` has been removed across all three platforms now that
  all platforms serve verified `/key` templates and align directly with
  `wrapper-lite`'s HTTP contract.

Current values by platform:

- macOS arm64: `key: true` (lifted arm64 white-box template verified with `amcore-go/fairplay`).
- Windows x64: `key: true` (x86_64 Dobby capture verified with Go Temari).
- Linux x86_64: `key: true` (x86_64 Dobby capture verified with Go Temari).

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

1. Process start command becomes approximately:
   `core-loader <android-lib-dir> wrapper-main --serve <account-session-dir> <loopback-port>`
   (platform-specific executable/path names may differ).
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

## Command line

The macOS runtime takes the shared spelling, and still accepts the older positional
form it was developed with:

```sh
core-loader --runtime-dir DIR --base-dir DIR --serve [--host H] [--port P]
core-loader --runtime-dir DIR --base-dir DIR --authenticate [--login user:pass] [--code-from-file FILE]
```

`--proxy` is accepted and reported as unimplemented. `--base-dir` may hold a
wrapper-lite layout: `mpl_db/*.sqlitedb` is flattened into the directory and
`ANDROID_ID` is copied to `device-id` on startup, so a session can be pointed at the
runtime without a conversion step.
